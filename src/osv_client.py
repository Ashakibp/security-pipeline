"""OSV.dev API client for vulnerability discovery.

OSV (https://osv.dev) is Google's open-source vulnerability database.
We query it to match our indexed dependencies against known CVEs.
"""

import json
import logging
from typing import Optional

import httpx

from .database import Database, db

logger = logging.getLogger(__name__)

OSV_API = "https://api.osv.dev/v1"
OSV_BATCH_URL = f"{OSV_API}/querybatch"
OSV_QUERY_URL = f"{OSV_API}/query"

# Map OSV severity to our severity levels
SEVERITY_MAP = {
    "CRITICAL": "critical",
    "HIGH": "high",
    "MODERATE": "medium",
    "MEDIUM": "medium",
    "LOW": "low",
}


class OSVClient:
    """Client for the OSV.dev vulnerability API."""

    def __init__(self, database: Optional[Database] = None):
        self.db = database or db

    async def scan_repo_dependencies(self, repo_id: int) -> list[dict]:
        """Query OSV.dev for all dependencies of a repo. Returns new vulns found."""
        deps = self.db.get_dependencies_for_repo(repo_id)
        if not deps:
            logger.info("No dependencies to scan for repo %d", repo_id)
            return []

        # Build batch query
        queries = []
        dep_map: dict[int, dict] = {}
        for i, dep in enumerate(deps):
            queries.append({
                "package": {"name": dep["package"], "ecosystem": dep["ecosystem"]},
                "version": dep["version"],
            })
            dep_map[i] = dep

        # Query OSV.dev in batches of 1000 (API limit)
        all_new_vulns = []
        for batch_start in range(0, len(queries), 1000):
            batch = queries[batch_start : batch_start + 1000]
            batch_deps = {
                batch_start + i: dep_map[batch_start + i] for i in range(len(batch))
            }
            new_vulns = await self._query_batch(batch, batch_deps, batch_start)
            all_new_vulns.extend(new_vulns)

        logger.info(
            "OSV scan complete for repo %d: %d new vulnerabilities found",
            repo_id,
            len(all_new_vulns),
        )
        return all_new_vulns

    async def check_single_package(
        self, package: str, version: str, ecosystem: str = "PyPI"
    ) -> list[dict]:
        """Check a single package+version for vulnerabilities."""
        query = {
            "package": {"name": package, "ecosystem": ecosystem},
            "version": version,
        }

        async with httpx.AsyncClient(timeout=30) as client:
            resp = await client.post(OSV_QUERY_URL, json=query)
            resp.raise_for_status()
            data = resp.json()

        return data.get("vulns", [])

    async def _query_batch(
        self,
        queries: list[dict],
        dep_map: dict[int, dict],
        offset: int,
    ) -> list[dict]:
        """Send a batch query to OSV.dev, then fetch full details for each hit."""
        logger.info("Querying OSV.dev with %d packages...", len(queries))

        async with httpx.AsyncClient(timeout=60) as client:
            resp = await client.post(OSV_BATCH_URL, json={"queries": queries})
            resp.raise_for_status()
            data = resp.json()

        # Collect (vuln_id, dep) pairs from batch results
        vuln_dep_pairs: list[tuple[str, dict]] = []
        results = data.get("results", [])
        for i, result in enumerate(results):
            vulns = result.get("vulns", [])
            if not vulns:
                continue
            dep = dep_map.get(offset + i)
            if not dep:
                continue
            for v in vulns:
                vuln_dep_pairs.append((v["id"], dep))

        if not vuln_dep_pairs:
            return []

        logger.info("Fetching full details for %d vulnerabilities...", len(vuln_dep_pairs))

        # Fetch full vuln details (deduplicated by ID)
        unique_ids = list({vid for vid, _ in vuln_dep_pairs})
        vuln_details: dict[str, dict] = {}

        async with httpx.AsyncClient(timeout=60) as client:
            for vuln_id in unique_ids:
                try:
                    resp = await client.get(f"{OSV_API}/vulns/{vuln_id}")
                    resp.raise_for_status()
                    vuln_details[vuln_id] = resp.json()
                except Exception as e:
                    logger.warning("Could not fetch details for %s: %s", vuln_id, e)

        # Process each (vuln, dep) pair
        new_vulns = []
        for vuln_id, dep in vuln_dep_pairs:
            full_data = vuln_details.get(vuln_id)
            if not full_data:
                continue
            vuln_record = self._process_vuln(dep, full_data)
            if vuln_record:
                new_vulns.append(vuln_record)

        return new_vulns

    def _process_vuln(self, dep: dict, vuln_data: dict) -> Optional[dict]:
        """Process a single OSV vulnerability result and store it in the database."""
        vuln_id = vuln_data.get("id", "")
        aliases = vuln_data.get("aliases", [])

        # Prefer CVE ID if available
        cve_id = vuln_id
        for alias in aliases:
            if alias.startswith("CVE-"):
                cve_id = alias
                break

        # Extract severity — try CVSS score first, then database_specific
        severity = "medium"
        for severity_entry in vuln_data.get("severity", []):
            score_str = severity_entry.get("score", "")
            if "CVSS" in severity_entry.get("type", ""):
                try:
                    # Parse base score from CVSS vector (e.g. CVSS:3.1/AV:N/AC:L/.../BS:7.5)
                    import re as _re
                    base_match = _re.search(r"(\d+\.\d+)$", score_str)
                    if not base_match:
                        base_match = _re.search(r"(\d+\.\d+)", score_str)
                    if base_match:
                        score = float(base_match.group(1))
                        if score >= 9.0:
                            severity = "critical"
                        elif score >= 7.0:
                            severity = "high"
                        elif score >= 4.0:
                            severity = "medium"
                        else:
                            severity = "low"
                except (ValueError, IndexError):
                    pass

        # Fallback: database_specific severity (common for GHSA entries)
        db_specific = vuln_data.get("database_specific", {})
        if severity == "medium" and "severity" in db_specific:
            sev_upper = db_specific["severity"].upper()
            severity = SEVERITY_MAP.get(sev_upper, severity)

        # Extract fixed version from affected ranges
        fixed_version = None
        for affected in vuln_data.get("affected", []):
            for rng in affected.get("ranges", []):
                for event in rng.get("events", []):
                    if "fixed" in event:
                        fixed_version = event["fixed"]
                        break
                if fixed_version:
                    break
            if fixed_version:
                break

        # Build summary
        summary = vuln_data.get("summary", "")
        details = vuln_data.get("details", "")

        # Extract reference URL
        reference_url = ""
        for ref in vuln_data.get("references", []):
            if ref.get("type") == "ADVISORY":
                reference_url = ref.get("url", "")
                break
        if not reference_url:
            refs = vuln_data.get("references", [])
            if refs:
                reference_url = refs[0].get("url", "")

        # Store in database
        try:
            vuln_db_id = self.db.upsert_vulnerability(
                dep_id=dep["id"],
                cve_id=cve_id,
                severity=severity,
                summary=summary,
                details=details[:2000] if details else None,
                fixed_version=fixed_version,
                aliases=json.dumps(aliases) if aliases else None,
                reference_url=reference_url,
                source="osv",
            )

            return {
                "vuln_db_id": vuln_db_id,
                "cve_id": cve_id,
                "package": dep["package"],
                "version": dep["version"],
                "severity": severity,
                "fixed_version": fixed_version,
                "summary": summary,
            }
        except Exception as e:
            logger.error("Failed to store vuln %s: %s", cve_id, e)
            return None
