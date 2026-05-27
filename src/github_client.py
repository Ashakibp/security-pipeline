"""GitHub API client for issue and webhook management."""

import base64
import logging
import re
from typing import Optional

import httpx

from .config import config

logger = logging.getLogger(__name__)

GITHUB_API = "https://api.github.com"

DEP_FILE_RE = re.compile(
    r"(^|/)(requirements[^/]*\.txt|setup\.cfg|pyproject\.toml)$"
)
EXCLUDED_DIR_RE = re.compile(
    r"(^|/)(node_modules|\.venv|venv|vendor|__pycache__|\.git|site-packages|dist|build)(/|$)"
)

_SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def _max_severity(severities) -> str:
    """Pick the most severe label across a list of severity strings."""
    best = "low"
    best_rank = 4
    for s in severities:
        s_norm = (s or "medium").lower()
        rank = _SEVERITY_RANK.get(s_norm, 2)
        if rank < best_rank:
            best, best_rank = s_norm, rank
    return best


class GitHubClient:
    """Client for GitHub REST API operations."""

    def __init__(self, token: Optional[str] = None):
        self.token = token or config.github_token
        self.headers = {
            "Authorization": f"token {self.token}",
            "Accept": "application/vnd.github.v3+json",
        }

    async def create_vuln_issue(self, vuln: dict, repo: Optional[str] = None) -> dict:
        """Create a GitHub issue for a vulnerability record (from the database)."""
        repo = repo or config.github_repo
        labels = ["security", config.issue_label, vuln.get("severity", "medium")]

        cve_id = vuln["cve_id"]
        package = vuln["package"]
        version = vuln["version"]
        fixed = vuln.get("fixed_version")
        title = f"[Security] {cve_id}: {package} {version} → {fixed or 'no fix available'}"
        body = self._build_issue_body(vuln)

        async with httpx.AsyncClient(timeout=30) as client:
            resp = await client.post(
                f"{GITHUB_API}/repos/{repo}/issues",
                headers=self.headers,
                json={"title": title, "body": body, "labels": labels},
            )
            resp.raise_for_status()
            data = resp.json()
            logger.info("Created issue #%s: %s", data["number"], title)
            return data

    async def create_grouped_vuln_issue(
        self,
        package: str,
        installed_version: str,
        target_fixed_version: Optional[str],
        vulns: list[dict],
        repo: Optional[str] = None,
    ) -> dict:
        """Create one GitHub issue covering multiple CVEs that share an upgrade."""
        repo = repo or config.github_repo
        max_sev = _max_severity(v.get("severity", "medium") for v in vulns)
        labels = ["security", config.issue_label, max_sev]

        fix_label = target_fixed_version or "secure version"
        title = (
            f"[Security] {package} {installed_version} → {fix_label} "
            f"({len(vulns)} CVEs)"
        )
        body = self._build_grouped_issue_body(
            package, installed_version, target_fixed_version, vulns, max_sev
        )

        async with httpx.AsyncClient(timeout=30) as client:
            resp = await client.post(
                f"{GITHUB_API}/repos/{repo}/issues",
                headers=self.headers,
                json={"title": title, "body": body, "labels": labels},
            )
            resp.raise_for_status()
            data = resp.json()
            logger.info("Created grouped issue #%s: %s", data["number"], title)
            return data

    async def add_comment(
        self, issue_number: int, comment: str, repo: Optional[str] = None
    ) -> dict:
        """Add a comment to a GitHub issue."""
        repo = repo or config.github_repo
        async with httpx.AsyncClient(timeout=30) as client:
            resp = await client.post(
                f"{GITHUB_API}/repos/{repo}/issues/{issue_number}/comments",
                headers=self.headers,
                json={"body": comment},
            )
            resp.raise_for_status()
            return resp.json()

    async def setup_webhook(
        self, webhook_url: str, repo: Optional[str] = None, secret: Optional[str] = None
    ) -> dict:
        """Set up a GitHub webhook for issue and PR events."""
        repo = repo or config.github_repo
        secret = secret or config.github_webhook_secret

        async with httpx.AsyncClient(timeout=30) as client:
            resp = await client.post(
                f"{GITHUB_API}/repos/{repo}/hooks",
                headers=self.headers,
                json={
                    "name": "web",
                    "active": True,
                    "events": ["issues", "pull_request", "dependabot_alert"],
                    "config": {
                        "url": webhook_url,
                        "content_type": "json",
                        "secret": secret,
                        "insecure_ssl": "0",
                    },
                },
            )
            resp.raise_for_status()
            data = resp.json()
            logger.info("Created webhook %s for %s", data["id"], repo)
            return data

    async def ensure_labels_exist(self, repo: Optional[str] = None) -> None:
        """Ensure required labels exist in the repository."""
        repo = repo or config.github_repo
        labels = [
            {"name": config.issue_label, "color": "e11d48", "description": "Queued for Devin remediation"},
            {"name": "security", "color": "b91c1c", "description": "Security vulnerability"},
            {"name": "critical", "color": "7f1d1d", "description": "Critical severity"},
            {"name": "high", "color": "dc2626", "description": "High severity"},
            {"name": "medium", "color": "f59e0b", "description": "Medium severity"},
            {"name": "low", "color": "22c55e", "description": "Low severity"},
        ]

        async with httpx.AsyncClient(timeout=30) as client:
            for label in labels:
                resp = await client.post(
                    f"{GITHUB_API}/repos/{repo}/labels",
                    headers=self.headers,
                    json=label,
                )
                if resp.status_code == 422:
                    await client.patch(
                        f"{GITHUB_API}/repos/{repo}/labels/{label['name']}",
                        headers=self.headers,
                        json=label,
                    )

    async def list_issues(
        self,
        repo: Optional[str] = None,
        label: Optional[str] = None,
        state: str = "all",
    ) -> list[dict]:
        """List issues in the repo, paginated. Excludes pull requests."""
        repo = repo or config.github_repo
        params = {"state": state, "per_page": "100"}
        if label:
            params["labels"] = label

        issues: list[dict] = []
        async with httpx.AsyncClient(timeout=30) as client:
            page = 1
            while True:
                resp = await client.get(
                    f"{GITHUB_API}/repos/{repo}/issues",
                    headers=self.headers,
                    params={**params, "page": str(page)},
                )
                resp.raise_for_status()
                batch = resp.json()
                if not batch:
                    break
                # /issues includes PRs; filter them out
                issues.extend(i for i in batch if "pull_request" not in i)
                if len(batch) < 100:
                    break
                page += 1
        return issues

    async def list_issue_comments(
        self, issue_number: int, repo: Optional[str] = None
    ) -> list[dict]:
        """List comments on an issue (paginated)."""
        repo = repo or config.github_repo
        comments: list[dict] = []
        async with httpx.AsyncClient(timeout=30) as client:
            page = 1
            while True:
                resp = await client.get(
                    f"{GITHUB_API}/repos/{repo}/issues/{issue_number}/comments",
                    headers=self.headers,
                    params={"per_page": "100", "page": str(page)},
                )
                resp.raise_for_status()
                batch = resp.json()
                if not batch:
                    break
                comments.extend(batch)
                if len(batch) < 100:
                    break
                page += 1
        return comments

    async def close_issue(
        self, issue_number: int, repo: Optional[str] = None
    ) -> dict:
        """Close a GitHub issue."""
        repo = repo or config.github_repo
        async with httpx.AsyncClient(timeout=30) as client:
            resp = await client.patch(
                f"{GITHUB_API}/repos/{repo}/issues/{issue_number}",
                headers=self.headers,
                json={"state": "closed", "state_reason": "completed"},
            )
            resp.raise_for_status()
            return resp.json()

    async def get_pr(self, pr_number: int, repo: Optional[str] = None) -> dict:
        """Get PR metadata (state, merged, merged_at, html_url)."""
        repo = repo or config.github_repo
        async with httpx.AsyncClient(timeout=30) as client:
            resp = await client.get(
                f"{GITHUB_API}/repos/{repo}/pulls/{pr_number}",
                headers=self.headers,
            )
            resp.raise_for_status()
            return resp.json()

    async def get_issue_timeline(
        self, issue_number: int, repo: Optional[str] = None
    ) -> list[dict]:
        """Fetch the issue's timeline events (paginated)."""
        repo = repo or config.github_repo
        events: list[dict] = []
        async with httpx.AsyncClient(timeout=30) as client:
            page = 1
            while True:
                resp = await client.get(
                    f"{GITHUB_API}/repos/{repo}/issues/{issue_number}/timeline",
                    headers=self.headers,
                    params={"per_page": "100", "page": str(page)},
                )
                resp.raise_for_status()
                batch = resp.json()
                if not batch:
                    break
                events.extend(batch)
                if len(batch) < 100:
                    break
                page += 1
        return events

    async def get_pulls_for_commit(
        self, sha: str, repo: Optional[str] = None
    ) -> list[dict]:
        """Return PRs that contain a given commit (most useful: the merged PR)."""
        repo = repo or config.github_repo
        async with httpx.AsyncClient(timeout=30) as client:
            resp = await client.get(
                f"{GITHUB_API}/repos/{repo}/commits/{sha}/pulls",
                headers=self.headers,
            )
            if resp.status_code == 404:
                return []
            resp.raise_for_status()
            return resp.json()

    async def find_closing_pr_for_issue(
        self, issue_number: int, repo: Optional[str] = None
    ) -> Optional[dict]:
        """Discover the PR that closed an issue via timeline events.

        Returns {"pr_url", "pr_number", "merged"} or None.
        Strategy:
        1. `closed` event with a `commit_id` → resolve to the merging PR.
        2. `cross-referenced` events from PRs → prefer one whose state matches the
           closing time of the issue; fall back to any merged PR among them.
        """
        repo = repo or config.github_repo
        try:
            timeline = await self.get_issue_timeline(issue_number, repo=repo)
        except Exception as e:
            logger.warning(
                "Could not fetch timeline for #%d in %s: %s", issue_number, repo, e
            )
            return None

        # Pass 1: closed-by-commit
        for ev in timeline:
            if ev.get("event") == "closed" and ev.get("commit_id"):
                try:
                    pulls = await self.get_pulls_for_commit(
                        ev["commit_id"], repo=repo
                    )
                except Exception as e:
                    logger.warning(
                        "Could not resolve commit %s to PR: %s", ev["commit_id"], e
                    )
                    pulls = []
                for pr in pulls:
                    if pr.get("merged_at"):
                        return {
                            "pr_url": pr.get("html_url"),
                            "pr_number": pr.get("number"),
                            "merged": True,
                        }

        # Pass 2: cross-referenced PRs
        candidate_pr_urls: list[str] = []
        for ev in timeline:
            if ev.get("event") != "cross-referenced":
                continue
            src = ev.get("source") or {}
            src_issue = src.get("issue") or {}
            if src_issue.get("pull_request") and src_issue.get("html_url"):
                candidate_pr_urls.append(src_issue["html_url"])

        seen: set[str] = set()
        for url in candidate_pr_urls:
            if url in seen:
                continue
            seen.add(url)
            m = re.search(r"/pull/(\d+)$", url)
            if not m:
                continue
            pr_num = int(m.group(1))
            try:
                pr = await self.get_pr(pr_num, repo=repo)
            except Exception as e:
                logger.warning("Could not fetch PR #%d: %s", pr_num, e)
                continue
            if pr.get("merged"):
                return {
                    "pr_url": pr.get("html_url"),
                    "pr_number": pr_num,
                    "merged": True,
                }

        # Fall back to first cross-referenced PR even if not merged
        if candidate_pr_urls:
            first = candidate_pr_urls[0]
            m = re.search(r"/pull/(\d+)$", first)
            if m:
                return {"pr_url": first, "pr_number": int(m.group(1)), "merged": False}

        return None

    async def get_changed_files(self, repo: str, pr_number: int) -> list[str]:
        """Get list of files changed in a PR."""
        async with httpx.AsyncClient(timeout=30) as client:
            resp = await client.get(
                f"{GITHUB_API}/repos/{repo}/pulls/{pr_number}/files",
                headers=self.headers,
            )
            resp.raise_for_status()
            return [f["filename"] for f in resp.json()]

    async def get_default_branch(self, repo: str) -> str:
        """Return the repo's default branch name."""
        async with httpx.AsyncClient(timeout=30) as client:
            resp = await client.get(
                f"{GITHUB_API}/repos/{repo}",
                headers=self.headers,
            )
            resp.raise_for_status()
            return resp.json().get("default_branch", "main")

    async def list_dep_files(self, repo: str, ref: str) -> list[str]:
        """Return paths of dependency files in the repo at the given ref."""
        async with httpx.AsyncClient(timeout=60) as client:
            resp = await client.get(
                f"{GITHUB_API}/repos/{repo}/git/trees/{ref}",
                headers=self.headers,
                params={"recursive": "1"},
            )
            resp.raise_for_status()
            data = resp.json()

        if data.get("truncated"):
            logger.warning(
                "Tree for %s@%s was truncated by GitHub; some dep files may be missed",
                repo, ref,
            )

        paths: list[str] = []
        for entry in data.get("tree", []):
            if entry.get("type") != "blob":
                continue
            path = entry.get("path", "")
            if EXCLUDED_DIR_RE.search(path):
                continue
            if DEP_FILE_RE.search(path):
                paths.append(path)
        return paths

    async def get_file_content(self, repo: str, path: str, ref: str) -> Optional[str]:
        """Fetch a single file's content at a ref. Falls back to the blob API for >1MB files."""
        async with httpx.AsyncClient(timeout=30) as client:
            resp = await client.get(
                f"{GITHUB_API}/repos/{repo}/contents/{path}",
                headers=self.headers,
                params={"ref": ref},
            )
            if resp.status_code == 404:
                return None
            resp.raise_for_status()
            data = resp.json()

            encoding = data.get("encoding")
            content = data.get("content", "")

            # GitHub returns empty content for files >1MB; use the blob API
            if not content and data.get("sha"):
                blob_resp = await client.get(
                    f"{GITHUB_API}/repos/{repo}/git/blobs/{data['sha']}",
                    headers=self.headers,
                )
                blob_resp.raise_for_status()
                blob = blob_resp.json()
                encoding = blob.get("encoding")
                content = blob.get("content", "")

            if encoding == "base64":
                return base64.b64decode(content).decode("utf-8", errors="replace")
            return content

    def _build_grouped_issue_body(
        self,
        package: str,
        installed_version: str,
        target_fixed_version: Optional[str],
        vulns: list[dict],
        max_severity: str,
    ) -> str:
        fix_target = target_fixed_version or "the latest secure version"
        fix_line = f"Upgrade `{package}` from `{installed_version}` to `{fix_target}`."

        cve_blocks = []
        for v in vulns:
            cve = v.get("cve_id", "?")
            sev = (v.get("severity") or "medium").upper()
            fixed = v.get("fixed_version") or "N/A"
            summary = v.get("summary") or "No description available."
            ref = v.get("reference_url") or ""
            ref_line = f"\n  - Reference: {ref}" if ref else ""
            cve_blocks.append(
                f"#### `{cve}` — **{sev}** (fixed in {fixed})\n"
                f"{summary}{ref_line}"
            )

        cves_section = "\n\n".join(cve_blocks)
        ecosystem = vulns[0].get("ecosystem", "PyPI") if vulns else "PyPI"

        return f"""## Security Vulnerability Report

This issue groups **{len(vulns)} vulnerabilities** that share a single dependency upgrade.

| Field | Value |
|-------|-------|
| **Package** | `{package}` |
| **Installed Version** | `{installed_version}` |
| **Fixed Version** | `{target_fixed_version or 'N/A'}` |
| **Max Severity** | **{max_severity.upper()}** |
| **Ecosystem** | {ecosystem} |
| **CVE Count** | {len(vulns)} |

### Recommended Fix
{fix_line}

### Vulnerabilities

{cves_section}

---
*Automatically created by the Devin Security Remediation Pipeline.*
*A Devin session will be triggered to remediate these vulnerabilities together.*
"""

    def _build_issue_body(self, vuln: dict) -> str:
        fix_info = (
            f"Upgrade to version **{vuln['fixed_version']}** or later."
            if vuln.get("fixed_version")
            else "No fixed version available. Consider finding an alternative or applying a workaround."
        )

        ref_url = vuln.get("reference_url", "")
        ref_line = f"\n\n**Reference**: {ref_url}" if ref_url else ""

        return f"""## Security Vulnerability Report

| Field | Value |
|-------|-------|
| **Vulnerability ID** | `{vuln['cve_id']}` |
| **Package** | `{vuln['package']}` |
| **Installed Version** | `{vuln['version']}` |
| **Fixed Version** | `{vuln.get('fixed_version') or 'N/A'}` |
| **Severity** | **{vuln.get('severity', 'medium').upper()}** |
| **Ecosystem** | {vuln.get('ecosystem', 'PyPI')} |
| **Source** | {vuln.get('source', 'osv')} |

### Description
{vuln.get('summary', 'No description available.')}

### Recommended Fix
{fix_info}{ref_line}

---
*Automatically created by the Devin Security Remediation Pipeline.*
*A Devin session will be triggered to remediate this vulnerability.*
"""
