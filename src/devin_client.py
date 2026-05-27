"""Devin API client for session management (v3 API)."""

import logging
from typing import Optional

import httpx

from .config import config

logger = logging.getLogger(__name__)

DEVIN_API_BASE = "https://api.devin.ai/v3"


class DevinClient:
    """Client for the Devin REST API v3."""

    def __init__(self, api_key: Optional[str] = None, org_id: Optional[str] = None):
        self.api_key = api_key or config.devin_api_key
        self.org_id = org_id or config.devin_org_id
        self.base_url = f"{DEVIN_API_BASE}/organizations/{self.org_id}"
        self.headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
        }

    async def create_session(
        self,
        prompt: str,
        idempotency_key: Optional[str] = None,
    ) -> dict:
        """Create a new Devin session via v3 API."""
        payload: dict = {"prompt": prompt}
        if idempotency_key:
            payload["idempotency_key"] = idempotency_key

        async with httpx.AsyncClient(timeout=30) as client:
            resp = await client.post(
                f"{self.base_url}/sessions",
                headers=self.headers,
                json=payload,
            )
            resp.raise_for_status()
            data = resp.json()
            logger.info("Created Devin session: %s", data.get("session_id"))
            return data

    async def get_session(self, session_id: str) -> dict:
        """Get the current status of a Devin session."""
        async with httpx.AsyncClient(timeout=30) as client:
            resp = await client.get(
                f"{self.base_url}/sessions/{session_id}",
                headers=self.headers,
            )
            resp.raise_for_status()
            return resp.json()

    async def list_sessions(self, limit: int = 200) -> list[dict]:
        """List sessions for the organization."""
        sessions: list[dict] = []
        async with httpx.AsyncClient(timeout=60) as client:
            cursor: Optional[str] = None
            while True:
                params: dict = {"limit": str(min(100, limit - len(sessions)))}
                if cursor:
                    params["cursor"] = cursor
                resp = await client.get(
                    f"{self.base_url}/sessions",
                    headers=self.headers,
                    params=params,
                )
                if resp.status_code in (403, 404):
                    logger.warning(
                        "Devin list_sessions returned %d — "
                        "API key may lack list scope or endpoint shape changed. "
                        "Continuing without cross-session dedup.",
                        resp.status_code,
                    )
                    return sessions
                resp.raise_for_status()
                data = resp.json()
                batch = data.get("sessions") or data.get("data") or (
                    data if isinstance(data, list) else []
                )
                if not batch:
                    break
                sessions.extend(batch)
                if len(sessions) >= limit:
                    break
                cursor = data.get("next_cursor") if isinstance(data, dict) else None
                if not cursor:
                    break
        return sessions

    async def send_message(self, session_id: str, message: str) -> dict:
        """Send a message to a session. Also resumes suspended sessions."""
        async with httpx.AsyncClient(timeout=30) as client:
            resp = await client.post(
                f"{self.base_url}/sessions/{session_id}/messages",
                headers=self.headers,
                json={"message": message},
            )
            resp.raise_for_status()
            return resp.json()

    async def resume_session(self, session_id: str) -> dict:
        """Resume a suspended session by sending a continuation message."""
        logger.info("Resuming suspended session %s", session_id)
        return await self.send_message(
            session_id,
            "Please continue working on the vulnerability fix. "
            "Complete the dependency upgrade and create a pull request.",
        )

    async def terminate_session(self, session_id: str) -> None:
        """Terminate a session that has completed its work (e.g., PR created)."""
        logger.info("Terminating session %s", session_id)
        async with httpx.AsyncClient(timeout=30) as client:
            resp = await client.delete(
                f"{self.base_url}/sessions/{session_id}",
                headers=self.headers,
            )
            if resp.status_code == 200:
                logger.info("Session %s terminated", session_id)
            else:
                logger.warning(
                    "Terminate session %s returned %d: %s",
                    session_id, resp.status_code, resp.text[:200],
                )

    async def create_remediation_session(
        self,
        repo_name: str,
        cve_id: str,
        package: str,
        installed_version: str,
        fixed_version: Optional[str],
        severity: str,
        summary: str,
        issue_number: Optional[int] = None,
    ) -> dict:
        """Create a targeted Devin session to remediate a specific vulnerability."""
        prompt = self._build_prompt(
            repo_name, cve_id, package, installed_version, fixed_version,
            severity, summary, issue_number,
        )
        idempotency_key = f"remediate-{cve_id}-{package}"
        return await self.create_session(prompt=prompt, idempotency_key=idempotency_key)

    async def create_grouped_remediation_session(
        self,
        repo_name: str,
        package: str,
        installed_version: str,
        target_fixed_version: Optional[str],
        vulns: list[dict],
        issue_number: Optional[int] = None,
    ) -> dict:
        """Create a Devin session that addresses multiple CVEs via one upgrade."""
        prompt = self._build_grouped_prompt(
            repo_name, package, installed_version, target_fixed_version, vulns,
            issue_number,
        )
        cve_ids = sorted({v["cve_id"] for v in vulns})
        idempotency_key = f"remediate-group-{package}-{installed_version}-{'-'.join(cve_ids)}"
        # GitHub's idempotency key headers cap at 255 chars; trim conservatively.
        if len(idempotency_key) > 240:
            idempotency_key = idempotency_key[:240]
        return await self.create_session(prompt=prompt, idempotency_key=idempotency_key)

    @staticmethod
    def _build_grouped_prompt(
        repo_name: str,
        package: str,
        installed_version: str,
        target_fixed_version: Optional[str],
        vulns: list[dict],
        issue_number: Optional[int] = None,
    ) -> str:
        fix_target = target_fixed_version or "the latest secure version"
        fix_instruction = (
            f"Upgrade `{package}` from `{installed_version}` to `{fix_target}`. "
            f"This single upgrade addresses {len(vulns)} CVE(s)."
        )

        cve_lines = []
        for v in vulns:
            cve = v.get("cve_id", "?")
            sev = (v.get("severity") or "medium").lower()
            fixed = v.get("fixed_version") or "N/A"
            summary = (v.get("summary") or "").strip().replace("\n", " ")
            cve_lines.append(
                f"- **{cve}** (severity: {sev}, fixed in {fixed}) — {summary[:240]}"
            )
        cve_block = "\n".join(cve_lines)

        return f"""You are remediating multiple security vulnerabilities in `{repo_name}`.

## Target Upgrade
- **Package**: {package}
- **Current Version**: {installed_version}
- **Upgrade To**: {target_fixed_version or 'latest secure version'}
- **CVE Count**: {len(vulns)}

## Vulnerabilities being addressed
{cve_block}

## Task
{fix_instruction}

## Instructions
1. Find all files that pin or reference `{package}` (e.g., `requirements*.txt`, `setup.cfg`, `setup.py`, `pyproject.toml`).
2. Update the version constraint to include `{target_fixed_version or 'the latest secure version'}`.
3. If there are lockfiles, regenerate them.
4. Run any available tests related to `{package}` to verify the upgrade doesn't break functionality.
5. Create a single pull request titled: `fix(security): upgrade {package} to {target_fixed_version or 'secure version'} ({len(vulns)} CVEs)`
6. In the PR description:
   - List every CVE addressed (IDs above) with a one-line summary.
   - Explain the upgrade and note what was tested.
   - {f"Add `Closes #{issue_number}` so the tracking issue closes automatically when this PR merges." if issue_number else "If a tracking issue exists, add `Closes #N` so it closes automatically."}

Keep the change minimal and focused — one upgrade, one PR, all the listed CVEs resolved."""

    @staticmethod
    def _build_prompt(
        repo_name: str,
        cve_id: str,
        package: str,
        installed_version: str,
        fixed_version: Optional[str],
        severity: str,
        summary: str,
        issue_number: Optional[int] = None,
    ) -> str:
        fix_instruction = (
            f"Upgrade `{package}` from `{installed_version}` to `{fixed_version}`."
            if fixed_version
            else f"Find the latest secure version of `{package}` and upgrade from `{installed_version}`."
        )

        return f"""You are remediating a security vulnerability in the repository `{repo_name}`.

## Vulnerability Details
- **ID**: {cve_id}
- **Package**: {package}
- **Current Version**: {installed_version}
- **Fixed Version**: {fixed_version or 'N/A'}
- **Severity**: {severity}
- **Summary**: {summary}

## Task
{fix_instruction}

## Instructions
1. Find all files that pin or reference `{package}` (e.g., `requirements*.txt`, `setup.cfg`, `setup.py`, `pyproject.toml`).
2. Update the version constraint to include `{fixed_version or 'the latest secure version'}`.
3. If there are lockfiles, regenerate them.
4. Run any available tests related to `{package}` to verify the upgrade doesn't break functionality.
5. Create a pull request with title: `fix(security): upgrade {package} to {fixed_version or 'secure version'} ({cve_id})`
6. In the PR description:
   - Include the CVE details and explain the change.
   - {f"Add `Closes #{issue_number}` so the tracking issue closes automatically when this PR merges." if issue_number else "If a tracking issue exists, add `Closes #N` so it closes automatically."}

Keep the change minimal and focused on the security fix."""
