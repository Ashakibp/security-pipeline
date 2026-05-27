"""Core pipeline orchestration — ties indexer, OSV, GitHub, and Devin together."""

import asyncio
import logging
import re
from datetime import datetime, timezone
from typing import Optional

from .config import config
from .database import Database, db
from .devin_client import DevinClient
from .github_client import GitHubClient
from .indexer import DependencyIndexer
from .issue_parser import (
    CVE_ANYWHERE_RE,
    extract_devin_session_id,
    extract_pr_url,
    parse_issue_body,
)
from .osv_client import OSVClient

logger = logging.getLogger(__name__)

# Match the markers we put in the Devin prompt in devin_client._build_prompt
_PROMPT_CVE_RE = re.compile(r"\*\*ID\*\*:\s*([A-Z]+-[\w-]+)", re.IGNORECASE)
_PROMPT_PKG_RE = re.compile(r"\*\*Package\*\*:\s*([A-Za-z0-9._-]+)")


_SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}
DEVIN_ENABLED_KEY = "devin_enabled"


def is_devin_enabled() -> bool:
    """Read the runtime Devin toggle from the DB, falling back to the env default."""
    val = db.get_setting(DEVIN_ENABLED_KEY)
    if val is None:
        return config.enable_devin_sessions
    return val.lower() in ("true", "1", "yes", "on")


def set_devin_enabled(value: bool) -> None:
    db.set_setting(DEVIN_ENABLED_KEY, "true" if value else "false")
_PR_URL_IN_STRING_RE = re.compile(
    r"https?://github\.com/[\w.-]+/[\w.-]+/pull/\d+"
)

# Devin reports a terminal session under one of several names depending on
# API version. Compare lower-cased.
TERMINAL_DEVIN_STATUSES = {
    "finished", "stopped", "exit", "exited", "completed", "done", "complete",
}
FAILED_DEVIN_STATUSES = {"errored", "failed", "error"}
SUSPENDED_DEVIN_STATUSES = {"suspended", "paused"}

# Wait this long between auto-resume attempts on paused sessions.
RESUME_COOLDOWN_SECONDS = 300  # 5 minutes


def _seconds_since(iso_str: Optional[str]) -> float:
    """Best-effort seconds-elapsed since an ISO-ish timestamp. Returns inf on parse failure."""
    if not iso_str:
        return float("inf")
    s = iso_str.replace("Z", "").replace(" ", "T")
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return float("inf")
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return (datetime.now(timezone.utc) - dt).total_seconds()


def _find_pr_url_in_obj(obj, depth: int = 0) -> Optional[str]:
    """Recursively scan a dict/list/string for a GitHub PR URL."""
    if depth > 6:  # don't go absurdly deep
        return None
    if isinstance(obj, str):
        m = _PR_URL_IN_STRING_RE.search(obj)
        return m.group(0).rstrip("()[]<>,.") if m else None
    if isinstance(obj, dict):
        for v in obj.values():
            found = _find_pr_url_in_obj(v, depth + 1)
            if found:
                return found
    elif isinstance(obj, list):
        for v in obj:
            found = _find_pr_url_in_obj(v, depth + 1)
            if found:
                return found
    return None


def _max_severity_of(rems) -> str:
    best = "low"
    best_rank = 4
    for r in rems:
        s = (r.get("severity") or "medium").lower()
        rank = _SEVERITY_RANK.get(s, 2)
        if rank < best_rank:
            best, best_rank = s, rank
    return best


def _version_tuple(v: Optional[str]) -> tuple:
    """Best-effort version parser for max-comparison. Non-numeric parts are kept as -1."""
    if not v:
        return (-1,)
    parts: list[int] = []
    for p in re.split(r"[.\-+]", v):
        if p.isdigit():
            parts.append(int(p))
        else:
            num = re.match(r"^(\d+)", p)
            if num:
                parts.append(int(num.group(1)))
            else:
                parts.append(-1)
    return tuple(parts)


def _max_fixed_version(versions) -> Optional[str]:
    """Pick the highest-numbered fixed version from a group (the one that covers them all)."""
    candidates = [v for v in versions if v]
    if not candidates:
        return None
    return max(candidates, key=_version_tuple)


def _extract_cve_and_pkg_from_session(session: dict) -> tuple[Optional[str], Optional[str]]:
    """Pull (cve_id, package) out of a Devin session's title/prompt."""
    haystack = " ".join(
        str(session.get(k) or "")
        for k in ("prompt", "title", "name", "description")
    )
    cve_match = _PROMPT_CVE_RE.search(haystack) or CVE_ANYWHERE_RE.search(haystack)
    pkg_match = _PROMPT_PKG_RE.search(haystack)
    cve = cve_match.group(1) if cve_match else None
    pkg = pkg_match.group(1) if pkg_match else None
    return cve, pkg


class RemediationPipeline:
    """Orchestrates the full index → scan → issue → Devin → PR pipeline."""

    def __init__(self, database: Optional[Database] = None):
        self.db = database or db
        self.devin = DevinClient()
        self.github = GitHubClient()
        self.indexer = DependencyIndexer(self.db, github=self.github)
        self.osv = OSVClient(self.db)

    # ── Stage 1: Index dependencies ───────────────────────────────

    async def index_repo(self, repo_name: str) -> dict:
        """Index all dependencies for a repository via the GitHub API."""
        result = await self.indexer.index_repo(repo_name)
        logger.info("Indexed %d deps for %s", result["dependencies_indexed"], repo_name)
        return result

    # ── Stage 2: Scan for vulnerabilities ─────────────────────────

    async def scan_repo(self, repo_name: str) -> list[dict]:
        """Scan a repo's indexed dependencies against OSV.dev."""
        repo = self.db.get_repo(repo_name)
        if not repo:
            raise ValueError(f"Repo '{repo_name}' not found in index. Index it first.")

        new_vulns = await self.osv.scan_repo_dependencies(repo["id"])
        logger.info("Found %d new vulnerabilities for %s", len(new_vulns), repo_name)
        return new_vulns

    # ── Stage 3: Create GitHub issues ─────────────────────────────

    async def create_issues_for_vulns(
        self, repo_name: Optional[str] = None
    ) -> list[dict]:
        """Create GitHub issues for all unresolved vulnerabilities.

        Collapses CVEs that share a dependency upgrade: one issue per
        (repo, package, installed_version) group. Idempotent: if an issue
        already exists for any CVE in the group, the entire group is linked
        to that issue instead of creating a duplicate.
        """
        unresolved = self.db.get_unresolved_vulnerabilities()
        if repo_name:
            unresolved = [v for v in unresolved if v["repo_name"] == repo_name]

        # Drop vulns that already have an issue linked
        candidates = []
        for v in unresolved:
            rem = self.db.get_remediation_for_vuln(v["id"])
            if rem and rem.get("github_issue_number"):
                continue
            candidates.append(v)

        if not candidates:
            return []

        await self.github.ensure_labels_exist()
        existing_by_cve = await self._index_existing_issues(repo_name)

        # Group by (repo_name, package, installed_version)
        groups: dict[tuple[str, str, str], list[dict]] = {}
        for v in candidates:
            key = (v["repo_name"], v["package"], v["version"])
            groups.setdefault(key, []).append(v)

        created: list[dict] = []
        for (repo, package, version), vulns in groups.items():
            target_fixed = _max_fixed_version(v.get("fixed_version") for v in vulns)

            # Look for an existing issue covering any CVE in this group
            match = None
            for v in vulns:
                m = existing_by_cve.get(v["cve_id"].upper())
                if m:
                    match = m
                    break

            if match:
                # Closed issue → PR was merged (or manually closed); treat as done.
                rem_status = "succeeded" if match.get("state") == "closed" else "pending"
                for v in vulns:
                    rem_id = self.db.create_remediation(v["id"])
                    self.db.update_remediation(
                        rem_id,
                        status=rem_status,
                        github_issue_number=match["number"],
                        github_issue_url=match["html_url"],
                    )
                logger.info(
                    "Linked %d CVE(s) for %s %s to existing issue #%d (%s)",
                    len(vulns), package, version, match["number"], rem_status,
                )
                continue

            try:
                if len(vulns) == 1:
                    issue = await self.github.create_vuln_issue(vulns[0], repo=repo)
                else:
                    issue = await self.github.create_grouped_vuln_issue(
                        package=package,
                        installed_version=version,
                        target_fixed_version=target_fixed,
                        vulns=vulns,
                        repo=repo,
                    )
            except Exception as e:
                logger.error(
                    "Failed to create issue for %s %s (%d CVEs): %s",
                    package, version, len(vulns), e,
                )
                continue

            for v in vulns:
                rem_id = self.db.create_remediation(v["id"])
                self.db.update_remediation(
                    rem_id,
                    status="pending",
                    github_issue_number=issue["number"],
                    github_issue_url=issue["html_url"],
                )
                existing_by_cve[v["cve_id"].upper()] = issue

            created.append({
                "issue_number": issue["number"],
                "package": package,
                "installed_version": version,
                "fixed_version": target_fixed,
                "cves": [v["cve_id"] for v in vulns],
            })
            await asyncio.sleep(0.5)

        return created

    async def _index_existing_issues(
        self, repo_name: Optional[str] = None
    ) -> dict[str, dict]:
        """Return a dict mapping uppercased CVE/GHSA ID → GitHub issue.

        For grouped issues that mention multiple CVEs, all of them map to the
        same issue, so any of those vulns will be linked to the existing issue.
        """
        repos = [repo_name] if repo_name else [r["name"] for r in self.db.list_repos()]
        index: dict[str, dict] = {}
        for repo in repos:
            try:
                issues = await self.github.list_issues(
                    repo=repo, label="security", state="all"
                )
            except Exception as e:
                logger.warning("Could not list issues for %s: %s", repo, e)
                continue
            for issue in issues:
                haystack = (issue.get("title") or "") + "\n" + (issue.get("body") or "")
                for m in CVE_ANYWHERE_RE.finditer(haystack):
                    index[m.group(1).upper()] = issue
        return index

    async def sync_issues_from_github(self, repo_name: Optional[str] = None) -> dict:
        """Reconcile GitHub issues with the local DB.

        For each security issue on GitHub, find or create a vuln+remediation
        in the DB and link it. Picks up PRs/Devin session IDs from comments.
        Returns a summary of what was linked/closed.
        """
        repos = [repo_name] if repo_name else [r["name"] for r in self.db.list_repos()]
        summary = {"linked": 0, "closed": 0, "sessions_found": 0, "prs_found": 0}

        for repo in repos:
            try:
                issues = await self.github.list_issues(
                    repo=repo, label="security", state="all"
                )
            except Exception as e:
                logger.warning("[Sync] Could not list issues for %s: %s", repo, e)
                continue

            logger.info("[Sync] %s: %d security issue(s) on GitHub", repo, len(issues))
            repo_row = self.db.get_repo(repo)
            if not repo_row:
                repo_id = self.db.upsert_repo(repo, f"https://github.com/{repo}")
            else:
                repo_id = repo_row["id"]

            for issue in issues:
                parsed = parse_issue_body(issue)
                if not parsed:
                    continue

                dep_id = self.db.upsert_dependency(
                    repo_id=repo_id,
                    package=parsed["package"],
                    version=parsed["version"],
                    ecosystem="PyPI",
                )
                vuln_id = self.db.upsert_vulnerability(
                    dep_id=dep_id,
                    cve_id=parsed["cve_id"],
                    severity=parsed["severity"],
                    summary=parsed.get("description", ""),
                    fixed_version=parsed.get("fixed_version"),
                    source="github-sync",
                )
                rem_id = self.db.create_remediation(vuln_id)

                # Determine status from issue + linked PR
                fields: dict = {
                    "github_issue_number": issue["number"],
                    "github_issue_url": issue["html_url"],
                }

                session_id, session_url, pr_url, pr_merged = await self._scrape_issue(
                    repo, issue
                )
                if session_id:
                    fields["devin_session_id"] = session_id
                    if session_url:
                        fields["devin_session_url"] = session_url
                    summary["sessions_found"] += 1
                if pr_url:
                    fields["pr_url"] = pr_url
                    summary["prs_found"] += 1

                if issue.get("state") == "closed":
                    # Closed → done. PR merged or human-resolved both count.
                    fields["status"] = "succeeded"
                    summary["closed"] += 1
                elif pr_url:
                    fields["status"] = "pr_ready"
                elif session_id:
                    fields["status"] = "in_progress"
                else:
                    fields["status"] = "pending"

                self.db.update_remediation(rem_id, **fields)
                summary["linked"] += 1

        logger.info("[Sync] Done: %s", summary)
        return summary

    async def sync_devin_sessions(self, repo_name: Optional[str] = None) -> dict:
        """Discover existing Devin sessions and link them to local remediations.

        Avoids double-triggering when the pipeline was previously run elsewhere.
        Matches by (cve_id, package) extracted from each session's prompt/title.
        """
        try:
            sessions = await self.devin.list_sessions()
        except Exception as e:
            logger.warning("[Devin Sync] Could not list sessions: %s", e)
            return {"matched": 0, "scanned": 0}

        if not sessions:
            return {"matched": 0, "scanned": 0}

        # Build a map: (cve_id_upper, package_normalized) -> session
        session_map: dict[tuple[str, str], dict] = {}
        for s in sessions:
            cve, pkg = _extract_cve_and_pkg_from_session(s)
            if cve and pkg:
                session_map[(cve.upper(), pkg.lower())] = s

        if not session_map:
            return {"matched": 0, "scanned": len(sessions)}

        # Walk unresolved remediations and link any matches
        candidates = self.db.list_remediations(status="pending")
        if repo_name:
            candidates = [r for r in candidates if r["repo_name"] == repo_name]

        matched = 0
        for rem in candidates:
            if rem.get("devin_session_id"):
                continue
            key = (rem["cve_id"].upper(), rem["package"].lower())
            session = session_map.get(key)
            if not session:
                continue

            sid = session.get("session_id") or session.get("id") or ""
            surl = session.get("url") or ""
            status_str = (
                session.get("status_enum") or session.get("status") or ""
            ).lower()

            fields: dict = {
                "devin_session_id": sid,
                "devin_session_url": surl,
            }
            if status_str in TERMINAL_DEVIN_STATUSES:
                pr_url, pr_state = self._extract_pr_info(session)
                if not pr_url:
                    pr_url = self._extract_pr_url(session)
                if pr_url and (pr_state or "").lower() == "merged":
                    fields["status"] = "succeeded"
                elif pr_url:
                    fields["status"] = "pr_ready"
                else:
                    fields["status"] = "in_progress"
                if pr_url:
                    fields["pr_url"] = pr_url
            elif status_str in FAILED_DEVIN_STATUSES:
                fields["status"] = "failed"
                fields["error_message"] = session.get("error", "Devin session failed")
            else:
                fields["status"] = "in_progress"

            self.db.update_remediation(rem["id"], **fields)
            matched += 1
            logger.info(
                "[Devin Sync] Linked %s/%s → session %s (%s)",
                rem["cve_id"], rem["package"], sid[:8] if sid else "?", fields["status"],
            )

        logger.info(
            "[Devin Sync] %d session(s) scanned, %d linked to remediations",
            len(sessions), matched,
        )
        return {"matched": matched, "scanned": len(sessions)}

    async def _scrape_issue(
        self, repo: str, issue: dict
    ) -> tuple[Optional[str], Optional[str], Optional[str], bool]:
        """Pull a Devin session ID and PR URL out of an issue's comments.

        Returns (session_id, session_url, pr_url, pr_merged).
        """
        session_id: Optional[str] = None
        session_url: Optional[str] = None
        pr_url: Optional[str] = None
        pr_merged = False

        try:
            comments = await self.github.list_issue_comments(issue["number"], repo=repo)
        except Exception as e:
            logger.warning(
                "[Sync] Could not fetch comments for #%d: %s", issue["number"], e
            )
            return session_id, session_url, pr_url, pr_merged

        bodies = [issue.get("body") or ""] + [c.get("body") or "" for c in comments]
        for body in bodies:
            if not session_id:
                sid = extract_devin_session_id(body)
                if sid:
                    session_id = sid
                    m_url = re.search(r"https?://[^\s)]+devin\.ai[^\s)]+", body)
                    if m_url:
                        session_url = m_url.group(0)
            if not pr_url:
                url = extract_pr_url(body)
                if url:
                    pr_url = url

        if pr_url:
            try:
                pr_number = int(pr_url.rsplit("/", 1)[-1])
                pr = await self.github.get_pr(pr_number, repo=repo)
                pr_merged = bool(pr.get("merged"))
            except Exception as e:
                logger.warning("[Sync] Could not fetch PR %s: %s", pr_url, e)

        # Fallback: closed issue with no PR URL in body/comments — look at the
        # GitHub timeline for a closing PR (the common case for issues closed
        # via "Closes #N" in a PR body from a previous pipeline run).
        if pr_url is None and issue.get("state") == "closed":
            try:
                closing = await self.github.find_closing_pr_for_issue(
                    issue["number"], repo=repo
                )
            except Exception as e:
                logger.warning(
                    "[Sync] Timeline lookup failed for #%d: %s", issue["number"], e
                )
                closing = None
            if closing:
                pr_url = closing.get("pr_url")
                pr_merged = bool(closing.get("merged"))
                logger.info(
                    "[Sync] Recovered PR %s for issue #%d via timeline (merged=%s)",
                    pr_url, issue["number"], pr_merged,
                )

        return session_id, session_url, pr_url, pr_merged

    # ── Stage 4: Trigger Devin sessions ───────────────────────────

    SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}

    async def trigger_remediations(self, repo_name: Optional[str] = None) -> list[dict]:
        """Trigger Devin sessions for pending remediations, grouped by upgrade.

        Multiple CVEs that share a `(repo, package, installed_version)` upgrade
        get a single Devin session and all share the same `devin_session_id`.
        """
        if not is_devin_enabled():
            pending_count = len(self.db.list_remediations(status="pending"))
            logger.info(
                "[Trigger] Devin disabled — leaving %d pending remediation(s) untouched.",
                pending_count,
            )
            return []

        try:
            await self.sync_devin_sessions(repo_name)
        except Exception as e:
            logger.warning("[Trigger] Devin session sync failed, continuing: %s", e)

        pending = self.db.list_remediations(status="pending")
        if repo_name:
            pending = [r for r in pending if r["repo_name"] == repo_name]
        if not pending:
            return []

        # Group remediations by (repo, package, installed_version) — one session per group
        groups: dict[tuple[str, str, str], list[dict]] = {}
        for rem in pending:
            key = (rem["repo_name"], rem["package"], rem["version"])
            groups.setdefault(key, []).append(rem)

        # Order groups by max severity in the group
        ordered_groups = sorted(
            groups.items(),
            key=lambda kv: self.SEVERITY_ORDER.get(
                _max_severity_of(kv[1]), 3
            ),
        )

        # Concurrency budget: count distinct sessions that currently occupy a
        # slot (in_progress AND paused — paused sessions still hold their slot).
        active_rems = (
            self.db.list_remediations(status="in_progress")
            + self.db.list_remediations(status="paused")
        )
        distinct_active = len({
            r.get("devin_session_id") for r in active_rems if r.get("devin_session_id")
        })
        available_slots = max(0, config.max_concurrent_sessions - distinct_active)
        if available_slots <= 0:
            return []

        triggered: list[dict] = []
        for (repo, package, version), rems in ordered_groups[:available_slots]:
            target_fixed = _max_fixed_version(r.get("fixed_version") for r in rems)
            max_sev = _max_severity_of(rems)
            vuln_payload = [
                {
                    "cve_id": r["cve_id"],
                    "severity": r.get("severity") or "medium",
                    "fixed_version": r.get("fixed_version"),
                    "summary": r.get("summary") or "",
                }
                for r in rems
            ]

            # Pick a representative issue number (all remediations in a group
            # share one issue after collapse).
            issue_number = next(
                (r.get("github_issue_number") for r in rems if r.get("github_issue_number")),
                None,
            )

            try:
                if len(rems) == 1:
                    rem = rems[0]
                    session = await self.devin.create_remediation_session(
                        repo_name=repo,
                        cve_id=rem["cve_id"],
                        package=package,
                        installed_version=version,
                        fixed_version=rem.get("fixed_version"),
                        severity=rem.get("severity") or "medium",
                        summary=rem.get("summary", ""),
                        issue_number=issue_number,
                    )
                else:
                    session = await self.devin.create_grouped_remediation_session(
                        repo_name=repo,
                        package=package,
                        installed_version=version,
                        target_fixed_version=target_fixed,
                        vulns=vuln_payload,
                        issue_number=issue_number,
                    )
            except Exception as e:
                logger.error(
                    "Failed to trigger session for %s %s (%d CVEs): %s",
                    package, version, len(rems), e,
                )
                for r in rems:
                    self.db.update_remediation(r["id"], status="failed", error_message=str(e))
                continue

            sid = session.get("session_id")
            surl = session.get("url")
            for r in rems:
                self.db.update_remediation(
                    r["id"],
                    status="in_progress",
                    devin_session_id=sid,
                    devin_session_url=surl,
                )

            # Comment once per distinct issue number (grouped issue → one comment)
            issue_numbers_commented: set[int] = set()
            for r in rems:
                inum = r.get("github_issue_number")
                if not inum or inum in issue_numbers_commented:
                    continue
                cves_str = ", ".join(f"`{r2['cve_id']}`" for r2 in rems)
                comment = (
                    f"🤖 **Devin session started**: [{sid or 'N/A'}]({surl or ''})\n\n"
                    f"Devin is upgrading `{package}` "
                    f"`{version}` → `{target_fixed or 'latest secure'}` to address {cves_str}."
                )
                try:
                    await self.github.add_comment(inum, comment)
                except Exception as e:
                    logger.warning("Could not comment on #%d: %s", inum, e)
                issue_numbers_commented.add(inum)

            triggered.append({
                "session_id": sid,
                "package": package,
                "installed_version": version,
                "fixed_version": target_fixed,
                "max_severity": max_sev,
                "cves": [r["cve_id"] for r in rems],
            })
            logger.info(
                "Triggered Devin session %s for %s %s → %s (%d CVE(s))",
                (sid or "?")[:8], package, version, target_fixed or "?", len(rems),
            )
            await asyncio.sleep(1)

        return triggered

    # ── Stage 5: Poll session status ──────────────────────────────

    async def poll_sessions(self) -> list[dict]:
        """Check status of all in-progress Devin sessions.

        Handles: running, finished, stopped, errored, failed, suspended.
        Suspended sessions are automatically resumed.
        """
        active = (
            self.db.list_remediations(status="in_progress")
            + self.db.list_remediations(status="paused")
        )
        updates = []

        # Group remediations by session ID — multiple CVEs may share one session
        # (CVE collapse). We fetch each session once and fan results out.
        by_session: dict[str, list[dict]] = {}
        for rem in active:
            sid = rem.get("devin_session_id")
            if sid:
                by_session.setdefault(sid, []).append(rem)

        commented_issues: set[tuple[str, int]] = set()
        terminated_sessions: set[str] = set()

        for sid, rems in by_session.items():
            try:
                session = await self.devin.get_session(sid)
            except Exception as e:
                logger.error("Error polling session %s: %s", sid, e)
                continue

            status_str = (
                session.get("status_enum") or session.get("status") or ""
            ).lower()
            status_detail = (session.get("status_detail") or "").lower()
            pr_url, pr_state = self._extract_pr_info(session)
            if not pr_url:
                pr_url = self._extract_pr_url(session)

            terminal = status_str in TERMINAL_DEVIN_STATUSES
            waiting_user = status_detail == "waiting_for_user"
            suspended = status_str in SUSPENDED_DEVIN_STATUSES
            failed = status_str in FAILED_DEVIN_STATUSES

            # If Devin is no longer reporting suspended but some rems are still
            # marked 'paused' locally, the session recovered — flip back to
            # in_progress so downstream branches treat it normally.
            if not suspended and not failed and not terminal:
                for rem in rems:
                    if rem.get("status") == "paused":
                        self.db.update_remediation(rem["id"], status="in_progress")
                        logger.info(
                            "[Poll] Session %s recovered from paused → in_progress",
                            sid[:8],
                        )

            # If the session is done but we couldn't find a PR URL in the payload,
            # fall back to the linked GitHub issue's timeline.
            if (terminal or waiting_user) and not pr_url:
                fallback_issue = next(
                    (r for r in rems if r.get("github_issue_number")), None
                )
                if fallback_issue:
                    try:
                        closing = await self.github.find_closing_pr_for_issue(
                            fallback_issue["github_issue_number"],
                            repo=fallback_issue.get("repo_name") or config.github_repo,
                        )
                    except Exception as e:
                        logger.warning(
                            "[Poll] Timeline lookup failed for #%d: %s",
                            fallback_issue["github_issue_number"], e,
                        )
                        closing = None
                    if closing:
                        pr_url = closing.get("pr_url")
                        logger.info(
                            "[Poll] Recovered PR %s via timeline for session %s",
                            pr_url, sid[:8],
                        )

            is_done_with_pr = (terminal or waiting_user) and bool(pr_url)
            is_done_without_pr = (terminal or waiting_user) and not pr_url

            if is_done_with_pr:
                # If Devin reports pr_state == "merged", jump straight to
                # 'succeeded' (= merged in the new lifecycle). Otherwise the PR
                # is open → 'pr_ready'.
                devin_says_merged = (pr_state or "").lower() == "merged"
                target_status = "succeeded" if devin_says_merged else "pr_ready"
                pr_number = None
                m_pr = re.search(r"/pull/(\d+)$", pr_url or "")
                if m_pr:
                    pr_number = int(m_pr.group(1))

                for rem in rems:
                    update_fields: dict = {"status": target_status, "pr_url": pr_url}
                    if pr_number is not None:
                        update_fields["pr_number"] = pr_number
                    self.db.update_remediation(rem["id"], **update_fields)

                    inum = rem.get("github_issue_number")
                    rem_repo = rem.get("repo_name") or config.github_repo
                    if inum and (rem_repo, inum) not in commented_issues:
                        try:
                            if devin_says_merged:
                                await self.github.close_issue(inum, repo=rem_repo)
                                await self.github.add_comment(
                                    inum,
                                    f"**PR merged**: {pr_url}\n\nVulnerability remediated. Closing issue.",
                                    repo=rem_repo,
                                )
                            else:
                                await self.github.add_comment(
                                    inum,
                                    f"**PR ready for review**: {pr_url}\n\n"
                                    f"This remediation will be marked complete once the PR is merged.",
                                    repo=rem_repo,
                                )
                        except Exception as e:
                            logger.warning("Could not update issue #%d: %s", inum, e)
                        commented_issues.add((rem_repo, inum))
                    updates.append({
                        "remediation_id": rem["id"],
                        "status": target_status,
                        "pr_url": pr_url,
                    })

                if not terminal and sid not in terminated_sessions:
                    try:
                        await self.devin.terminate_session(sid)
                        terminated_sessions.add(sid)
                    except Exception as e:
                        logger.warning("Could not terminate session %s: %s", sid[:8], e)

                logger.info(
                    "[Poll] Session %s finished for %d CVE(s) — PR: %s",
                    sid[:8], len(rems), pr_url,
                )

            elif is_done_without_pr:
                # Devin says done but no PR found even after timeline lookup.
                # Log the session keys so we can spot which field Devin moved
                # the URL to, terminate the session (it's done from Devin's
                # side), and leave the remediation at in_progress so a future
                # sync/poll can pick up the PR if it appears later.
                logger.warning(
                    "[Poll] Session %s reports %s but no PR detected — "
                    "leaving %d remediation(s) at in_progress. Session keys: %s",
                    sid[:8],
                    status_str or status_detail or "done",
                    len(rems),
                    sorted(session.keys()) if isinstance(session, dict) else "?",
                )
                if not terminal and sid not in terminated_sessions:
                    try:
                        await self.devin.terminate_session(sid)
                        terminated_sessions.add(sid)
                    except Exception as e:
                        logger.warning("Could not terminate session %s: %s", sid[:8], e)

            elif suspended:
                already_paused = any(r.get("status") == "paused" for r in rems)
                if not already_paused:
                    logger.info(
                        "[Poll] Session %s suspended (detail: %s) → marking paused. "
                        "Will retry resume in %ds.",
                        sid[:8], status_detail or "—", RESUME_COOLDOWN_SECONDS,
                    )
                    for rem in rems:
                        self.db.update_remediation(rem["id"], status="paused")
                        updates.append({
                            "remediation_id": rem["id"], "status": "paused",
                        })
                else:
                    if not is_devin_enabled():
                        # User has stopped Devin; don't auto-resume.
                        continue
                    # Most-recently-updated rem dictates the cooldown.
                    min_elapsed = min(
                        _seconds_since(r.get("updated_at")) for r in rems
                    )
                    if min_elapsed >= RESUME_COOLDOWN_SECONDS:
                        logger.info(
                            "[Poll] Session %s paused for %.0fs — attempting resume",
                            sid[:8], min_elapsed,
                        )
                        try:
                            await self.devin.resume_session(sid)
                        except Exception as e:
                            logger.warning(
                                "[Poll] Failed to resume %s: %s", sid[:8], e
                            )
                        # Re-stamp updated_at so the next retry waits another cooldown.
                        for rem in rems:
                            self.db.update_remediation(rem["id"], status="paused")

            elif failed:
                error = session.get("error", "Session failed")
                for rem in rems:
                    self.db.update_remediation(
                        rem["id"], status="failed", error_message=error,
                    )
                    inum = rem.get("github_issue_number")
                    rem_repo = rem.get("repo_name") or config.github_repo
                    if inum and (rem_repo, inum) not in commented_issues:
                        try:
                            await self.github.add_comment(
                                inum,
                                f"**Devin session failed**: {error}",
                                repo=rem_repo,
                            )
                        except Exception as e:
                            logger.warning("Could not comment on #%d: %s", inum, e)
                        commented_issues.add((rem_repo, inum))
                    updates.append({"remediation_id": rem["id"], "status": "failed"})
                logger.info("[Poll] Session %s failed: %s", sid[:8], error)

        # Also reconcile any remediations whose PR is open but not yet merged.
        pr_updates = await self._poll_open_prs()
        updates.extend(pr_updates)

        return updates

    async def _poll_open_prs(self) -> list[dict]:
        """Reconcile PR state into remediations.

        Two passes:
        1. Remediations with a known pr_url → check merge status; promote to
           'succeeded' on success and close the linked issue.
        2. Remediations linked to a GitHub issue but with NO pr_url yet → look
           at the issue's timeline to discover a closing PR.

        At the end, any repo whose PR landed during this cycle is re-indexed
        (default branch advanced → dep file state may have changed) and
        rescanned for new CVEs. Deduped per cycle.
        """
        updates: list[dict] = []
        closed_issues: set[tuple[str, int]] = set()
        reindex_repos: set[str] = set()

        # Pass 1: remediations that have a pr_url (PR open or unknown merge state)
        with_pr = [
            r for r in self.db.list_remediations(status="pr_ready")
            if r.get("pr_url")
        ]
        for rem in with_pr:
            await self._promote_if_merged(rem, updates, closed_issues, reindex_repos)

        # Pass 2: remediations that are pr_ready/in_progress with an issue but
        # no pr_url — try the timeline.
        missing_pr = [
            r for r in self.db.list_remediations()
            if r.get("status") in ("pr_ready", "in_progress")
            and r.get("github_issue_number")
            and not r.get("pr_url")
        ]
        for rem in missing_pr:
            repo_name = rem.get("repo_name") or config.github_repo
            try:
                closing = await self.github.find_closing_pr_for_issue(
                    rem["github_issue_number"], repo=repo_name,
                )
            except Exception as e:
                logger.warning(
                    "[PR Poll] Timeline lookup failed for #%d: %s",
                    rem["github_issue_number"], e,
                )
                continue
            if not closing or not closing.get("pr_url"):
                continue
            pr_url = closing["pr_url"]
            self.db.update_remediation(
                rem["id"],
                pr_url=pr_url,
                pr_number=closing.get("pr_number"),
                status="pr_ready" if rem["status"] == "in_progress" else rem["status"],
            )
            logger.info(
                "[PR Poll] Recovered PR %s for remediation %d via timeline",
                pr_url, rem["id"],
            )
            updated = dict(rem)
            updated["pr_url"] = pr_url
            if closing.get("merged"):
                await self._promote_if_merged(updated, updates, closed_issues, reindex_repos)

        # Re-index any repo whose PR merged this cycle. Done after promotion
        # so a failure here doesn't block the status updates.
        for repo in reindex_repos:
            logger.info("[PR Poll] PR merged in %s — re-indexing main", repo)
            try:
                await self.index_repo(repo)
                await self.scan_repo(repo)
                await self.create_issues_for_vulns(repo)
                # trigger_remediations will no-op when Devin sessions are paused.
                await self.trigger_remediations(repo)
            except Exception as e:
                logger.error("[PR Poll] Re-index failed for %s: %s", repo, e)

        return updates

    async def _promote_if_merged(
        self,
        rem: dict,
        updates: list[dict],
        closed_issues: set[tuple[str, int]],
        reindex_repos: Optional[set[str]] = None,
    ) -> None:
        """If this remediation's PR is merged, mark succeeded + close issue.

        If `reindex_repos` is provided, the repo is added to it so the caller
        can re-index once per cycle after all promotions complete.
        """
        pr_url = rem.get("pr_url")
        if not pr_url:
            return
        m = re.search(r"github\.com/([^/]+/[^/]+)/pull/(\d+)", pr_url)
        if not m:
            return
        pr_repo, pr_number = m.group(1), int(m.group(2))

        try:
            pr = await self.github.get_pr(pr_number, repo=pr_repo)
        except Exception as e:
            logger.warning("[PR Poll] Could not fetch PR %s: %s", pr_url, e)
            return

        if not pr.get("merged"):
            return

        if reindex_repos is not None:
            repo_for_reindex = rem.get("repo_name") or pr_repo
            reindex_repos.add(repo_for_reindex)

        self.db.update_remediation(rem["id"], status="succeeded", pr_number=pr_number)
        updates.append({
            "remediation_id": rem["id"],
            "status": "succeeded",
            "pr_url": pr_url,
        })
        logger.info(
            "[PR Poll] PR #%d in %s merged → remediation %d marked complete",
            pr_number, pr_repo, rem["id"],
        )

        inum = rem.get("github_issue_number")
        repo_name = rem.get("repo_name") or pr_repo
        if inum and (repo_name, inum) not in closed_issues:
            try:
                await self.github.close_issue(inum, repo=repo_name)
                await self.github.add_comment(
                    inum,
                    f"**PR #{pr_number} merged** — vulnerability remediated. Closing issue.",
                    repo=repo_name,
                )
                closed_issues.add((repo_name, inum))
            except Exception as e:
                logger.warning(
                    "[PR Poll] Could not close issue #%d in %s: %s", inum, repo_name, e
                )

    # ── Full pipeline run ─────────────────────────────────────────

    async def run_full_pipeline(self, repo_name: str) -> dict:
        """Run the complete pipeline: index → scan → issues → Devin sessions."""
        # Stage 1: Index
        index_result = await self.index_repo(repo_name)

        # Stage 2: Scan
        new_vulns = await self.scan_repo(repo_name)

        # Stage 3: Create issues
        issues = await self.create_issues_for_vulns(repo_name)

        # Stage 4: Trigger Devin
        sessions = await self.trigger_remediations(repo_name)

        return {
            "repo": repo_name,
            "dependencies_indexed": index_result["dependencies_indexed"],
            "vulnerabilities_found": len(new_vulns),
            "issues_created": len(issues),
            "sessions_triggered": len(sessions),
        }

    # ── Helpers ────────────────────────────────────────────────────

    @staticmethod
    def _extract_pr_info(session: dict) -> tuple[Optional[str], Optional[str]]:
        """Return (pr_url, pr_state) from a Devin session if present."""
        prs = session.get("pull_requests", [])
        if isinstance(prs, list):
            for pr in prs:
                if isinstance(pr, dict):
                    url = pr.get("pr_url") or pr.get("url") or pr.get("html_url")
                    if url:
                        return url, pr.get("pr_state") or pr.get("state")
        return None, None

    @staticmethod
    def _extract_pr_url(session: dict) -> Optional[str]:
        """Try to extract a PR URL from a Devin session response.

        Checks the known structured fields first, then falls back to a
        recursive walk of every string value in the payload for a
        github.com/.../pull/N URL — covers cases where Devin moves the URL
        between fields across API revisions.
        """
        # Known structured locations first
        prs = session.get("pull_requests", [])
        if isinstance(prs, list):
            for pr in prs:
                if isinstance(pr, dict):
                    url = pr.get("pr_url") or pr.get("url") or pr.get("html_url")
                    if url:
                        return url

        structured = session.get("structured_output", {})
        if isinstance(structured, dict):
            url = structured.get("pr_url") or structured.get("pull_request_url")
            if url:
                return url

        # Recursive walk: find any GitHub PR URL anywhere in the payload
        found = _find_pr_url_in_obj(session)
        if found:
            return found

        return None

    async def check_pr_merged(self, repo_name: str, pr_number: int) -> bool:
        """Check if a merged PR belongs to a remediation and mark it complete.

        Also closes the linked GitHub issue (idempotent if Devin's PR body
        already wrote `Closes #N`).
        """
        rems = self.db.list_remediations()
        closed_issues: set[tuple[str, int]] = set()
        updated = False
        for rem in rems:
            pr_url = rem.get("pr_url", "") or ""
            if f"/pull/{pr_number}" not in pr_url:
                continue
            if rem["status"] not in ("pr_ready", "in_progress"):
                continue

            self.db.update_remediation(rem["id"], status="succeeded", pr_number=pr_number)
            logger.info(
                "[PR Merged] Remediation %d for %s marked merged (PR #%d)",
                rem["id"], rem["cve_id"], pr_number,
            )

            inum = rem.get("github_issue_number")
            rem_repo = rem.get("repo_name") or repo_name
            if inum and (rem_repo, inum) not in closed_issues:
                try:
                    await self.github.close_issue(inum, repo=rem_repo)
                    await self.github.add_comment(
                        inum,
                        f"**PR #{pr_number} merged** — vulnerability remediated. Closing issue.",
                        repo=rem_repo,
                    )
                    closed_issues.add((rem_repo, inum))
                except Exception as e:
                    logger.warning(
                        "[PR Merged] Could not close issue #%d in %s: %s", inum, rem_repo, e
                    )
            updated = True
        return updated
