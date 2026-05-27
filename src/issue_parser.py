"""Parse vulnerability metadata out of GitHub issue bodies/titles."""

import re
from typing import Optional

CVE_TITLE_RE = re.compile(r"\[Security\]\s+([A-Z]+-[\w-]+)")
CVE_ANYWHERE_RE = re.compile(r"(CVE-\d{4}-\d{4,7}|GHSA-[a-z0-9-]{14,})", re.IGNORECASE)
DEVIN_SESSION_RE = re.compile(r"devin\.ai/(?:sessions|session)/([a-zA-Z0-9_-]+)")
PR_URL_RE = re.compile(r"https?://github\.com/[^/\s]+/[^/\s]+/pull/(\d+)")


def extract_table_field(body: str, field: str) -> str:
    """Pull a value from a markdown table row formatted like '| **Field** | value |'."""
    for line in body.split("\n"):
        if f"**{field}**" in line:
            parts = line.split("|")
            if len(parts) >= 3:
                return parts[-2].strip().strip("`").strip("*").strip()
    return ""


def normalize_severity(raw: str) -> str:
    if not raw:
        return "medium"
    lower = raw.lower().strip("* ")
    for s in ("critical", "high", "medium", "low"):
        if s in lower:
            return s
    return "medium"


def parse_issue_body(issue: dict) -> Optional[dict]:
    """Extract vulnerability details from issue title/body. Returns None if no CVE found."""
    body = issue.get("body", "") or ""
    title = issue.get("title", "") or ""

    cve_id = extract_table_field(body, "Vulnerability ID")
    package = extract_table_field(body, "Package")
    version = extract_table_field(body, "Installed Version")
    fixed = extract_table_field(body, "Fixed Version")
    severity = extract_table_field(body, "Severity")

    if not cve_id:
        m = CVE_TITLE_RE.match(title)
        if m:
            cve_id = m.group(1)
    if not cve_id:
        m = CVE_ANYWHERE_RE.search(title) or CVE_ANYWHERE_RE.search(body)
        if m:
            cve_id = m.group(1).upper() if cve_id is None else cve_id

    if not cve_id:
        return None

    return {
        "cve_id": cve_id,
        "package": package or "unknown",
        "version": version or "unknown",
        "fixed_version": fixed if fixed and fixed != "N/A" else None,
        "severity": normalize_severity(severity),
        "description": title,
    }


def extract_devin_session_id(text: str) -> Optional[str]:
    """Pull a Devin session ID out of a comment body / issue body."""
    m = DEVIN_SESSION_RE.search(text or "")
    return m.group(1) if m else None


def extract_pr_url(text: str) -> Optional[str]:
    """Pull a GitHub PR URL out of a comment / issue body."""
    m = PR_URL_RE.search(text or "")
    return m.group(0) if m else None
