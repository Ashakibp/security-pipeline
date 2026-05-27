"""FastAPI application — event router, webhook handlers, API, and dashboard."""

import asyncio
import hashlib
import hmac
import json
import logging
import re
from contextlib import asynccontextmanager

from fastapi import BackgroundTasks, FastAPI, HTTPException, Header, Request
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles

from .config import config
from .database import db
from .issue_parser import parse_issue_body as _parse_issue_body
from .pipeline import RemediationPipeline, is_devin_enabled, set_devin_enabled

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger(__name__)

pipeline = RemediationPipeline()


# ── Background tasks ──────────────────────────────────────────────


async def cve_watcher():
    """Scheduled CVE watcher — polls OSV.dev for new vulnerabilities against all indexed repos."""
    while True:
        try:
            repos = db.list_repos()
            for repo in repos:
                logger.info("[CVE Watcher] Scanning %s...", repo["name"])
                new_vulns = await pipeline.scan_repo(repo["name"])
                if new_vulns:
                    logger.info(
                        "[CVE Watcher] Found %d new vulns for %s, creating issues...",
                        len(new_vulns),
                        repo["name"],
                    )
                    await pipeline.create_issues_for_vulns(repo["name"])
                    await pipeline.trigger_remediations(repo["name"])
        except Exception as e:
            logger.error("[CVE Watcher] Error: %s", e)

        await asyncio.sleep(config.cve_poll_interval_seconds)


async def session_poller():
    """Background poller — checks Devin session status and promotes queued tasks."""
    while True:
        try:
            await pipeline.poll_sessions()
            # Promote queued tasks if slots are free. Paused sessions count as
            # occupying their slot (they retry resume every 5min).
            pending = db.list_remediations(status="pending")
            active = (
                db.list_remediations(status="in_progress")
                + db.list_remediations(status="paused")
            )
            if pending and len(active) < config.max_concurrent_sessions:
                await pipeline.trigger_remediations()
        except Exception as e:
            logger.error("[Session Poller] Error: %s", e)
        await asyncio.sleep(30)


async def resume_in_progress():
    """On startup, reconcile in-progress/paused sessions and promote pending."""
    active = (
        db.list_remediations(status="in_progress")
        + db.list_remediations(status="paused")
    )
    if not active:
        return

    logger.info("[Resume] Found %d active remediation(s) from previous run", len(active))
    updates = await pipeline.poll_sessions()
    logger.info("[Resume] Updated %d session(s)", len(updates))

    still_active = (
        db.list_remediations(status="in_progress")
        + db.list_remediations(status="paused")
    )
    pending = db.list_remediations(status="pending")
    available = config.max_concurrent_sessions - len(still_active)
    if pending and available > 0:
        logger.info("[Resume] Promoting up to %d pending remediations", available)
        await pipeline.trigger_remediations()


async def startup_sync():
    """On startup, pull GitHub + Devin state into the local DB.

    This makes the DB idempotent across restarts and prior runs from other
    machines: existing issues/sessions get linked instead of re-created.
    """
    repos = db.list_repos()
    if not repos:
        return
    logger.info("[Startup Sync] Reconciling %d repo(s) with GitHub + Devin", len(repos))
    try:
        await pipeline.sync_issues_from_github()
    except Exception as e:
        logger.error("[Startup Sync] GitHub sync failed: %s", e)
    try:
        await pipeline.sync_devin_sessions()
    except Exception as e:
        logger.error("[Startup Sync] Devin sync failed: %s", e)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Start background workers on app startup."""
    await startup_sync()
    await resume_in_progress()
    watcher = asyncio.create_task(cve_watcher())
    poller = asyncio.create_task(session_poller())
    logger.info("Pipeline started — Dashboard: http://%s:%s", config.host, config.port)
    yield
    watcher.cancel()
    poller.cancel()


app = FastAPI(
    title="Devin Security Remediation Pipeline",
    description="Event-driven vulnerability detection and remediation powered by Devin AI.",
    version="2.0.0",
    lifespan=lifespan,
)

app.mount("/static", StaticFiles(directory="src/dashboard"), name="static")


# ── Webhook signature verification ────────────────────────────────


def verify_github_signature(payload_body: bytes, signature: str, secret: str) -> bool:
    if not signature:
        return False
    expected = "sha256=" + hmac.new(
        secret.encode(), payload_body, hashlib.sha256
    ).hexdigest()
    return hmac.compare_digest(expected, signature)


# ══════════════════════════════════════════════════════════════════
# EVENT HANDLERS — each webhook event type gets its own handler
# ══════════════════════════════════════════════════════════════════


@app.post("/webhook/github")
async def github_webhook(
    request: Request,
    background_tasks: BackgroundTasks,
    x_github_event: str = Header(default=""),
    x_hub_signature_256: str = Header(default=""),
):
    """Central GitHub webhook endpoint — routes events to specific handlers."""
    body = await request.body()

    if config.github_webhook_secret:
        if not verify_github_signature(body, x_hub_signature_256, config.github_webhook_secret):
            raise HTTPException(status_code=401, detail="Invalid signature")

    payload = json.loads(body)
    action = payload.get("action", "")

    # Route to the right handler
    if x_github_event == "push":
        ref = payload.get("ref", "")
        if ref in ("refs/heads/main", "refs/heads/master"):
            background_tasks.add_task(handle_push_to_main, payload)
            return {"status": "accepted", "event": "push_to_main"}

    if x_github_event == "pull_request" and action == "closed" and payload.get("pull_request", {}).get("merged"):
        background_tasks.add_task(handle_pr_merged, payload)
        return {"status": "accepted", "event": "pr_merged"}

    if x_github_event == "issues" and action in ("opened", "labeled"):
        labels = [l["name"] for l in payload.get("issue", {}).get("labels", [])]
        if config.issue_label in labels:
            background_tasks.add_task(handle_issue_labeled, payload)
            return {"status": "accepted", "event": "issue_labeled"}

    if x_github_event == "dependabot_alert" and action in ("created", "reintroduced"):
        background_tasks.add_task(handle_dependabot_alert, payload)
        return {"status": "accepted", "event": "dependabot_alert"}

    return {"status": "ignored", "event": x_github_event, "action": action}


# ── Event: Push to Main ───────────────────────────────────────────

DEP_FILE_PATTERN = re.compile(
    r"(requirements.*\.txt|setup\.cfg|pyproject\.toml|setup\.py|Pipfile|poetry\.lock)"
)


async def handle_push_to_main(payload: dict):
    """When code is pushed to main/master, re-index dependencies and scan for new CVEs."""
    repo_full = payload["repository"]["full_name"]
    ref = payload.get("ref", "")
    commits = payload.get("commits", [])

    # Collect all changed files across commits
    changed = set()
    for c in commits:
        changed.update(c.get("added", []))
        changed.update(c.get("modified", []))

    dep_files = [f for f in changed if DEP_FILE_PATTERN.search(f)]

    logger.info(
        "[Event: Push] %d commit(s) pushed to %s in %s, %d dep file(s) changed",
        len(commits), ref, repo_full, len(dep_files),
    )

    if not dep_files:
        logger.info("[Push] No dependency files changed, skipping re-index")
        return

    await pipeline.index_repo(repo_full)
    await pipeline.scan_repo(repo_full)
    await pipeline.create_issues_for_vulns(repo_full)
    await pipeline.trigger_remediations(repo_full)


# ── Event: PR Merged ──────────────────────────────────────────────

async def handle_pr_merged(payload: dict):
    """When a PR is merged, check if it's a remediation PR and re-index deps."""
    pr = payload["pull_request"]
    repo_full = payload["repository"]["full_name"]
    pr_number = pr["number"]

    logger.info("[Event: PR Merged] PR #%d merged in %s", pr_number, repo_full)

    # Check if this PR belongs to a remediation — mark it as merged
    await pipeline.check_pr_merged(repo_full, pr_number)

    # Check if dependency files were changed — re-index if so
    try:
        changed_files = await pipeline.github.get_changed_files(repo_full, pr_number)
    except Exception as e:
        logger.error("Could not get changed files for PR #%d: %s", pr_number, e)
        return

    dep_files = [f for f in changed_files if DEP_FILE_PATTERN.search(f)]

    if not dep_files:
        logger.info("[PR Merged] No dependency files changed, skipping re-index")
        return

    logger.info("[PR Merged] Dependency files changed: %s — re-indexing and scanning", dep_files)

    await pipeline.index_repo(repo_full)
    await pipeline.scan_repo(repo_full)
    await pipeline.create_issues_for_vulns(repo_full)
    await pipeline.trigger_remediations(repo_full)


# ── Event: Issue Labeled ──────────────────────────────────────────

async def handle_issue_labeled(payload: dict):
    """When an issue gets the devin-remediate label, parse it and trigger Devin."""
    issue = payload["issue"]
    repo_full = payload["repository"]["full_name"]

    logger.info("[Event: Issue Labeled] Issue #%d in %s", issue["number"], repo_full)

    vuln_info = _parse_issue_body(issue)
    if not vuln_info:
        logger.warning("Could not parse vulnerability info from issue #%d", issue["number"])
        return

    # Look up or create the dependency/vulnerability in the DB
    repo = db.get_repo(repo_full)
    if not repo:
        repo_id = db.upsert_repo(repo_full, f"https://github.com/{repo_full}")
    else:
        repo_id = repo["id"]

    dep_id = db.upsert_dependency(
        repo_id=repo_id,
        package=vuln_info["package"],
        version=vuln_info["version"],
        ecosystem="PyPI",
    )

    vuln_id = db.upsert_vulnerability(
        dep_id=dep_id,
        cve_id=vuln_info["cve_id"],
        severity=vuln_info.get("severity", "medium"),
        summary=vuln_info.get("description", ""),
        fixed_version=vuln_info.get("fixed_version"),
        source="github-issue",
    )

    rem_id = db.create_remediation(vuln_id)
    db.update_remediation(
        rem_id,
        status="pending",
        github_issue_number=issue["number"],
        github_issue_url=issue["html_url"],
    )

    await pipeline.trigger_remediations(repo_full)


# ── Event: Dependabot Alert ───────────────────────────────────────

async def handle_dependabot_alert(payload: dict):
    """When Dependabot creates an alert, index it and trigger Devin to fix it."""
    alert = payload.get("alert", {})
    repo_full = payload["repository"]["full_name"]
    vuln = alert.get("security_vulnerability", {})
    advisory = alert.get("security_advisory", {})

    package_name = vuln.get("package", {}).get("name", "")
    ecosystem = vuln.get("package", {}).get("ecosystem", "pip")
    severity = advisory.get("severity", "medium")
    cve_id = advisory.get("cve_id") or advisory.get("ghsa_id", "UNKNOWN")
    summary = advisory.get("summary", "")
    fixed_in = vuln.get("first_patched_version", {}).get("identifier")
    installed = vuln.get("vulnerable_version_range", "")

    logger.info(
        "[Event: Dependabot] Alert for %s (%s) in %s",
        package_name, cve_id, repo_full,
    )

    repo = db.get_repo(repo_full)
    if not repo:
        repo_id = db.upsert_repo(repo_full, f"https://github.com/{repo_full}")
    else:
        repo_id = repo["id"]

    dep_id = db.upsert_dependency(
        repo_id=repo_id,
        package=package_name,
        version=installed,
        ecosystem=ecosystem,
    )

    vuln_id = db.upsert_vulnerability(
        dep_id=dep_id,
        cve_id=cve_id,
        severity=severity,
        summary=summary,
        fixed_version=fixed_in,
        source="dependabot",
    )

    rem_id = db.create_remediation(vuln_id)
    db.update_remediation(rem_id, status="pending")

    await pipeline.create_issues_for_vulns(repo_full)
    await pipeline.trigger_remediations(repo_full)


# ══════════════════════════════════════════════════════════════════
# REST API ENDPOINTS
# ══════════════════════════════════════════════════════════════════


@app.get("/api/metrics")
async def get_metrics():
    """Aggregated pipeline metrics for the dashboard."""
    return db.get_metrics()


@app.get("/api/repos")
async def list_repos():
    """List all tracked repositories."""
    repos = db.list_repos()
    for repo in repos:
        repo["dependency_count"] = db.count_dependencies(repo["id"])
        repo["vulnerability_count"] = db.count_vulnerabilities(repo["id"])
    return repos


@app.get("/api/repos/{repo_name:path}/dependencies")
async def list_dependencies(repo_name: str):
    """List dependencies for a specific repo."""
    repo = db.get_repo(repo_name)
    if not repo:
        raise HTTPException(404, "Repo not found")
    return db.get_dependencies_for_repo(repo["id"])


@app.get("/api/repos/{repo_name:path}/vulnerabilities")
async def list_vulnerabilities(repo_name: str):
    """List vulnerabilities for a specific repo."""
    repo = db.get_repo(repo_name)
    if not repo:
        raise HTTPException(404, "Repo not found")
    return db.get_vulnerabilities_for_repo(repo["id"])


@app.get("/api/remediations")
async def list_remediations(status: str | None = None):
    """List all remediations, optionally filtered by status."""
    return db.list_remediations(status=status)


@app.get("/api/sessions/status")
async def session_status():
    """Live Devin session status — polls the API for all active sessions."""
    in_progress = db.list_remediations(status="in_progress")
    results = []
    for rem in in_progress:
        sid = rem.get("devin_session_id")
        if not sid:
            continue
        try:
            session = await pipeline.devin.get_session(sid)
            results.append({
                "session_id": sid,
                "cve_id": rem["cve_id"],
                "package": rem["package"],
                "status": (session.get("status_enum") or session.get("status") or "unknown"),
                "url": rem.get("devin_session_url", ""),
                "title": session.get("title", ""),
            })
        except Exception:
            results.append({
                "session_id": sid,
                "cve_id": rem["cve_id"],
                "package": rem["package"],
                "status": "error",
                "url": rem.get("devin_session_url", ""),
            })
    return results


@app.get("/api/vulnerabilities/unresolved")
async def unresolved_vulns():
    """Get all unresolved vulnerabilities across all repos."""
    return db.get_unresolved_vulnerabilities()


# ── Action endpoints ──────────────────────────────────────────────


@app.post("/api/index")
async def index_repo(
    background_tasks: BackgroundTasks,
    repo_name: str = "",
):
    """Index a repository's dependencies via the GitHub API."""
    repo_name = repo_name or config.github_repo
    if not repo_name or "/" not in repo_name:
        raise HTTPException(400, "repo_name must be in 'owner/repo' format")

    async def _run():
        try:
            await pipeline.index_repo(repo_name)
        except Exception as e:
            logger.error("Index failed for %s: %s", repo_name, e)

    background_tasks.add_task(_run)
    return {"status": "indexing_started", "repo": repo_name}


@app.post("/api/scan")
async def scan_repo(background_tasks: BackgroundTasks, repo_name: str = ""):
    """Scan a repo's dependencies against OSV.dev for vulnerabilities."""
    repo_name = repo_name or config.github_repo

    async def _run():
        await pipeline.scan_repo(repo_name)

    background_tasks.add_task(_run)
    return {"status": "scan_started", "repo": repo_name}


@app.post("/api/run")
async def run_full_pipeline(
    background_tasks: BackgroundTasks,
    repo_name: str = "",
):
    """Run the full pipeline: index → scan → issues → Devin sessions."""
    repo_name = repo_name or config.github_repo
    if not repo_name or "/" not in repo_name:
        raise HTTPException(400, "repo_name must be in 'owner/repo' format")

    async def _run():
        try:
            result = await pipeline.run_full_pipeline(repo_name)
            logger.info("Pipeline result: %s", result)
        except Exception as e:
            logger.error("Pipeline failed for %s: %s", repo_name, e)

    background_tasks.add_task(_run)
    return {"status": "pipeline_started", "repo": repo_name}


@app.post("/api/poll")
async def trigger_poll():
    """Manually poll all active Devin sessions."""
    updates = await pipeline.poll_sessions()
    return {"status": "polled", "updates": updates}


@app.post("/api/sync")
async def trigger_sync(
    background_tasks: BackgroundTasks,
    repo_name: str = "",
):
    """Reconcile DB with GitHub issues + Devin sessions for one or all repos."""
    target = repo_name or None

    async def _run():
        try:
            issue_summary = await pipeline.sync_issues_from_github(target)
            session_summary = await pipeline.sync_devin_sessions(target)
            logger.info(
                "[Sync] Issues: %s, Devin: %s", issue_summary, session_summary
            )
        except Exception as e:
            logger.error("[Sync] Failed: %s", e)

    background_tasks.add_task(_run)
    return {"status": "sync_started", "repo": target or "all"}


# ── Dashboard & health ────────────────────────────────────────────


@app.get("/", response_class=HTMLResponse)
async def dashboard():
    with open("src/dashboard/index.html") as f:
        return HTMLResponse(content=f.read())


@app.get("/health")
async def health():
    return {
        "status": "healthy",
        "repo": config.github_repo,
        "repos_tracked": len(db.list_repos()),
        "devin_configured": bool(config.devin_api_key),
        "github_configured": bool(config.github_token),
        "devin_enabled": is_devin_enabled(),
    }


@app.post("/api/devin/toggle")
async def toggle_devin(enabled: bool | None = None):
    """Start or stop Devin sessions globally.

    Without a body, toggles the current state. When stopping, all in_progress
    remediations are flipped to 'paused' so the UI reflects the stop. When
    starting, paused sessions resume naturally on the next poll cycle (subject
    to the 5-minute cooldown).
    """
    new_state = (not is_devin_enabled()) if enabled is None else enabled
    set_devin_enabled(new_state)

    paused_count = 0
    if not new_state:
        paused_count = db.bulk_update_remediation_status(
            from_status="in_progress", to_status="paused"
        )
        logger.info("[Devin Toggle] Stopped. Flipped %d in_progress → paused", paused_count)
    else:
        logger.info("[Devin Toggle] Started.")

    return {"devin_enabled": new_state, "paused": paused_count}
