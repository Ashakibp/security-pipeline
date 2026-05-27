# Devin Security Remediation Pipeline

Event-driven vulnerability detection and remediation powered by [Devin AI](https://devin.ai).

The pipeline indexes a repo's Python dependencies via the GitHub API, scans them against [OSV.dev](https://osv.dev) for real CVEs, opens GitHub issues (collapsing CVEs that share a single dependency upgrade), and triggers Devin sessions to open fix PRs. It tracks each PR through merge and auto-closes the linked issue when the fix lands.

---

## Lifecycle

`pending` → `in_progress` → `pr_ready` → `succeeded`

| Status | Meaning |
|--------|---------|
| `pending` | Vulnerability indexed and GitHub issue exists; no Devin session yet |
| `in_progress` | Devin session is running; no PR yet |
| `pr_ready` | Devin opened a PR; awaiting review/merge |
| `succeeded` | PR merged, issue closed, vulnerability resolved |
| `failed` | Devin errored or session terminated without a PR |

The poller advances each remediation through these states automatically and updates the linked GitHub issue at every transition.

---

## Architecture

```
                            Event Sources
                  ┌──────────────────────────────┐
                  │ 1. Manual API trigger        │
                  │ 2. PR merged → re-index      │
                  │ 3. Dependabot alert          │
                  │ 4. Issue labeled             │
                  │ 5. Scheduled OSV.dev poll    │
                  └──────────────┬───────────────┘
                                 │
                       ┌─────────▼─────────┐
                       │  SQLite Database  │
                       │  repos · deps     │
                       │  vulns · remeds   │
                       └─────────┬─────────┘
                                 │
              ┌──────────────────┼──────────────────┐
              │                  │                  │
        ┌─────▼─────┐      ┌─────▼─────┐      ┌─────▼─────┐
        │   OSV     │      │  GitHub   │      │   Devin   │
        │ (CVE data)│      │ (issues + │      │ (sessions │
        │           │      │  PRs)     │      │  + PRs)   │
        └───────────┘      └───────────┘      └───────────┘
                                 │
                       ┌─────────▼─────────┐
                       │     Dashboard     │
                       └───────────────────┘
```

Pipeline stages: **Index** (GitHub API → `requirements*.txt` / `setup.cfg` / `pyproject.toml`) → **Scan** (OSV batch query) → **Issue** (collapsed by `(package, installed_version)`) → **Devin** (one session per upgrade group) → **Poll** (status, PR merge, issue close).

---

## Quick Start

### Prerequisites
- Python 3.10+ or Docker
- A [Devin API key](https://docs.devin.ai/api-reference/overview) (`cog_...`) and Org ID (`org-...`)
- A GitHub PAT with `repo` scope

### 1. Configure
```bash
git clone https://github.com/Ashakibp/security-pipeline.git
cd security-pipeline
cp .env.example .env
# Edit .env with your credentials
```

### 2. Run
```bash
docker compose up --build
```
Dashboard: **http://localhost:8000**

Or without Docker:
```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
export $(grep -v '^#' .env | xargs)
uvicorn src.main:app --host 0.0.0.0 --port 8000 --reload
```

### 3. Trigger the pipeline

```bash
# Full pipeline (index → scan → issues → Devin)
curl -X POST "http://localhost:8000/api/run?repo_name=Ashakibp/superset"
```

Or via CLI:
```bash
python scripts/scan.py --repo Ashakibp/superset --full
```

Dependency files are pulled from the repo's default branch via the GitHub API — no local clone required.

---

## Idempotency & Sync

On startup (and on every `POST /api/sync`) the pipeline reconciles its local DB against GitHub and Devin:

- **GitHub issues** — every issue with the `security` label is matched by CVE ID and linked to a local remediation. Re-running the pipeline never creates duplicate issues.
- **Devin sessions** — every session in the org is matched by `(cve_id, package)` extracted from its prompt and linked back. Re-running never double-triggers Devin.
- **Closed issues** — treated as `succeeded`. If the closing PR is discoverable via the GitHub timeline (`Closes #N` or commit reference), `pr_url` is recovered automatically.
- **Merged PRs** — the poller fetches every linked PR every 30s; merged ones flip the remediation to `succeeded` and close the linked issue. Webhooks are optional.

```bash
curl -X POST "http://localhost:8000/api/sync?repo_name=Ashakibp/superset"
```

---

## CVE Collapsing

When several CVEs share a single `(package, installed_version)` upgrade, they're consolidated into one GitHub issue and one Devin session. One upgrade, one PR, every CVE in the group fixed at once. Each CVE is described independently inside the body; the dashboard sidebar shows sibling CVEs that share a PR.

---

## Pausing Devin

```bash
ENABLE_DEVIN_SESSIONS=false   # in .env
```

The pipeline still indexes, scans, and creates/links GitHub issues — it just doesn't kick off Devin sessions. Pending remediations sit at `pending` until you flip the flag back on, at which point the next poll cycle picks them up.

---

## Webhooks (optional)

```bash
ngrok http 8000
python scripts/setup_webhook.py --url https://YOUR-NGROK-URL.ngrok.io
```

Subscribed events: `push` to default branch, `pull_request.closed.merged`, `issues.labeled` (with the `devin-remediate` label), `dependabot_alert.created`. Without webhooks the 30s poller still catches PR merges via the GitHub timeline; webhooks just make it instant.

---

## API

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/` | Dashboard |
| `GET` | `/health` | Health + config flags (`devin_enabled`) |
| `GET` | `/api/metrics` | Aggregated pipeline metrics |
| `GET` | `/api/repos` | Tracked repositories |
| `GET` | `/api/repos/{owner}/{repo}/dependencies` | Dependencies for a repo |
| `GET` | `/api/repos/{owner}/{repo}/vulnerabilities` | Vulns for a repo |
| `GET` | `/api/remediations?status=...` | Remediations, optionally filtered |
| `GET` | `/api/vulnerabilities/unresolved` | Cross-repo unresolved vulns |
| `GET` | `/api/sessions/status` | Live status of in-progress Devin sessions |
| `POST` | `/api/index?repo_name=...` | Index a repo's deps |
| `POST` | `/api/scan?repo_name=...` | Scan indexed deps against OSV |
| `POST` | `/api/run?repo_name=...` | Full pipeline |
| `POST` | `/api/poll` | Poll Devin sessions + open PRs once |
| `POST` | `/api/sync?repo_name=...` | Reconcile GitHub + Devin into DB |
| `POST` | `/webhook/github` | GitHub webhook endpoint |

---

## Dashboard

The dashboard at `/` shows:

- Posture score (% of vulnerabilities with a merged fix)
- KPI tiles: open vulnerabilities, in-progress sessions, PRs awaiting review, resolved count, mean-time-to-remediate
- Three-segment progress bar (resolved / PR ready / Devin working)
- Severity distribution
- Pipeline-stage indicators
- Tracked repos with last-indexed time
- Live Devin sessions
- Remediations table — click any row for a sidebar with the CVE description, advisory link, sibling CVEs in the same PR, lifecycle stepper, and direct links to the issue/session/PR

---

## Database Schema

```sql
repos:           id, name, url, default_branch, last_indexed_at
dependencies:    id, repo_id, package, version, ecosystem, file_path
vulnerabilities: id, dep_id, cve_id, severity, summary, details,
                 fixed_version, aliases, reference_url, source
remediations:    id, vuln_id, status, github_issue_number, github_issue_url,
                 devin_session_id, devin_session_url, pr_url, pr_number,
                 error_message, created_at, updated_at
```

Status renames between versions are handled by a `PRAGMA user_version` migration on startup — existing rows are mapped to the current lifecycle automatically.

---

## Project Structure

```
security-pipeline/
├── docker-compose.yml
├── Dockerfile
├── requirements.txt
├── .env.example
├── data/                     # SQLite database (auto-created)
├── scripts/
│   ├── scan.py               # CLI for demo/testing
│   └── setup_webhook.py      # GitHub webhook registration
└── src/
    ├── main.py               # FastAPI app (webhooks, API, dashboard)
    ├── config.py             # Environment configuration
    ├── database.py           # SQLite layer + status migrations
    ├── indexer.py            # GitHub-API-based dependency parser
    ├── osv_client.py         # OSV.dev API client
    ├── devin_client.py       # Devin API v3 client
    ├── github_client.py      # GitHub API client (issues, PRs, timeline)
    ├── issue_parser.py       # Parse vuln data out of issue bodies/comments
    ├── pipeline.py           # Orchestration + CVE collapsing
    └── dashboard/            # Static dashboard (HTML/CSS/JS)
```

---

## Environment Variables

| Variable | Description | Required |
|----------|-------------|----------|
| `DEVIN_API_KEY` | Devin service-user API key (`cog_...`) | Yes |
| `DEVIN_ORG_ID` | Devin organization ID (`org-...`) | Yes |
| `GITHUB_TOKEN` | GitHub PAT with `repo` scope | Yes |
| `GITHUB_REPO` | Default repo (`owner/repo`) | Yes |
| `GITHUB_WEBHOOK_SECRET` | Webhook signature secret | No |
| `ISSUE_LABEL` | Label for tracked issues (default: `devin-remediate`) | No |
| `MAX_CONCURRENT_SESSIONS` | Parallel Devin session cap (default: 3) | No |
| `ENABLE_DEVIN_SESSIONS` | Set `false` to pause session creation (default: `true`) | No |
| `CVE_POLL_INTERVAL` | Seconds between OSV.dev rescans (default: 3600) | No |
| `DB_PATH` | SQLite path (default: `data/pipeline.db`) | No |

---

## Why Devin?

Dependabot and Renovate can bump version numbers. Devin can:

1. Read changelogs and migration guides to understand breaking changes
2. Investigate and fix test failures caused by the upgrade
3. Handle API changes and config updates, not just version bumps
4. Write contextual PR descriptions that link back to the CVE and explain the change
5. Apply the same flow to any language the repo uses

---

## License

MIT
