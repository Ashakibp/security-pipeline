"""SQLite database layer for the dependency index and remediation tracking."""

import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Optional

from .config import config

_local = threading.local()

SCHEMA = """
CREATE TABLE IF NOT EXISTS repos (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT NOT NULL UNIQUE,          -- e.g. "Ashakibp/superset"
    url         TEXT NOT NULL,
    default_branch TEXT NOT NULL DEFAULT 'main',
    last_indexed_at TEXT,
    created_at  TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS dependencies (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    repo_id     INTEGER NOT NULL REFERENCES repos(id) ON DELETE CASCADE,
    package     TEXT NOT NULL,
    version     TEXT NOT NULL,
    ecosystem   TEXT NOT NULL DEFAULT 'PyPI',  -- PyPI, npm, etc.
    file_path   TEXT,                          -- e.g. "requirements/base.txt"
    indexed_at  TEXT NOT NULL DEFAULT (datetime('now')),
    UNIQUE(repo_id, package, version, ecosystem)
);

CREATE TABLE IF NOT EXISTS vulnerabilities (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    dep_id      INTEGER NOT NULL REFERENCES dependencies(id) ON DELETE CASCADE,
    cve_id      TEXT NOT NULL,                 -- e.g. "CVE-2024-26130"
    severity    TEXT NOT NULL DEFAULT 'medium', -- critical, high, medium, low
    summary     TEXT,
    details     TEXT,
    fixed_version TEXT,
    aliases     TEXT,                          -- JSON array of alternate IDs
    reference_url TEXT,
    source      TEXT NOT NULL DEFAULT 'osv',   -- osv, github-advisory, manual
    discovered_at TEXT NOT NULL DEFAULT (datetime('now')),
    UNIQUE(dep_id, cve_id)
);

CREATE TABLE IF NOT EXISTS remediations (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    vuln_id             INTEGER NOT NULL REFERENCES vulnerabilities(id) ON DELETE CASCADE,
    status              TEXT NOT NULL DEFAULT 'pending',  -- pending, in_progress, pr_ready, succeeded, failed
    github_issue_number INTEGER,
    github_issue_url    TEXT,
    devin_session_id    TEXT,
    devin_session_url   TEXT,
    pr_url              TEXT,
    pr_number           INTEGER,
    error_message       TEXT,
    acu_used            REAL,
    created_at          TEXT NOT NULL DEFAULT (datetime('now')),
    updated_at          TEXT NOT NULL DEFAULT (datetime('now')),
    UNIQUE(vuln_id)
);

CREATE TABLE IF NOT EXISTS settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE INDEX IF NOT EXISTS idx_deps_repo ON dependencies(repo_id);
CREATE INDEX IF NOT EXISTS idx_deps_package ON dependencies(package);
CREATE INDEX IF NOT EXISTS idx_vulns_cve ON vulnerabilities(cve_id);
CREATE INDEX IF NOT EXISTS idx_vulns_dep ON vulnerabilities(dep_id);
CREATE INDEX IF NOT EXISTS idx_remediations_status ON remediations(status);
"""


class Database:
    """Thread-safe SQLite wrapper for the dependency index."""

    def __init__(self, db_path: Optional[str] = None):
        self.db_path = db_path or config.db_path
        Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()
        self._migrate()

    def _get_conn(self) -> sqlite3.Connection:
        if not hasattr(_local, "conn") or _local.conn is None:
            _local.conn = sqlite3.connect(self.db_path)
            _local.conn.row_factory = sqlite3.Row
            _local.conn.execute("PRAGMA journal_mode=WAL")
            _local.conn.execute("PRAGMA foreign_keys=ON")
        return _local.conn

    @contextmanager
    def _cursor(self):
        conn = self._get_conn()
        cur = conn.cursor()
        try:
            yield cur
            conn.commit()
        except Exception:
            conn.rollback()
            raise

    def _init_schema(self):
        conn = sqlite3.connect(self.db_path)
        conn.executescript(SCHEMA)
        conn.close()

    def _migrate(self):
        """Idempotent migrations gated by PRAGMA user_version."""
        conn = sqlite3.connect(self.db_path)
        try:
            cur = conn.cursor()
            cur.execute("PRAGMA user_version")
            version = cur.fetchone()[0]

            # v1: rename status semantics.
            # Before: 'succeeded' meant PR open, 'merged' meant PR merged.
            # After:  'pr_ready' means PR open, 'succeeded' means PR merged.
            if version < 1:
                # Two-step rename to avoid collisions.
                cur.execute(
                    "UPDATE remediations SET status = '_tmp_pr_ready' "
                    "WHERE status = 'succeeded'"
                )
                cur.execute(
                    "UPDATE remediations SET status = 'succeeded' "
                    "WHERE status = 'merged'"
                )
                cur.execute(
                    "UPDATE remediations SET status = 'pr_ready' "
                    "WHERE status = '_tmp_pr_ready'"
                )
                conn.commit()
                cur.execute("PRAGMA user_version = 1")
                conn.commit()
        finally:
            conn.close()

    # ── Repos ─────────────────────────────────────────────────────

    def upsert_repo(self, name: str, url: str, default_branch: str = "main") -> int:
        with self._cursor() as cur:
            cur.execute(
                """INSERT INTO repos (name, url, default_branch)
                   VALUES (?, ?, ?)
                   ON CONFLICT(name) DO UPDATE SET url=excluded.url, default_branch=excluded.default_branch
                   RETURNING id""",
                (name, url, default_branch),
            )
            return cur.fetchone()[0]

    def get_repo(self, name: str) -> Optional[dict]:
        with self._cursor() as cur:
            cur.execute("SELECT * FROM repos WHERE name = ?", (name,))
            row = cur.fetchone()
            return dict(row) if row else None

    def list_repos(self) -> list[dict]:
        with self._cursor() as cur:
            cur.execute("SELECT * FROM repos ORDER BY name")
            return [dict(r) for r in cur.fetchall()]

    def mark_repo_indexed(self, repo_id: int):
        with self._cursor() as cur:
            cur.execute(
                "UPDATE repos SET last_indexed_at = datetime('now') WHERE id = ?",
                (repo_id,),
            )

    # ── Dependencies ──────────────────────────────────────────────

    def upsert_dependency(
        self,
        repo_id: int,
        package: str,
        version: str,
        ecosystem: str = "PyPI",
        file_path: Optional[str] = None,
    ) -> int:
        with self._cursor() as cur:
            cur.execute(
                """INSERT INTO dependencies (repo_id, package, version, ecosystem, file_path)
                   VALUES (?, ?, ?, ?, ?)
                   ON CONFLICT(repo_id, package, version, ecosystem) DO UPDATE SET
                       file_path=excluded.file_path, indexed_at=datetime('now')
                   RETURNING id""",
                (repo_id, package, version, ecosystem, file_path),
            )
            return cur.fetchone()[0]

    def get_dependencies_for_repo(self, repo_id: int) -> list[dict]:
        with self._cursor() as cur:
            cur.execute(
                "SELECT * FROM dependencies WHERE repo_id = ? ORDER BY package",
                (repo_id,),
            )
            return [dict(r) for r in cur.fetchall()]

    def find_dependency(self, package: str, version: Optional[str] = None) -> list[dict]:
        """Find all repos that use a given package (optionally at a specific version)."""
        with self._cursor() as cur:
            if version:
                cur.execute(
                    """SELECT d.*, r.name as repo_name FROM dependencies d
                       JOIN repos r ON r.id = d.repo_id
                       WHERE d.package = ? AND d.version = ?""",
                    (package, version),
                )
            else:
                cur.execute(
                    """SELECT d.*, r.name as repo_name FROM dependencies d
                       JOIN repos r ON r.id = d.repo_id
                       WHERE d.package = ?""",
                    (package,),
                )
            return [dict(r) for r in cur.fetchall()]

    def clear_dependencies_for_repo(self, repo_id: int):
        """Remove all deps for a repo before re-indexing."""
        with self._cursor() as cur:
            cur.execute("DELETE FROM dependencies WHERE repo_id = ?", (repo_id,))

    def count_dependencies(self, repo_id: Optional[int] = None) -> int:
        with self._cursor() as cur:
            if repo_id:
                cur.execute("SELECT COUNT(*) FROM dependencies WHERE repo_id = ?", (repo_id,))
            else:
                cur.execute("SELECT COUNT(*) FROM dependencies")
            return cur.fetchone()[0]

    # ── Vulnerabilities ───────────────────────────────────────────

    def upsert_vulnerability(
        self,
        dep_id: int,
        cve_id: str,
        severity: str = "medium",
        summary: Optional[str] = None,
        details: Optional[str] = None,
        fixed_version: Optional[str] = None,
        aliases: Optional[str] = None,
        reference_url: Optional[str] = None,
        source: str = "osv",
    ) -> int:
        with self._cursor() as cur:
            cur.execute(
                """INSERT INTO vulnerabilities
                       (dep_id, cve_id, severity, summary, details, fixed_version, aliases, reference_url, source)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                   ON CONFLICT(dep_id, cve_id) DO UPDATE SET
                       severity=excluded.severity, summary=excluded.summary,
                       fixed_version=excluded.fixed_version, source=excluded.source
                   RETURNING id""",
                (dep_id, cve_id, severity, summary, details, fixed_version, aliases, reference_url, source),
            )
            return cur.fetchone()[0]

    def get_vulnerabilities_for_repo(self, repo_id: int) -> list[dict]:
        with self._cursor() as cur:
            cur.execute(
                """SELECT v.*, d.package, d.version, d.file_path, d.ecosystem
                   FROM vulnerabilities v
                   JOIN dependencies d ON d.id = v.dep_id
                   WHERE d.repo_id = ?
                   ORDER BY
                       CASE v.severity
                           WHEN 'critical' THEN 0
                           WHEN 'high' THEN 1
                           WHEN 'medium' THEN 2
                           WHEN 'low' THEN 3
                           ELSE 4
                       END""",
                (repo_id,),
            )
            return [dict(r) for r in cur.fetchall()]

    def get_unresolved_vulnerabilities(self) -> list[dict]:
        """Get all vulnerabilities that don't have a successful remediation."""
        with self._cursor() as cur:
            cur.execute(
                """SELECT v.*, d.package, d.version, d.file_path, d.ecosystem,
                          r.name as repo_name, r.url as repo_url,
                          rem.status as remediation_status, rem.id as remediation_id
                   FROM vulnerabilities v
                   JOIN dependencies d ON d.id = v.dep_id
                   JOIN repos r ON r.id = d.repo_id
                   LEFT JOIN remediations rem ON rem.vuln_id = v.id
                   WHERE rem.id IS NULL OR rem.status NOT IN ('succeeded', 'in_progress')
                   ORDER BY
                       CASE v.severity
                           WHEN 'critical' THEN 0
                           WHEN 'high' THEN 1
                           WHEN 'medium' THEN 2
                           WHEN 'low' THEN 3
                           ELSE 4
                       END""",
            )
            return [dict(r) for r in cur.fetchall()]

    def count_vulnerabilities(self, repo_id: Optional[int] = None) -> int:
        with self._cursor() as cur:
            if repo_id:
                cur.execute(
                    """SELECT COUNT(*) FROM vulnerabilities v
                       JOIN dependencies d ON d.id = v.dep_id
                       WHERE d.repo_id = ?""",
                    (repo_id,),
                )
            else:
                cur.execute("SELECT COUNT(*) FROM vulnerabilities")
            return cur.fetchone()[0]

    # ── Remediations ──────────────────────────────────────────────

    def create_remediation(self, vuln_id: int) -> int:
        with self._cursor() as cur:
            cur.execute(
                """INSERT INTO remediations (vuln_id)
                   VALUES (?)
                   ON CONFLICT(vuln_id) DO NOTHING
                   RETURNING id""",
                (vuln_id,),
            )
            row = cur.fetchone()
            if row:
                return row[0]
            # Already exists — return existing ID
            cur.execute("SELECT id FROM remediations WHERE vuln_id = ?", (vuln_id,))
            return cur.fetchone()[0]

    def update_remediation(self, remediation_id: int, **fields):
        if not fields:
            return
        allowed = {
            "status", "github_issue_number", "github_issue_url",
            "devin_session_id", "devin_session_url", "pr_url", "pr_number",
            "error_message",
        }
        filtered = {k: v for k, v in fields.items() if k in allowed}
        filtered["updated_at"] = datetime.utcnow().isoformat()
        set_clause = ", ".join(f"{k} = ?" for k in filtered)
        values = list(filtered.values()) + [remediation_id]
        with self._cursor() as cur:
            cur.execute(
                f"UPDATE remediations SET {set_clause} WHERE id = ?",
                values,
            )

    def get_remediation(self, remediation_id: int) -> Optional[dict]:
        with self._cursor() as cur:
            cur.execute("SELECT * FROM remediations WHERE id = ?", (remediation_id,))
            row = cur.fetchone()
            return dict(row) if row else None

    def get_remediation_for_vuln(self, vuln_id: int) -> Optional[dict]:
        with self._cursor() as cur:
            cur.execute("SELECT * FROM remediations WHERE vuln_id = ?", (vuln_id,))
            row = cur.fetchone()
            return dict(row) if row else None

    def list_remediations(self, status: Optional[str] = None) -> list[dict]:
        with self._cursor() as cur:
            if status:
                cur.execute(
                    """SELECT rem.*, v.cve_id, v.severity, v.fixed_version, v.summary,
                              v.details, v.aliases, v.reference_url, v.source,
                              d.package, d.version, d.ecosystem, r.name as repo_name
                       FROM remediations rem
                       JOIN vulnerabilities v ON v.id = rem.vuln_id
                       JOIN dependencies d ON d.id = v.dep_id
                       JOIN repos r ON r.id = d.repo_id
                       WHERE rem.status = ?
                       ORDER BY rem.updated_at DESC""",
                    (status,),
                )
            else:
                cur.execute(
                    """SELECT rem.*, v.cve_id, v.severity, v.fixed_version, v.summary,
                              v.details, v.aliases, v.reference_url, v.source,
                              d.package, d.version, d.ecosystem, r.name as repo_name
                       FROM remediations rem
                       JOIN vulnerabilities v ON v.id = rem.vuln_id
                       JOIN dependencies d ON d.id = v.dep_id
                       JOIN repos r ON r.id = d.repo_id
                       ORDER BY rem.updated_at DESC""",
                )
            return [dict(r) for r in cur.fetchall()]

    def count_remediations_by_status(self) -> dict[str, int]:
        with self._cursor() as cur:
            cur.execute(
                "SELECT status, COUNT(*) as cnt FROM remediations GROUP BY status"
            )
            return {r["status"]: r["cnt"] for r in cur.fetchall()}

    # ── Metrics ───────────────────────────────────────────────────

    # ── Settings (key/value) ──────────────────────────────────────

    def get_setting(self, key: str, default: Optional[str] = None) -> Optional[str]:
        with self._cursor() as cur:
            cur.execute("SELECT value FROM settings WHERE key = ?", (key,))
            row = cur.fetchone()
            return row[0] if row else default

    def set_setting(self, key: str, value: str) -> None:
        with self._cursor() as cur:
            cur.execute(
                """INSERT INTO settings (key, value)
                   VALUES (?, ?)
                   ON CONFLICT(key) DO UPDATE SET
                       value = excluded.value,
                       updated_at = datetime('now')""",
                (key, value),
            )

    def bulk_update_remediation_status(
        self, from_status: str, to_status: str
    ) -> int:
        """Flip every remediation in from_status → to_status. Returns row count."""
        with self._cursor() as cur:
            cur.execute(
                "UPDATE remediations SET status = ?, updated_at = ? "
                "WHERE status = ?",
                (to_status, datetime.utcnow().isoformat(), from_status),
            )
            return cur.rowcount

    def get_metrics(self) -> dict:
        status_counts = self.count_remediations_by_status()
        # Resolved = PR merged. PR ready alone isn't "done" — review still pending.
        resolved = status_counts.get("succeeded", 0)
        total_completed = resolved + status_counts.get("failed", 0)

        with self._cursor() as cur:
            cur.execute(
                """SELECT COALESCE(AVG(
                       CAST((julianday(updated_at) - julianday(created_at)) * 86400 AS REAL)
                   ), 0) FROM remediations WHERE status = 'succeeded'"""
            )
            avg_time = cur.fetchone()[0]

        return {
            "repos_tracked": len(self.list_repos()),
            "total_dependencies": self.count_dependencies(),
            "total_vulnerabilities": self.count_vulnerabilities(),
            "remediations_pending": status_counts.get("pending", 0),
            "remediations_in_progress": status_counts.get("in_progress", 0),
            "remediations_paused": status_counts.get("paused", 0),
            "remediations_pr_ready": status_counts.get("pr_ready", 0),
            "remediations_succeeded": status_counts.get("succeeded", 0),
            "remediations_failed": status_counts.get("failed", 0),
            "prs_opened": sum(
                1 for r in self.list_remediations() if r.get("pr_url")
            ),
            "avg_remediation_time_seconds": round(avg_time, 1),
            "success_rate": round(
                resolved / total_completed * 100, 1
            ) if total_completed else 0,
        }


# Singleton
db = Database()
