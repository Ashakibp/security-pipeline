"""Configuration management for the security remediation pipeline."""

import os
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class Config:
    """Application configuration loaded from environment variables."""

    # Devin API
    devin_api_key: str = field(default_factory=lambda: os.environ.get("DEVIN_API_KEY", ""))
    devin_api_base: str = field(
        default_factory=lambda: os.environ.get("DEVIN_API_BASE", "https://api.devin.ai/v1")
    )
    devin_org_id: str = field(default_factory=lambda: os.environ.get("DEVIN_ORG_ID", ""))

    # GitHub
    github_token: str = field(default_factory=lambda: os.environ.get("GITHUB_TOKEN", ""))
    github_repo: str = field(
        default_factory=lambda: os.environ.get("GITHUB_REPO", "")
    )  # e.g. "Ashakibp/superset"
    github_webhook_secret: str = field(
        default_factory=lambda: os.environ.get("GITHUB_WEBHOOK_SECRET", "devin-pipeline-secret")
    )

    # Pipeline
    issue_label: str = field(
        default_factory=lambda: os.environ.get("ISSUE_LABEL", "devin-remediate")
    )
    max_concurrent_sessions: int = field(
        default_factory=lambda: int(os.environ.get("MAX_CONCURRENT_SESSIONS", "3"))
    )
    enable_devin_sessions: bool = field(
        default_factory=lambda: os.environ.get("ENABLE_DEVIN_SESSIONS", "true").lower()
        not in ("false", "0", "no", "off")
    )

    # Database
    db_path: str = field(
        default_factory=lambda: os.environ.get(
            "DB_PATH", str(Path(__file__).parent.parent / "data" / "pipeline.db")
        )
    )

    # CVE Watcher
    cve_poll_interval_seconds: int = field(
        default_factory=lambda: int(os.environ.get("CVE_POLL_INTERVAL", "3600"))  # 1 hour
    )

    # Server
    host: str = field(default_factory=lambda: os.environ.get("HOST", "0.0.0.0"))
    port: int = field(default_factory=lambda: int(os.environ.get("PORT", "8000")))

    @property
    def github_owner(self) -> str:
        return self.github_repo.split("/")[0] if "/" in self.github_repo else ""

    @property
    def github_repo_name(self) -> str:
        return self.github_repo.split("/")[1] if "/" in self.github_repo else ""


config = Config()
