"""Dependency indexer — fetches and parses requirement files via the GitHub API."""

import logging
import re
from typing import Optional

from .database import Database, db
from .github_client import GitHubClient

logger = logging.getLogger(__name__)

REQ_LINE_RE = re.compile(
    r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*[=~!<>]=?\s*([0-9][0-9A-Za-z.*_-]*)"
)
PYPROJECT_DEP_RE = re.compile(
    r"([A-Za-z0-9][A-Za-z0-9._-]*)\s*([><=!~]+\s*[0-9][0-9A-Za-z.*_-]*)?"
)


def _normalize_package(name: str) -> str:
    """Normalize package name to lowercase with hyphens (PEP 503)."""
    return re.sub(r"[-_.]+", "-", name).lower()


def parse_requirements(content: str, file_path: str) -> list[dict]:
    """Parse a requirements.txt-style file. Returns a list of dep dicts."""
    deps: list[dict] = []
    for line in content.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or line.startswith("-"):
            continue
        m = REQ_LINE_RE.match(line)
        if m:
            deps.append({
                "package": _normalize_package(m.group(1)),
                "version": m.group(2),
                "ecosystem": "PyPI",
                "file_path": file_path,
            })
    return deps


def parse_setup_cfg(content: str, file_path: str = "setup.cfg") -> list[dict]:
    """Parse install_requires from setup.cfg."""
    deps: list[dict] = []
    in_install_requires = False

    for line in content.splitlines():
        stripped = line.strip()
        if stripped == "[options]" or stripped.startswith("install_requires"):
            in_install_requires = "install_requires" in stripped
            continue
        if in_install_requires:
            if stripped.startswith("[") or (not stripped.startswith(" ") and "=" in stripped):
                in_install_requires = False
                continue
            m = REQ_LINE_RE.match(stripped)
            if m:
                deps.append({
                    "package": _normalize_package(m.group(1)),
                    "version": m.group(2),
                    "ecosystem": "PyPI",
                    "file_path": file_path,
                })
    return deps


def parse_pyproject(content: str, file_path: str = "pyproject.toml") -> list[dict]:
    """Parse dependencies from pyproject.toml's [project] section."""
    deps: list[dict] = []
    in_deps = False

    for line in content.splitlines():
        stripped = line.strip()
        if stripped.startswith("dependencies") and "=" in stripped:
            in_deps = True
            continue
        if not in_deps:
            continue
        if stripped == "]":
            in_deps = False
            continue
        dep_match = re.match(r'^\s*"([^"]+)"', stripped)
        if not dep_match:
            continue
        dep_str = dep_match.group(1)
        dep_str = re.sub(r"\[.*?\]", "", dep_str)  # strip extras like [excel]
        dep_str = dep_str.split(";")[0].strip()    # strip env markers
        pkg_match = PYPROJECT_DEP_RE.match(dep_str)
        if not pkg_match:
            continue
        package = pkg_match.group(1)
        version_spec = pkg_match.group(2) or ""
        ver_num = re.search(r"([0-9][0-9A-Za-z._-]*)", version_spec)
        version = ver_num.group(1) if ver_num else "latest"
        deps.append({
            "package": _normalize_package(package),
            "version": version,
            "ecosystem": "PyPI",
            "file_path": file_path,
        })
    return deps


def parse_dep_file(path: str, content: str) -> list[dict]:
    """Dispatch to the correct parser based on filename."""
    name = path.rsplit("/", 1)[-1]
    if name == "setup.cfg":
        return parse_setup_cfg(content, path)
    if name == "pyproject.toml":
        return parse_pyproject(content, path)
    if name.startswith("requirements") and name.endswith(".txt"):
        return parse_requirements(content, path)
    return []


class DependencyIndexer:
    """Fetches dependency files from GitHub and indexes them into the database."""

    def __init__(
        self,
        database: Optional[Database] = None,
        github: Optional[GitHubClient] = None,
    ):
        self.db = database or db
        self.github = github or GitHubClient()

    async def index_repo(self, repo_name: str) -> dict:
        """Index all dependency files in a repo's default branch via the GitHub API."""
        url = f"https://github.com/{repo_name}"
        default_branch = await self.github.get_default_branch(repo_name)
        repo_id = self.db.upsert_repo(repo_name, url, default_branch=default_branch)

        # Clear old deps before re-indexing
        self.db.clear_dependencies_for_repo(repo_id)

        dep_files = await self.github.list_dep_files(repo_name, default_branch)
        logger.info(
            "Found %d dependency file(s) in %s@%s",
            len(dep_files), repo_name, default_branch,
        )

        total = 0
        for path in sorted(dep_files):
            try:
                content = await self.github.get_file_content(repo_name, path, default_branch)
            except Exception as e:
                logger.warning("Could not fetch %s from %s: %s", path, repo_name, e)
                continue
            if content is None:
                continue
            deps = parse_dep_file(path, content)
            for dep in deps:
                self.db.upsert_dependency(
                    repo_id=repo_id,
                    package=dep["package"],
                    version=dep["version"],
                    ecosystem=dep["ecosystem"],
                    file_path=dep["file_path"],
                )
            if deps:
                logger.info("Indexed %d deps from %s", len(deps), path)
            total += len(deps)

        self.db.mark_repo_indexed(repo_id)
        logger.info("Indexed %d total dependencies for %s", total, repo_name)

        return {
            "repo": repo_name,
            "repo_id": repo_id,
            "ref": default_branch,
            "dependencies_indexed": total,
        }

    def index_from_dict(
        self, repo_name: str, dependencies: list[dict], repo_url: str = ""
    ) -> dict:
        """Index dependencies from a list of dicts (for tests and demo use)."""
        url = repo_url or f"https://github.com/{repo_name}"
        repo_id = self.db.upsert_repo(repo_name, url)
        self.db.clear_dependencies_for_repo(repo_id)

        for dep in dependencies:
            self.db.upsert_dependency(
                repo_id=repo_id,
                package=dep["package"],
                version=dep["version"],
                ecosystem=dep.get("ecosystem", "PyPI"),
                file_path=dep.get("file_path"),
            )

        self.db.mark_repo_indexed(repo_id)
        return {
            "repo": repo_name,
            "repo_id": repo_id,
            "dependencies_indexed": len(dependencies),
        }
