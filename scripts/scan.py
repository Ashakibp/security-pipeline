#!/usr/bin/env python3
"""CLI to index a repo and scan its dependencies against OSV.dev.

Usage:
    python scripts/scan.py --repo Ashakibp/superset
    python scripts/scan.py --repo Ashakibp/superset --full
"""

import argparse
import asyncio
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from src.database import db  # noqa: E402
from src.pipeline import RemediationPipeline  # noqa: E402


async def main():
    parser = argparse.ArgumentParser(description="Index and scan a repo for vulnerabilities")
    parser.add_argument("--repo", required=True, help="Repo name (e.g. Ashakibp/superset)")
    parser.add_argument("--full", action="store_true", help="Run full pipeline (index + scan + issues + Devin)")
    parser.add_argument("--issues-only", action="store_true", help="Index + scan + create issues, skip Devin")
    args = parser.parse_args()

    pipeline = RemediationPipeline()

    # Stage 1: Index
    print(f"\n📦 Indexing dependencies for {args.repo}...")
    index_result = await pipeline.index_repo(args.repo)
    print(f"   Indexed {index_result['dependencies_indexed']} dependencies from {index_result['ref']}")

    deps = db.get_dependencies_for_repo(index_result["repo_id"])
    print(f"\n   Top packages:")
    for d in deps[:15]:
        print(f"     {d['package']}=={d['version']}  ({d.get('file_path', '')})")
    if len(deps) > 15:
        print(f"     ... and {len(deps) - 15} more")

    # Stage 2: Scan
    print(f"\n🔍 Scanning against OSV.dev...")
    new_vulns = await pipeline.scan_repo(args.repo)
    print(f"   Found {len(new_vulns)} vulnerabilities\n")

    severity_icons = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🟢"}
    for v in new_vulns:
        icon = severity_icons.get(v.get("severity", ""), "⚪")
        print(f"   {icon} {v['cve_id']}: {v['package']} {v['version']} → {v.get('fixed_version', 'N/A')}")
        if v.get("summary"):
            print(f"      {v['summary'][:100]}")
        print()

    if args.issues_only or args.full:
        print("📋 Creating GitHub issues...")
        issues = await pipeline.create_issues_for_vulns(args.repo)
        print(f"   Created {len(issues)} issues")
        for i in issues:
            print(f"     #{i['issue_number']}: {i['cve_id']} ({i['package']})")

    if args.full:
        print("\n🤖 Triggering Devin sessions...")
        sessions = await pipeline.trigger_remediations(args.repo)
        print(f"   Triggered {len(sessions)} sessions")
        for s in sessions:
            print(f"     {s['cve_id']}: session {s.get('session_id', 'N/A')}")

    # Summary
    metrics = db.get_metrics()
    print(f"\n{'='*50}")
    print(f"  Pipeline Summary")
    print(f"{'='*50}")
    print(f"  Repos tracked:      {metrics['repos_tracked']}")
    print(f"  Dependencies:       {metrics['total_dependencies']}")
    print(f"  Vulnerabilities:    {metrics['total_vulnerabilities']}")
    print(f"  Remediations:       {metrics['remediations_succeeded']} succeeded, "
          f"{metrics['remediations_failed']} failed, "
          f"{metrics['remediations_pending']} pending")
    print(f"  Success rate:       {metrics['success_rate']}%")
    print()


if __name__ == "__main__":
    asyncio.run(main())
