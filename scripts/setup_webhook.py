#!/usr/bin/env python3
"""Set up a GitHub webhook pointing at the pipeline server.

Usage:
    python scripts/setup_webhook.py --url https://your-server.com/webhook/github
"""

import argparse
import asyncio
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from src.config import config  # noqa: E402
from src.github_client import GitHubClient  # noqa: E402


async def main():
    parser = argparse.ArgumentParser(description="Set up GitHub webhook for the pipeline")
    parser.add_argument("--url", required=True, help="Public URL for the webhook endpoint")
    args = parser.parse_args()

    webhook_url = args.url.rstrip("/")
    if not webhook_url.endswith("/webhook/github"):
        webhook_url += "/webhook/github"

    github = GitHubClient()

    print(f"Setting up webhook for {config.github_repo}...")
    print(f"  URL: {webhook_url}")
    print(f"  Events: issues")

    result = await github.setup_webhook(webhook_url)
    print(f"\n✓ Webhook created (ID: {result['id']})")
    print(f"  Active: {result['active']}")
    print(f"  Events: {result['events']}")

    # Also ensure labels exist
    print("\nEnsuring labels exist...")
    await github.ensure_labels_exist()
    print("✓ Labels configured")


if __name__ == "__main__":
    asyncio.run(main())
