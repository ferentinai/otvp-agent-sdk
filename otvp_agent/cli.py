"""Shared CLI scaffolding for the run_*_agent.py runners.

Every AWS runner exposes the same four options (region, subject, relying party,
environment) and the same create-then-run flow. Centralizing it here keeps the
default region in one place and means a new runner's ``main()`` is a single line:

    from otvp_agent.cli import run_cli

    def main():
        run_cli(AWSExampleAgent, "OTVP AWS Example Agent")
"""
from __future__ import annotations

import argparse
import asyncio
import logging
import os
from typing import Any

# Single source of truth for the default region. Runners and collectors should
# import this rather than repeating the literal string.
DEFAULT_REGION = "us-east-2"


def build_parser(description: str) -> argparse.ArgumentParser:
    """Build the standard argument parser shared by every runner."""
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument(
        "--region",
        default=os.environ.get("AWS_DEFAULT_REGION", DEFAULT_REGION),
        help=f"AWS region (default: {DEFAULT_REGION})",
    )
    parser.add_argument(
        "--subject",
        default="killswitch-advisory",
        help="Subject organization name",
    )
    parser.add_argument(
        "--relying-party",
        default=None,
        help="Relying party organization name",
    )
    parser.add_argument(
        "--environment",
        default=os.environ.get("OTVP_ENVIRONMENT", "production"),
        help="Environment scope recorded on the claim (default: production)",
    )
    return parser


def run_cli(agent_cls: Any, description: str) -> None:
    """Standard runner entrypoint: parse args, create the agent, run it.

    ``agent_cls`` must expose ``create(region=...)`` and an async
    ``run(subject=..., relying_party=..., environment=...)``.
    """
    args = build_parser(description).parse_args()
    logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")
    agent = agent_cls.create(region=args.region)
    asyncio.run(
        agent.run(
            subject=args.subject,
            relying_party=args.relying_party,
            environment=args.environment,
        )
    )
