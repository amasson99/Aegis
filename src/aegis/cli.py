from __future__ import annotations

import argparse
import asyncio
import sys
from collections.abc import Sequence
from pathlib import Path

import yaml
from pydantic import ValidationError

from aegis.config.loader import load_config
from aegis.main import run


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="aegis",
        description="Bootstrap entrypoint for the Aegis Sentinel daemon.",
    )
    parser.add_argument(
        "--config",
        type=Path,
        help=(
            "Path to a YAML configuration file. Defaults to "
            "config/aegis.example.yaml when available."
        ),
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help=(
            "Initialize configuration and logging without touching Docker, "
            "firewall, or storage integrations."
        ),
    )
    return parser


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    return build_parser().parse_args(list(argv) if argv is not None else None)


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)

    try:
        config, config_path = load_config(args.config)
    except (FileNotFoundError, OSError, ValidationError, yaml.YAMLError) as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 2

    return asyncio.run(run(config=config, config_path=config_path, dry_run=args.dry_run))
