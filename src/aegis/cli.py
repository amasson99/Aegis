from __future__ import annotations

import argparse
import asyncio
import sys
from collections.abc import Sequence
from pathlib import Path

import yaml
from pydantic import ValidationError

from aegis.config.loader import load_config
from aegis.main import ListBansCommand, StartCommand, TestAlertCommand, run_command

_COMMAND_NAMES = frozenset({"start", "test-alert", "list-bans"})


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="aegis",
        description="Operator CLI for the Aegis Sentinel daemon.",
    )
    common_parser = argparse.ArgumentParser(add_help=False)
    common_parser.add_argument(
        "--config",
        type=Path,
        help=(
            "Path to a YAML configuration file. Defaults to "
            "config/aegis.example.yaml when available."
        ),
    )
    subparsers = parser.add_subparsers(dest="command")

    start_parser = subparsers.add_parser(
        "start",
        parents=[common_parser],
        help="Start the monitoring runtime.",
    )
    start_parser.set_defaults(command="start")
    start_parser.add_argument(
        "--dry-run",
        action="store_true",
        help=(
            "Initialize configuration and logging without touching Docker, "
            "firewall, or storage integrations."
        ),
    )

    test_alert_parser = subparsers.add_parser(
        "test-alert",
        parents=[common_parser],
        help="Send a synthetic alert through configured transports.",
    )
    test_alert_parser.set_defaults(command="test-alert")

    list_bans_parser = subparsers.add_parser(
        "list-bans",
        parents=[common_parser],
        help="List persisted ban records.",
    )
    list_bans_parser.set_defaults(command="list-bans")
    list_bans_parser.add_argument(
        "--all",
        action="store_true",
        help="Include inactive ban records in the output.",
    )

    return parser


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    raw_argv = list(argv) if argv is not None else sys.argv[1:]
    normalized_argv = _normalize_legacy_start_command(raw_argv)
    return build_parser().parse_args(normalized_argv)


def _normalize_legacy_start_command(argv: Sequence[str] | None) -> list[str] | None:
    normalized = list(argv)
    if not normalized or normalized[0] not in _COMMAND_NAMES:
        normalized.insert(0, "start")
    return normalized


def resolve_command(args: argparse.Namespace) -> StartCommand | TestAlertCommand | ListBansCommand:
    if args.command == "test-alert":
        return TestAlertCommand()
    if args.command == "list-bans":
        return ListBansCommand(include_inactive=bool(getattr(args, "all", False)))
    return StartCommand(dry_run=bool(getattr(args, "dry_run", False)))


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    command = resolve_command(args)

    try:
        config, config_path = load_config(args.config)
    except (FileNotFoundError, OSError, ValidationError, yaml.YAMLError) as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 2

    try:
        return asyncio.run(
            run_command(
                config=config,
                config_path=config_path,
                command=command,
            )
        )
    except KeyboardInterrupt:
        return 130
