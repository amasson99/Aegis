from pathlib import Path

import pytest

import aegis.cli as cli_module
from aegis.cli import main, parse_args, resolve_command
from aegis.main import ListBansCommand, TestAlertCommand


def test_parse_args_defaults() -> None:
    args = parse_args([])

    assert args.command == "start"
    assert args.config is None
    assert args.dry_run is False


def test_parse_args_with_dry_run_and_config() -> None:
    args = parse_args(["--dry-run", "--config", "config/aegis.example.yaml"])

    assert args.command == "start"
    assert args.dry_run is True
    assert args.config == Path("config/aegis.example.yaml")


def test_parse_args_supports_test_alert_subcommand() -> None:
    args = parse_args(["test-alert", "--config", "config/aegis.example.yaml"])

    assert args.command == "test-alert"
    assert args.config == Path("config/aegis.example.yaml")
    assert isinstance(resolve_command(args), TestAlertCommand)


def test_parse_args_supports_list_bans_all_flag() -> None:
    args = parse_args(["list-bans", "--all", "--config", "config/aegis.example.yaml"])

    command = resolve_command(args)

    assert args.command == "list-bans"
    assert isinstance(command, ListBansCommand)
    assert command.include_inactive is True


def test_cli_main_runs_dry_run_with_explicit_config(tmp_path: Path) -> None:
    config_path = tmp_path / "aegis.yaml"
    config_path.write_text("logging:\n  level: INFO\n", encoding="utf-8")

    exit_code = main(["--dry-run", "--config", str(config_path)])

    assert exit_code == 0


def test_cli_main_returns_configuration_error_for_missing_file(
    capsys: pytest.CaptureFixture[str],
) -> None:
    exit_code = main(["--config", "does-not-exist.yaml"])

    captured = capsys.readouterr()

    assert exit_code == 2
    assert "Configuration error" in captured.err


def test_cli_main_dispatches_test_alert_command(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    config_path = tmp_path / "aegis.yaml"
    config_path.write_text("logging:\n  level: INFO\n", encoding="utf-8")
    seen_command: TestAlertCommand | None = None

    async def fake_run_command(*, config, config_path, command):
        nonlocal seen_command
        assert config_path is not None
        if isinstance(command, TestAlertCommand):
            seen_command = command
        return 0

    monkeypatch.setattr(cli_module, "run_command", fake_run_command)

    exit_code = main(["test-alert", "--config", str(config_path)])

    assert exit_code == 0
    assert isinstance(seen_command, TestAlertCommand)
