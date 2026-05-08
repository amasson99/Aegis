from pathlib import Path

import pytest

from aegis.cli import main, parse_args


def test_parse_args_defaults() -> None:
    args = parse_args([])

    assert args.config is None
    assert args.dry_run is False


def test_parse_args_with_dry_run_and_config() -> None:
    args = parse_args(["--dry-run", "--config", "config/aegis.example.yaml"])

    assert args.dry_run is True
    assert args.config == Path("config/aegis.example.yaml")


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
