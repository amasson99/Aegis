from pathlib import Path

import pytest
from pydantic import ValidationError

from aegis.config.loader import (
    DEFAULT_CONFIG_PATH,
    ConfigReloadManager,
    load_config,
    resolve_config_path,
)


def test_resolve_config_path_uses_repo_example() -> None:
    assert resolve_config_path(None) == DEFAULT_CONFIG_PATH


def test_load_config_reads_explicit_yaml(tmp_path: Path) -> None:
    config_path = tmp_path / "aegis.yaml"
    config_path.write_text(
        (
            "logging:\n"
            "  level: debug\n"
            "paths:\n"
            "  state_dir: ./runtime\n"
            "runtime:\n"
            "  dry_run_banner: false\n"
        ),
        encoding="utf-8",
    )

    config, resolved_path = load_config(config_path)

    assert resolved_path == config_path.resolve()
    assert config.logging.level == "DEBUG"
    assert config.paths.state_dir == (config_path.parent / "runtime").resolve()
    assert config.runtime.dry_run_banner is False


def test_load_config_applies_phase_one_defaults(tmp_path: Path) -> None:
    config_path = tmp_path / "aegis.yaml"
    config_path.write_text("{}\n", encoding="utf-8")

    config, _ = load_config(config_path)

    assert config.monitors.event_queue_size == 2048
    assert config.monitors.docker.discover_on_startup is True
    assert config.monitors.resources.poll_interval_seconds == 15
    assert config.detectors.bruteforce.threshold == 25
    assert config.detectors.request_flood.threshold == 300
    assert config.detectors.resource_spike.cpu_threshold_percent == 90.0
    assert config.responders.firewall.default_ban_seconds == 3600
    assert config.responders.container_stop.enabled is False
    assert config.alerts.discord.enabled is False


def test_load_config_expands_environment_variables(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    config_path = tmp_path / "aegis.yaml"
    expected_state_dir = (tmp_path / "expanded-state").resolve()
    monkeypatch.setenv("AEGIS_STATE_DIR", str(expected_state_dir))
    config_path.write_text(
        "paths:\n  state_dir: ${AEGIS_STATE_DIR}\n",
        encoding="utf-8",
    )

    config, _ = load_config(config_path)

    assert config.paths.state_dir == expected_state_dir


def test_load_config_rejects_unknown_fields(tmp_path: Path) -> None:
    config_path = tmp_path / "aegis.yaml"
    config_path.write_text(
        ("detectors:\n  bruteforce:\n    threshold: 30\n    unexpected: true\n"),
        encoding="utf-8",
    )

    with pytest.raises(ValidationError):
        load_config(config_path)


def test_load_config_rejects_non_mapping_root(tmp_path: Path) -> None:
    config_path = tmp_path / "aegis.yaml"
    config_path.write_text("- not-a-mapping\n", encoding="utf-8")

    with pytest.raises(ValueError):
        load_config(config_path)


def test_reload_manager_reports_unchanged_content(tmp_path: Path) -> None:
    config_path = tmp_path / "aegis.yaml"
    config_path.write_text("detectors:\n  bruteforce:\n    threshold: 25\n", encoding="utf-8")
    config, resolved_path = load_config(config_path)
    manager = ConfigReloadManager(config=config, config_path=resolved_path)

    decision = manager.reload()

    assert decision.status == "unchanged"
    assert decision.reason == "Configuration file has not changed."


def test_reload_manager_applies_safe_scalar_changes(tmp_path: Path) -> None:
    config_path = tmp_path / "aegis.yaml"
    config_path.write_text(
        ("detectors:\n  bruteforce:\n    threshold: 25\nalerts:\n  discord:\n    enabled: false\n"),
        encoding="utf-8",
    )
    config, resolved_path = load_config(config_path)
    manager = ConfigReloadManager(config=config, config_path=resolved_path)

    config_path.write_text(
        ("detectors:\n  bruteforce:\n    threshold: 30\nalerts:\n  discord:\n    enabled: true\n"),
        encoding="utf-8",
    )

    assert manager.has_path_changed() is True

    decision = manager.reload()

    assert decision.status == "applied"
    assert {change.dotted_path for change in decision.accepted_changes} == {
        "alerts.discord.enabled",
        "detectors.bruteforce.threshold",
    }
    assert manager.config.detectors.bruteforce.threshold == 30
    assert manager.config.alerts.discord.enabled is True


def test_reload_manager_rejects_structural_changes(tmp_path: Path) -> None:
    config_path = tmp_path / "aegis.yaml"
    config_path.write_text("{}\n", encoding="utf-8")
    config, resolved_path = load_config(config_path)
    manager = ConfigReloadManager(config=config, config_path=resolved_path)

    config_path.write_text(
        (
            "monitors:\n"
            "  docker:\n"
            "    tail_lines: 400\n"
            "detectors:\n"
            "  suspicious_user_agent:\n"
            "    signatures:\n"
            "      - custom-scanner\n"
        ),
        encoding="utf-8",
    )

    decision = manager.reload()

    assert decision.status == "rejected"
    assert decision.reason == "Configuration contains changes outside the safe reload boundary."
    assert [change.dotted_path for change in decision.rejected_changes] == [
        "detectors.suspicious_user_agent.signatures",
        "monitors.docker.tail_lines",
    ]
    assert manager.config.detectors.suspicious_user_agent.signatures == (
        "sqlmap",
        "nikto",
        "masscan",
        "python-requests",
        "curl",
    )
    assert manager.config.monitors.docker.tail_lines == 200


def test_reload_manager_rejects_missing_file(tmp_path: Path) -> None:
    config_path = tmp_path / "aegis.yaml"
    config_path.write_text("{}\n", encoding="utf-8")
    config, resolved_path = load_config(config_path)
    manager = ConfigReloadManager(config=config, config_path=resolved_path)

    config_path.unlink()

    assert manager.has_path_changed() is True

    decision = manager.reload()

    assert decision.status == "rejected"
    assert decision.reason == "Configuration file is missing."
