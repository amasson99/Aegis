from pathlib import Path

from aegis.config.loader import DEFAULT_CONFIG_PATH, load_config, resolve_config_path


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
    assert config.paths.state_dir == Path("runtime")
    assert config.runtime.dry_run_banner is False
