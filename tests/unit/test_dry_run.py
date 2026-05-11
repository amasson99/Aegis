from pathlib import Path

import pytest

import aegis.main as main_module
from aegis.config.schema import AegisConfig, PathsConfig
from aegis.main import run
from aegis.monitors import DockerMonitorError


@pytest.mark.asyncio
async def test_dry_run_returns_success(tmp_path: Path) -> None:
    config = AegisConfig(paths=PathsConfig(state_dir=tmp_path))

    exit_code = await run(config=config, config_path=None, dry_run=True)

    assert exit_code == 0
    assert config.paths.database_path.exists() is False
    assert config.paths.log_dir.exists()


@pytest.mark.asyncio
async def test_non_dry_run_delegates_to_monitor_runtime(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    config = AegisConfig(paths=PathsConfig(state_dir=tmp_path))

    called = False

    async def fake_run_monitor_runtime(runtime_config: AegisConfig) -> None:
        nonlocal called
        called = True
        assert runtime_config is config

    monkeypatch.setattr(main_module, "run_monitor_runtime", fake_run_monitor_runtime)

    exit_code = await run(config=config, config_path=None, dry_run=False)

    assert exit_code == 0
    assert called is True


@pytest.mark.asyncio
async def test_non_dry_run_returns_error_when_monitor_runtime_fails(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    config = AegisConfig(paths=PathsConfig(state_dir=tmp_path))

    async def fake_run_monitor_runtime(runtime_config: AegisConfig) -> None:
        raise DockerMonitorError("Docker Desktop unavailable")

    monkeypatch.setattr(main_module, "run_monitor_runtime", fake_run_monitor_runtime)

    exit_code = await run(config=config, config_path=None, dry_run=False)

    assert exit_code == 1
