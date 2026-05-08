from pathlib import Path

import pytest

from aegis.config.schema import AegisConfig, PathsConfig
from aegis.main import run


@pytest.mark.asyncio
async def test_dry_run_returns_success(tmp_path: Path) -> None:
    config = AegisConfig(paths=PathsConfig(state_dir=tmp_path))

    exit_code = await run(config=config, config_path=None, dry_run=True)

    assert exit_code == 0
    assert config.paths.log_dir.exists()


@pytest.mark.asyncio
async def test_non_dry_run_returns_not_implemented(tmp_path: Path) -> None:
    config = AegisConfig(paths=PathsConfig(state_dir=tmp_path))

    exit_code = await run(config=config, config_path=None, dry_run=False)

    assert exit_code == 2
