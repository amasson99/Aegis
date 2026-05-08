from __future__ import annotations

import asyncio
from pathlib import Path

from aegis.config.schema import AegisConfig
from aegis.storage.logging import configure_logging, get_logger


async def run(config: AegisConfig, config_path: Path | None, dry_run: bool) -> int:
    configure_logging(logging_config=config.logging, paths_config=config.paths)
    logger = get_logger(__name__)

    logger.info(
        "bootstrap.starting",
        config_path=str(config_path) if config_path is not None else "built-in defaults",
        dry_run=dry_run,
        log_dir=str(config.paths.log_dir),
        state_dir=str(config.paths.state_dir),
    )

    if dry_run:
        await asyncio.sleep(0)
        logger.info(
            "bootstrap.dry_run.complete",
            message=(
                "Phase 1 dry-run succeeded. Runtime contracts, grouped configuration, and safe "
                "reload primitives are loaded; Docker, firewall, persistence, and alert "
                "integrations remain stubbed until later phases."
            ),
        )
        return 0

    logger.warning(
        "bootstrap.runtime.not_implemented",
        message="Phase 1 still only implements the dry-run execution path. Use --dry-run for now.",
    )
    return 2
