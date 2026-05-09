from __future__ import annotations

import asyncio
from contextlib import suppress
from pathlib import Path

from aegis.config.schema import AegisConfig
from aegis.models import NormalizedEvent
from aegis.monitors import DockerMonitorError, DockerMonitorSupervisor
from aegis.storage.logging import configure_logging, get_logger


async def consume_monitor_events(event_queue: asyncio.Queue[NormalizedEvent]) -> None:
    logger = get_logger(__name__)

    while True:
        event = await event_queue.get()
        try:
            logger.info(
                "monitor.event.ingested",
                container_id=event.container_id,
                container_name=event.container_name,
                normalized_event=event.model_dump(mode="json"),
                source_stream=event.source_stream.value,
            )
        finally:
            event_queue.task_done()


async def run_monitor_runtime(config: AegisConfig) -> None:
    event_queue: asyncio.Queue[NormalizedEvent] = asyncio.Queue(
        maxsize=config.monitors.event_queue_size
    )
    event_sink_task = asyncio.create_task(consume_monitor_events(event_queue))
    supervisor = DockerMonitorSupervisor(config.monitors, event_queue)

    try:
        await supervisor.verify_connectivity()
        await supervisor.run()
    finally:
        event_sink_task.cancel()
        with suppress(asyncio.CancelledError):
            await event_sink_task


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

    logger.info(
        "bootstrap.runtime.starting",
        event_queue_size=config.monitors.event_queue_size,
        resource_polling_enabled=config.monitors.resources.enabled,
    )

    try:
        await run_monitor_runtime(config)
    except DockerMonitorError as exc:
        logger.error(
            "bootstrap.runtime.startup_failed",
            error=str(exc),
        )
        return 1

    return 0
