from __future__ import annotations

import asyncio
from contextlib import suppress
from pathlib import Path
from typing import Any

from aegis.config.schema import AegisConfig
from aegis.detectors import DetectorService
from aegis.models import Incident, NormalizedEvent
from aegis.monitors import DockerMonitorError, DockerMonitorSupervisor
from aegis.parsers import ParserService, ParseStatus
from aegis.storage.logging import configure_logging, get_logger


def transform_monitor_event(
    event: NormalizedEvent,
    parser_service: ParserService,
    logger: Any | None = None,
) -> NormalizedEvent:
    result = parser_service.transform_event(event)
    if (
        logger is not None
        and result.status is ParseStatus.REJECTED
        and parser_service.should_warn(result)
    ):
        logger.warning(
            "monitor.event.parse_rejected",
            container_id=event.container_id,
            container_name=event.container_name,
            parser_name=result.parser_name.value if result.parser_name is not None else None,
            reason=result.reason,
            source_stream=event.source_stream.value,
        )
    return result.event


def process_monitor_event(
    event: NormalizedEvent,
    parser_service: ParserService,
    detector_service: DetectorService | None = None,
    logger: Any | None = None,
) -> tuple[NormalizedEvent, tuple[Incident, ...]]:
    processed_event = transform_monitor_event(event, parser_service, logger=logger)
    incidents = (
        detector_service.process_event(processed_event) if detector_service is not None else ()
    )
    return processed_event, incidents


async def consume_monitor_events(
    event_queue: asyncio.Queue[NormalizedEvent],
    parser_service: ParserService,
    detector_service: DetectorService | None = None,
) -> None:
    logger = get_logger(__name__)

    while True:
        event = await event_queue.get()
        try:
            processed_event, incidents = process_monitor_event(
                event,
                parser_service,
                detector_service=detector_service,
                logger=logger,
            )
            logger.info(
                "monitor.event.ingested",
                container_id=processed_event.container_id,
                container_name=processed_event.container_name,
                normalized_event=processed_event.model_dump(mode="json"),
                source_stream=processed_event.source_stream.value,
            )
            for incident in incidents:
                logger.warning(
                    "detector.incident_created",
                    container_id=incident.container_id,
                    container_name=incident.container_name,
                    detector_name=incident.detector_name,
                    incident=incident.model_dump(mode="json"),
                    incident_id=incident.incident_id,
                    severity=incident.severity.value,
                )
        finally:
            event_queue.task_done()


async def run_monitor_runtime(config: AegisConfig) -> None:
    event_queue: asyncio.Queue[NormalizedEvent] = asyncio.Queue(
        maxsize=config.monitors.event_queue_size
    )
    detector_service = DetectorService(config.detectors)
    parser_service = ParserService(config.parsers)
    event_sink_task = asyncio.create_task(
        consume_monitor_events(
            event_queue,
            parser_service,
            detector_service=detector_service,
        )
    )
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
                "Phase 4 dry-run succeeded. Runtime contracts, grouped configuration, parser "
                "routes, and detector wiring are loaded; Docker, firewall, persistence, and alert "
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
