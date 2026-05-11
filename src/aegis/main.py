from __future__ import annotations

import asyncio
from contextlib import suppress
from pathlib import Path
from typing import Any, Protocol

from aegis.alerts import AlertService
from aegis.config.schema import AegisConfig
from aegis.detectors import DetectorService
from aegis.models import Incident, NormalizedEvent
from aegis.monitors import DockerMonitorClient, DockerMonitorError, DockerMonitorSupervisor
from aegis.parsers import ParserService, ParseStatus
from aegis.responders import ResponderService
from aegis.storage import (
    AlertDeliveryRecord,
    AlertDeliveryStatus,
    PersistenceService,
    SQLiteStorage,
)
from aegis.storage.logging import configure_logging, get_logger


class IncidentProcessor(Protocol):
    async def process_incident(self, incident: Incident) -> Incident: ...


class IncidentPersister(Protocol):
    async def reconcile_startup(self) -> None: ...

    async def persist_incident(self, incident: Incident) -> None: ...


class AlertDispatcher(Protocol):
    async def send_alerts(self, incident: Incident) -> tuple[AlertDeliveryRecord, ...]: ...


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


async def process_incident(
    incident: Incident,
    responder_service: IncidentProcessor | None = None,
) -> Incident:
    if responder_service is None:
        return incident
    return await responder_service.process_incident(incident)


async def finalize_incident(
    incident: Incident,
    responder_service: IncidentProcessor | None = None,
    persistence_service: IncidentPersister | None = None,
    alert_service: AlertDispatcher | None = None,
) -> tuple[Incident, tuple[AlertDeliveryRecord, ...]]:
    responded_incident = await process_incident(
        incident,
        responder_service=responder_service,
    )
    if persistence_service is not None:
        await persistence_service.persist_incident(responded_incident)
    if alert_service is None:
        return responded_incident, ()
    deliveries = await alert_service.send_alerts(responded_incident)
    return responded_incident, deliveries


async def consume_monitor_events(
    event_queue: asyncio.Queue[NormalizedEvent],
    parser_service: ParserService,
    detector_service: DetectorService | None = None,
    responder_service: IncidentProcessor | None = None,
    persistence_service: IncidentPersister | None = None,
    alert_service: AlertDispatcher | None = None,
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
                responded_incident, alert_deliveries = await finalize_incident(
                    incident,
                    responder_service=responder_service,
                    persistence_service=persistence_service,
                    alert_service=alert_service,
                )
                logger.warning(
                    "detector.incident_created",
                    container_id=responded_incident.container_id,
                    container_name=responded_incident.container_name,
                    detector_name=responded_incident.detector_name,
                    incident=responded_incident.model_dump(mode="json"),
                    incident_id=responded_incident.incident_id,
                    severity=responded_incident.severity.value,
                )
                for action in responded_incident.actions:
                    logger.info(
                        "responder.action_recorded",
                        action=action.action.value,
                        detail=action.detail,
                        incident_id=responded_incident.incident_id,
                        status=action.status.value,
                    )
                for delivery in alert_deliveries:
                    log_method = (
                        logger.error
                        if delivery.status is AlertDeliveryStatus.FAILED
                        else logger.info
                    )
                    log_method(
                        "alert.delivery_recorded",
                        cooldown_key=delivery.cooldown_key,
                        detail=delivery.detail,
                        incident_id=responded_incident.incident_id,
                        status=delivery.status.value,
                        transport=delivery.transport,
                    )
        finally:
            event_queue.task_done()


async def run_monitor_runtime(config: AegisConfig) -> None:
    event_queue: asyncio.Queue[NormalizedEvent] = asyncio.Queue(
        maxsize=config.monitors.event_queue_size
    )
    detector_service = DetectorService(config.detectors)
    parser_service = ParserService(config.parsers)
    docker_client = DockerMonitorClient(config.monitors.docker)
    responder_service = ResponderService(
        config.responders,
        config.paths,
        docker_client=docker_client,
    )
    storage = SQLiteStorage(config.paths.database_path)
    persistence_service = PersistenceService(
        storage,
        ban_snapshot_provider=responder_service.active_bans,
    )
    alert_service = AlertService(config.alerts, storage.alert_deliveries)
    event_sink_task = asyncio.create_task(
        consume_monitor_events(
            event_queue,
            parser_service,
            detector_service=detector_service,
            responder_service=responder_service,
            persistence_service=persistence_service,
            alert_service=alert_service,
        )
    )
    supervisor = DockerMonitorSupervisor(
        config.monitors,
        event_queue,
        docker_client=docker_client,
    )

    try:
        await supervisor.verify_connectivity()
        await responder_service.reconcile_startup()
        await persistence_service.reconcile_startup()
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
                "Phase 6 dry-run succeeded. Configuration, parser routes, detector wiring, "
                "responder configuration, alert settings, and persistence settings are loaded; "
                "Docker, firewall, snapshot, database, and alert side effects remain disabled "
                "in dry-run mode."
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
