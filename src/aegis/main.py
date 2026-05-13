from __future__ import annotations

import asyncio
import signal
from collections.abc import Callable
from contextlib import suppress
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol
from uuid import uuid4

from aegis.alerts import AlertService
from aegis.config.schema import AegisConfig
from aegis.detectors import DetectorService
from aegis.models import EvidenceSummary, Incident, NormalizedEvent, SeverityLevel
from aegis.monitors import DockerMonitorClient, DockerMonitorError, DockerMonitorSupervisor
from aegis.parsers import ParserService, ParseStatus
from aegis.responders import ResponderService
from aegis.responders.service import ResponderStartupStatus
from aegis.storage import (
    AlertDeliveryRecord,
    AlertDeliveryStatus,
    BanRecord,
    PersistenceService,
    SQLiteStorage,
)
from aegis.storage.logging import configure_logging, get_logger
from aegis.storage.maintenance import (
    RetentionMaintenanceService,
    RetentionMaintenanceSummary,
)

_RETENTION_MAINTENANCE_INTERVAL_SECONDS = 3600


class IncidentProcessor(Protocol):
    async def process_incident(self, incident: Incident) -> Incident: ...


class IncidentPersister(Protocol):
    async def reconcile_startup(self) -> None: ...

    async def persist_incident(self, incident: Incident) -> None: ...


class AlertDispatcher(Protocol):
    async def send_alerts(self, incident: Incident) -> tuple[AlertDeliveryRecord, ...]: ...


@dataclass(frozen=True, slots=True)
class StartCommand:
    __test__ = False
    dry_run: bool = False


@dataclass(frozen=True, slots=True)
class TestAlertCommand:
    __test__ = False
    pass


@dataclass(frozen=True, slots=True)
class ListBansCommand:
    __test__ = False
    include_inactive: bool = False


type RuntimeCommand = StartCommand | TestAlertCommand | ListBansCommand


@dataclass(frozen=True, slots=True)
class RuntimeSupportServices:
    storage: SQLiteStorage
    alert_service: AlertService


@dataclass(frozen=True, slots=True)
class MonitorRuntimeServices:
    event_queue: asyncio.Queue[NormalizedEvent]
    detector_service: DetectorService
    parser_service: ParserService
    docker_client: DockerMonitorClient
    responder_service: ResponderService
    storage: SQLiteStorage
    persistence_service: PersistenceService
    alert_service: AlertService
    supervisor: DockerMonitorSupervisor


def build_retention_maintenance_service(
    config: AegisConfig,
    storage: SQLiteStorage,
) -> RetentionMaintenanceService:
    return RetentionMaintenanceService(config.retention, config.paths, storage)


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


def build_runtime_support_services(config: AegisConfig) -> RuntimeSupportServices:
    storage = SQLiteStorage(config.paths.database_path)
    alert_service = AlertService(config.alerts, storage.alert_deliveries)
    return RuntimeSupportServices(storage=storage, alert_service=alert_service)


def build_monitor_runtime_services(config: AegisConfig) -> MonitorRuntimeServices:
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
    support_services = build_runtime_support_services(config)
    persistence_service = PersistenceService(
        support_services.storage,
        ban_snapshot_provider=responder_service.active_bans,
    )
    supervisor = DockerMonitorSupervisor(
        config.monitors,
        event_queue,
        docker_client=docker_client,
    )

    return MonitorRuntimeServices(
        event_queue=event_queue,
        detector_service=detector_service,
        parser_service=parser_service,
        docker_client=docker_client,
        responder_service=responder_service,
        storage=support_services.storage,
        persistence_service=persistence_service,
        alert_service=support_services.alert_service,
        supervisor=supervisor,
    )


def _install_shutdown_handlers(
    callback: Callable[[str], None],
) -> Callable[[], None]:
    loop = asyncio.get_running_loop()
    registered_signals: list[signal.Signals] = []

    for candidate in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(candidate, callback, candidate.name)
        except (NotImplementedError, RuntimeError):
            continue
        registered_signals.append(candidate)

    def cleanup() -> None:
        for registered_signal in registered_signals:
            loop.remove_signal_handler(registered_signal)

    return cleanup


def _log_responder_startup_statuses(
    statuses: tuple[ResponderStartupStatus, ...],
    logger: Any,
) -> None:
    unavailable = tuple(status for status in statuses if not status.available)
    if not unavailable:
        return

    logger.warning(
        "bootstrap.runtime.degraded",
        unavailable_responders=[
            {
                "action": status.action.value,
                "detail": status.detail,
                "responder": status.responder_name,
            }
            for status in unavailable
        ],
    )


def _log_retention_maintenance_summary(
    summary: RetentionMaintenanceSummary,
    logger: Any,
    *,
    startup: bool,
) -> None:
    if not startup and summary.total_pruned == 0:
        return

    logger.info(
        "retention.maintenance.completed",
        observed_at=summary.observed_at.isoformat(),
        pruned_alert_deliveries=summary.pruned_alert_deliveries,
        pruned_bans=summary.pruned_bans,
        pruned_incidents=summary.pruned_incidents,
        pruned_snapshots=summary.pruned_snapshots,
        startup=startup,
    )


async def _run_retention_maintenance_once(
    retention_service: RetentionMaintenanceService,
    logger: Any,
    *,
    startup: bool,
) -> None:
    try:
        summary = await retention_service.run_once()
    except Exception as exc:
        logger.warning(
            "retention.maintenance.failed",
            error=str(exc),
            startup=startup,
        )
        return

    _log_retention_maintenance_summary(summary, logger, startup=startup)


async def _run_retention_maintenance_loop(
    retention_service: RetentionMaintenanceService,
    logger: Any,
) -> None:
    while True:
        await asyncio.sleep(_RETENTION_MAINTENANCE_INTERVAL_SECONDS)
        await _run_retention_maintenance_once(
            retention_service,
            logger,
            startup=False,
        )


def _build_synthetic_test_incident() -> Incident:
    observed_at = datetime.now(tz=UTC)
    identifier = uuid4().hex[:12]
    return Incident(
        incident_id=f"test-alert-{identifier}",
        created_at=observed_at,
        detector_name="operator_test_alert",
        severity=SeverityLevel.HIGH,
        summary="Synthetic operator-triggered alert dispatch validation.",
        offending_ip="198.51.100.10",
        container_id=f"operator-test-{identifier}",
        container_name="aegis-operator-test",
        evidence_summary=EvidenceSummary(
            summary="Synthetic incident generated by the operator CLI.",
            event_count=1,
            first_seen_at=observed_at,
            last_seen_at=observed_at,
        ),
    )


def _render_test_alert_deliveries(
    incident: Incident,
    deliveries: tuple[AlertDeliveryRecord, ...],
) -> None:
    print(f"Synthetic incident: {incident.incident_id}")
    if not deliveries:
        print("No enabled alert transports are configured.")
        return

    for delivery in deliveries:
        detail = delivery.detail or delivery.response_payload or "ok"
        print(
            " ".join(
                (
                    f"transport={delivery.transport}",
                    f"status={delivery.status.value}",
                    f"detail={detail}",
                )
            )
        )


def _render_bans(bans: tuple[BanRecord, ...]) -> None:
    if not bans:
        print("No ban records found.")
        return

    for ban in bans:
        status = "active" if ban.active else "inactive"
        lifted_at = ban.lifted_at.isoformat() if ban.lifted_at is not None else "-"
        print(
            " ".join(
                (
                    f"status={status}",
                    f"ip={ban.offending_ip}",
                    f"rule={ban.display_name}",
                    f"incident_id={ban.incident_id}",
                    f"created_at={ban.created_at.isoformat()}",
                    f"expires_at={ban.expires_at.isoformat()}",
                    f"lifted_at={lifted_at}",
                )
            )
        )


async def run_test_alert_command(config: AegisConfig) -> int:
    services = build_runtime_support_services(config)
    incident = _build_synthetic_test_incident()
    await asyncio.to_thread(services.storage.incidents.upsert_incident, incident)
    deliveries = await services.alert_service.send_alerts(incident)
    _render_test_alert_deliveries(incident, deliveries)

    if not deliveries:
        return 1
    if any(delivery.status is AlertDeliveryStatus.FAILED for delivery in deliveries):
        return 1
    return 0


async def run_list_bans_command(config: AegisConfig, *, include_inactive: bool) -> int:
    services = build_runtime_support_services(config)
    active_only = None if include_inactive else True
    bans = await asyncio.to_thread(services.storage.bans.list_bans, active_only=active_only)
    _render_bans(bans)
    return 0


async def run_monitor_runtime(config: AegisConfig) -> None:
    logger = get_logger(__name__)
    services = build_monitor_runtime_services(config)
    retention_service = build_retention_maintenance_service(config, services.storage)
    remove_signal_handlers = _install_shutdown_handlers(
        lambda signal_name: _request_shutdown(signal_name, services.supervisor, logger)
    )
    event_sink_task: asyncio.Task[None] | None = None
    maintenance_task: asyncio.Task[None] | None = None
    supervisor_task: asyncio.Task[None] | None = None

    try:
        await services.supervisor.verify_connectivity()
        responder_statuses = await services.responder_service.reconcile_startup()
        _log_responder_startup_statuses(responder_statuses, logger)
        await services.persistence_service.reconcile_startup()
        await _run_retention_maintenance_once(retention_service, logger, startup=True)

        event_sink_task = asyncio.create_task(
            consume_monitor_events(
                services.event_queue,
                services.parser_service,
                detector_service=services.detector_service,
                responder_service=services.responder_service,
                persistence_service=services.persistence_service,
                alert_service=services.alert_service,
            )
        )
        maintenance_task = asyncio.create_task(
            _run_retention_maintenance_loop(retention_service, logger)
        )
        supervisor_task = asyncio.create_task(services.supervisor.run())

        done, _ = await asyncio.wait(
            {event_sink_task, maintenance_task, supervisor_task},
            return_when=asyncio.FIRST_COMPLETED,
        )
        if event_sink_task in done:
            exception = event_sink_task.exception()
            if exception is not None:
                raise exception
            raise RuntimeError("Monitor event consumer stopped unexpectedly.")

        if maintenance_task in done:
            exception = maintenance_task.exception()
            if exception is not None:
                raise exception
            raise RuntimeError("Retention maintenance loop stopped unexpectedly.")

        exception = supervisor_task.exception()
        if exception is not None:
            raise exception
    finally:
        remove_signal_handlers()
        services.supervisor.request_stop()
        if supervisor_task is not None:
            if not supervisor_task.done():
                supervisor_task.cancel()
            with suppress(asyncio.CancelledError):
                await supervisor_task
        if maintenance_task is not None:
            maintenance_task.cancel()
            with suppress(asyncio.CancelledError):
                await maintenance_task
        if event_sink_task is not None:
            event_sink_task.cancel()
            with suppress(asyncio.CancelledError):
                await event_sink_task


def _request_shutdown(
    signal_name: str,
    supervisor: DockerMonitorSupervisor,
    logger: Any,
) -> None:
    logger.info(
        "bootstrap.runtime.shutdown_requested",
        signal=signal_name,
    )
    supervisor.request_stop()


async def run(config: AegisConfig, config_path: Path | None, dry_run: bool) -> int:
    return await run_command(
        config=config,
        config_path=config_path,
        command=StartCommand(dry_run=dry_run),
    )


async def run_command(
    config: AegisConfig,
    config_path: Path | None,
    command: RuntimeCommand,
) -> int:
    configure_logging(logging_config=config.logging, paths_config=config.paths)
    logger = get_logger(__name__)

    logger.info(
        "bootstrap.starting",
        command=type(command).__name__,
        config_path=str(config_path) if config_path is not None else "built-in defaults",
        log_dir=str(config.paths.log_dir),
        state_dir=str(config.paths.state_dir),
    )

    if isinstance(command, StartCommand):
        if command.dry_run:
            await asyncio.sleep(0)
            logger.info(
                "bootstrap.dry_run.complete",
                message=(
                    "Phase 7 dry-run succeeded. Configuration, parser routes, detector wiring, "
                    "responder configuration, alert settings, persistence settings, and CLI "
                    "command dispatch are loaded; Docker, firewall, snapshot, database, and "
                    "alert side effects remain disabled in dry-run mode."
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

    if isinstance(command, TestAlertCommand):
        return await run_test_alert_command(config)

    return await run_list_bans_command(
        config,
        include_inactive=command.include_inactive,
    )
