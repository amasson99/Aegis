from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import cast

import aegis.main as main_module
from aegis.alerts import AlertMessage, AlertService, AlertTransport
from aegis.config.schema import (
    AegisConfig,
    AlertsConfig,
    BruteForceDetectorConfig,
    DetectorsConfig,
    ParserName,
    ParserRouteConfig,
    ParsersConfig,
    ParserSourceStream,
    PathsConfig,
    RequestFloodDetectorConfig,
    ResourceSpikeDetectorConfig,
    SuspiciousUserAgentDetectorConfig,
)
from aegis.detectors import DetectorService
from aegis.main import (
    ListBansCommand,
    RuntimeSupportServices,
    TestAlertCommand,
    finalize_incident,
    process_incident,
    process_monitor_event,
    run_command,
    transform_monitor_event,
)
from aegis.models import (
    ActionStatus,
    ActionSummary,
    ActionType,
    EventKind,
    Incident,
    NormalizedEvent,
    SeverityLevel,
    SourceStream,
)
from aegis.parsers import ParserService
from aegis.storage import AlertDeliveryRecord, AlertDeliveryStatus, BanRecord, SQLiteStorage
from aegis.storage.maintenance import RetentionMaintenanceSummary


class _StubTransport(AlertTransport):
    def __init__(self, *, should_fail: bool = False) -> None:
        self.name = "stub"
        self.cooldown_seconds = 0
        self.should_fail = should_fail
        self.calls = 0

    @property
    def enabled(self) -> bool:
        return True

    def send(self, message: AlertMessage) -> str:
        self.calls += 1
        if self.should_fail:
            raise RuntimeError("transport failure")
        return "accepted"


def test_transform_monitor_event_parses_matching_log_event() -> None:
    parser_service = ParserService(
        ParsersConfig(
            routes=(
                ParserRouteConfig(
                    parser=ParserName.JSON_ACCESS,
                    container_names=("web",),
                    source_streams=(ParserSourceStream.STDOUT,),
                ),
            )
        )
    )
    event = NormalizedEvent(
        kind=EventKind.LOG,
        observed_at=datetime(2026, 5, 9, 12, 0, tzinfo=UTC),
        container_id="container-123",
        container_name="web",
        source_stream=SourceStream.STDOUT,
        raw_message='{"client_ip":"203.0.113.10","method":"GET","path":"/login","status_code":401,"user_agent":"curl/8.7.1"}',
    )

    transformed = transform_monitor_event(event, parser_service)

    assert transformed.kind is EventKind.HTTP_REQUEST
    assert transformed.request is not None
    assert transformed.request.client_ip == "203.0.113.10"


def test_process_monitor_event_emits_incident_from_detector_service() -> None:
    parser_service = ParserService(
        ParsersConfig(
            routes=(
                ParserRouteConfig(
                    parser=ParserName.JSON_ACCESS,
                    container_names=("web",),
                    source_streams=(ParserSourceStream.STDOUT,),
                ),
            )
        )
    )
    detector_service = DetectorService(
        DetectorsConfig(
            bruteforce=BruteForceDetectorConfig(threshold=1),
            request_flood=RequestFloodDetectorConfig(enabled=False),
            suspicious_user_agent=SuspiciousUserAgentDetectorConfig(enabled=False),
            resource_spike=ResourceSpikeDetectorConfig(enabled=False),
        )
    )
    event = NormalizedEvent(
        kind=EventKind.LOG,
        observed_at=datetime(2026, 5, 9, 12, 0, tzinfo=UTC),
        container_id="container-123",
        container_name="web",
        source_stream=SourceStream.STDOUT,
        raw_message=(
            '{"client_ip":"203.0.113.10","username":"admin",'
            '"outcome":"failed","reason":"bad password"}'
        ),
    )

    processed_event, incidents = process_monitor_event(
        event,
        parser_service,
        detector_service=detector_service,
    )

    assert processed_event.kind is EventKind.AUTH_ATTEMPT
    assert len(incidents) == 1
    assert incidents[0].detector_name == "bruteforce"
    assert incidents[0].severity is SeverityLevel.HIGH


async def test_process_incident_applies_responder_actions() -> None:
    class StubResponderService:
        async def process_incident(self, incident: Incident) -> Incident:
            return incident.model_copy(
                update={
                    "actions": (
                        *incident.actions,
                        ActionSummary(
                            action=ActionType.SNAPSHOT,
                            status=ActionStatus.EXECUTED,
                            detail="snapshot.json",
                        ),
                    )
                }
            )

    incident = Incident(
        incident_id="incident-123",
        created_at=datetime(2026, 5, 9, 12, 0, tzinfo=UTC),
        detector_name="bruteforce",
        severity=SeverityLevel.HIGH,
        summary="Repeated failed authentication attempts",
    )

    responded = await process_incident(
        incident,
        responder_service=StubResponderService(),
    )

    assert len(responded.actions) == 1
    assert responded.actions[0].action is ActionType.SNAPSHOT
    assert responded.actions[0].status is ActionStatus.EXECUTED


async def test_finalize_incident_persists_before_alerting() -> None:
    call_order: list[tuple[str, str]] = []

    class StubResponderService:
        async def process_incident(self, incident: Incident) -> Incident:
            call_order.append(("respond", incident.incident_id))
            return incident.model_copy(update={"summary": "responded summary"})

    class StubPersistenceService:
        async def reconcile_startup(self) -> None:
            return None

        async def persist_incident(self, incident: Incident) -> None:
            call_order.append(("persist", incident.summary))

    class StubAlertService:
        async def send_alerts(self, incident: Incident) -> tuple[AlertDeliveryRecord, ...]:
            call_order.append(("alert", incident.summary))
            return (
                AlertDeliveryRecord(
                    incident_id=incident.incident_id,
                    transport="discord",
                    cooldown_key="bruteforce:203.0.113.10:container-123",
                    status=AlertDeliveryStatus.DELIVERED,
                    attempted_at=datetime(2026, 5, 9, 12, 0, tzinfo=UTC),
                ),
            )

    incident = Incident(
        incident_id="incident-123",
        created_at=datetime(2026, 5, 9, 12, 0, tzinfo=UTC),
        detector_name="bruteforce",
        severity=SeverityLevel.HIGH,
        summary="Repeated failed authentication attempts",
    )

    responded, deliveries = await finalize_incident(
        incident,
        responder_service=StubResponderService(),
        persistence_service=StubPersistenceService(),
        alert_service=StubAlertService(),
    )

    assert responded.summary == "responded summary"
    assert deliveries[0].status is AlertDeliveryStatus.DELIVERED
    assert call_order == [
        ("respond", "incident-123"),
        ("persist", "responded summary"),
        ("alert", "responded summary"),
    ]


async def test_run_test_alert_command_emits_delivery_summary(
    tmp_path,
    monkeypatch,
    capsys,
) -> None:
    storage = SQLiteStorage(tmp_path / "state" / "aegis.db")
    alert_service = AlertService(
        AlertsConfig(),
        storage.alert_deliveries,
        transports=(_StubTransport(),),
    )

    monkeypatch.setattr(
        main_module,
        "build_runtime_support_services",
        lambda config: RuntimeSupportServices(storage=storage, alert_service=alert_service),
    )

    exit_code = await main_module.run_test_alert_command(
        AegisConfig(paths=PathsConfig(state_dir=tmp_path))
    )
    captured = capsys.readouterr()

    assert exit_code == 0
    assert "Synthetic incident:" in captured.out
    assert "transport=stub status=delivered" in captured.out


async def test_run_test_alert_command_fails_without_enabled_transports(
    tmp_path,
    monkeypatch,
    capsys,
) -> None:
    storage = SQLiteStorage(tmp_path / "state" / "aegis.db")
    alert_service = AlertService(
        AlertsConfig(),
        storage.alert_deliveries,
        transports=(),
    )

    monkeypatch.setattr(
        main_module,
        "build_runtime_support_services",
        lambda config: RuntimeSupportServices(storage=storage, alert_service=alert_service),
    )

    exit_code = await main_module.run_test_alert_command(
        AegisConfig(paths=PathsConfig(state_dir=tmp_path))
    )
    captured = capsys.readouterr()

    assert exit_code == 1
    assert "No enabled alert transports are configured." in captured.out


async def test_run_list_bans_command_renders_active_records(
    tmp_path,
    monkeypatch,
    capsys,
) -> None:
    storage = SQLiteStorage(tmp_path / "state" / "aegis.db")
    observed_at = datetime(2026, 5, 12, 12, 0, tzinfo=UTC)
    storage.bans.sync_active_bans(
        (
            BanRecord(
                display_name="AegisSentinel-ban-203_0_113_10",
                offending_ip="203.0.113.10",
                incident_id="incident-123",
                created_at=observed_at,
                expires_at=observed_at,
                last_seen_at=observed_at,
            ),
        ),
        observed_at=observed_at,
    )
    alert_service = AlertService(
        AlertsConfig(),
        storage.alert_deliveries,
        transports=(),
    )

    monkeypatch.setattr(
        main_module,
        "build_runtime_support_services",
        lambda config: RuntimeSupportServices(storage=storage, alert_service=alert_service),
    )

    exit_code = await main_module.run_list_bans_command(
        AegisConfig(paths=PathsConfig(state_dir=tmp_path)),
        include_inactive=False,
    )
    captured = capsys.readouterr()

    assert exit_code == 0
    assert "status=active ip=203.0.113.10" in captured.out


async def test_run_command_dispatches_phase7_operator_commands(
    tmp_path,
    monkeypatch,
) -> None:
    calls: list[tuple[str, bool | None]] = []

    async def fake_run_test_alert_command(config: AegisConfig) -> int:
        calls.append(("test-alert", None))
        return 7

    async def fake_run_list_bans_command(
        config: AegisConfig,
        *,
        include_inactive: bool,
    ) -> int:
        calls.append(("list-bans", include_inactive))
        return 9

    monkeypatch.setattr(main_module, "run_test_alert_command", fake_run_test_alert_command)
    monkeypatch.setattr(main_module, "run_list_bans_command", fake_run_list_bans_command)

    config = AegisConfig(paths=PathsConfig(state_dir=tmp_path))

    test_alert_exit_code = await run_command(config, None, TestAlertCommand())
    list_bans_exit_code = await run_command(
        config,
        None,
        ListBansCommand(include_inactive=True),
    )

    assert test_alert_exit_code == 7
    assert list_bans_exit_code == 9
    assert calls == [
        ("test-alert", None),
        ("list-bans", True),
    ]


async def test_run_monitor_runtime_runs_retention_maintenance_on_startup(
    tmp_path,
    monkeypatch,
) -> None:
    calls: list[str] = []
    loop_started = asyncio.Event()
    storage = SQLiteStorage(tmp_path / "state" / "aegis.db")

    class StubSupervisor:
        def __init__(self) -> None:
            self.stop_requested = False

        async def verify_connectivity(self) -> None:
            calls.append("verify_connectivity")

        async def run(self) -> None:
            calls.append("supervisor_run")

        def request_stop(self) -> None:
            self.stop_requested = True
            calls.append("request_stop")

    class StubResponderService:
        async def reconcile_startup(self) -> tuple[object, ...]:
            calls.append("responder_reconcile")
            return ()

    class StubPersistenceService:
        async def reconcile_startup(self) -> None:
            calls.append("persistence_reconcile")

    class StubRetentionService:
        async def run_once(self) -> RetentionMaintenanceSummary:
            calls.append("retention_once")
            return RetentionMaintenanceSummary(
                observed_at=datetime(2026, 5, 13, 12, 0, tzinfo=UTC),
                pruned_incidents=0,
                pruned_bans=0,
                pruned_alert_deliveries=0,
                pruned_snapshots=0,
            )

    supervisor = StubSupervisor()
    services = SimpleNamespace(
        event_queue=cast("asyncio.Queue[NormalizedEvent]", asyncio.Queue()),
        detector_service=None,
        parser_service=None,
        responder_service=StubResponderService(),
        storage=storage,
        persistence_service=StubPersistenceService(),
        alert_service=None,
        supervisor=supervisor,
    )

    async def fake_consume_monitor_events(*args: object, **kwargs: object) -> None:
        await asyncio.Future()

    async def fake_retention_loop(*args: object, **kwargs: object) -> None:
        calls.append("retention_loop")
        loop_started.set()
        await asyncio.Future()

    monkeypatch.setattr(main_module, "build_monitor_runtime_services", lambda config: services)
    monkeypatch.setattr(
        main_module,
        "build_retention_maintenance_service",
        lambda config, storage: StubRetentionService(),
    )
    monkeypatch.setattr(main_module, "consume_monitor_events", fake_consume_monitor_events)
    monkeypatch.setattr(main_module, "_run_retention_maintenance_loop", fake_retention_loop)
    monkeypatch.setattr(main_module, "_install_shutdown_handlers", lambda callback: (lambda: None))

    await main_module.run_monitor_runtime(AegisConfig(paths=PathsConfig(state_dir=tmp_path)))

    assert loop_started.is_set()
    assert supervisor.stop_requested is True
    assert "retention_once" in calls
    assert "retention_loop" in calls
    assert calls[:4] == [
        "verify_connectivity",
        "responder_reconcile",
        "persistence_reconcile",
        "retention_once",
    ]
