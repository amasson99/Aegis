from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from aegis.alerts import AlertMessage, AlertService, AlertTransport
from aegis.config.schema import (
    AegisConfig,
    AlertsConfig,
    BruteForceDetectorConfig,
    ContainerStopResponderConfig,
    DetectorsConfig,
    FirewallResponderConfig,
    ParserName,
    ParserRouteConfig,
    ParsersConfig,
    ParserSourceStream,
    PathsConfig,
    RequestFloodDetectorConfig,
    ResourceSpikeDetectorConfig,
    RespondersConfig,
    SnapshotResponderConfig,
    SuspiciousUserAgentDetectorConfig,
)
from aegis.detectors import DetectorService
from aegis.main import finalize_incident, process_monitor_event
from aegis.models import EventKind, Incident, NormalizedEvent, ResourceContext, SourceStream
from aegis.monitors import DockerMonitorClient, normalize_log_event
from aegis.parsers import ParserService
from aegis.responders import ResponderService
from aegis.storage import AlertDeliveryStatus, PersistenceService, SQLiteStorage


class RecordingTransport(AlertTransport):
    def __init__(self) -> None:
        self.name = "integration-recorder"
        self.cooldown_seconds = 0
        self.messages: list[AlertMessage] = []

    @property
    def enabled(self) -> bool:
        return True

    def send(self, message: AlertMessage) -> str:
        self.messages.append(message)
        return "accepted"


@dataclass(frozen=True, slots=True)
class PipelineScenario:
    name: str
    log_lines: tuple[str, ...]
    detectors: DetectorsConfig
    expected_detector: str
    expected_summary_fragment: str


@dataclass(frozen=True, slots=True)
class PipelineRuntime:
    storage: SQLiteStorage
    detector_service: DetectorService
    parser_service: ParserService
    responder_service: ResponderService
    persistence_service: PersistenceService
    alert_service: AlertService


def _build_runtime(
    tmp_path: Path,
    *,
    container_name: str | None,
    detectors: DetectorsConfig,
    docker_monitor_client: DockerMonitorClient | None,
    snapshot_enabled: bool = True,
) -> tuple[PipelineRuntime, RecordingTransport]:
    parser_routes: tuple[ParserRouteConfig, ...]
    if container_name is None:
        parser_routes = ()
    else:
        parser_routes = (
            ParserRouteConfig(
                parser=ParserName.JSON_ACCESS,
                container_names=(container_name,),
                source_streams=(ParserSourceStream.STDOUT,),
            ),
        )

    config = AegisConfig(
        paths=PathsConfig(state_dir=tmp_path),
        alerts=AlertsConfig(),
        parsers=ParsersConfig(routes=parser_routes),
        detectors=detectors,
        responders=RespondersConfig(
            firewall=FirewallResponderConfig(enabled=False),
            snapshot=SnapshotResponderConfig(
                enabled=snapshot_enabled,
                recent_log_lines=10,
                include_container_metadata=True,
            ),
            container_stop=ContainerStopResponderConfig(enabled=False),
        ),
    )
    storage = SQLiteStorage(config.paths.database_path)
    transport = RecordingTransport()
    alert_service = AlertService(
        config.alerts,
        storage.alert_deliveries,
        transports=(transport,),
    )
    responder_service = ResponderService(
        config.responders,
        config.paths,
        docker_client=docker_monitor_client,
    )
    persistence_service = PersistenceService(
        storage,
        ban_snapshot_provider=responder_service.active_bans,
    )
    return (
        PipelineRuntime(
            storage=storage,
            detector_service=DetectorService(config.detectors),
            parser_service=ParserService(config.parsers),
            responder_service=responder_service,
            persistence_service=persistence_service,
            alert_service=alert_service,
        ),
        transport,
    )


async def _ingest_container_logs(
    runtime: PipelineRuntime,
    docker_monitor_client: DockerMonitorClient,
    container: Any,
) -> tuple[Incident, ...]:
    target = docker_monitor_client.inspect_target(str(container.id))
    assert target is not None

    incidents: list[Incident] = []
    for line in docker_monitor_client.get_recent_logs(str(container.id), 50):
        event = normalize_log_event(target, line, SourceStream.STDOUT)
        _, new_incidents = process_monitor_event(
            event,
            runtime.parser_service,
            detector_service=runtime.detector_service,
        )
        for incident in new_incidents:
            responded_incident, _ = await finalize_incident(
                incident,
                responder_service=runtime.responder_service,
                persistence_service=runtime.persistence_service,
                alert_service=runtime.alert_service,
            )
            incidents.append(responded_incident)

    return tuple(incidents)


def _snapshot_path(incident: Incident) -> Path:
    for action in incident.actions:
        if action.action.value == "snapshot" and action.detail is not None:
            return Path(action.detail)
    raise AssertionError("Expected snapshot action to be recorded for the incident.")


@pytest.mark.integration
@pytest.mark.requires_docker
@pytest.mark.parametrize(
    ("scenario",),
    [
        pytest.param(
            PipelineScenario(
                name="bruteforce",
                log_lines=(
                    (
                        '{"client_ip":"203.0.113.10","username":"admin",'
                        '"outcome":"failed","reason":"bad password"}'
                    ),
                    (
                        '{"client_ip":"203.0.113.10","username":"admin",'
                        '"outcome":"failed","reason":"bad password"}'
                    ),
                ),
                detectors=DetectorsConfig(
                    bruteforce=BruteForceDetectorConfig(threshold=2, cooldown_seconds=0),
                    request_flood=RequestFloodDetectorConfig(enabled=False),
                    suspicious_user_agent=SuspiciousUserAgentDetectorConfig(enabled=False),
                    resource_spike=ResourceSpikeDetectorConfig(enabled=False),
                ),
                expected_detector="bruteforce",
                expected_summary_fragment="Repeated failed authentication attempts",
            ),
            id="bruteforce",
        ),
        pytest.param(
            PipelineScenario(
                name="request-flood",
                log_lines=(
                    '{"client_ip":"198.51.100.20","method":"GET","path":"/login","status_code":200,"user_agent":"Mozilla/5.0"}',
                    '{"client_ip":"198.51.100.20","method":"GET","path":"/login","status_code":200,"user_agent":"Mozilla/5.0"}',
                    '{"client_ip":"198.51.100.20","method":"GET","path":"/login","status_code":200,"user_agent":"Mozilla/5.0"}',
                ),
                detectors=DetectorsConfig(
                    bruteforce=BruteForceDetectorConfig(enabled=False),
                    request_flood=RequestFloodDetectorConfig(threshold=3, cooldown_seconds=0),
                    suspicious_user_agent=SuspiciousUserAgentDetectorConfig(enabled=False),
                    resource_spike=ResourceSpikeDetectorConfig(enabled=False),
                ),
                expected_detector="request_flood",
                expected_summary_fragment="Request flood detected",
            ),
            id="request-flood",
        ),
        pytest.param(
            PipelineScenario(
                name="suspicious-user-agent",
                log_lines=(
                    '{"client_ip":"198.51.100.30","method":"GET","path":"/admin","status_code":200,"user_agent":"sqlmap/1.8"}',
                ),
                detectors=DetectorsConfig(
                    bruteforce=BruteForceDetectorConfig(enabled=False),
                    request_flood=RequestFloodDetectorConfig(enabled=False),
                    suspicious_user_agent=SuspiciousUserAgentDetectorConfig(
                        signatures=("sqlmap",),
                        cooldown_seconds=0,
                    ),
                    resource_spike=ResourceSpikeDetectorConfig(enabled=False),
                ),
                expected_detector="suspicious_user_agent",
                expected_summary_fragment="Suspicious user agent",
            ),
            id="suspicious-user-agent",
        ),
    ],
)
async def test_log_pipeline_persists_incidents_and_alerts(
    tmp_path: Path,
    docker_monitor_client: DockerMonitorClient,
    run_log_container,
    scenario: PipelineScenario,
) -> None:
    container = run_log_container(
        scenario.log_lines,
        name_prefix=f"aegis-{scenario.name}",
    )
    runtime, transport = _build_runtime(
        tmp_path,
        container_name=str(container.name),
        detectors=scenario.detectors,
        docker_monitor_client=docker_monitor_client,
    )

    await runtime.responder_service.reconcile_startup()
    await runtime.persistence_service.reconcile_startup()
    incidents = await _ingest_container_logs(runtime, docker_monitor_client, container)

    assert len(incidents) == 1
    incident = incidents[0]
    assert incident.detector_name == scenario.expected_detector
    assert scenario.expected_summary_fragment in incident.summary
    persisted_incident = runtime.storage.incidents.get_incident(incident.incident_id)
    assert persisted_incident == incident

    deliveries = runtime.storage.alert_deliveries.list_deliveries(incident_id=incident.incident_id)
    assert len(deliveries) == 1
    assert deliveries[0].status is AlertDeliveryStatus.DELIVERED
    assert len(transport.messages) == 1
    assert incident.incident_id in transport.messages[0].body

    snapshot_path = _snapshot_path(incident)
    assert snapshot_path.exists()
    snapshot_payload = json.loads(snapshot_path.read_text(encoding="utf-8"))
    assert snapshot_payload["incident"]["incident_id"] == incident.incident_id
    assert len(snapshot_payload["recent_logs"]) >= len(scenario.log_lines)
    assert snapshot_payload["container_metadata"]["container_name"] == container.name


@pytest.mark.integration
async def test_resource_spike_pipeline_persists_and_alerts(tmp_path: Path) -> None:
    runtime, transport = _build_runtime(
        tmp_path,
        container_name=None,
        detectors=DetectorsConfig(
            bruteforce=BruteForceDetectorConfig(enabled=False),
            request_flood=RequestFloodDetectorConfig(enabled=False),
            suspicious_user_agent=SuspiciousUserAgentDetectorConfig(enabled=False),
            resource_spike=ResourceSpikeDetectorConfig(
                cpu_threshold_percent=10.0,
                memory_threshold_percent=10.0,
                sustained_seconds=1,
                cooldown_seconds=0,
            ),
        ),
        docker_monitor_client=None,
        snapshot_enabled=False,
    )
    first_seen = datetime(2026, 5, 13, 12, 0, tzinfo=UTC)
    events = (
        NormalizedEvent(
            kind=EventKind.RESOURCE_SAMPLE,
            observed_at=first_seen,
            container_id="resource-container",
            container_name="resource-container",
            source_stream=SourceStream.METRICS,
            resource=ResourceContext(cpu_percent=95.0, memory_percent=50.0),
        ),
        NormalizedEvent(
            kind=EventKind.RESOURCE_SAMPLE,
            observed_at=first_seen + timedelta(seconds=2),
            container_id="resource-container",
            container_name="resource-container",
            source_stream=SourceStream.METRICS,
            resource=ResourceContext(cpu_percent=97.0, memory_percent=52.0),
        ),
    )

    await runtime.responder_service.reconcile_startup()
    await runtime.persistence_service.reconcile_startup()

    incidents: list[Incident] = []
    for event in events:
        _, new_incidents = process_monitor_event(
            event,
            runtime.parser_service,
            detector_service=runtime.detector_service,
        )
        for incident in new_incidents:
            responded_incident, _ = await finalize_incident(
                incident,
                responder_service=runtime.responder_service,
                persistence_service=runtime.persistence_service,
                alert_service=runtime.alert_service,
            )
            incidents.append(responded_incident)

    assert len(incidents) == 1
    incident = incidents[0]
    assert incident.detector_name == "resource_spike"
    assert runtime.storage.incidents.get_incident(incident.incident_id) == incident
    deliveries = runtime.storage.alert_deliveries.list_deliveries(incident_id=incident.incident_id)
    assert len(deliveries) == 1
    assert deliveries[0].status is AlertDeliveryStatus.DELIVERED
    assert len(transport.messages) == 1
    assert "resource_spike" in transport.messages[0].subject
