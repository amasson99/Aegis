from __future__ import annotations

from datetime import UTC, datetime

from aegis.config.schema import (
    BruteForceDetectorConfig,
    DetectorsConfig,
    ParserName,
    ParserRouteConfig,
    ParsersConfig,
    ParserSourceStream,
    RequestFloodDetectorConfig,
    ResourceSpikeDetectorConfig,
    SuspiciousUserAgentDetectorConfig,
)
from aegis.detectors import DetectorService
from aegis.main import process_incident, process_monitor_event, transform_monitor_event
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
