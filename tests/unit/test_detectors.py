from __future__ import annotations

from datetime import UTC, datetime, timedelta

from aegis.config.schema import (
    BruteForceDetectorConfig,
    DetectorsConfig,
    RequestFloodDetectorConfig,
    ResourceSpikeDetectorConfig,
    SuspiciousUserAgentDetectorConfig,
)
from aegis.detectors import (
    BruteForceDetector,
    DetectorService,
    RequestFloodDetector,
    ResourceSpikeDetector,
    SuspiciousUserAgentDetector,
)
from aegis.models import (
    AuthContext,
    AuthOutcome,
    EventKind,
    NormalizedEvent,
    RequestContext,
    ResourceContext,
    SeverityLevel,
    SourceStream,
)


def _make_bruteforce_detector(
    *,
    threshold: int = 3,
    interval_seconds: int = 60,
    cooldown_seconds: int = 300,
) -> BruteForceDetector:
    return BruteForceDetector(
        BruteForceDetectorConfig(
            threshold=threshold,
            interval_seconds=interval_seconds,
            cooldown_seconds=cooldown_seconds,
        )
    )


def _make_request_flood_detector(
    *,
    threshold: int = 3,
    interval_seconds: int = 60,
    cooldown_seconds: int = 300,
) -> RequestFloodDetector:
    return RequestFloodDetector(
        RequestFloodDetectorConfig(
            threshold=threshold,
            interval_seconds=interval_seconds,
            cooldown_seconds=cooldown_seconds,
        )
    )


def _make_user_agent_detector(
    *,
    cooldown_seconds: int = 300,
    signatures: tuple[str, ...] = ("sqlmap", "curl"),
) -> SuspiciousUserAgentDetector:
    return SuspiciousUserAgentDetector(
        SuspiciousUserAgentDetectorConfig(
            cooldown_seconds=cooldown_seconds,
            signatures=signatures,
        )
    )


def _make_resource_spike_detector(
    *,
    cpu_threshold_percent: float = 90.0,
    memory_threshold_percent: float = 90.0,
    sustained_seconds: int = 60,
    cooldown_seconds: int = 600,
) -> ResourceSpikeDetector:
    return ResourceSpikeDetector(
        ResourceSpikeDetectorConfig(
            cpu_threshold_percent=cpu_threshold_percent,
            memory_threshold_percent=memory_threshold_percent,
            sustained_seconds=sustained_seconds,
            cooldown_seconds=cooldown_seconds,
        )
    )


def _make_auth_event(
    *,
    observed_at: datetime,
    client_ip: str = "203.0.113.10",
    container_id: str = "container-123",
    container_name: str = "web",
    outcome: AuthOutcome = AuthOutcome.FAILURE,
) -> NormalizedEvent:
    return NormalizedEvent(
        kind=EventKind.AUTH_ATTEMPT,
        observed_at=observed_at,
        container_id=container_id,
        container_name=container_name,
        source_stream=SourceStream.STDOUT,
        auth=AuthContext(
            client_ip=client_ip,
            username="admin",
            outcome=outcome,
            reason="bad password",
        ),
    )


def _make_request_event(
    *,
    observed_at: datetime,
    client_ip: str = "203.0.113.10",
    container_id: str = "container-123",
    container_name: str = "web",
    status_code: int = 401,
) -> NormalizedEvent:
    return NormalizedEvent(
        kind=EventKind.HTTP_REQUEST,
        observed_at=observed_at,
        container_id=container_id,
        container_name=container_name,
        source_stream=SourceStream.STDOUT,
        request=RequestContext(
            client_ip=client_ip,
            method="POST",
            path="/login",
            status_code=status_code,
            user_agent="curl/8.7.1",
        ),
    )


def _make_resource_event(
    *,
    observed_at: datetime,
    container_id: str = "container-123",
    container_name: str = "web",
    cpu_percent: float = 95.0,
    memory_percent: float = 50.0,
) -> NormalizedEvent:
    return NormalizedEvent(
        kind=EventKind.RESOURCE_SAMPLE,
        observed_at=observed_at,
        container_id=container_id,
        container_name=container_name,
        source_stream=SourceStream.METRICS,
        resource=ResourceContext(
            cpu_percent=cpu_percent,
            memory_percent=memory_percent,
            memory_bytes=512,
            memory_limit_bytes=1024,
        ),
    )


def test_bruteforce_detector_emits_incident_when_threshold_is_crossed() -> None:
    detector = _make_bruteforce_detector()
    start = datetime(2026, 5, 10, 12, 0, tzinfo=UTC)

    assert detector.process_event(_make_auth_event(observed_at=start)) == ()
    assert detector.process_event(_make_auth_event(observed_at=start + timedelta(seconds=10))) == ()

    incidents = detector.process_event(_make_auth_event(observed_at=start + timedelta(seconds=20)))

    assert len(incidents) == 1
    incident = incidents[0]
    assert incident.detector_name == "bruteforce"
    assert incident.severity is SeverityLevel.HIGH
    assert incident.offending_ip == "203.0.113.10"
    assert incident.container_name == "web"
    assert incident.event_count == 3
    assert len(incident.evidence) == 3


def test_bruteforce_detector_counts_http_auth_failures() -> None:
    detector = _make_bruteforce_detector(threshold=2)
    start = datetime(2026, 5, 10, 13, 0, tzinfo=UTC)

    assert detector.process_event(_make_request_event(observed_at=start, status_code=401)) == ()

    incidents = detector.process_event(
        _make_request_event(observed_at=start + timedelta(seconds=5), status_code=403)
    )

    assert len(incidents) == 1
    assert incidents[0].event_count == 2
    assert incidents[0].summary.startswith("Repeated failed authentication attempts")


def test_bruteforce_detector_respects_cooldown_before_emitting_again() -> None:
    detector = _make_bruteforce_detector(threshold=2, cooldown_seconds=30)
    start = datetime(2026, 5, 10, 14, 0, tzinfo=UTC)

    first_incidents = detector.process_event(_make_auth_event(observed_at=start))
    assert first_incidents == ()
    first_incidents = detector.process_event(
        _make_auth_event(observed_at=start + timedelta(seconds=5))
    )
    assert len(first_incidents) == 1

    assert detector.process_event(_make_auth_event(observed_at=start + timedelta(seconds=10))) == ()
    assert detector.process_event(_make_auth_event(observed_at=start + timedelta(seconds=15))) == ()

    second_incidents = detector.process_event(
        _make_auth_event(observed_at=start + timedelta(seconds=40))
    )
    assert len(second_incidents) == 1

    assert detector.process_event(_make_auth_event(observed_at=start + timedelta(seconds=45))) == ()


def test_request_flood_detector_emits_incident_when_threshold_is_crossed() -> None:
    detector = _make_request_flood_detector()
    start = datetime(2026, 5, 10, 15, 0, tzinfo=UTC)

    assert detector.process_event(_make_request_event(observed_at=start)) == ()
    assert (
        detector.process_event(_make_request_event(observed_at=start + timedelta(seconds=5))) == ()
    )

    incidents = detector.process_event(
        _make_request_event(observed_at=start + timedelta(seconds=10))
    )

    assert len(incidents) == 1
    assert incidents[0].detector_name == "request_flood"
    assert incidents[0].event_count == 3
    assert incidents[0].offending_ip == "203.0.113.10"


def test_suspicious_user_agent_detector_matches_case_insensitively() -> None:
    detector = _make_user_agent_detector(cooldown_seconds=30)
    start = datetime(2026, 5, 10, 16, 0, tzinfo=UTC)
    event = _make_request_event(observed_at=start)
    request = event.request
    assert request is not None
    event = event.model_copy(
        update={
            "request": request.model_copy(update={"user_agent": "SQLMap/1.8"}),
        }
    )

    incidents = detector.process_event(event)

    assert len(incidents) == 1
    assert incidents[0].detector_name == "suspicious_user_agent"
    assert incidents[0].severity is SeverityLevel.MEDIUM
    assert (
        detector.process_event(
            event.model_copy(update={"observed_at": start + timedelta(seconds=5)})
        )
        == ()
    )


def test_resource_spike_detector_requires_sustained_duration_and_resets() -> None:
    detector = _make_resource_spike_detector(sustained_seconds=60, cooldown_seconds=120)
    start = datetime(2026, 5, 10, 17, 0, tzinfo=UTC)

    assert detector.process_event(_make_resource_event(observed_at=start)) == ()
    assert (
        detector.process_event(_make_resource_event(observed_at=start + timedelta(seconds=30)))
        == ()
    )

    incidents = detector.process_event(
        _make_resource_event(observed_at=start + timedelta(seconds=60))
    )

    assert len(incidents) == 1
    assert incidents[0].detector_name == "resource_spike"
    assert incidents[0].severity is SeverityLevel.CRITICAL

    low_event = _make_resource_event(
        observed_at=start + timedelta(seconds=70),
        cpu_percent=10.0,
        memory_percent=10.0,
    )
    assert detector.process_event(low_event) == ()
    assert (
        detector.process_event(_make_resource_event(observed_at=start + timedelta(seconds=80)))
        == ()
    )


def test_detector_service_fanout_returns_incidents_from_multiple_detectors() -> None:
    service = DetectorService(
        DetectorsConfig(
            bruteforce=BruteForceDetectorConfig(threshold=1),
            request_flood=RequestFloodDetectorConfig(threshold=1),
            suspicious_user_agent=SuspiciousUserAgentDetectorConfig(signatures=("curl",)),
            resource_spike=ResourceSpikeDetectorConfig(enabled=False),
        )
    )

    incidents = service.process_event(
        _make_request_event(
            observed_at=datetime(2026, 5, 10, 18, 0, tzinfo=UTC),
            status_code=401,
        )
    )

    assert {incident.detector_name for incident in incidents} == {
        "bruteforce",
        "request_flood",
        "suspicious_user_agent",
    }
