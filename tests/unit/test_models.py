from __future__ import annotations

from datetime import UTC, datetime, timedelta, timezone

import pytest
from pydantic import ValidationError

from aegis.models import (
    ActionStatus,
    ActionSummary,
    ActionType,
    AuthContext,
    AuthOutcome,
    EventKind,
    EvidenceSummary,
    Incident,
    LifecycleAction,
    LifecycleContext,
    NormalizedEvent,
    RequestContext,
    SeverityLevel,
    SourceStream,
    severity_at_least,
)


def test_normalized_event_converts_observed_at_to_utc() -> None:
    event = NormalizedEvent(
        kind=EventKind.HTTP_REQUEST,
        observed_at=datetime(2026, 5, 8, 8, 30, tzinfo=timezone(timedelta(hours=-4))),
        container_id="container-123",
        container_name="web",
        source_stream=SourceStream.STDOUT,
        request=RequestContext(
            client_ip="203.0.113.10",
            method="POST",
            path="/login",
            status_code=401,
            user_agent="curl/8.7.1",
        ),
    )

    assert event.observed_at == datetime(2026, 5, 8, 12, 30, tzinfo=UTC)


def test_normalized_event_requires_matching_payload() -> None:
    with pytest.raises(ValidationError):
        NormalizedEvent(
            kind=EventKind.AUTH_ATTEMPT,
            observed_at=datetime(2026, 5, 8, 12, 30, tzinfo=UTC),
            container_id="container-123",
            container_name="web",
            source_stream=SourceStream.STDERR,
        )


def test_lifecycle_event_requires_matching_payload() -> None:
    with pytest.raises(ValidationError):
        NormalizedEvent(
            kind=EventKind.CONTAINER_LIFECYCLE,
            observed_at=datetime(2026, 5, 8, 12, 30, tzinfo=UTC),
            container_id="container-123",
            container_name="web",
            source_stream=SourceStream.LIFECYCLE,
        )


def test_lifecycle_event_accepts_context() -> None:
    event = NormalizedEvent(
        kind=EventKind.CONTAINER_LIFECYCLE,
        observed_at=datetime(2026, 5, 8, 12, 30, tzinfo=UTC),
        container_id="container-123",
        container_name="web",
        source_stream=SourceStream.LIFECYCLE,
        lifecycle=LifecycleContext(
            action=LifecycleAction.HEALTH_STATUS,
            actor="healthcheck",
            attributes={"image": "nginx:latest"},
            health_status="healthy",
        ),
    )

    assert event.lifecycle is not None
    assert event.lifecycle.action is LifecycleAction.HEALTH_STATUS
    assert event.lifecycle.health_status == "healthy"


def test_incident_event_count_prefers_evidence_summary() -> None:
    auth_event = NormalizedEvent(
        kind=EventKind.AUTH_ATTEMPT,
        observed_at=datetime(2026, 5, 8, 12, 30, tzinfo=UTC),
        container_id="container-123",
        container_name="web",
        source_stream=SourceStream.STDERR,
        auth=AuthContext(
            client_ip="203.0.113.10",
            username="admin",
            outcome=AuthOutcome.FAILURE,
            reason="invalid password",
        ),
    )
    incident = Incident(
        incident_id="incident-1",
        created_at=datetime(2026, 5, 8, 13, 0, tzinfo=UTC),
        detector_name="bruteforce",
        severity=SeverityLevel.HIGH,
        summary="Repeated failed authentication attempts",
        offending_ip="203.0.113.10",
        container_id="container-123",
        container_name="web",
        evidence=(auth_event,),
        evidence_summary=EvidenceSummary(
            summary="25 auth failures within 60 seconds",
            event_count=25,
            first_seen_at=datetime(2026, 5, 8, 12, 0, tzinfo=UTC),
            last_seen_at=datetime(2026, 5, 8, 12, 1, tzinfo=UTC),
        ),
        actions=(
            ActionSummary(
                action=ActionType.BAN_IP,
                status=ActionStatus.PENDING,
            ),
        ),
    )

    assert incident.event_count == 25


def test_incident_rejects_naive_timestamps() -> None:
    with pytest.raises(ValidationError):
        Incident(
            incident_id="incident-2",
            created_at=datetime(2026, 5, 8, 13, 0),
            detector_name="request_flood",
            severity=SeverityLevel.HIGH,
            summary="Unexpected request rate",
        )


def test_action_summary_converts_acted_at_to_utc() -> None:
    action = ActionSummary(
        action=ActionType.SNAPSHOT,
        status=ActionStatus.EXECUTED,
        acted_at=datetime(2026, 5, 8, 9, 15, tzinfo=timezone(timedelta(hours=-7))),
    )

    assert action.acted_at == datetime(2026, 5, 8, 16, 15, tzinfo=UTC)


def test_severity_at_least_compares_thresholds() -> None:
    assert severity_at_least(SeverityLevel.CRITICAL, SeverityLevel.HIGH) is True
    assert severity_at_least(SeverityLevel.MEDIUM, "high") is False
