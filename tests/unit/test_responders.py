from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from aegis.config.schema import (
    ContainerStopResponderConfig,
    FirewallResponderConfig,
    PathsConfig,
    RespondersConfig,
    SnapshotResponderConfig,
)
from aegis.models import (
    ActionStatus,
    ActionSummary,
    ActionType,
    AuthContext,
    AuthOutcome,
    EventKind,
    EvidenceSummary,
    Incident,
    NormalizedEvent,
    SeverityLevel,
    SourceStream,
)
from aegis.responders import (
    ContainerStopResponder,
    FirewallResponder,
    Responder,
    ResponderService,
    SnapshotResponder,
    build_action_summary,
)
from aegis.responders.firewall import (
    FirewallRuleRecord,
    build_rule_description,
    build_rule_name,
    parse_rule_description,
)


def _make_incident() -> Incident:
    observed_at = datetime(2026, 5, 10, 12, 0, tzinfo=UTC)
    evidence = (
        NormalizedEvent(
            kind=EventKind.AUTH_ATTEMPT,
            observed_at=observed_at,
            container_id="container-123",
            container_name="web",
            source_stream=SourceStream.STDERR,
            auth=AuthContext(
                client_ip="203.0.113.10",
                username="admin",
                outcome=AuthOutcome.FAILURE,
                reason="bad password",
            ),
        ),
    )
    return Incident(
        incident_id="incident-123",
        created_at=observed_at,
        detector_name="bruteforce",
        severity=SeverityLevel.HIGH,
        summary="Repeated failed authentication attempts",
        offending_ip="203.0.113.10",
        container_id="container-123",
        container_name="web",
        evidence=evidence,
        evidence_summary=EvidenceSummary(
            summary="3 auth failures within 60 seconds",
            event_count=3,
            first_seen_at=observed_at,
            last_seen_at=observed_at,
        ),
    )


class _FakeFirewallAdapter:
    def __init__(self, *, rules: tuple[FirewallRuleRecord, ...] = ()) -> None:
        self.rules = list(rules)
        self.created: list[dict[str, Any]] = []
        self.removed: list[str] = []

    def list_rules(self, rule_group: str) -> tuple[FirewallRuleRecord, ...]:
        return tuple(self.rules)

    def upsert_rule(
        self,
        *,
        display_name: str,
        rule_group: str,
        offending_ip: str,
        description: str,
    ) -> None:
        self.created.append(
            {
                "description": description,
                "display_name": display_name,
                "offending_ip": offending_ip,
                "rule_group": rule_group,
            }
        )

    def remove_rule(self, display_name: str) -> None:
        self.removed.append(display_name)


class _FakeDockerClient:
    def __init__(self) -> None:
        self.stopped: list[tuple[str, int]] = []

    def stop_container(self, container_id: str, *, timeout: int = 5) -> None:
        self.stopped.append((container_id, timeout))


async def test_snapshot_responder_writes_incident_snapshot(tmp_path: Path) -> None:
    responder = SnapshotResponder(
        SnapshotResponderConfig(recent_log_lines=2),
        PathsConfig(state_dir=tmp_path),
        log_provider=lambda incident, limit: ["line-1", "line-2", "line-3"],
        metadata_provider=lambda incident: {
            "container_id": incident.container_id,
            "labels": {"tier": "edge"},
        },
    )

    action = await responder.respond(_make_incident())

    assert action.action is ActionType.SNAPSHOT
    assert action.status is ActionStatus.EXECUTED
    assert action.detail is not None

    snapshot_path = Path(action.detail)
    assert snapshot_path.exists()

    payload = json.loads(snapshot_path.read_text(encoding="utf-8"))
    assert payload["incident"]["incident_id"] == "incident-123"
    assert payload["recent_logs"] == ["line-2", "line-3"]
    assert payload["container_metadata"]["labels"] == {"tier": "edge"}


async def test_snapshot_responder_reports_disabled_state(tmp_path: Path) -> None:
    responder = SnapshotResponder(
        SnapshotResponderConfig(enabled=False),
        PathsConfig(state_dir=tmp_path),
    )

    action = await responder.respond(_make_incident())

    assert action.action is ActionType.SNAPSHOT
    assert action.status is ActionStatus.SKIPPED
    assert action.detail == "Snapshot responder is disabled."
    assert not (tmp_path / "snapshots").exists()


async def test_firewall_responder_creates_rule_and_skips_while_ban_is_active() -> None:
    adapter = _FakeFirewallAdapter()
    responder = FirewallResponder(
        FirewallResponderConfig(default_ban_seconds=600, cooldown_seconds=300),
        adapter=adapter,
    )

    first_action = await responder.respond(_make_incident())
    second_action = await responder.respond(_make_incident())

    assert first_action.action is ActionType.BAN_IP
    assert first_action.status is ActionStatus.EXECUTED
    assert adapter.created[0]["display_name"] == build_rule_name(
        "AegisSentinel",
        "203.0.113.10",
    )
    assert adapter.created[0]["description"].startswith("aegis-ban;")
    assert second_action.status is ActionStatus.SKIPPED
    assert second_action.detail is not None
    assert "already active" in second_action.detail


async def test_firewall_responder_reconciles_and_removes_expired_rules() -> None:
    now = datetime.now(tz=UTC)
    active_expiry = now + timedelta(minutes=30)
    expired_expiry = now - timedelta(minutes=30)
    adapter = _FakeFirewallAdapter(
        rules=(
            FirewallRuleRecord(
                display_name="AegisSentinel-ban-203_0_113_10",
                offending_ip="203.0.113.10",
                incident_id="incident-active",
                expires_at=active_expiry,
            ),
            FirewallRuleRecord(
                display_name="AegisSentinel-ban-203_0_113_11",
                offending_ip="203.0.113.11",
                incident_id="incident-expired",
                expires_at=expired_expiry,
            ),
        )
    )
    responder = FirewallResponder(
        FirewallResponderConfig(default_ban_seconds=600),
        adapter=adapter,
    )

    await responder.reconcile_startup()

    assert adapter.removed == ["AegisSentinel-ban-203_0_113_11"]


def test_firewall_rule_description_round_trips() -> None:
    created_at = datetime(2026, 5, 10, 12, 0, tzinfo=UTC)
    expires_at = datetime(2026, 5, 10, 12, 30, tzinfo=UTC)

    description = build_rule_description(
        incident_id="incident-123",
        offending_ip="203.0.113.10",
        expires_at=expires_at,
        created_at=created_at,
    )

    record = parse_rule_description(description)

    assert record is not None
    assert record.incident_id == "incident-123"
    assert record.offending_ip == "203.0.113.10"
    assert record.expires_at == expires_at
    assert record.created_at == created_at


async def test_container_stop_responder_respects_threshold_and_cooldown() -> None:
    docker_client = _FakeDockerClient()
    responder = ContainerStopResponder(
        ContainerStopResponderConfig(enabled=True, minimum_severity="high", cooldown_seconds=300),
        docker_client,
    )

    first_action = await responder.respond(_make_incident())
    second_action = await responder.respond(_make_incident())
    low_severity_action = await responder.respond(
        _make_incident().model_copy(update={"severity": SeverityLevel.MEDIUM})
    )

    assert first_action.status is ActionStatus.EXECUTED
    assert docker_client.stopped == [("container-123", 5)]
    assert second_action.status is ActionStatus.SKIPPED
    assert second_action.detail == "Container stop is on cooldown."
    assert low_severity_action.status is ActionStatus.SKIPPED
    assert low_severity_action.detail == "Incident severity is below the container stop threshold."


class _FailingResponder(Responder):
    action_type = ActionType.BAN_IP

    def __init__(self) -> None:
        self.respond_calls = 0

    async def reconcile_startup(self) -> None:
        raise RuntimeError("administrator privileges required")

    async def respond(self, incident: Incident) -> ActionSummary:
        self.respond_calls += 1
        return build_action_summary(
            action=self.action_type,
            status=ActionStatus.EXECUTED,
            detail="should not be called",
        )


class _HealthyResponder(Responder):
    action_type = ActionType.SNAPSHOT

    def __init__(self) -> None:
        self.respond_calls = 0

    async def respond(self, incident: Incident) -> ActionSummary:
        self.respond_calls += 1
        return build_action_summary(
            action=self.action_type,
            status=ActionStatus.EXECUTED,
            detail="snapshot.json",
        )


async def test_responder_service_degrades_unavailable_startup_capability(
    tmp_path: Path,
) -> None:
    failing = _FailingResponder()
    healthy = _HealthyResponder()
    service = ResponderService(
        RespondersConfig(),
        PathsConfig(state_dir=tmp_path),
        responders=(failing, healthy),
    )

    statuses = await service.reconcile_startup()
    processed_incident = await service.process_incident(_make_incident())

    assert any(
        status.action is ActionType.BAN_IP and status.available is False
        for status in statuses
    )
    assert failing.respond_calls == 0
    assert healthy.respond_calls == 1
    assert processed_incident.actions[0].status is ActionStatus.SKIPPED
    assert processed_incident.actions[0].detail is not None
    assert "startup capability checks" in processed_incident.actions[0].detail
    assert processed_incident.actions[1].status is ActionStatus.EXECUTED