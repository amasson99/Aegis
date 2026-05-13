from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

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
from aegis.responders.firewall import FirewallRuleRecord
from aegis.storage.db import (
    AlertDeliveryRecord,
    AlertDeliveryStatus,
    BanRecord,
    SQLiteStorage,
)
from aegis.storage.service import PersistenceService


def _make_incident() -> Incident:
    observed_at = datetime(2026, 5, 11, 12, 0, tzinfo=UTC)
    return Incident(
        incident_id="incident-123",
        created_at=observed_at,
        detector_name="bruteforce",
        severity=SeverityLevel.HIGH,
        summary="Repeated failed authentication attempts",
        offending_ip="203.0.113.10",
        container_id="container-123",
        container_name="web",
        evidence=(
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
        ),
        evidence_summary=EvidenceSummary(
            summary="3 auth failures within 60 seconds",
            event_count=3,
            first_seen_at=observed_at,
            last_seen_at=observed_at,
        ),
        actions=(
            ActionSummary(
                action=ActionType.SNAPSHOT,
                status=ActionStatus.EXECUTED,
                detail="snapshots/incident-123.json",
                acted_at=observed_at,
            ),
        ),
    )


def test_sqlite_storage_round_trips_incidents(tmp_path: Path) -> None:
    storage = SQLiteStorage(tmp_path / "state" / "aegis.db")
    incident = _make_incident()

    storage.incidents.upsert_incident(incident)

    loaded = storage.incidents.get_incident(incident.incident_id)

    assert storage.database_path.exists()
    assert loaded == incident


def test_ban_repository_syncs_active_rules_and_marks_missing_bans_inactive(
    tmp_path: Path,
) -> None:
    storage = SQLiteStorage(tmp_path / "state" / "aegis.db")
    observed_at = datetime(2026, 5, 11, 12, 0, tzinfo=UTC)
    active_ban = BanRecord(
        display_name="AegisSentinel-ban-203_0_113_10",
        offending_ip="203.0.113.10",
        incident_id="incident-123",
        expires_at=observed_at + timedelta(minutes=30),
        created_at=observed_at,
        last_seen_at=observed_at,
    )

    storage.bans.sync_active_bans((active_ban,), observed_at=observed_at)

    current_bans = storage.bans.list_bans(active_only=True)
    assert current_bans == (active_ban,)

    lifted_at = observed_at + timedelta(minutes=35)
    storage.bans.sync_active_bans((), observed_at=lifted_at)

    all_bans = storage.bans.list_bans()
    assert len(all_bans) == 1
    assert all_bans[0].active is False
    assert all_bans[0].lifted_at == lifted_at


def test_alert_delivery_repository_tracks_last_success_and_prunes_history(
    tmp_path: Path,
) -> None:
    storage = SQLiteStorage(tmp_path / "state" / "aegis.db")
    incident = _make_incident()
    storage.incidents.upsert_incident(incident)
    first_attempt = datetime(2026, 5, 11, 12, 5, tzinfo=UTC)
    second_attempt = first_attempt + timedelta(minutes=5)

    storage.alert_deliveries.record_delivery(
        AlertDeliveryRecord(
            incident_id=incident.incident_id,
            transport="discord",
            cooldown_key="discord:203.0.113.10:bruteforce",
            status=AlertDeliveryStatus.FAILED,
            attempted_at=first_attempt,
            detail="webhook returned 500",
        )
    )
    storage.alert_deliveries.record_delivery(
        AlertDeliveryRecord(
            incident_id=incident.incident_id,
            transport="discord",
            cooldown_key="discord:203.0.113.10:bruteforce",
            status=AlertDeliveryStatus.DELIVERED,
            attempted_at=second_attempt,
            response_payload="ok",
        )
    )

    last_success = storage.alert_deliveries.last_successful_delivery(
        transport="discord",
        cooldown_key="discord:203.0.113.10:bruteforce",
    )
    deliveries = storage.alert_deliveries.list_deliveries(incident_id=incident.incident_id)
    pruned_rows = storage.alert_deliveries.prune_before(second_attempt + timedelta(seconds=1))

    assert last_success == second_attempt
    assert [delivery.status for delivery in deliveries] == [
        AlertDeliveryStatus.FAILED,
        AlertDeliveryStatus.DELIVERED,
    ]
    assert pruned_rows == 2
    assert storage.alert_deliveries.list_deliveries(incident_id=incident.incident_id) == ()


async def test_persistence_service_syncs_firewall_bans_on_startup(tmp_path: Path) -> None:
    storage = SQLiteStorage(tmp_path / "state" / "aegis.db")
    created_at = datetime(2026, 5, 11, 12, 0, tzinfo=UTC)
    expires_at = created_at + timedelta(minutes=30)
    service = PersistenceService(
        storage,
        ban_snapshot_provider=lambda: (
            FirewallRuleRecord(
                display_name="AegisSentinel-ban-203_0_113_10",
                offending_ip="203.0.113.10",
                incident_id="incident-123",
                expires_at=expires_at,
                created_at=created_at,
            ),
        ),
    )

    await service.reconcile_startup()

    persisted_bans = storage.bans.list_bans(active_only=True)
    assert len(persisted_bans) == 1
    assert persisted_bans[0].display_name == "AegisSentinel-ban-203_0_113_10"
    assert persisted_bans[0].created_at == created_at
    assert persisted_bans[0].expires_at == expires_at


async def test_persistence_service_skips_ban_sync_when_snapshot_unavailable(
    tmp_path: Path,
) -> None:
    storage = SQLiteStorage(tmp_path / "state" / "aegis.db")
    service = PersistenceService(
        storage,
        ban_snapshot_provider=lambda: (_ for _ in ()).throw(RuntimeError("access denied")),
    )

    await service.reconcile_startup()

    assert storage.bans.list_bans() == ()