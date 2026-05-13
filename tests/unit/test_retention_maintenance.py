from __future__ import annotations

import os
from datetime import UTC, datetime, timedelta
from pathlib import Path

from aegis.config.schema import PathsConfig, RetentionConfig
from aegis.models import Incident, SeverityLevel
from aegis.storage import AlertDeliveryRecord, AlertDeliveryStatus, BanRecord, SQLiteStorage
from aegis.storage.maintenance import RetentionMaintenanceService


def _make_incident(incident_id: str, *, created_at: datetime) -> Incident:
    return Incident(
        incident_id=incident_id,
        created_at=created_at,
        detector_name="bruteforce",
        severity=SeverityLevel.HIGH,
        summary=f"Incident {incident_id}",
    )


def _set_file_mtime(path: Path, observed_at: datetime) -> None:
    timestamp = observed_at.timestamp()
    os.utime(path, (timestamp, timestamp))


async def test_retention_maintenance_prunes_storage_and_snapshots(tmp_path: Path) -> None:
    now = datetime(2026, 5, 13, 12, 0, tzinfo=UTC)
    storage = SQLiteStorage(tmp_path / "state" / "aegis.db")
    paths = PathsConfig(state_dir=tmp_path)
    service = RetentionMaintenanceService(
        RetentionConfig(
            incident_snapshot_days=7,
            incident_log_days=90,
            alert_history_days=30,
            ban_history_days=30,
        ),
        paths,
        storage,
    )

    old_incident = _make_incident("incident-old", created_at=now - timedelta(days=120))
    active_incident = _make_incident("incident-active", created_at=now - timedelta(days=2))
    storage.incidents.upsert_incident(old_incident)
    storage.incidents.upsert_incident(active_incident)

    old_alert_incident = _make_incident(
        "incident-alert-old",
        created_at=now - timedelta(days=40),
    )
    active_alert_incident = _make_incident(
        "incident-alert-active", created_at=now - timedelta(days=1)
    )
    storage.incidents.upsert_incident(old_alert_incident)
    storage.incidents.upsert_incident(active_alert_incident)
    storage.alert_deliveries.record_delivery(
        AlertDeliveryRecord(
            incident_id=old_alert_incident.incident_id,
            transport="discord",
            cooldown_key="old",
            status=AlertDeliveryStatus.DELIVERED,
            attempted_at=now - timedelta(days=40),
        )
    )
    storage.alert_deliveries.record_delivery(
        AlertDeliveryRecord(
            incident_id=active_alert_incident.incident_id,
            transport="discord",
            cooldown_key="new",
            status=AlertDeliveryStatus.DELIVERED,
            attempted_at=now - timedelta(days=3),
        )
    )

    old_ban_created_at = now - timedelta(days=45)
    old_ban_expires_at = now - timedelta(days=35)
    storage.bans.sync_active_bans(
        (
            BanRecord(
                display_name="AegisSentinel-ban-198_51_100_10",
                offending_ip="198.51.100.10",
                incident_id=old_incident.incident_id,
                created_at=old_ban_created_at,
                expires_at=old_ban_expires_at,
                last_seen_at=old_ban_created_at,
            ),
        ),
        observed_at=old_ban_created_at,
    )
    storage.bans.sync_active_bans((), observed_at=now - timedelta(days=34))
    storage.bans.sync_active_bans(
        (
            BanRecord(
                display_name="AegisSentinel-ban-198_51_100_11",
                offending_ip="198.51.100.11",
                incident_id=active_incident.incident_id,
                created_at=now - timedelta(days=1),
                expires_at=now + timedelta(hours=1),
                last_seen_at=now - timedelta(days=1),
            ),
        ),
        observed_at=now - timedelta(days=1),
    )

    old_snapshot = paths.snapshot_dir / "incident-old.json"
    new_snapshot = paths.snapshot_dir / "incident-active.json"
    paths.snapshot_dir.mkdir(parents=True, exist_ok=True)
    old_snapshot.write_text("{}", encoding="utf-8")
    new_snapshot.write_text("{}", encoding="utf-8")
    _set_file_mtime(old_snapshot, now - timedelta(days=8))
    _set_file_mtime(new_snapshot, now - timedelta(days=1))

    summary = await service.run_once(observed_at=now)

    assert summary.pruned_incidents == 1
    assert summary.pruned_bans == 1
    assert summary.pruned_alert_deliveries == 1
    assert summary.pruned_snapshots == 1
    assert storage.incidents.get_incident(old_incident.incident_id) is None
    assert storage.incidents.get_incident(old_alert_incident.incident_id) == old_alert_incident
    assert storage.incidents.get_incident(active_incident.incident_id) == active_incident
    assert storage.bans.list_bans() == (storage.bans.list_bans(active_only=True)[0],)
    assert len(storage.alert_deliveries.list_deliveries()) == 1
    assert old_snapshot.exists() is False
    assert new_snapshot.exists() is True


async def test_retention_maintenance_skips_missing_snapshot_directory(tmp_path: Path) -> None:
    now = datetime(2026, 5, 13, 12, 0, tzinfo=UTC)
    storage = SQLiteStorage(tmp_path / "state" / "aegis.db")
    service = RetentionMaintenanceService(
        RetentionConfig(),
        PathsConfig(state_dir=tmp_path),
        storage,
    )

    summary = await service.run_once(observed_at=now)

    assert summary.pruned_snapshots == 0
    assert summary.total_pruned == 0
