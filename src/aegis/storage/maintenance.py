from __future__ import annotations

import asyncio
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

from aegis.config.schema import PathsConfig, RetentionConfig
from aegis.storage.db import SQLiteStorage


@dataclass(frozen=True, slots=True)
class RetentionMaintenanceSummary:
    observed_at: datetime
    pruned_incidents: int
    pruned_bans: int
    pruned_alert_deliveries: int
    pruned_snapshots: int

    @property
    def total_pruned(self) -> int:
        return (
            self.pruned_incidents
            + self.pruned_bans
            + self.pruned_alert_deliveries
            + self.pruned_snapshots
        )


class RetentionMaintenanceService:
    def __init__(
        self,
        retention_config: RetentionConfig,
        paths_config: PathsConfig,
        storage: SQLiteStorage,
    ) -> None:
        self._retention_config = retention_config
        self._paths_config = paths_config
        self._storage = storage

    async def run_once(
        self,
        *,
        observed_at: datetime | None = None,
    ) -> RetentionMaintenanceSummary:
        now = observed_at or datetime.now(tz=UTC)
        incident_cutoff = now - timedelta(days=self._retention_config.incident_log_days)
        ban_cutoff = now - timedelta(days=self._retention_config.ban_history_days)
        alert_cutoff = now - timedelta(days=self._retention_config.alert_history_days)
        snapshot_cutoff = now - timedelta(days=self._retention_config.incident_snapshot_days)

        pruned_incidents = await asyncio.to_thread(
            self._storage.incidents.prune_before,
            incident_cutoff,
        )
        pruned_bans = await asyncio.to_thread(
            self._storage.bans.prune_inactive_before,
            ban_cutoff,
        )
        pruned_alert_deliveries = await asyncio.to_thread(
            self._storage.alert_deliveries.prune_before,
            alert_cutoff,
        )
        pruned_snapshots = await asyncio.to_thread(
            self._prune_snapshot_files,
            snapshot_cutoff,
        )

        return RetentionMaintenanceSummary(
            observed_at=now,
            pruned_incidents=pruned_incidents,
            pruned_bans=pruned_bans,
            pruned_alert_deliveries=pruned_alert_deliveries,
            pruned_snapshots=pruned_snapshots,
        )

    def _prune_snapshot_files(self, cutoff: datetime) -> int:
        snapshot_dir = self._paths_config.snapshot_dir
        if not snapshot_dir.exists():
            return 0

        pruned = 0
        for snapshot_path in snapshot_dir.glob("*.json"):
            if not snapshot_path.is_file():
                continue
            if self._file_modified_at(snapshot_path) >= cutoff:
                continue
            try:
                snapshot_path.unlink()
            except FileNotFoundError:
                continue
            pruned += 1
        return pruned

    @staticmethod
    def _file_modified_at(path: Path) -> datetime:
        return datetime.fromtimestamp(path.stat().st_mtime, tz=UTC)
