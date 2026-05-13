from __future__ import annotations

import asyncio
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from typing import Protocol

from aegis.models import Incident
from aegis.storage.db import BanRecord, SQLiteStorage
from aegis.storage.logging import get_logger


class BanSnapshotRecord(Protocol):
    @property
    def display_name(self) -> str: ...

    @property
    def offending_ip(self) -> str: ...

    @property
    def incident_id(self) -> str: ...

    @property
    def expires_at(self) -> datetime: ...

    @property
    def created_at(self) -> datetime | None: ...


type BanSnapshotProvider = Callable[[], Sequence[BanSnapshotRecord]]


class PersistenceService:
    def __init__(
        self,
        storage: SQLiteStorage,
        *,
        ban_snapshot_provider: BanSnapshotProvider | None = None,
    ) -> None:
        self._storage = storage
        self._ban_snapshot_provider = ban_snapshot_provider
        self._logger = get_logger(__name__)

    async def reconcile_startup(self) -> None:
        await asyncio.to_thread(self._sync_bans)

    async def persist_incident(self, incident: Incident) -> None:
        await asyncio.to_thread(self._persist_incident_sync, incident)

    def _persist_incident_sync(self, incident: Incident) -> None:
        self._storage.incidents.upsert_incident(incident)
        self._sync_bans()

    def _sync_bans(self) -> None:
        if self._ban_snapshot_provider is None:
            return

        observed_at = datetime.now(tz=UTC)
        try:
            active_bans = tuple(
                self._to_ban_record(record, observed_at) for record in self._ban_snapshot_provider()
            )
        except Exception as exc:
            self._logger.warning(
                "storage.ban_sync.skipped",
                error=str(exc),
            )
            return
        self._storage.bans.sync_active_bans(active_bans, observed_at=observed_at)

    @staticmethod
    def _to_ban_record(record: BanSnapshotRecord, observed_at: datetime) -> BanRecord:
        created_at = record.created_at or observed_at
        return BanRecord(
            display_name=record.display_name,
            offending_ip=record.offending_ip,
            incident_id=record.incident_id,
            expires_at=record.expires_at,
            created_at=created_at,
            last_seen_at=observed_at,
        )
