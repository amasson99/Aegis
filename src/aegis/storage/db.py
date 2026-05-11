from __future__ import annotations

import sqlite3
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path

from aegis.models import Incident
from aegis.models.common import ensure_utc_datetime


def _serialize_datetime(value: datetime) -> str:
    return ensure_utc_datetime(value).isoformat()


def _deserialize_datetime(value: object) -> datetime:
    if not isinstance(value, str):
        raise TypeError(f"Expected ISO timestamp string, got {type(value)!r}")
    return ensure_utc_datetime(datetime.fromisoformat(value).astimezone(UTC))


class AlertDeliveryStatus(StrEnum):
    DELIVERED = "delivered"
    FAILED = "failed"
    SKIPPED = "skipped"


@dataclass(frozen=True, slots=True)
class BanRecord:
    display_name: str
    offending_ip: str
    incident_id: str
    expires_at: datetime
    created_at: datetime
    last_seen_at: datetime
    active: bool = True
    lifted_at: datetime | None = None


@dataclass(frozen=True, slots=True)
class AlertDeliveryRecord:
    incident_id: str
    transport: str
    cooldown_key: str
    status: AlertDeliveryStatus
    attempted_at: datetime
    detail: str | None = None
    response_payload: str | None = None


class SQLiteDatabase:
    def __init__(self, database_path: Path) -> None:
        self._database_path = database_path

    @property
    def database_path(self) -> Path:
        return self._database_path

    def initialize(self) -> None:
        self._database_path.parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as connection:
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS incidents (
                    incident_id TEXT PRIMARY KEY,
                    created_at TEXT NOT NULL,
                    detector_name TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    offending_ip TEXT,
                    container_id TEXT,
                    container_name TEXT,
                    event_count INTEGER NOT NULL,
                    payload_json TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_incidents_created_at
                    ON incidents(created_at);
                CREATE INDEX IF NOT EXISTS idx_incidents_severity
                    ON incidents(severity);
                CREATE INDEX IF NOT EXISTS idx_incidents_offending_ip
                    ON incidents(offending_ip);
                CREATE INDEX IF NOT EXISTS idx_incidents_container_id
                    ON incidents(container_id);

                CREATE TABLE IF NOT EXISTS bans (
                    ban_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    display_name TEXT NOT NULL,
                    offending_ip TEXT NOT NULL,
                    incident_id TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    last_seen_at TEXT NOT NULL,
                    active INTEGER NOT NULL CHECK (active IN (0, 1)),
                    lifted_at TEXT
                );

                CREATE INDEX IF NOT EXISTS idx_bans_display_name_active
                    ON bans(display_name, active);
                CREATE INDEX IF NOT EXISTS idx_bans_offending_ip_active
                    ON bans(offending_ip, active);
                CREATE INDEX IF NOT EXISTS idx_bans_active_expires_at
                    ON bans(active, expires_at);

                CREATE TABLE IF NOT EXISTS alert_deliveries (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    incident_id TEXT NOT NULL,
                    transport TEXT NOT NULL,
                    cooldown_key TEXT NOT NULL,
                    status TEXT NOT NULL,
                    attempted_at TEXT NOT NULL,
                    detail TEXT,
                    response_payload TEXT,
                    FOREIGN KEY (incident_id) REFERENCES incidents(incident_id)
                        ON DELETE CASCADE
                );

                CREATE INDEX IF NOT EXISTS idx_alert_deliveries_lookup
                    ON alert_deliveries(transport, cooldown_key, status, attempted_at DESC);
                CREATE INDEX IF NOT EXISTS idx_alert_deliveries_incident_id
                    ON alert_deliveries(incident_id);
                """
            )

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        connection = sqlite3.connect(self._database_path)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        try:
            yield connection
            connection.commit()
        finally:
            connection.close()


class IncidentRepository:
    def __init__(self, database: SQLiteDatabase) -> None:
        self._database = database

    def upsert_incident(self, incident: Incident) -> None:
        payload_json = incident.model_dump_json()
        with self._database.connect() as connection:
            connection.execute(
                """
                INSERT INTO incidents (
                    incident_id,
                    created_at,
                    detector_name,
                    severity,
                    summary,
                    offending_ip,
                    container_id,
                    container_name,
                    event_count,
                    payload_json
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(incident_id) DO UPDATE SET
                    created_at = excluded.created_at,
                    detector_name = excluded.detector_name,
                    severity = excluded.severity,
                    summary = excluded.summary,
                    offending_ip = excluded.offending_ip,
                    container_id = excluded.container_id,
                    container_name = excluded.container_name,
                    event_count = excluded.event_count,
                    payload_json = excluded.payload_json
                """,
                (
                    incident.incident_id,
                    _serialize_datetime(incident.created_at),
                    incident.detector_name,
                    incident.severity.value,
                    incident.summary,
                    incident.offending_ip,
                    incident.container_id,
                    incident.container_name,
                    incident.event_count,
                    payload_json,
                ),
            )

    def get_incident(self, incident_id: str) -> Incident | None:
        with self._database.connect() as connection:
            row = connection.execute(
                "SELECT payload_json FROM incidents WHERE incident_id = ?",
                (incident_id,),
            ).fetchone()

        if row is None:
            return None

        payload = row["payload_json"]
        if not isinstance(payload, str):
            raise TypeError("Persisted incident payload must be a JSON string")
        return Incident.model_validate_json(payload)

    def prune_before(self, created_before: datetime) -> int:
        with self._database.connect() as connection:
            cursor = connection.execute(
                "DELETE FROM incidents WHERE created_at < ?",
                (_serialize_datetime(created_before),),
            )
        return cursor.rowcount


class BanRepository:
    def __init__(self, database: SQLiteDatabase) -> None:
        self._database = database

    def sync_active_bans(
        self,
        bans: Sequence[BanRecord],
        *,
        observed_at: datetime,
    ) -> None:
        observed_at_value = _serialize_datetime(observed_at)
        with self._database.connect() as connection:
            for ban in bans:
                existing = connection.execute(
                    """
                    SELECT ban_id
                    FROM bans
                    WHERE display_name = ? AND active = 1
                    ORDER BY ban_id DESC
                    LIMIT 1
                    """,
                    (ban.display_name,),
                ).fetchone()
                if existing is None:
                    connection.execute(
                        """
                        INSERT INTO bans (
                            display_name,
                            offending_ip,
                            incident_id,
                            created_at,
                            expires_at,
                            last_seen_at,
                            active,
                            lifted_at
                        )
                        VALUES (?, ?, ?, ?, ?, ?, 1, NULL)
                        """,
                        (
                            ban.display_name,
                            ban.offending_ip,
                            ban.incident_id,
                            _serialize_datetime(ban.created_at),
                            _serialize_datetime(ban.expires_at),
                            _serialize_datetime(ban.last_seen_at),
                        ),
                    )
                    continue

                connection.execute(
                    """
                    UPDATE bans
                    SET offending_ip = ?,
                        incident_id = ?,
                        expires_at = ?,
                        last_seen_at = ?,
                        active = 1,
                        lifted_at = NULL
                    WHERE ban_id = ?
                    """,
                    (
                        ban.offending_ip,
                        ban.incident_id,
                        _serialize_datetime(ban.expires_at),
                        _serialize_datetime(ban.last_seen_at),
                        existing["ban_id"],
                    ),
                )

            display_names = tuple(ban.display_name for ban in bans)
            if display_names:
                placeholders = ", ".join("?" for _ in display_names)
                connection.execute(
                    f"""
                    UPDATE bans
                    SET active = 0,
                        lifted_at = ?
                    WHERE active = 1
                      AND display_name NOT IN ({placeholders})
                    """,
                    (observed_at_value, *display_names),
                )
            else:
                connection.execute(
                    """
                    UPDATE bans
                    SET active = 0,
                        lifted_at = ?
                    WHERE active = 1
                    """,
                    (observed_at_value,),
                )

    def list_bans(self, *, active_only: bool | None = None) -> tuple[BanRecord, ...]:
        query = (
            "SELECT display_name, offending_ip, incident_id, created_at, expires_at, "
            "last_seen_at, active, lifted_at FROM bans"
        )
        parameters: tuple[object, ...] = ()
        if active_only is not None:
            query += " WHERE active = ?"
            parameters = (1 if active_only else 0,)
        query += " ORDER BY created_at ASC, ban_id ASC"

        with self._database.connect() as connection:
            rows = connection.execute(query, parameters).fetchall()

        return tuple(self._row_to_ban(row) for row in rows)

    def prune_inactive_before(self, cutoff: datetime) -> int:
        with self._database.connect() as connection:
            cursor = connection.execute(
                """
                DELETE FROM bans
                WHERE active = 0
                  AND COALESCE(lifted_at, expires_at) < ?
                """,
                (_serialize_datetime(cutoff),),
            )
        return cursor.rowcount

    @staticmethod
    def _row_to_ban(row: sqlite3.Row) -> BanRecord:
        return BanRecord(
            display_name=str(row["display_name"]),
            offending_ip=str(row["offending_ip"]),
            incident_id=str(row["incident_id"]),
            expires_at=_deserialize_datetime(row["expires_at"]),
            created_at=_deserialize_datetime(row["created_at"]),
            last_seen_at=_deserialize_datetime(row["last_seen_at"]),
            active=bool(row["active"]),
            lifted_at=(
                _deserialize_datetime(row["lifted_at"])
                if row["lifted_at"] is not None
                else None
            ),
        )


class AlertDeliveryRepository:
    def __init__(self, database: SQLiteDatabase) -> None:
        self._database = database

    def record_delivery(self, delivery: AlertDeliveryRecord) -> None:
        with self._database.connect() as connection:
            connection.execute(
                """
                INSERT INTO alert_deliveries (
                    incident_id,
                    transport,
                    cooldown_key,
                    status,
                    attempted_at,
                    detail,
                    response_payload
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    delivery.incident_id,
                    delivery.transport,
                    delivery.cooldown_key,
                    delivery.status.value,
                    _serialize_datetime(delivery.attempted_at),
                    delivery.detail,
                    delivery.response_payload,
                ),
            )

    def last_successful_delivery(
        self,
        *,
        transport: str,
        cooldown_key: str,
    ) -> datetime | None:
        with self._database.connect() as connection:
            row = connection.execute(
                """
                SELECT attempted_at
                FROM alert_deliveries
                WHERE transport = ?
                  AND cooldown_key = ?
                  AND status = ?
                ORDER BY attempted_at DESC, id DESC
                LIMIT 1
                """,
                (transport, cooldown_key, AlertDeliveryStatus.DELIVERED.value),
            ).fetchone()

        if row is None:
            return None
        return _deserialize_datetime(row["attempted_at"])

    def list_deliveries(
        self,
        *,
        incident_id: str | None = None,
    ) -> tuple[AlertDeliveryRecord, ...]:
        query = (
            "SELECT incident_id, transport, cooldown_key, status, attempted_at, detail, "
            "response_payload FROM alert_deliveries"
        )
        parameters: tuple[object, ...] = ()
        if incident_id is not None:
            query += " WHERE incident_id = ?"
            parameters = (incident_id,)
        query += " ORDER BY attempted_at ASC, id ASC"

        with self._database.connect() as connection:
            rows = connection.execute(query, parameters).fetchall()

        return tuple(self._row_to_delivery(row) for row in rows)

    def prune_before(self, attempted_before: datetime) -> int:
        with self._database.connect() as connection:
            cursor = connection.execute(
                "DELETE FROM alert_deliveries WHERE attempted_at < ?",
                (_serialize_datetime(attempted_before),),
            )
        return cursor.rowcount

    @staticmethod
    def _row_to_delivery(row: sqlite3.Row) -> AlertDeliveryRecord:
        return AlertDeliveryRecord(
            incident_id=str(row["incident_id"]),
            transport=str(row["transport"]),
            cooldown_key=str(row["cooldown_key"]),
            status=AlertDeliveryStatus(str(row["status"])),
            attempted_at=_deserialize_datetime(row["attempted_at"]),
            detail=str(row["detail"]) if row["detail"] is not None else None,
            response_payload=(
                str(row["response_payload"])
                if row["response_payload"] is not None
                else None
            ),
        )


class SQLiteStorage:
    def __init__(self, database_path: Path) -> None:
        self._database = SQLiteDatabase(database_path)
        self._database.initialize()
        self.incidents = IncidentRepository(self._database)
        self.bans = BanRepository(self._database)
        self.alert_deliveries = AlertDeliveryRepository(self._database)

    @property
    def database_path(self) -> Path:
        return self._database.database_path