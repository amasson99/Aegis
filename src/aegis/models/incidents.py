from __future__ import annotations

from datetime import datetime
from enum import StrEnum

from pydantic import Field, field_validator

from aegis.models.common import FrozenModel, ensure_utc_datetime
from aegis.models.events import NormalizedEvent


class SeverityLevel(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


_SEVERITY_ORDER = {
    SeverityLevel.LOW: 0,
    SeverityLevel.MEDIUM: 1,
    SeverityLevel.HIGH: 2,
    SeverityLevel.CRITICAL: 3,
}


class ActionType(StrEnum):
    ALERT_ONLY = "alert_only"
    BAN_IP = "ban_ip"
    SNAPSHOT = "snapshot"
    STOP_CONTAINER = "stop_container"


class ActionStatus(StrEnum):
    PENDING = "pending"
    EXECUTED = "executed"
    SKIPPED = "skipped"
    FAILED = "failed"


class ActionSummary(FrozenModel):
    action: ActionType
    status: ActionStatus = ActionStatus.PENDING
    detail: str | None = None
    acted_at: datetime | None = None

    @field_validator("acted_at")
    @classmethod
    def validate_acted_at(cls, value: datetime | None) -> datetime | None:
        if value is None:
            return None
        return ensure_utc_datetime(value)


class EvidenceSummary(FrozenModel):
    summary: str
    event_count: int = Field(default=1, ge=1)
    first_seen_at: datetime
    last_seen_at: datetime

    @field_validator("first_seen_at", "last_seen_at")
    @classmethod
    def validate_observed_window(cls, value: datetime) -> datetime:
        return ensure_utc_datetime(value)


class Incident(FrozenModel):
    incident_id: str
    created_at: datetime
    detector_name: str
    severity: SeverityLevel
    summary: str
    offending_ip: str | None = None
    container_id: str | None = None
    container_name: str | None = None
    evidence: tuple[NormalizedEvent, ...] = ()
    evidence_summary: EvidenceSummary | None = None
    actions: tuple[ActionSummary, ...] = ()

    @field_validator("created_at")
    @classmethod
    def validate_created_at(cls, value: datetime) -> datetime:
        return ensure_utc_datetime(value)

    @property
    def event_count(self) -> int:
        if self.evidence_summary is not None:
            return self.evidence_summary.event_count
        return len(self.evidence)


def severity_at_least(
    actual: SeverityLevel,
    minimum: SeverityLevel | str,
) -> bool:
    return _SEVERITY_ORDER[actual] >= _SEVERITY_ORDER[SeverityLevel(minimum)]
