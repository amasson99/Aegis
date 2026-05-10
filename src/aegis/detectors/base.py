from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from uuid import uuid4

from aegis.models import EventKind, EvidenceSummary, Incident, NormalizedEvent, SeverityLevel

type DetectorKey = tuple[str, ...]
DEFAULT_EVIDENCE_LIMIT = 10


class Detector(ABC):
    name: str
    event_kinds: frozenset[EventKind]

    @abstractmethod
    def process_event(self, event: NormalizedEvent) -> tuple[Incident, ...]:
        """Consume one event and emit zero or more incidents."""


@dataclass(slots=True)
class SlidingEventWindow:
    interval: timedelta
    events: list[NormalizedEvent] = field(default_factory=list)
    last_seen_at: datetime | None = None

    def add(self, event: NormalizedEvent) -> tuple[int, int]:
        self.prune(event.observed_at)
        previous_count = len(self.events)
        self.events.append(event)
        if self.last_seen_at is None or event.observed_at > self.last_seen_at:
            self.last_seen_at = event.observed_at
        return previous_count, len(self.events)

    def prune(self, observed_at: datetime) -> None:
        cutoff = observed_at - self.interval
        self.events = [event for event in self.events if event.observed_at >= cutoff]

    def snapshot(self, observed_at: datetime) -> tuple[NormalizedEvent, ...]:
        self.prune(observed_at)
        return tuple(sorted(self.events, key=lambda event: event.observed_at))


@dataclass(slots=True)
class CooldownTracker:
    duration: timedelta
    last_emitted_at: dict[DetectorKey, datetime] = field(default_factory=dict)

    def is_on_cooldown(self, key: DetectorKey, observed_at: datetime) -> bool:
        if self.duration <= timedelta(0):
            return False

        last_emitted_at = self.last_emitted_at.get(key)
        if last_emitted_at is None:
            return False
        return observed_at < last_emitted_at + self.duration

    def mark(self, key: DetectorKey, observed_at: datetime) -> None:
        if self.duration <= timedelta(0):
            return
        self.last_emitted_at[key] = observed_at

    def prune(self, observed_at: datetime) -> None:
        if self.duration <= timedelta(0):
            self.last_emitted_at.clear()
            return

        cutoff = observed_at - self.duration
        expired_keys = [
            key
            for key, last_emitted_at in self.last_emitted_at.items()
            if last_emitted_at <= cutoff
        ]
        for key in expired_keys:
            del self.last_emitted_at[key]


def bounded_evidence(
    events: tuple[NormalizedEvent, ...],
    *,
    evidence_limit: int = DEFAULT_EVIDENCE_LIMIT,
) -> tuple[NormalizedEvent, ...]:
    if len(events) <= evidence_limit:
        return events
    return events[-evidence_limit:]


def severity_from_name(name: str) -> SeverityLevel:
    return SeverityLevel(name)


def build_evidence_summary(
    events: tuple[NormalizedEvent, ...],
    *,
    summary: str,
) -> EvidenceSummary:
    ordered_events = tuple(sorted(events, key=lambda event: event.observed_at))
    if not ordered_events:
        raise ValueError("Evidence summary requires at least one event")

    return EvidenceSummary(
        summary=summary,
        event_count=len(ordered_events),
        first_seen_at=ordered_events[0].observed_at,
        last_seen_at=ordered_events[-1].observed_at,
    )


def build_incident(
    *,
    detector_name: str,
    severity: SeverityLevel,
    summary: str,
    offending_ip: str | None,
    container_id: str,
    container_name: str,
    evidence: tuple[NormalizedEvent, ...],
    evidence_summary: EvidenceSummary,
    evidence_limit: int = DEFAULT_EVIDENCE_LIMIT,
) -> Incident:
    return Incident(
        incident_id=f"{detector_name}-{uuid4()}",
        created_at=evidence_summary.last_seen_at,
        detector_name=detector_name,
        severity=severity,
        summary=summary,
        offending_ip=offending_ip,
        container_id=container_id,
        container_name=container_name,
        evidence=bounded_evidence(evidence, evidence_limit=evidence_limit),
        evidence_summary=evidence_summary,
    )
