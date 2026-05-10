from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta

from aegis.config.schema import ResourceSpikeDetectorConfig
from aegis.detectors.base import (
    DEFAULT_EVIDENCE_LIMIT,
    CooldownTracker,
    Detector,
    DetectorKey,
    build_incident,
    severity_from_name,
)
from aegis.models import EventKind, EvidenceSummary, Incident, NormalizedEvent


@dataclass(slots=True)
class ResourceSpikeState:
    first_seen_at: datetime
    last_seen_at: datetime
    event_count: int = 0
    evidence: list[NormalizedEvent] = field(default_factory=list)

    def add(self, event: NormalizedEvent, *, evidence_limit: int) -> None:
        self.last_seen_at = event.observed_at
        self.event_count += 1
        self.evidence.append(event)
        if len(self.evidence) > evidence_limit:
            self.evidence = self.evidence[-evidence_limit:]


class ResourceSpikeDetector(Detector):
    name = "resource_spike"
    event_kinds = frozenset({EventKind.RESOURCE_SAMPLE})

    def __init__(
        self,
        config: ResourceSpikeDetectorConfig,
        *,
        evidence_limit: int = DEFAULT_EVIDENCE_LIMIT,
    ) -> None:
        self._config = config
        self._cooldowns = CooldownTracker(timedelta(seconds=config.cooldown_seconds))
        self._evidence_limit = evidence_limit
        self._severity = severity_from_name(config.severity)
        self._states: dict[DetectorKey, ResourceSpikeState] = {}
        self._sustained = timedelta(seconds=config.sustained_seconds)

    def process_event(self, event: NormalizedEvent) -> tuple[Incident, ...]:
        if (
            not self._config.enabled
            or event.kind is not EventKind.RESOURCE_SAMPLE
            or event.resource is None
        ):
            self._cooldowns.prune(event.observed_at)
            return ()

        key = (event.container_id,)
        if not self._is_above_threshold(event):
            self._states.pop(key, None)
            self._cooldowns.prune(event.observed_at)
            return ()

        state = self._states.get(key)
        if state is None:
            state = ResourceSpikeState(
                first_seen_at=event.observed_at,
                last_seen_at=event.observed_at,
            )
            self._states[key] = state
        state.add(event, evidence_limit=self._evidence_limit)

        if state.last_seen_at - state.first_seen_at < self._sustained:
            self._cooldowns.prune(event.observed_at)
            return ()

        if self._cooldowns.is_on_cooldown(key, event.observed_at):
            self._cooldowns.prune(event.observed_at)
            return ()

        evidence = tuple(sorted(state.evidence, key=lambda sample: sample.observed_at))
        evidence_summary = EvidenceSummary(
            summary=(
                "CPU or memory usage stayed above configured thresholds for "
                f"{self._config.sustained_seconds} seconds"
            ),
            event_count=state.event_count,
            first_seen_at=state.first_seen_at,
            last_seen_at=state.last_seen_at,
        )
        incident = build_incident(
            detector_name=self.name,
            severity=self._severity,
            summary=f"Resource spike detected for {event.container_name}",
            offending_ip=None,
            container_id=event.container_id,
            container_name=event.container_name,
            evidence=evidence,
            evidence_summary=evidence_summary,
            evidence_limit=self._evidence_limit,
        )
        self._cooldowns.mark(key, event.observed_at)
        self._cooldowns.prune(event.observed_at)
        return (incident,)

    def _is_above_threshold(self, event: NormalizedEvent) -> bool:
        if event.resource is None:
            return False
        cpu_percent = event.resource.cpu_percent
        memory_percent = event.resource.memory_percent
        return bool(
            (cpu_percent is not None and cpu_percent >= self._config.cpu_threshold_percent)
            or (
                memory_percent is not None
                and memory_percent >= self._config.memory_threshold_percent
            )
        )
