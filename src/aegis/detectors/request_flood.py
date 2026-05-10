from __future__ import annotations

from datetime import datetime, timedelta

from aegis.config.schema import RequestFloodDetectorConfig
from aegis.detectors.base import (
    DEFAULT_EVIDENCE_LIMIT,
    CooldownTracker,
    Detector,
    DetectorKey,
    SlidingEventWindow,
    build_evidence_summary,
    build_incident,
    severity_from_name,
)
from aegis.models import EventKind, Incident, NormalizedEvent


class RequestFloodDetector(Detector):
    name = "request_flood"
    event_kinds = frozenset({EventKind.HTTP_REQUEST})

    def __init__(
        self,
        config: RequestFloodDetectorConfig,
        *,
        evidence_limit: int = DEFAULT_EVIDENCE_LIMIT,
    ) -> None:
        self._config = config
        self._cooldowns = CooldownTracker(timedelta(seconds=config.cooldown_seconds))
        self._evidence_limit = evidence_limit
        self._interval = timedelta(seconds=config.interval_seconds)
        self._severity = severity_from_name(config.severity)
        self._windows: dict[DetectorKey, SlidingEventWindow] = {}

    def process_event(self, event: NormalizedEvent) -> tuple[Incident, ...]:
        if (
            not self._config.enabled
            or event.kind is not EventKind.HTTP_REQUEST
            or event.request is None
        ):
            self._prune_state(event.observed_at)
            return ()

        offending_ip = event.request.client_ip
        if offending_ip is None:
            self._prune_state(event.observed_at)
            return ()

        key = (event.container_id, offending_ip)
        window = self._windows.setdefault(key, SlidingEventWindow(interval=self._interval))
        _, current_count = window.add(event)

        if current_count < self._config.threshold:
            self._prune_state(event.observed_at)
            return ()

        if self._cooldowns.is_on_cooldown(key, event.observed_at):
            self._prune_state(event.observed_at)
            return ()

        evidence = window.snapshot(event.observed_at)
        evidence_summary = build_evidence_summary(
            evidence,
            summary=f"{len(evidence)} requests within {self._config.interval_seconds} seconds",
        )
        incident = build_incident(
            detector_name=self.name,
            severity=self._severity,
            summary=(f"Request flood detected from {offending_ip} against {event.container_name}"),
            offending_ip=offending_ip,
            container_id=event.container_id,
            container_name=event.container_name,
            evidence=evidence,
            evidence_summary=evidence_summary,
            evidence_limit=self._evidence_limit,
        )
        self._cooldowns.mark(key, event.observed_at)
        self._prune_state(event.observed_at)
        return (incident,)

    def _prune_state(self, observed_at: datetime) -> None:
        self._cooldowns.prune(observed_at)
        removable_keys: list[DetectorKey] = []
        for key, window in self._windows.items():
            window.prune(observed_at)
            if not window.events and not self._cooldowns.is_on_cooldown(key, observed_at):
                removable_keys.append(key)

        for key in removable_keys:
            del self._windows[key]
