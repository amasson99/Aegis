from __future__ import annotations

from datetime import datetime, timedelta

from aegis.config.schema import BruteForceDetectorConfig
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
from aegis.models import AuthOutcome, EventKind, Incident, NormalizedEvent


class BruteForceDetector(Detector):
    name = "bruteforce"
    event_kinds = frozenset({EventKind.AUTH_ATTEMPT, EventKind.HTTP_REQUEST})

    def __init__(
        self,
        config: BruteForceDetectorConfig,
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
        if not self._config.enabled or not self._is_failure_event(event):
            self._prune_state(event.observed_at)
            return ()

        offending_ip = self._offending_ip(event)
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
            summary=(
                f"{len(evidence)} failed authentication events within "
                f"{self._config.interval_seconds} seconds"
            ),
        )
        incident = build_incident(
            detector_name=self.name,
            severity=self._severity,
            summary=(
                f"Repeated failed authentication attempts detected from {offending_ip} "
                f"against {event.container_name}"
            ),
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

    @staticmethod
    def _is_failure_event(event: NormalizedEvent) -> bool:
        if event.kind is EventKind.AUTH_ATTEMPT and event.auth is not None:
            return event.auth.outcome is AuthOutcome.FAILURE
        if event.kind is EventKind.HTTP_REQUEST and event.request is not None:
            return event.request.status_code in {401, 403}
        return False

    @staticmethod
    def _offending_ip(event: NormalizedEvent) -> str | None:
        if event.auth is not None:
            return event.auth.client_ip
        if event.request is not None:
            return event.request.client_ip
        return None
