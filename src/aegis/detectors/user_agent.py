from __future__ import annotations

from datetime import timedelta

from aegis.config.schema import SuspiciousUserAgentDetectorConfig
from aegis.detectors.base import (
    CooldownTracker,
    Detector,
    DetectorKey,
    build_evidence_summary,
    build_incident,
    severity_from_name,
)
from aegis.models import EventKind, Incident, NormalizedEvent


class SuspiciousUserAgentDetector(Detector):
    name = "suspicious_user_agent"
    event_kinds = frozenset({EventKind.HTTP_REQUEST})

    def __init__(self, config: SuspiciousUserAgentDetectorConfig) -> None:
        self._config = config
        self._cooldowns = CooldownTracker(timedelta(seconds=config.cooldown_seconds))
        self._severity = severity_from_name(config.severity)
        self._signatures = tuple(
            signature.strip().lower() for signature in config.signatures if signature.strip()
        )

    def process_event(self, event: NormalizedEvent) -> tuple[Incident, ...]:
        if (
            not self._config.enabled
            or event.kind is not EventKind.HTTP_REQUEST
            or event.request is None
        ):
            self._cooldowns.prune(event.observed_at)
            return ()

        offending_ip = event.request.client_ip
        user_agent = event.request.user_agent
        if offending_ip is None or user_agent is None:
            self._cooldowns.prune(event.observed_at)
            return ()

        matched_signature = self._match_signature(user_agent)
        if matched_signature is None:
            self._cooldowns.prune(event.observed_at)
            return ()

        key: DetectorKey = (event.container_id, offending_ip, matched_signature)
        if self._cooldowns.is_on_cooldown(key, event.observed_at):
            self._cooldowns.prune(event.observed_at)
            return ()

        evidence = (event,)
        evidence_summary = build_evidence_summary(
            evidence,
            summary=f"User agent matched suspicious signature '{matched_signature}'",
        )
        incident = build_incident(
            detector_name=self.name,
            severity=self._severity,
            summary=(
                f"Suspicious user agent '{matched_signature}' detected from {offending_ip} "
                f"against {event.container_name}"
            ),
            offending_ip=offending_ip,
            container_id=event.container_id,
            container_name=event.container_name,
            evidence=evidence,
            evidence_summary=evidence_summary,
        )
        self._cooldowns.mark(key, event.observed_at)
        self._cooldowns.prune(event.observed_at)
        return (incident,)

    def _match_signature(self, user_agent: str) -> str | None:
        normalized_user_agent = user_agent.lower()
        for signature in self._signatures:
            if signature in normalized_user_agent:
                return signature
        return None
