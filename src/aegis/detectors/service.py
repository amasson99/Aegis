from __future__ import annotations

from collections import defaultdict

from aegis.config.schema import DetectorsConfig
from aegis.detectors.base import Detector
from aegis.detectors.bruteforce import BruteForceDetector
from aegis.detectors.request_flood import RequestFloodDetector
from aegis.detectors.resource_spike import ResourceSpikeDetector
from aegis.detectors.user_agent import SuspiciousUserAgentDetector
from aegis.models import EventKind, Incident, NormalizedEvent


class DetectorService:
    def __init__(self, config: DetectorsConfig) -> None:
        detectors: tuple[Detector, ...] = (
            BruteForceDetector(config.bruteforce),
            RequestFloodDetector(config.request_flood),
            SuspiciousUserAgentDetector(config.suspicious_user_agent),
            ResourceSpikeDetector(config.resource_spike),
        )
        routes: dict[EventKind, list[Detector]] = defaultdict(list)
        for detector in detectors:
            for event_kind in detector.event_kinds:
                routes[event_kind].append(detector)

        self._routes = {
            event_kind: tuple(registered_detectors)
            for event_kind, registered_detectors in routes.items()
        }

    def process_event(self, event: NormalizedEvent) -> tuple[Incident, ...]:
        incidents: list[Incident] = []
        for detector in self._routes.get(event.kind, ()):
            incidents.extend(detector.process_event(event))
        return tuple(incidents)
