"""Detectors for turning normalized events into incidents."""

from aegis.detectors.base import Detector
from aegis.detectors.bruteforce import BruteForceDetector
from aegis.detectors.request_flood import RequestFloodDetector
from aegis.detectors.resource_spike import ResourceSpikeDetector
from aegis.detectors.service import DetectorService
from aegis.detectors.user_agent import SuspiciousUserAgentDetector

__all__ = [
    "BruteForceDetector",
    "Detector",
    "DetectorService",
    "RequestFloodDetector",
    "ResourceSpikeDetector",
    "SuspiciousUserAgentDetector",
]
