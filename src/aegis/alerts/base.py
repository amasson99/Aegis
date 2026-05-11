from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class AlertMessage:
    subject: str
    body: str


class AlertTransport(ABC):
    name: str
    cooldown_seconds: int

    @property
    @abstractmethod
    def enabled(self) -> bool:
        """Return whether the transport is configured to send alerts."""

    @abstractmethod
    def send(self, message: AlertMessage) -> str | None:
        """Send an alert message using a blocking I/O implementation."""