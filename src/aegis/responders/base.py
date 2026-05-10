from __future__ import annotations

from abc import ABC, abstractmethod
from datetime import UTC, datetime

from aegis.models import ActionStatus, ActionSummary, ActionType, Incident


class Responder(ABC):
    action_type: ActionType

    async def reconcile_startup(self) -> None:
        return None

    @abstractmethod
    async def respond(self, incident: Incident) -> ActionSummary:
        """Execute one guarded response for an incident."""


def build_action_summary(
    *,
    action: ActionType,
    status: ActionStatus,
    detail: str | None = None,
    acted_at: datetime | None = None,
) -> ActionSummary:
    return ActionSummary(
        action=action,
        status=status,
        detail=detail,
        acted_at=acted_at or datetime.now(tz=UTC),
    )


def append_incident_action(incident: Incident, action: ActionSummary) -> Incident:
    return incident.model_copy(update={"actions": (*incident.actions, action)})