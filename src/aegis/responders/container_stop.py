from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Protocol

from aegis.config.schema import ContainerStopResponderConfig
from aegis.detectors.base import CooldownTracker
from aegis.models import ActionStatus, ActionSummary, ActionType, Incident, severity_at_least
from aegis.responders.base import Responder, build_action_summary


class ContainerController(Protocol):
    def stop_container(self, container_id: str, *, timeout: int = 5) -> None: ...


class ContainerStopResponder(Responder):
    action_type = ActionType.STOP_CONTAINER

    def __init__(
        self,
        config: ContainerStopResponderConfig,
        docker_client: ContainerController | None,
    ) -> None:
        self._config = config
        self._docker_client = docker_client
        self._cooldown_tracker = CooldownTracker(
            duration=timedelta(seconds=config.cooldown_seconds)
        )

    async def respond(self, incident: Incident) -> ActionSummary:
        if not self._config.enabled:
            return build_action_summary(
                action=self.action_type,
                status=ActionStatus.SKIPPED,
                detail="Container stop responder is disabled.",
            )
        if incident.container_id is None:
            return build_action_summary(
                action=self.action_type,
                status=ActionStatus.SKIPPED,
                detail="Incident does not target a container.",
            )
        if not severity_at_least(incident.severity, self._config.minimum_severity):
            return build_action_summary(
                action=self.action_type,
                status=ActionStatus.SKIPPED,
                detail="Incident severity is below the container stop threshold.",
            )
        if self._docker_client is None:
            return build_action_summary(
                action=self.action_type,
                status=ActionStatus.SKIPPED,
                detail="Docker client is unavailable.",
            )

        acted_at = datetime.now(tz=UTC)
        cooldown_key = (incident.container_id,)
        self._cooldown_tracker.prune(acted_at)
        if self._cooldown_tracker.is_on_cooldown(cooldown_key, acted_at):
            return build_action_summary(
                action=self.action_type,
                status=ActionStatus.SKIPPED,
                detail="Container stop is on cooldown.",
                acted_at=acted_at,
            )

        self._docker_client.stop_container(incident.container_id, timeout=5)
        self._cooldown_tracker.mark(cooldown_key, acted_at)
        return build_action_summary(
            action=self.action_type,
            status=ActionStatus.EXECUTED,
            detail=incident.container_id,
            acted_at=acted_at,
        )