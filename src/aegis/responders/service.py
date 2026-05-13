from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass

from aegis.config.schema import PathsConfig, RespondersConfig
from aegis.models import ActionStatus, ActionType, Incident
from aegis.monitors import DockerMonitorClient
from aegis.responders.base import Responder, append_incident_action, build_action_summary
from aegis.responders.container_stop import ContainerStopResponder
from aegis.responders.firewall import FirewallResponder, FirewallRuleRecord
from aegis.responders.snapshot import SnapshotResponder
from aegis.storage.logging import get_logger


@dataclass(frozen=True, slots=True)
class ResponderStartupStatus:
    action: ActionType
    responder_name: str
    available: bool
    detail: str | None = None


class ResponderService:
    def __init__(
        self,
        config: RespondersConfig,
        paths_config: PathsConfig,
        *,
        docker_client: DockerMonitorClient | None = None,
        responders: tuple[Responder, ...] | None = None,
    ) -> None:
        self._logger = get_logger(__name__)
        self._responders = responders or (
            SnapshotResponder(
                config.snapshot,
                paths_config,
                log_provider=(
                    self._load_recent_logs(docker_client) if docker_client is not None else None
                ),
                metadata_provider=(
                    self._load_container_metadata(docker_client)
                    if docker_client is not None
                    else None
                ),
            ),
            FirewallResponder(config.firewall),
            ContainerStopResponder(config.container_stop, docker_client),
        )
        self._startup_failures: dict[ActionType, str] = {}

    async def reconcile_startup(self) -> tuple[ResponderStartupStatus, ...]:
        statuses: list[ResponderStartupStatus] = []

        for responder in self._responders:
            try:
                await responder.reconcile_startup()
            except Exception as exc:
                detail = str(exc)
                self._startup_failures[responder.action_type] = detail
                self._logger.warning(
                    "responder.startup_unavailable",
                    action=responder.action_type.value,
                    error=detail,
                    responder=responder.__class__.__name__,
                )
                statuses.append(
                    ResponderStartupStatus(
                        action=responder.action_type,
                        responder_name=responder.__class__.__name__,
                        available=False,
                        detail=detail,
                    )
                )
            else:
                self._startup_failures.pop(responder.action_type, None)
                statuses.append(
                    ResponderStartupStatus(
                        action=responder.action_type,
                        responder_name=responder.__class__.__name__,
                        available=True,
                    )
                )

        return tuple(statuses)

    async def process_incident(self, incident: Incident) -> Incident:
        current_incident = incident

        for responder in self._responders:
            startup_failure = self._startup_failures.get(responder.action_type)
            if startup_failure is not None:
                action = build_action_summary(
                    action=responder.action_type,
                    status=ActionStatus.SKIPPED,
                    detail=(
                        "Responder unavailable during startup capability checks: "
                        f"{startup_failure}"
                    ),
                )
                current_incident = append_incident_action(current_incident, action)
                continue

            try:
                action = await responder.respond(current_incident)
            except Exception as exc:
                action = build_action_summary(
                    action=responder.action_type,
                    status=ActionStatus.FAILED,
                    detail=str(exc),
                )
            current_incident = append_incident_action(current_incident, action)

        return current_incident

    def active_bans(self) -> tuple[FirewallRuleRecord, ...]:
        bans: list[FirewallRuleRecord] = []
        for responder in self._responders:
            if (
                isinstance(responder, FirewallResponder)
                and responder.action_type not in self._startup_failures
            ):
                bans.extend(responder.active_bans())
        return tuple(bans)

    @staticmethod
    def _load_recent_logs(
        docker_client: DockerMonitorClient,
    ) -> Callable[[Incident, int], tuple[str, ...]]:
        def provider(incident: Incident, limit: int) -> tuple[str, ...]:
            if incident.container_id is None:
                return ()
            return docker_client.get_recent_logs(incident.container_id, limit)

        return provider

    @staticmethod
    def _load_container_metadata(
        docker_client: DockerMonitorClient,
    ) -> Callable[[Incident], Mapping[str, object] | None]:
        def provider(incident: Incident) -> Mapping[str, object] | None:
            if incident.container_id is None:
                return None
            return docker_client.get_container_metadata(incident.container_id)

        return provider