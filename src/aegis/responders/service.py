from __future__ import annotations

from collections.abc import Callable, Mapping

from aegis.config.schema import PathsConfig, RespondersConfig
from aegis.models import ActionStatus, Incident
from aegis.monitors import DockerMonitorClient
from aegis.responders.base import Responder, append_incident_action, build_action_summary
from aegis.responders.container_stop import ContainerStopResponder
from aegis.responders.firewall import FirewallResponder, FirewallRuleRecord
from aegis.responders.snapshot import SnapshotResponder


class ResponderService:
    def __init__(
        self,
        config: RespondersConfig,
        paths_config: PathsConfig,
        *,
        docker_client: DockerMonitorClient | None = None,
        responders: tuple[Responder, ...] | None = None,
    ) -> None:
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

    async def reconcile_startup(self) -> None:
        for responder in self._responders:
            await responder.reconcile_startup()

    async def process_incident(self, incident: Incident) -> Incident:
        current_incident = incident

        for responder in self._responders:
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
            if isinstance(responder, FirewallResponder):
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