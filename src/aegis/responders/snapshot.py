from __future__ import annotations

import json
from collections.abc import Awaitable, Callable, Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path

from aegis.config.schema import PathsConfig, SnapshotResponderConfig
from aegis.models import ActionStatus, ActionSummary, ActionType, Incident
from aegis.responders.base import Responder, build_action_summary

type LogProvider = Callable[[Incident, int], Sequence[str] | Awaitable[Sequence[str]]]
type MetadataProvider = Callable[
    [Incident],
    Mapping[str, object] | None | Awaitable[Mapping[str, object] | None],
]


class SnapshotResponder(Responder):
    action_type = ActionType.SNAPSHOT

    def __init__(
        self,
        config: SnapshotResponderConfig,
        paths_config: PathsConfig,
        *,
        log_provider: LogProvider | None = None,
        metadata_provider: MetadataProvider | None = None,
    ) -> None:
        self._config = config
        self._paths_config = paths_config
        self._log_provider = log_provider
        self._metadata_provider = metadata_provider

    async def respond(self, incident: Incident) -> ActionSummary:
        if not self._config.enabled:
            return build_action_summary(
                action=self.action_type,
                status=ActionStatus.SKIPPED,
                detail="Snapshot responder is disabled.",
            )

        snapshot_path = self._build_snapshot_path(incident)
        snapshot_path.parent.mkdir(parents=True, exist_ok=True)

        payload = {
            "captured_at": datetime.now(tz=UTC).isoformat(),
            "incident": incident.model_dump(mode="json"),
            "recent_logs": list(await self._load_recent_logs(incident)),
        }
        container_metadata = await self._load_container_metadata(incident)
        if container_metadata is not None:
            payload["container_metadata"] = dict(container_metadata)

        snapshot_path.write_text(
            json.dumps(payload, indent=2, sort_keys=True),
            encoding="utf-8",
        )

        return build_action_summary(
            action=self.action_type,
            status=ActionStatus.EXECUTED,
            detail=str(snapshot_path),
        )

    def _build_snapshot_path(self, incident: Incident) -> Path:
        return self._paths_config.snapshot_dir / f"{incident.incident_id}.json"

    async def _load_recent_logs(self, incident: Incident) -> tuple[str, ...]:
        if self._log_provider is None:
            return ()

        resolved_logs = self._log_provider(incident, self._config.recent_log_lines)
        if isinstance(resolved_logs, Awaitable):
            log_lines = await resolved_logs
        else:
            log_lines = resolved_logs

        bounded_logs = tuple(str(line) for line in log_lines)
        if len(bounded_logs) <= self._config.recent_log_lines:
            return bounded_logs
        return bounded_logs[-self._config.recent_log_lines :]

    async def _load_container_metadata(
        self,
        incident: Incident,
    ) -> Mapping[str, object] | None:
        if not self._config.include_container_metadata or self._metadata_provider is None:
            return None

        resolved_metadata = self._metadata_provider(incident)
        if isinstance(resolved_metadata, Awaitable):
            metadata = await resolved_metadata
        else:
            metadata = resolved_metadata
        return metadata