from __future__ import annotations

import asyncio
import os
from collections.abc import Coroutine, Iterator, Mapping
from contextlib import suppress
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Final

import docker  # type: ignore[import-untyped]
from docker.errors import DockerException, NotFound  # type: ignore[import-untyped]

from aegis.config.schema import DockerMonitorConfig, MonitorsConfig
from aegis.models import (
    EventKind,
    LifecycleAction,
    LifecycleContext,
    NormalizedEvent,
    ResourceContext,
    SourceStream,
)
from aegis.storage.logging import get_logger

DEFAULT_WINDOWS_DOCKER_ENDPOINT: Final[str] = "npipe:////./pipe/docker_engine"
_ITERATOR_SENTINEL: Final[object] = object()
_HEALTH_STATUS_PREFIX: Final[str] = "health_status"
_REGISTER_ACTIONS: Final[frozenset[LifecycleAction]] = frozenset(
    {LifecycleAction.START, LifecycleAction.RESTART}
)
_UNREGISTER_ACTIONS: Final[frozenset[LifecycleAction]] = frozenset(
    {LifecycleAction.STOP, LifecycleAction.DIE, LifecycleAction.KILL}
)


class DockerMonitorError(RuntimeError):
    """Raised when the Docker-backed monitor runtime cannot start."""


@dataclass(frozen=True, slots=True)
class ContainerTarget:
    container_id: str
    container_name: str
    labels: dict[str, str]


@dataclass(slots=True)
class ManagedContainer:
    target: ContainerTarget
    stdout_task: asyncio.Task[None] | None = None
    stderr_task: asyncio.Task[None] | None = None


def resolve_docker_endpoint(config: DockerMonitorConfig) -> str | None:
    if config.endpoint is not None:
        return config.endpoint

    docker_host = os.environ.get("DOCKER_HOST")
    if docker_host:
        return docker_host

    if os.name == "nt":
        return DEFAULT_WINDOWS_DOCKER_ENDPOINT

    return None


def _matches_label_expression(labels: Mapping[str, str], expression: str) -> bool:
    key, separator, expected = expression.partition("=")
    if not separator:
        return key in labels
    return labels.get(key) == expected


def should_monitor_container(target: ContainerTarget, config: DockerMonitorConfig) -> bool:
    if config.include_names and target.container_name not in config.include_names:
        return False
    if target.container_name in config.exclude_names:
        return False
    if config.include_labels and not all(
        _matches_label_expression(target.labels, expression) for expression in config.include_labels
    ):
        return False
    return not any(
        _matches_label_expression(target.labels, expression) for expression in config.exclude_labels
    )


def _normalize_timestamp_string(value: str) -> str:
    normalized = value.strip()
    if normalized.endswith("Z"):
        suffix = "+00:00"
        core = normalized[:-1]
    elif len(normalized) >= 6 and normalized[-6] in {"+", "-"}:
        suffix = normalized[-6:]
        core = normalized[:-6]
    else:
        suffix = ""
        core = normalized

    if "." in core:
        head, fraction = core.split(".", 1)
        core = f"{head}.{fraction[:6].ljust(6, '0')}"

    return f"{core}{suffix}"


def parse_docker_timestamp(value: str) -> datetime:
    parsed = datetime.fromisoformat(_normalize_timestamp_string(value))
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        return parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _decode_chunk(chunk: bytes | str) -> str:
    if isinstance(chunk, bytes):
        return chunk.decode("utf-8", errors="replace").rstrip("\r\n")
    return chunk.rstrip("\r\n")


def normalize_log_event(
    target: ContainerTarget,
    chunk: bytes | str,
    source_stream: SourceStream,
) -> NormalizedEvent:
    line = _decode_chunk(chunk)
    if not line:
        observed_at = datetime.now(tz=UTC)
        message = ""
    else:
        timestamp_candidate, separator, remainder = line.partition(" ")
        if separator:
            try:
                observed_at = parse_docker_timestamp(timestamp_candidate)
                message = remainder
            except ValueError:
                observed_at = datetime.now(tz=UTC)
                message = line
        else:
            observed_at = datetime.now(tz=UTC)
            message = line

    return NormalizedEvent(
        kind=EventKind.LOG,
        observed_at=observed_at,
        container_id=target.container_id,
        container_name=target.container_name,
        source_stream=source_stream,
        raw_message=message,
    )


def _stringify_attributes(values: Mapping[str, Any]) -> dict[str, str]:
    return {str(key): str(value) for key, value in values.items()}


def _coerce_int(value: object) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value)
    if isinstance(value, str):
        try:
            return int(value)
        except ValueError:
            return None
    return None


def _extract_observed_at(event_payload: Mapping[str, Any]) -> datetime:
    time_nano = _coerce_int(event_payload.get("timeNano"))
    if time_nano is not None:
        return datetime.fromtimestamp(time_nano / 1_000_000_000, tz=UTC)

    time_seconds = _coerce_int(event_payload.get("time"))
    if time_seconds is not None:
        return datetime.fromtimestamp(time_seconds, tz=UTC)

    return datetime.now(tz=UTC)


def _map_lifecycle_action(action: str) -> tuple[LifecycleAction | None, str | None]:
    if action == LifecycleAction.START.value:
        return LifecycleAction.START, None
    if action == LifecycleAction.STOP.value:
        return LifecycleAction.STOP, None
    if action == LifecycleAction.DIE.value:
        return LifecycleAction.DIE, None
    if action == LifecycleAction.RESTART.value:
        return LifecycleAction.RESTART, None
    if action == LifecycleAction.KILL.value:
        return LifecycleAction.KILL, None
    if action.startswith(f"{_HEALTH_STATUS_PREFIX}:"):
        _, _, health_status = action.partition(":")
        return LifecycleAction.HEALTH_STATUS, health_status.strip() or None
    return None, None


def normalize_lifecycle_event(event_payload: Mapping[str, Any]) -> NormalizedEvent | None:
    if str(event_payload.get("Type", "")) != "container":
        return None

    actor_payload = event_payload.get("Actor")
    actor = actor_payload if isinstance(actor_payload, Mapping) else {}
    attribute_payload = actor.get("Attributes") if isinstance(actor, Mapping) else {}
    attributes = attribute_payload if isinstance(attribute_payload, Mapping) else {}

    action_raw = str(event_payload.get("Action", "")).strip()
    action, health_status = _map_lifecycle_action(action_raw)
    if action is None:
        return None

    container_id = str(event_payload.get("id") or actor.get("ID") or "").strip()
    container_name = str(attributes.get("name") or container_id).strip()
    if not container_id or not container_name:
        return None

    actor_id = str(actor.get("ID") or "").strip() or None

    return NormalizedEvent(
        kind=EventKind.CONTAINER_LIFECYCLE,
        observed_at=_extract_observed_at(event_payload),
        container_id=container_id,
        container_name=container_name,
        source_stream=SourceStream.LIFECYCLE,
        raw_message=action_raw,
        lifecycle=LifecycleContext(
            action=action,
            actor=actor_id,
            attributes=_stringify_attributes(attributes),
            exit_code=_coerce_int(attributes.get("exitCode")),
            health_status=health_status,
        ),
    )


def _safe_float(value: object) -> float | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return float(value)
    if isinstance(value, int | float):
        return float(value)
    if isinstance(value, str):
        try:
            return float(value)
        except ValueError:
            return None
    return None


def _calculate_cpu_percent(stats: Mapping[str, Any]) -> float | None:
    cpu_stats_payload = stats.get("cpu_stats")
    previous_cpu_stats_payload = stats.get("precpu_stats")
    cpu_stats = cpu_stats_payload if isinstance(cpu_stats_payload, Mapping) else {}
    previous_cpu_stats = (
        previous_cpu_stats_payload if isinstance(previous_cpu_stats_payload, Mapping) else {}
    )

    cpu_usage_payload = cpu_stats.get("cpu_usage")
    previous_cpu_usage_payload = previous_cpu_stats.get("cpu_usage")
    cpu_usage = cpu_usage_payload if isinstance(cpu_usage_payload, Mapping) else {}
    previous_cpu_usage = (
        previous_cpu_usage_payload if isinstance(previous_cpu_usage_payload, Mapping) else {}
    )

    total_usage = _safe_float(cpu_usage.get("total_usage"))
    previous_total_usage = _safe_float(previous_cpu_usage.get("total_usage"))
    system_usage = _safe_float(cpu_stats.get("system_cpu_usage"))
    previous_system_usage = _safe_float(previous_cpu_stats.get("system_cpu_usage"))
    online_cpus = _coerce_int(cpu_stats.get("online_cpus"))

    percpu_usage_payload = cpu_usage.get("percpu_usage")
    if isinstance(percpu_usage_payload, list):
        cpu_count = len(percpu_usage_payload)
    else:
        cpu_count = online_cpus or 1

    if (
        total_usage is None
        or previous_total_usage is None
        or system_usage is None
        or previous_system_usage is None
    ):
        return None

    cpu_delta = total_usage - previous_total_usage
    system_delta = system_usage - previous_system_usage
    if cpu_delta <= 0 or system_delta <= 0:
        return 0.0

    return max(0.0, min(100.0, (cpu_delta / system_delta) * cpu_count * 100.0))


def normalize_resource_event(
    target: ContainerTarget,
    stats: Mapping[str, Any],
) -> NormalizedEvent:
    read_value = stats.get("read")
    observed_at = (
        parse_docker_timestamp(read_value) if isinstance(read_value, str) else datetime.now(tz=UTC)
    )

    memory_stats_payload = stats.get("memory_stats")
    memory_stats = memory_stats_payload if isinstance(memory_stats_payload, Mapping) else {}
    memory_usage = _coerce_int(memory_stats.get("usage"))
    memory_limit = _coerce_int(memory_stats.get("limit"))

    memory_percent: float | None
    if memory_usage is not None and memory_limit is not None and memory_limit != 0:
        memory_percent = max(0.0, min(100.0, (memory_usage / memory_limit) * 100.0))
    else:
        memory_percent = None

    return NormalizedEvent(
        kind=EventKind.RESOURCE_SAMPLE,
        observed_at=observed_at,
        container_id=target.container_id,
        container_name=target.container_name,
        source_stream=SourceStream.METRICS,
        resource=ResourceContext(
            cpu_percent=_calculate_cpu_percent(stats),
            memory_percent=memory_percent,
            memory_bytes=memory_usage,
            memory_limit_bytes=memory_limit,
        ),
    )


def _next_sync_item(iterator: Iterator[object]) -> object:
    return next(iterator, _ITERATOR_SENTINEL)


class DockerMonitorClient:
    def __init__(self, config: DockerMonitorConfig) -> None:
        self._config = config
        self._client: Any | None = None

    def _get_client(self) -> Any:
        if self._client is not None:
            return self._client

        client_kwargs: dict[str, Any] = {
            "version": "auto",
            "timeout": self._config.stream_inactivity_timeout_seconds,
        }
        endpoint = resolve_docker_endpoint(self._config)
        if endpoint is None:
            self._client = docker.from_env(**client_kwargs)
        else:
            self._client = docker.DockerClient(base_url=endpoint, **client_kwargs)
        return self._client

    def close(self) -> None:
        if self._client is None:
            return

        self._client.close()
        self._client = None

    def ping(self) -> None:
        self._get_client().ping()

    def list_targets(self) -> list[ContainerTarget]:
        containers = self._get_client().containers.list()
        targets: list[ContainerTarget] = []
        for container in containers:
            target = self.inspect_target(str(container.id))
            if target is not None:
                targets.append(target)
        return targets

    def inspect_target(self, container_id: str) -> ContainerTarget | None:
        container = self._get_client().containers.get(container_id)
        labels_value = getattr(container, "labels", {}) or {}
        labels = {str(key): str(value) for key, value in labels_value.items() if value is not None}
        target = ContainerTarget(
            container_id=str(container.id),
            container_name=str(container.name),
            labels=labels,
        )
        if not should_monitor_container(target, self._config):
            return None
        return target

    def stream_events(self) -> Iterator[object]:
        return iter(self._get_client().api.events(decode=True, filters={"type": "container"}))

    def stream_logs(self, container_id: str, source_stream: SourceStream) -> Iterator[object]:
        container = self._get_client().containers.get(container_id)
        return iter(
            container.logs(
                follow=True,
                stderr=source_stream is SourceStream.STDERR,
                stdout=source_stream is SourceStream.STDOUT,
                stream=True,
                tail=self._config.tail_lines,
                timestamps=True,
            )
        )

    def get_stats(self, container_id: str) -> Mapping[str, Any]:
        container = self._get_client().containers.get(container_id)
        stats_payload = container.stats(stream=False)
        if isinstance(stats_payload, Mapping):
            return stats_payload
        raise DockerMonitorError(
            f"Docker stats response for container {container_id} was not a mapping."
        )

    def get_recent_logs(self, container_id: str, limit: int) -> tuple[str, ...]:
        if limit <= 0:
            return ()

        container = self._get_client().containers.get(container_id)
        log_output = container.logs(
            follow=False,
            stderr=True,
            stdout=True,
            stream=False,
            tail=limit,
            timestamps=True,
        )
        if isinstance(log_output, bytes):
            decoded_output = log_output.decode("utf-8", errors="replace")
        else:
            decoded_output = str(log_output)
        return tuple(line for line in decoded_output.splitlines() if line)

    def get_container_metadata(self, container_id: str) -> dict[str, object]:
        container = self._get_client().containers.get(container_id)
        labels_value = getattr(container, "labels", {}) or {}
        labels = {str(key): str(value) for key, value in labels_value.items() if value is not None}
        attrs_value = getattr(container, "attrs", {}) or {}
        attrs = attrs_value if isinstance(attrs_value, Mapping) else {}
        config = attrs.get("Config") if isinstance(attrs, Mapping) else {}
        config_mapping = config if isinstance(config, Mapping) else {}

        return {
            "container_id": str(container.id),
            "container_name": str(getattr(container, "name", container_id)),
            "image": str(config_mapping.get("Image")) if config_mapping.get("Image") else None,
            "labels": labels,
            "status": str(getattr(container, "status", "")) or None,
        }

    def stop_container(self, container_id: str, *, timeout: int = 5) -> None:
        container = self._get_client().containers.get(container_id)
        container.stop(timeout=timeout)


class DockerMonitorSupervisor:
    def __init__(
        self,
        monitors_config: MonitorsConfig,
        event_queue: asyncio.Queue[NormalizedEvent],
        docker_client: DockerMonitorClient | None = None,
    ) -> None:
        self._monitors_config = monitors_config
        self._docker_config = monitors_config.docker
        self._resources_config = monitors_config.resources
        self._event_queue = event_queue
        self._docker_client = docker_client or DockerMonitorClient(self._docker_config)
        self._logger = get_logger(__name__)
        self._containers: dict[str, ManagedContainer] = {}
        self._background_tasks: set[asyncio.Task[None]] = set()
        self._stop_event = asyncio.Event()
        self._task_group: asyncio.TaskGroup | None = None

    async def verify_connectivity(self) -> None:
        if not self._docker_config.enabled:
            raise DockerMonitorError("Docker monitoring is disabled by configuration.")

        try:
            await asyncio.to_thread(self._docker_client.ping)
        except DockerException as exc:
            raise DockerMonitorError(f"Unable to connect to Docker Desktop: {exc}") from exc

    async def run(self) -> None:
        self._stop_event = asyncio.Event()
        try:
            async with asyncio.TaskGroup() as task_group:
                self._task_group = task_group
                if self._docker_config.discover_on_startup:
                    await self._discover_startup_containers()
                self._create_background_task(task_group, self._watch_container_events())
                if self._resources_config.enabled:
                    self._create_background_task(task_group, self._poll_resource_usage())
                await self._stop_event.wait()
                self._cancel_background_tasks()
        finally:
            self._background_tasks.clear()
            self._task_group = None
            await self._cancel_container_tasks()
            await asyncio.to_thread(self._docker_client.close)

    def request_stop(self) -> None:
        self._stop_event.set()

    def _create_background_task(
        self,
        task_group: asyncio.TaskGroup,
        coroutine: Coroutine[object, object, None],
    ) -> asyncio.Task[None]:
        task = task_group.create_task(coroutine)
        self._background_tasks.add(task)
        task.add_done_callback(self._background_tasks.discard)
        return task

    def _cancel_background_tasks(self) -> None:
        for task in tuple(self._background_tasks):
            task.cancel()

    async def _discover_startup_containers(self) -> None:
        try:
            targets = await asyncio.to_thread(self._docker_client.list_targets)
        except DockerException as exc:
            raise DockerMonitorError(f"Unable to enumerate Docker containers: {exc}") from exc

        for target in targets:
            await self._register_target(target)

    async def _register_container(self, container_id: str) -> None:
        try:
            target = await asyncio.to_thread(self._docker_client.inspect_target, container_id)
        except NotFound:
            return
        except DockerException as exc:
            self._logger.warning(
                "docker.container.inspect_failed",
                container_id=container_id,
                error=str(exc),
            )
            return

        if target is None:
            await self._unregister_container(container_id)
            return

        await self._register_target(target)

    async def _register_target(self, target: ContainerTarget) -> None:
        if target.container_id in self._containers:
            return

        managed = ManagedContainer(target=target)
        self._containers[target.container_id] = managed
        self._logger.info(
            "docker.container.monitoring_started",
            container_id=target.container_id,
            container_name=target.container_name,
        )

        if self._task_group is None:
            return
        if self._stop_event.is_set():
            return

        managed.stdout_task = self._task_group.create_task(
            self._stream_container_logs(target, SourceStream.STDOUT)
        )
        managed.stderr_task = self._task_group.create_task(
            self._stream_container_logs(target, SourceStream.STDERR)
        )

    async def _unregister_container(self, container_id: str) -> None:
        managed = self._containers.pop(container_id, None)
        if managed is None:
            return

        self._logger.info(
            "docker.container.monitoring_stopped",
            container_id=managed.target.container_id,
            container_name=managed.target.container_name,
        )
        await self._cancel_managed_container(managed)

    async def _cancel_container_tasks(self) -> None:
        managed_containers = tuple(self._containers.values())
        self._containers.clear()
        for managed in managed_containers:
            await self._cancel_managed_container(managed)

    async def _cancel_managed_container(self, managed: ManagedContainer) -> None:
        for task in (managed.stdout_task, managed.stderr_task):
            if task is None:
                continue
            task.cancel()
            with suppress(asyncio.CancelledError):
                await task

    async def _watch_container_events(self) -> None:
        while True:
            try:
                iterator = await asyncio.to_thread(self._docker_client.stream_events)
                await self._consume_event_iterator(iterator)
            except asyncio.CancelledError:
                raise
            except (DockerException, DockerMonitorError) as exc:
                self._logger.warning(
                    "docker.events.stream_disconnected",
                    error=str(exc),
                    backoff_seconds=self._docker_config.reconnect_backoff_seconds,
                )
                await asyncio.sleep(self._docker_config.reconnect_backoff_seconds)

    async def _consume_event_iterator(self, iterator: Iterator[object]) -> None:
        while True:
            payload = await asyncio.to_thread(_next_sync_item, iterator)
            if payload is _ITERATOR_SENTINEL:
                raise DockerMonitorError("Docker event stream ended unexpectedly.")
            if not isinstance(payload, Mapping):
                continue

            event = normalize_lifecycle_event(payload)
            if event is None:
                continue

            await self._event_queue.put(event)
            lifecycle = event.lifecycle
            if lifecycle is None:
                continue
            if lifecycle.action in _REGISTER_ACTIONS:
                await self._register_container(event.container_id)
            elif lifecycle.action in _UNREGISTER_ACTIONS:
                await self._unregister_container(event.container_id)

    async def _stream_container_logs(
        self,
        target: ContainerTarget,
        source_stream: SourceStream,
    ) -> None:
        while True:
            try:
                iterator = await asyncio.to_thread(
                    self._docker_client.stream_logs,
                    target.container_id,
                    source_stream,
                )
                while True:
                    chunk = await asyncio.to_thread(_next_sync_item, iterator)
                    if chunk is _ITERATOR_SENTINEL:
                        return
                    if not isinstance(chunk, bytes | str):
                        continue
                    event = normalize_log_event(target, chunk, source_stream)
                    await self._event_queue.put(event)
            except asyncio.CancelledError:
                raise
            except NotFound:
                return
            except DockerException as exc:
                self._logger.warning(
                    "docker.logs.stream_disconnected",
                    container_id=target.container_id,
                    container_name=target.container_name,
                    source_stream=source_stream.value,
                    error=str(exc),
                    backoff_seconds=self._docker_config.reconnect_backoff_seconds,
                )
                await asyncio.sleep(self._docker_config.reconnect_backoff_seconds)

    async def _poll_resource_usage(self) -> None:
        while True:
            for managed in tuple(self._containers.values()):
                try:
                    stats = await asyncio.to_thread(
                        self._docker_client.get_stats,
                        managed.target.container_id,
                    )
                except asyncio.CancelledError:
                    raise
                except NotFound:
                    await self._unregister_container(managed.target.container_id)
                    continue
                except DockerException as exc:
                    self._logger.warning(
                        "docker.stats.poll_failed",
                        container_id=managed.target.container_id,
                        container_name=managed.target.container_name,
                        error=str(exc),
                    )
                    continue

                event = normalize_resource_event(managed.target, stats)
                await self._event_queue.put(event)

            await asyncio.sleep(self._resources_config.poll_interval_seconds)
