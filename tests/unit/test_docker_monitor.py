from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import cast

from aegis.config.schema import DockerMonitorConfig, MonitorsConfig, ResourceMonitorConfig
from aegis.models import EventKind, LifecycleAction, SourceStream
from aegis.monitors import (
    DEFAULT_WINDOWS_DOCKER_ENDPOINT,
    ContainerTarget,
    DockerMonitorClient,
    DockerMonitorSupervisor,
    normalize_lifecycle_event,
    normalize_log_event,
    normalize_resource_event,
    resolve_docker_endpoint,
    should_monitor_container,
)


def test_resolve_docker_endpoint_prefers_windows_named_pipe(
    monkeypatch,
) -> None:
    monkeypatch.delenv("DOCKER_HOST", raising=False)

    endpoint = resolve_docker_endpoint(DockerMonitorConfig())

    assert endpoint == DEFAULT_WINDOWS_DOCKER_ENDPOINT


def test_should_monitor_container_applies_name_and_label_filters() -> None:
    target = ContainerTarget(
        container_id="abc123",
        container_name="web",
        labels={"aegis.enabled": "true", "tier": "edge"},
    )
    config = DockerMonitorConfig(
        include_names=("web",),
        include_labels=("aegis.enabled=true",),
        exclude_labels=("tier=internal",),
    )

    assert should_monitor_container(target, config) is True
    assert (
        should_monitor_container(
            ContainerTarget(
                container_id="abc123",
                container_name="worker",
                labels=target.labels,
            ),
            config,
        )
        is False
    )


def test_normalize_lifecycle_event_maps_health_status() -> None:
    event = normalize_lifecycle_event(
        {
            "Type": "container",
            "Action": "health_status: healthy",
            "id": "container-123",
            "timeNano": 1_778_240_600_000_000_000,
            "Actor": {
                "ID": "container-123",
                "Attributes": {
                    "name": "web",
                    "image": "nginx:latest",
                },
            },
        }
    )

    assert event is not None
    assert event.kind is EventKind.CONTAINER_LIFECYCLE
    assert event.source_stream is SourceStream.LIFECYCLE
    assert event.lifecycle is not None
    assert event.lifecycle.action is LifecycleAction.HEALTH_STATUS
    assert event.lifecycle.health_status == "healthy"
    assert event.container_name == "web"


def test_normalize_log_event_extracts_timestamp_prefix() -> None:
    target = ContainerTarget(
        container_id="container-123",
        container_name="web",
        labels={},
    )

    event = normalize_log_event(
        target,
        b"2026-05-08T12:30:45.123456789Z login failed for admin\n",
        SourceStream.STDERR,
    )

    assert event.kind is EventKind.LOG
    assert event.observed_at == datetime(2026, 5, 8, 12, 30, 45, 123456, tzinfo=UTC)
    assert event.raw_message == "login failed for admin"


def test_normalize_resource_event_calculates_usage_percentages() -> None:
    target = ContainerTarget(
        container_id="container-123",
        container_name="web",
        labels={},
    )

    event = normalize_resource_event(
        target,
        {
            "read": "2026-05-08T12:30:45.123456789Z",
            "cpu_stats": {
                "cpu_usage": {
                    "total_usage": 300,
                    "percpu_usage": [100, 200],
                },
                "system_cpu_usage": 2_000,
                "online_cpus": 2,
            },
            "precpu_stats": {
                "cpu_usage": {
                    "total_usage": 100,
                    "percpu_usage": [50, 50],
                },
                "system_cpu_usage": 1_000,
            },
            "memory_stats": {
                "usage": 512,
                "limit": 1024,
            },
        },
    )

    assert event.kind is EventKind.RESOURCE_SAMPLE
    assert event.resource is not None
    assert event.resource.cpu_percent == 40.0
    assert event.resource.memory_percent == 50.0
    assert event.resource.memory_bytes == 512
    assert event.resource.memory_limit_bytes == 1024


def test_docker_monitor_client_get_recent_logs_decodes_tailed_output() -> None:
    container = SimpleNamespace(
        logs=lambda **kwargs: b"first\nsecond\n",
    )
    client = DockerMonitorClient(DockerMonitorConfig())
    client._client = SimpleNamespace(containers=SimpleNamespace(get=lambda container_id: container))

    recent_logs = client.get_recent_logs("container-123", 2)

    assert recent_logs == ("first", "second")


def test_docker_monitor_client_get_container_metadata_reads_common_fields() -> None:
    container = SimpleNamespace(
        id="container-123",
        name="web",
        status="running",
        labels={"tier": "edge"},
        attrs={"Config": {"Image": "nginx:latest"}},
    )
    client = DockerMonitorClient(DockerMonitorConfig())
    client._client = SimpleNamespace(containers=SimpleNamespace(get=lambda container_id: container))

    metadata = client.get_container_metadata("container-123")

    assert metadata == {
        "container_id": "container-123",
        "container_name": "web",
        "image": "nginx:latest",
        "labels": {"tier": "edge"},
        "status": "running",
    }


async def test_docker_monitor_supervisor_request_stop_closes_client() -> None:
    class _FakeDockerClient:
        def __init__(self) -> None:
            self.closed = False

        def stream_events(self):
            return iter(())

        def close(self) -> None:
            self.closed = True

    fake_client = _FakeDockerClient()
    supervisor = DockerMonitorSupervisor(
        MonitorsConfig(
            docker=DockerMonitorConfig(discover_on_startup=False),
            resources=ResourceMonitorConfig(enabled=False),
        ),
        asyncio.Queue(),
        docker_client=cast(DockerMonitorClient, fake_client),
    )

    run_task = asyncio.create_task(supervisor.run())
    await asyncio.sleep(0)
    supervisor.request_stop()
    await asyncio.wait_for(run_task, timeout=1)

    assert fake_client.closed is True
