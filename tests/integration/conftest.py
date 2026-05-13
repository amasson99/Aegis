from __future__ import annotations

import ctypes
import os
import shlex
from collections.abc import Callable, Iterator, Sequence
from contextlib import suppress
from typing import Any
from uuid import uuid4

import docker  # type: ignore[import-untyped]
import pytest
from docker.errors import DockerException  # type: ignore[import-untyped]

from aegis.config.schema import DockerMonitorConfig
from aegis.monitors import DockerMonitorClient, resolve_docker_endpoint
from aegis.responders.firewall import PowerShellFirewallAdapter

_INTEGRATION_IMAGE = "busybox:1.36.1"


def _create_docker_sdk_client() -> Any:
    config = DockerMonitorConfig(discover_on_startup=False)
    client_kwargs = {
        "timeout": config.stream_inactivity_timeout_seconds,
        "version": "auto",
    }
    endpoint = resolve_docker_endpoint(config)
    if endpoint is None:
        return docker.from_env(**client_kwargs)
    return docker.DockerClient(base_url=endpoint, **client_kwargs)


def _is_windows_admin() -> bool:
    if os.name != "nt":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except OSError:
        return False


@pytest.fixture
def docker_sdk_client() -> Iterator[Any]:
    client = _create_docker_sdk_client()
    try:
        client.ping()
    except DockerException as exc:
        client.close()
        pytest.skip(f"Docker Desktop unavailable for integration tests: {exc}")

    try:
        yield client
    finally:
        client.close()


@pytest.fixture
def docker_monitor_client(docker_sdk_client: Any) -> DockerMonitorClient:
    client = DockerMonitorClient(DockerMonitorConfig(discover_on_startup=False))
    client._client = docker_sdk_client
    return client


@pytest.fixture
def integration_image(docker_sdk_client: Any) -> str:
    try:
        docker_sdk_client.images.pull(_INTEGRATION_IMAGE)
    except DockerException as exc:
        pytest.skip(f"Unable to prepare integration image {_INTEGRATION_IMAGE}: {exc}")
    return _INTEGRATION_IMAGE


@pytest.fixture
def run_log_container(
    docker_sdk_client: Any,
    integration_image: str,
) -> Iterator[Callable[[Sequence[str]], Any]]:
    created_containers: list[Any] = []

    def runner(
        log_lines: Sequence[str],
        *,
        name_prefix: str = "aegis-it",
        labels: dict[str, str] | None = None,
    ) -> Any:
        rendered_lines = " ".join(shlex.quote(line) for line in log_lines)
        command = ["sh", "-c", f"printf '%s\\n' {rendered_lines}"]
        container = docker_sdk_client.containers.run(
            integration_image,
            command=command,
            detach=True,
            labels={"aegis.integration": "true", **(labels or {})},
            name=f"{name_prefix}-{uuid4().hex[:8]}",
        )
        created_containers.append(container)
        container.wait(timeout=15)
        container.reload()
        return container

    try:
        yield runner
    finally:
        for container in reversed(created_containers):
            with suppress(DockerException):
                container.remove(force=True)


@pytest.fixture
def require_windows_admin() -> None:
    if os.name != "nt":
        pytest.skip("Windows firewall integration tests require a Windows host.")
    if not _is_windows_admin():
        pytest.skip("Windows firewall integration tests require an elevated shell.")


@pytest.fixture
def firewall_rule_prefix(require_windows_admin: None) -> Iterator[str]:
    prefix = f"AegisSentinelIT-{uuid4().hex[:8]}"
    adapter = PowerShellFirewallAdapter()
    try:
        yield prefix
    finally:
        with suppress(RuntimeError):
            for rule in adapter.list_rules(prefix):
                adapter.remove_rule(rule.display_name)
