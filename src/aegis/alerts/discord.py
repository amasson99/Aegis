from __future__ import annotations

import json
from typing import Protocol, cast
from urllib.request import Request, urlopen

from aegis.alerts.base import AlertMessage, AlertTransport
from aegis.config.schema import DiscordAlertConfig


class HttpResponse(Protocol):
    def read(self) -> bytes: ...

    def close(self) -> None: ...


class HttpOpener(Protocol):
    def __call__(self, request: Request, timeout: float) -> HttpResponse: ...


def _default_http_opener(request: Request, timeout: float) -> HttpResponse:
    return cast(HttpResponse, urlopen(request, timeout=timeout))


class DiscordTransport(AlertTransport):
    name = "discord"

    def __init__(
        self,
        config: DiscordAlertConfig,
        *,
        opener: HttpOpener | None = None,
        timeout_seconds: float = 10.0,
    ) -> None:
        self._config = config
        self._opener = opener or _default_http_opener
        self._timeout_seconds = timeout_seconds
        self.cooldown_seconds = config.cooldown_seconds

    @property
    def enabled(self) -> bool:
        return self._config.enabled

    def send(self, message: AlertMessage) -> str | None:
        webhook_url = self._config.webhook_url
        if webhook_url is None:
            raise RuntimeError("Discord webhook URL is not configured.")

        payload = json.dumps(
            {
                "content": f"**{message.subject}**\n{message.body}",
            }
        ).encode("utf-8")
        request = Request(
            webhook_url,
            data=payload,
            headers={
                "Content-Type": "application/json",
                "User-Agent": "aegis-sentinel/0.1",
            },
            method="POST",
        )
        response = self._opener(request, self._timeout_seconds)
        try:
            response_body = response.read().decode("utf-8").strip()
        finally:
            response.close()
        return response_body or None