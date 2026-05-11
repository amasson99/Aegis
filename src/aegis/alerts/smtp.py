from __future__ import annotations

import os
import smtplib
from email.message import EmailMessage
from typing import Protocol

from aegis.alerts.base import AlertMessage, AlertTransport
from aegis.config.schema import SmtpAlertConfig


class SmtpClient(Protocol):
    def ehlo(self) -> tuple[int, bytes]: ...

    def starttls(self) -> tuple[int, bytes] | None: ...

    def login(self, username: str, password: str) -> tuple[int, bytes]: ...

    def send_message(self, message: EmailMessage) -> dict[str, tuple[int, bytes]]: ...

    def quit(self) -> tuple[int, bytes]: ...


class SmtpClientFactory(Protocol):
    def __call__(self, host: str, port: int, timeout: float) -> SmtpClient: ...


def _default_smtp_client_factory(host: str, port: int, timeout: float) -> SmtpClient:
    return smtplib.SMTP(host, port, timeout=timeout)


class SmtpTransport(AlertTransport):
    name = "smtp"

    def __init__(
        self,
        config: SmtpAlertConfig,
        *,
        client_factory: SmtpClientFactory | None = None,
        timeout_seconds: float = 10.0,
    ) -> None:
        self._config = config
        self._client_factory = client_factory or _default_smtp_client_factory
        self._timeout_seconds = timeout_seconds
        self.cooldown_seconds = config.cooldown_seconds

    @property
    def enabled(self) -> bool:
        return self._config.enabled

    def send(self, message: AlertMessage) -> str | None:
        host = self._config.host
        from_address = self._config.from_address
        if host is None or from_address is None:
            raise RuntimeError("SMTP transport is not fully configured.")

        email_message = EmailMessage()
        email_message["Subject"] = message.subject
        email_message["From"] = from_address
        email_message["To"] = ", ".join(self._config.to_addresses)
        email_message.set_content(message.body)

        client = self._client_factory(host, self._config.port, self._timeout_seconds)
        try:
            client.ehlo()
            if self._config.use_tls:
                client.starttls()
                client.ehlo()
            if self._config.username is not None:
                client.login(self._config.username, self._resolve_password())

            failed_recipients = client.send_message(email_message)
        finally:
            client.quit()

        if failed_recipients:
            failed_targets = ", ".join(sorted(failed_recipients))
            raise RuntimeError(f"SMTP delivery failed for: {failed_targets}")
        return None

    def _resolve_password(self) -> str:
        password_env_var = self._config.password_env_var
        if password_env_var is None:
            raise RuntimeError(
                "SMTP username is configured without a password environment variable."
            )

        password = os.environ.get(password_env_var)
        if password is None:
            raise RuntimeError(
                f"SMTP password environment variable {password_env_var!r} is not set."
            )
        return password