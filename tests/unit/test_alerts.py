from __future__ import annotations

import json
from datetime import UTC, datetime
from email.message import EmailMessage
from pathlib import Path
from urllib.request import Request

import pytest

from aegis.alerts import AlertMessage, AlertService, AlertTransport, DiscordTransport, SmtpTransport
from aegis.config.schema import AlertsConfig, DiscordAlertConfig, SmtpAlertConfig
from aegis.models import (
    AuthContext,
    AuthOutcome,
    EventKind,
    EvidenceSummary,
    Incident,
    NormalizedEvent,
    SeverityLevel,
    SourceStream,
)
from aegis.storage import AlertDeliveryStatus, SQLiteStorage


def _make_incident() -> Incident:
    observed_at = datetime(2026, 5, 11, 12, 0, tzinfo=UTC)
    return Incident(
        incident_id="incident-123",
        created_at=observed_at,
        detector_name="bruteforce",
        severity=SeverityLevel.HIGH,
        summary="Repeated failed authentication attempts",
        offending_ip="203.0.113.10",
        container_id="container-123",
        container_name="web",
        evidence=(
            NormalizedEvent(
                kind=EventKind.AUTH_ATTEMPT,
                observed_at=observed_at,
                container_id="container-123",
                container_name="web",
                source_stream=SourceStream.STDERR,
                auth=AuthContext(
                    client_ip="203.0.113.10",
                    username="admin",
                    outcome=AuthOutcome.FAILURE,
                    reason="bad password",
                ),
            ),
        ),
        evidence_summary=EvidenceSummary(
            summary="3 auth failures within 60 seconds",
            event_count=3,
            first_seen_at=observed_at,
            last_seen_at=observed_at,
        ),
    )


class _StubTransport(AlertTransport):
    def __init__(self, *, failures_before_success: int = 0, cooldown_seconds: int = 300) -> None:
        self.name = "stub"
        self.cooldown_seconds = cooldown_seconds
        self._failures_before_success = failures_before_success
        self.messages: list[AlertMessage] = []
        self.calls = 0

    @property
    def enabled(self) -> bool:
        return True

    def send(self, message: AlertMessage) -> str | None:
        self.calls += 1
        self.messages.append(message)
        if self.calls <= self._failures_before_success:
            raise RuntimeError("transient failure")
        return "accepted"


class _FakeHttpResponse:
    def __init__(self, payload: str = "ok") -> None:
        self._payload = payload.encode("utf-8")

    def read(self) -> bytes:
        return self._payload

    def close(self) -> None:
        return None


class _FakeSmtpClient:
    def __init__(self) -> None:
        self.started_tls = False
        self.logged_in_as: tuple[str, str] | None = None
        self.sent_messages: list[EmailMessage] = []
        self.quit_called = False

    def ehlo(self) -> tuple[int, bytes]:
        return 250, b"ok"

    def starttls(self) -> tuple[int, bytes]:
        self.started_tls = True
        return 220, b"ready"

    def login(self, username: str, password: str) -> tuple[int, bytes]:
        self.logged_in_as = (username, password)
        return 235, b"authenticated"

    def send_message(self, message: EmailMessage) -> dict[str, tuple[int, bytes]]:
        self.sent_messages.append(message)
        return {}

    def quit(self) -> tuple[int, bytes]:
        self.quit_called = True
        return 221, b"bye"


@pytest.mark.asyncio
async def test_alert_service_retries_and_records_delivery_history(tmp_path: Path) -> None:
    storage = SQLiteStorage(tmp_path / "state" / "aegis.db")
    incident = _make_incident()
    storage.incidents.upsert_incident(incident)
    transport = _StubTransport(failures_before_success=2)
    service = AlertService(
        AlertsConfig(),
        storage.alert_deliveries,
        transports=(transport,),
    )

    results = await service.send_alerts(incident)
    deliveries = storage.alert_deliveries.list_deliveries(incident_id=incident.incident_id)

    assert len(results) == 1
    assert results[0].status is AlertDeliveryStatus.DELIVERED
    assert transport.calls == 3
    assert [delivery.status for delivery in deliveries] == [
        AlertDeliveryStatus.FAILED,
        AlertDeliveryStatus.FAILED,
        AlertDeliveryStatus.DELIVERED,
    ]
    assert "Repeated failed authentication attempts" in transport.messages[-1].body


@pytest.mark.asyncio
async def test_alert_service_skips_transport_while_on_cooldown(tmp_path: Path) -> None:
    storage = SQLiteStorage(tmp_path / "state" / "aegis.db")
    incident = _make_incident()
    storage.incidents.upsert_incident(incident)
    transport = _StubTransport(cooldown_seconds=3600)
    service = AlertService(
        AlertsConfig(),
        storage.alert_deliveries,
        transports=(transport,),
    )

    first_results = await service.send_alerts(incident)
    second_results = await service.send_alerts(incident)

    assert first_results[0].status is AlertDeliveryStatus.DELIVERED
    assert second_results[0].status is AlertDeliveryStatus.SKIPPED
    assert transport.calls == 1
    assert second_results[0].detail is not None
    assert "cooldown" in second_results[0].detail.lower()


def test_discord_transport_posts_json_payload() -> None:
    captured_request: Request | None = None

    def fake_opener(request: Request, timeout: float) -> _FakeHttpResponse:
        nonlocal captured_request
        captured_request = request
        assert timeout == 10.0
        return _FakeHttpResponse()

    transport = DiscordTransport(
        DiscordAlertConfig(enabled=True, webhook_url="https://example.test/webhook"),
        opener=fake_opener,
    )

    response = transport.send(AlertMessage(subject="Alert", body="Body"))

    assert response == "ok"
    assert captured_request is not None
    assert captured_request.full_url == "https://example.test/webhook"
    assert captured_request.get_method() == "POST"
    payload_bytes = captured_request.data
    assert isinstance(payload_bytes, bytes)
    payload = json.loads(payload_bytes.decode("utf-8"))
    assert payload["content"] == "**Alert**\nBody"


def test_smtp_transport_sends_message_with_runtime_password(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client = _FakeSmtpClient()
    monkeypatch.setenv("AEGIS_SMTP_PASSWORD", "secret")

    def client_factory(host: str, port: int, timeout: float) -> _FakeSmtpClient:
        assert host == "smtp.example.test"
        assert port == 587
        assert timeout == 10.0
        return client

    transport = SmtpTransport(
        SmtpAlertConfig(
            enabled=True,
            host="smtp.example.test",
            port=587,
            username="mailer",
            password_env_var="AEGIS_SMTP_PASSWORD",
            from_address="aegis@example.test",
            to_addresses=("ops@example.test",),
            use_tls=True,
        ),
        client_factory=client_factory,
    )

    transport.send(AlertMessage(subject="Alert", body="Body"))

    assert client.started_tls is True
    assert client.logged_in_as == ("mailer", "secret")
    assert client.quit_called is True
    assert len(client.sent_messages) == 1
    assert client.sent_messages[0]["Subject"] == "Alert"
    assert client.sent_messages[0]["From"] == "aegis@example.test"
    assert client.sent_messages[0]["To"] == "ops@example.test"
    assert "Body" in client.sent_messages[0].get_content()