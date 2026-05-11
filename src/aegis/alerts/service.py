from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta

from aegis.alerts.base import AlertMessage, AlertTransport
from aegis.alerts.discord import DiscordTransport
from aegis.alerts.smtp import SmtpTransport
from aegis.config.schema import AlertsConfig
from aegis.models import Incident
from aegis.storage import AlertDeliveryRecord, AlertDeliveryRepository, AlertDeliveryStatus
from aegis.storage.logging import get_logger


class AlertService:
    def __init__(
        self,
        config: AlertsConfig,
        repository: AlertDeliveryRepository,
        *,
        transports: tuple[AlertTransport, ...] | None = None,
        max_attempts: int = 3,
    ) -> None:
        self._repository = repository
        self._logger = get_logger(__name__)
        self._max_attempts = max(1, max_attempts)
        self._transports = transports or (
            DiscordTransport(config.discord),
            SmtpTransport(config.smtp),
        )

    async def send_alerts(self, incident: Incident) -> tuple[AlertDeliveryRecord, ...]:
        message = self._build_message(incident)
        cooldown_key = self._build_cooldown_key(incident)
        results: list[AlertDeliveryRecord] = []

        for transport in self._transports:
            if not transport.enabled:
                continue
            result = await self._send_via_transport(
                incident,
                message,
                transport,
                cooldown_key,
            )
            results.append(result)

        return tuple(results)

    async def _send_via_transport(
        self,
        incident: Incident,
        message: AlertMessage,
        transport: AlertTransport,
        cooldown_key: str,
    ) -> AlertDeliveryRecord:
        attempted_at = datetime.now(tz=UTC)
        last_success = self._repository.last_successful_delivery(
            transport=transport.name,
            cooldown_key=cooldown_key,
        )
        if last_success is not None:
            cooldown_window = timedelta(seconds=transport.cooldown_seconds)
            if attempted_at - last_success < cooldown_window:
                skipped_record = AlertDeliveryRecord(
                    incident_id=incident.incident_id,
                    transport=transport.name,
                    cooldown_key=cooldown_key,
                    status=AlertDeliveryStatus.SKIPPED,
                    attempted_at=attempted_at,
                    detail=(
                        "Alert transport is on cooldown until "
                        f"{(last_success + cooldown_window).isoformat()}."
                    ),
                )
                self._repository.record_delivery(skipped_record)
                self._logger.info(
                    "alert.delivery_skipped",
                    cooldown_key=cooldown_key,
                    incident_id=incident.incident_id,
                    transport=transport.name,
                )
                return skipped_record

        last_failure: AlertDeliveryRecord | None = None
        for attempt_index in range(1, self._max_attempts + 1):
            current_attempt_at = datetime.now(tz=UTC)
            try:
                response_payload = await asyncio.to_thread(transport.send, message)
            except Exception as exc:
                last_failure = AlertDeliveryRecord(
                    incident_id=incident.incident_id,
                    transport=transport.name,
                    cooldown_key=cooldown_key,
                    status=AlertDeliveryStatus.FAILED,
                    attempted_at=current_attempt_at,
                    detail=f"Attempt {attempt_index}/{self._max_attempts}: {exc}",
                )
                self._repository.record_delivery(last_failure)
                continue

            delivered_record = AlertDeliveryRecord(
                incident_id=incident.incident_id,
                transport=transport.name,
                cooldown_key=cooldown_key,
                status=AlertDeliveryStatus.DELIVERED,
                attempted_at=current_attempt_at,
                response_payload=response_payload,
            )
            self._repository.record_delivery(delivered_record)
            self._logger.info(
                "alert.delivery_succeeded",
                cooldown_key=cooldown_key,
                incident_id=incident.incident_id,
                transport=transport.name,
            )
            return delivered_record

        assert last_failure is not None
        self._logger.error(
            "alert.delivery_failed",
            cooldown_key=cooldown_key,
            detail=last_failure.detail,
            incident_id=incident.incident_id,
            transport=transport.name,
        )
        return last_failure

    @staticmethod
    def _build_cooldown_key(incident: Incident) -> str:
        return ":".join(
            (
                incident.detector_name,
                incident.offending_ip or "-",
                incident.container_id or "-",
            )
        )

    @staticmethod
    def _build_message(incident: Incident) -> AlertMessage:
        subject = (
            f"[{incident.severity.value.upper()}] "
            f"{incident.detector_name} detected in {incident.container_name or 'unknown-container'}"
        )
        lines = [
            f"Incident ID: {incident.incident_id}",
            f"Summary: {incident.summary}",
            f"Severity: {incident.severity.value}",
            f"Detector: {incident.detector_name}",
            f"Offending IP: {incident.offending_ip or 'unknown'}",
            (
                f"Container: {incident.container_name or 'unknown'} "
                f"({incident.container_id or 'unknown'})"
            ),
            f"Event count: {incident.event_count}",
        ]
        if incident.evidence_summary is not None:
            lines.extend(
                (
                    f"Evidence summary: {incident.evidence_summary.summary}",
                    f"First seen: {incident.evidence_summary.first_seen_at.isoformat()}",
                    f"Last seen: {incident.evidence_summary.last_seen_at.isoformat()}",
                )
            )
        if incident.actions:
            rendered_actions = ", ".join(
                f"{action.action.value}:{action.status.value}" for action in incident.actions
            )
            lines.append(f"Actions: {rendered_actions}")

        return AlertMessage(subject=subject, body="\n".join(lines))