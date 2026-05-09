from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

from pydantic import ValidationError

from aegis.config.schema import ParserName
from aegis.models import AuthContext, AuthOutcome, EventKind, NormalizedEvent, RequestContext
from aegis.parsers.base import LogParser, ParseResult, ParseStatus

_TIMESTAMP_FIELDS = ("timestamp", "time", "ts", "@timestamp")
_CLIENT_IP_FIELDS = ("client_ip", "ip", "remote_addr", "remote_ip", "source_ip")
_METHOD_FIELDS = ("method", "http_method", "request_method")
_PATH_FIELDS = ("path", "request_path", "uri", "url_path")
_STATUS_CODE_FIELDS = ("status_code", "status", "http_status")
_USER_AGENT_FIELDS = ("user_agent", "ua", "http_user_agent")
_USERNAME_FIELDS = ("username", "user", "principal")
_AUTH_OUTCOME_FIELDS = ("outcome", "auth_outcome", "result")
_AUTH_REASON_FIELDS = ("reason", "failure_reason", "message")


class JsonAccessLogParser(LogParser):
    @property
    def name(self) -> ParserName:
        return ParserName.JSON_ACCESS

    def parse(self, event: NormalizedEvent) -> ParseResult:
        raw_message = event.raw_message or ""

        try:
            payload = json.loads(raw_message)
        except json.JSONDecodeError:
            return ParseResult(
                status=ParseStatus.REJECTED,
                event=event,
                parser_name=self.name,
                reason="Log line is not valid JSON.",
            )

        if not isinstance(payload, dict):
            return ParseResult(
                status=ParseStatus.REJECTED,
                event=event,
                parser_name=self.name,
                reason="JSON log payload must be an object.",
            )

        observed_at = _extract_timestamp(payload) or event.observed_at

        if _has_any_key(payload, _AUTH_OUTCOME_FIELDS + _USERNAME_FIELDS + _AUTH_REASON_FIELDS):
            auth_context, reason = _build_auth_context(payload)
            if auth_context is None:
                return ParseResult(
                    status=ParseStatus.REJECTED,
                    event=event,
                    parser_name=self.name,
                    reason=reason,
                )
            return ParseResult(
                status=ParseStatus.PARSED,
                event=event.model_copy(
                    update={
                        "kind": EventKind.AUTH_ATTEMPT,
                        "observed_at": observed_at,
                        "auth": auth_context,
                        "request": None,
                        "resource": None,
                        "lifecycle": None,
                    }
                ),
                parser_name=self.name,
            )

        if _has_any_key(
            payload, _STATUS_CODE_FIELDS + _METHOD_FIELDS + _PATH_FIELDS + _USER_AGENT_FIELDS
        ):
            request_context, reason = _build_request_context(payload)
            if request_context is None:
                return ParseResult(
                    status=ParseStatus.REJECTED,
                    event=event,
                    parser_name=self.name,
                    reason=reason,
                )
            return ParseResult(
                status=ParseStatus.PARSED,
                event=event.model_copy(
                    update={
                        "kind": EventKind.HTTP_REQUEST,
                        "observed_at": observed_at,
                        "request": request_context,
                        "auth": None,
                        "resource": None,
                        "lifecycle": None,
                    }
                ),
                parser_name=self.name,
            )

        return ParseResult(
            status=ParseStatus.REJECTED,
            event=event,
            parser_name=self.name,
            reason="JSON log does not match the supported request or auth schema.",
        )


def _has_any_key(payload: dict[str, Any], field_names: tuple[str, ...]) -> bool:
    return any(field_name in payload for field_name in field_names)


def _extract_string(payload: dict[str, Any], field_names: tuple[str, ...]) -> str | None:
    for field_name in field_names:
        value = payload.get(field_name)
        if value is None:
            continue
        if isinstance(value, str):
            normalized = value.strip()
            if normalized:
                return normalized
        else:
            normalized = str(value).strip()
            if normalized:
                return normalized
    return None


def _extract_status_code(payload: dict[str, Any]) -> int | None:
    for field_name in _STATUS_CODE_FIELDS:
        value = payload.get(field_name)
        if value is None or isinstance(value, bool):
            continue
        if isinstance(value, int):
            return value
        if isinstance(value, float) and value.is_integer():
            return int(value)
        if isinstance(value, str):
            normalized = value.strip()
            if normalized.isdigit():
                return int(normalized)
    return None


def _extract_auth_outcome(payload: dict[str, Any]) -> AuthOutcome | None:
    for field_name in _AUTH_OUTCOME_FIELDS:
        value = payload.get(field_name)
        if value is None:
            continue
        if isinstance(value, bool):
            return AuthOutcome.SUCCESS if value else AuthOutcome.FAILURE
        if isinstance(value, str):
            normalized = value.strip().lower()
            if normalized in {"success", "successful", "succeeded", "allow", "allowed", "ok"}:
                return AuthOutcome.SUCCESS
            if normalized in {"failure", "failed", "denied", "deny", "error", "invalid"}:
                return AuthOutcome.FAILURE
    return None


def _build_request_context(payload: dict[str, Any]) -> tuple[RequestContext | None, str]:
    client_ip = _extract_string(payload, _CLIENT_IP_FIELDS)
    path = _extract_string(payload, _PATH_FIELDS)
    user_agent = _extract_string(payload, _USER_AGENT_FIELDS)
    status_code = _extract_status_code(payload)
    method = _extract_string(payload, _METHOD_FIELDS)

    missing_fields = [
        field_name
        for field_name, field_value in (
            ("client_ip", client_ip),
            ("path", path),
            ("user_agent", user_agent),
            ("status_code", status_code),
        )
        if field_value is None
    ]
    if missing_fields:
        fields = ", ".join(missing_fields)
        return None, f"Request log is missing required field(s): {fields}."

    try:
        return (
            RequestContext(
                client_ip=client_ip,
                method=method,
                path=path,
                status_code=status_code,
                user_agent=user_agent,
            ),
            "",
        )
    except ValidationError as exc:
        return None, f"Request log failed validation: {exc.errors()[0]['msg']}"


def _build_auth_context(payload: dict[str, Any]) -> tuple[AuthContext | None, str]:
    client_ip = _extract_string(payload, _CLIENT_IP_FIELDS)
    username = _extract_string(payload, _USERNAME_FIELDS)
    outcome = _extract_auth_outcome(payload)
    reason = _extract_string(payload, _AUTH_REASON_FIELDS)

    missing_fields = [
        field_name
        for field_name, field_value in (
            ("client_ip", client_ip),
            ("outcome", outcome),
        )
        if field_value is None
    ]
    if missing_fields:
        fields = ", ".join(missing_fields)
        return None, f"Auth log is missing required field(s): {fields}."

    assert outcome is not None

    try:
        return (
            AuthContext(
                client_ip=client_ip,
                username=username,
                outcome=outcome,
                reason=reason,
            ),
            "",
        )
    except ValidationError as exc:
        return None, f"Auth log failed validation: {exc.errors()[0]['msg']}"


def _extract_timestamp(payload: dict[str, Any]) -> datetime | None:
    for field_name in _TIMESTAMP_FIELDS:
        value = payload.get(field_name)
        if value is None or isinstance(value, bool):
            continue
        if isinstance(value, int | float):
            return datetime.fromtimestamp(value, tz=UTC)
        if not isinstance(value, str):
            continue
        normalized = value.strip()
        if not normalized:
            continue
        if normalized.endswith("Z"):
            normalized = f"{normalized[:-1]}+00:00"
        try:
            parsed = datetime.fromisoformat(normalized)
        except ValueError:
            continue
        if parsed.tzinfo is None or parsed.utcoffset() is None:
            continue
        return parsed.astimezone(UTC)
    return None
