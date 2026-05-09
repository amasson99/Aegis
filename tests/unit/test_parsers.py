from __future__ import annotations

from datetime import UTC, datetime

from aegis.config.schema import (
    ParserName,
    ParserRouteConfig,
    ParsersConfig,
    ParserSourceStream,
)
from aegis.models import AuthOutcome, EventKind, NormalizedEvent, SourceStream
from aegis.parsers import ParserService, ParseStatus


def _make_parser_service(
    *,
    cooldown_seconds: int = 300,
    source_streams: tuple[ParserSourceStream, ...] = (ParserSourceStream.STDOUT,),
) -> ParserService:
    return ParserService(
        ParsersConfig(
            unsupported_log_warning_cooldown_seconds=cooldown_seconds,
            routes=(
                ParserRouteConfig(
                    parser=ParserName.JSON_ACCESS,
                    container_names=("web",),
                    source_streams=source_streams,
                ),
            ),
        )
    )


def _make_log_event(
    raw_message: str,
    *,
    observed_at: datetime | None = None,
    container_name: str = "web",
    source_stream: SourceStream = SourceStream.STDOUT,
) -> NormalizedEvent:
    return NormalizedEvent(
        kind=EventKind.LOG,
        observed_at=observed_at or datetime(2026, 5, 9, 12, 0, tzinfo=UTC),
        container_id="container-123",
        container_name=container_name,
        source_stream=source_stream,
        raw_message=raw_message,
    )


def test_parser_service_parses_request_logs_for_matching_route() -> None:
    service = _make_parser_service()

    result = service.transform_event(
        _make_log_event(
            '{"timestamp":"2026-05-09T12:01:02Z","client_ip":"203.0.113.10","method":"GET","path":"/login","status_code":401,"user_agent":"curl/8.7.1"}'
        )
    )

    assert result.status is ParseStatus.PARSED
    assert result.event.kind is EventKind.HTTP_REQUEST
    assert result.event.observed_at == datetime(2026, 5, 9, 12, 1, 2, tzinfo=UTC)
    assert result.event.request is not None
    assert result.event.request.client_ip == "203.0.113.10"
    assert result.event.request.path == "/login"
    assert result.event.request.status_code == 401
    assert result.event.request.user_agent == "curl/8.7.1"


def test_parser_service_parses_auth_logs_for_matching_route() -> None:
    service = _make_parser_service()

    result = service.transform_event(
        _make_log_event(
            '{"client_ip":"203.0.113.11","username":"admin",'
            '"outcome":"failed","reason":"bad password"}'
        )
    )

    assert result.status is ParseStatus.PARSED
    assert result.event.kind is EventKind.AUTH_ATTEMPT
    assert result.event.auth is not None
    assert result.event.auth.client_ip == "203.0.113.11"
    assert result.event.auth.username == "admin"
    assert result.event.auth.outcome is AuthOutcome.FAILURE
    assert result.event.auth.reason == "bad password"


def test_parser_service_skips_logs_without_matching_route() -> None:
    service = _make_parser_service()
    event = _make_log_event('{"client_ip":"203.0.113.10"}', container_name="worker")

    result = service.transform_event(event)

    assert result.status is ParseStatus.SKIPPED
    assert result.event is event


def test_parser_service_rejects_invalid_json_and_deduplicates_warnings() -> None:
    service = _make_parser_service(cooldown_seconds=300)
    first_event = _make_log_event("not json")
    second_event = _make_log_event(
        "not json",
        observed_at=datetime(2026, 5, 9, 12, 4, tzinfo=UTC),
    )
    third_event = _make_log_event(
        "not json",
        observed_at=datetime(2026, 5, 9, 12, 6, 1, tzinfo=UTC),
    )

    first_result = service.transform_event(first_event)
    second_result = service.transform_event(second_event)
    third_result = service.transform_event(third_event)

    assert first_result.status is ParseStatus.REJECTED
    assert first_result.reason == "Log line is not valid JSON."
    assert service.should_warn(first_result) is True
    assert service.should_warn(second_result) is False
    assert service.should_warn(third_result) is True


def test_parser_service_respects_source_stream_routes() -> None:
    service = _make_parser_service(source_streams=(ParserSourceStream.STDERR,))
    event = _make_log_event(
        '{"client_ip":"203.0.113.10","method":"GET","path":"/","status_code":200,"user_agent":"curl/8.7.1"}',
        source_stream=SourceStream.STDOUT,
    )

    result = service.transform_event(event)

    assert result.status is ParseStatus.SKIPPED
    assert result.event is event


def test_parser_service_falls_back_to_monitor_timestamp_when_payload_timestamp_is_invalid() -> None:
    service = _make_parser_service()
    observed_at = datetime(2026, 5, 9, 12, 15, tzinfo=UTC)

    result = service.transform_event(
        _make_log_event(
            '{"timestamp":"invalid","client_ip":"203.0.113.10","method":"GET","path":"/status","status_code":200,"user_agent":"curl/8.7.1"}',
            observed_at=observed_at,
        )
    )

    assert result.status is ParseStatus.PARSED
    assert result.event.observed_at == observed_at


def test_parser_service_rejects_incomplete_request_logs() -> None:
    service = _make_parser_service()

    result = service.transform_event(
        _make_log_event('{"client_ip":"203.0.113.10","path":"/login","status_code":401}')
    )

    assert result.status is ParseStatus.REJECTED
    assert result.reason == "Request log is missing required field(s): user_agent."
