from __future__ import annotations

from datetime import UTC, datetime

from aegis.config.schema import ParserName, ParserRouteConfig, ParsersConfig, ParserSourceStream
from aegis.main import transform_monitor_event
from aegis.models import EventKind, NormalizedEvent, SourceStream
from aegis.parsers import ParserService


def test_transform_monitor_event_parses_matching_log_event() -> None:
    parser_service = ParserService(
        ParsersConfig(
            routes=(
                ParserRouteConfig(
                    parser=ParserName.JSON_ACCESS,
                    container_names=("web",),
                    source_streams=(ParserSourceStream.STDOUT,),
                ),
            )
        )
    )
    event = NormalizedEvent(
        kind=EventKind.LOG,
        observed_at=datetime(2026, 5, 9, 12, 0, tzinfo=UTC),
        container_id="container-123",
        container_name="web",
        source_stream=SourceStream.STDOUT,
        raw_message='{"client_ip":"203.0.113.10","method":"GET","path":"/login","status_code":401,"user_agent":"curl/8.7.1"}',
    )

    transformed = transform_monitor_event(event, parser_service)

    assert transformed.kind is EventKind.HTTP_REQUEST
    assert transformed.request is not None
    assert transformed.request.client_ip == "203.0.113.10"