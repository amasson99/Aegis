from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum

from aegis.config.schema import ParserName, ParserRouteConfig, ParsersConfig
from aegis.models import EventKind, NormalizedEvent


class ParseStatus(StrEnum):
    PARSED = "parsed"
    SKIPPED = "skipped"
    REJECTED = "rejected"


@dataclass(frozen=True, slots=True)
class ParseResult:
    status: ParseStatus
    event: NormalizedEvent
    parser_name: ParserName | None = None
    reason: str | None = None


class LogParser(ABC):
    @property
    @abstractmethod
    def name(self) -> ParserName:
        raise NotImplementedError

    @abstractmethod
    def parse(self, event: NormalizedEvent) -> ParseResult:
        raise NotImplementedError


class ParserService:
    def __init__(self, config: ParsersConfig) -> None:
        self._config = config
        self._parsers = self._build_parsers()
        self._warning_last_seen: dict[tuple[str, str, str], datetime] = {}

    def _build_parsers(self) -> dict[ParserName, LogParser]:
        from aegis.parsers.json_access import JsonAccessLogParser

        return {ParserName.JSON_ACCESS: JsonAccessLogParser()}

    def transform_event(self, event: NormalizedEvent) -> ParseResult:
        if not self._config.enabled:
            return ParseResult(status=ParseStatus.SKIPPED, event=event)

        if event.kind is not EventKind.LOG:
            return ParseResult(status=ParseStatus.SKIPPED, event=event)

        if event.raw_message is None or not event.raw_message.strip():
            return ParseResult(status=ParseStatus.SKIPPED, event=event)

        route = self._match_route(event)
        if route is None:
            return ParseResult(status=ParseStatus.SKIPPED, event=event)

        if not self._is_parser_enabled(route.parser):
            return ParseResult(
                status=ParseStatus.SKIPPED,
                event=event,
                parser_name=route.parser,
                reason="Configured parser is disabled.",
            )

        parser = self._parsers[route.parser]
        return parser.parse(event)

    def should_warn(self, result: ParseResult) -> bool:
        if result.status is not ParseStatus.REJECTED:
            return False
        if result.parser_name is None or result.reason is None:
            return False

        warning_key = (
            result.event.container_name,
            result.parser_name.value,
            result.reason,
        )
        last_seen = self._warning_last_seen.get(warning_key)
        if last_seen is not None:
            elapsed = (result.event.observed_at - last_seen).total_seconds()
            if elapsed < self._config.unsupported_log_warning_cooldown_seconds:
                return False

        self._warning_last_seen[warning_key] = result.event.observed_at
        return True

    def _match_route(self, event: NormalizedEvent) -> ParserRouteConfig | None:
        for route in self._config.routes:
            if event.container_name not in route.container_names:
                continue
            if event.source_stream.value not in {stream.value for stream in route.source_streams}:
                continue
            return route
        return None

    def _is_parser_enabled(self, parser_name: ParserName) -> bool:
        if parser_name is ParserName.JSON_ACCESS:
            return self._config.json_access.enabled
        return False