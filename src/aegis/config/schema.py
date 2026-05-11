from __future__ import annotations

import os
from enum import StrEnum
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


def default_state_dir() -> Path:
    local_app_data = os.environ.get("LOCALAPPDATA")
    if local_app_data:
        return Path(local_app_data) / "AegisSentinel"

    return Path.home() / ".local" / "share" / "AegisSentinel"


SeverityName = Literal["low", "medium", "high", "critical"]


class FrozenConfigModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class PathsConfig(FrozenConfigModel):
    state_dir: Path = Field(default_factory=default_state_dir)
    log_dir_name: str = "logs"
    snapshot_dir_name: str = "snapshots"
    database_name: str = "aegis.db"

    @field_validator("state_dir", mode="before")
    @classmethod
    def expand_state_dir(cls, value: object) -> object:
        if isinstance(value, str):
            return Path(os.path.expanduser(os.path.expandvars(value)))
        return value

    @property
    def log_dir(self) -> Path:
        return self.state_dir / self.log_dir_name

    @property
    def snapshot_dir(self) -> Path:
        return self.state_dir / self.snapshot_dir_name

    @property
    def database_path(self) -> Path:
        return self.state_dir / self.database_name


class LoggingConfig(FrozenConfigModel):
    level: str = "INFO"
    file_name: str = "aegis.log"
    max_bytes: int = 5 * 1024 * 1024
    backup_count: int = 5

    @field_validator("level")
    @classmethod
    def normalize_level(cls, value: str) -> str:
        normalized = value.upper()
        valid_levels = {"CRITICAL", "ERROR", "WARNING", "INFO", "DEBUG"}
        if normalized not in valid_levels:
            raise ValueError(f"Unsupported log level: {value}")
        return normalized


class RuntimeConfig(FrozenConfigModel):
    dry_run_banner: bool = True


class ParserName(StrEnum):
    JSON_ACCESS = "json_access"


class ParserSourceStream(StrEnum):
    STDOUT = "stdout"
    STDERR = "stderr"


class JsonAccessParserConfig(FrozenConfigModel):
    enabled: bool = True


class ParserRouteConfig(FrozenConfigModel):
    parser: ParserName
    container_names: tuple[str, ...]
    source_streams: tuple[ParserSourceStream, ...] = (
        ParserSourceStream.STDOUT,
        ParserSourceStream.STDERR,
    )

    @field_validator("container_names")
    @classmethod
    def validate_container_names(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        normalized = tuple(name.strip() for name in value)
        if not normalized:
            raise ValueError("Parser routes must target at least one container name")
        if any(not name for name in normalized):
            raise ValueError("Parser route container names must not be blank")
        if len(set(normalized)) != len(normalized):
            raise ValueError("Parser route container names must be unique")
        return normalized

    @field_validator("source_streams")
    @classmethod
    def validate_source_streams(
        cls,
        value: tuple[ParserSourceStream, ...],
    ) -> tuple[ParserSourceStream, ...]:
        if not value:
            raise ValueError("Parser routes must target at least one source stream")
        if len(set(value)) != len(value):
            raise ValueError("Parser route source streams must be unique")
        return value


class ParsersConfig(FrozenConfigModel):
    enabled: bool = True
    unsupported_log_warning_cooldown_seconds: int = Field(default=300, ge=0)
    json_access: JsonAccessParserConfig = Field(default_factory=JsonAccessParserConfig)
    routes: tuple[ParserRouteConfig, ...] = ()


class DockerMonitorConfig(FrozenConfigModel):
    enabled: bool = True
    endpoint: str | None = None
    include_labels: tuple[str, ...] = ()
    exclude_labels: tuple[str, ...] = ()
    include_names: tuple[str, ...] = ()
    exclude_names: tuple[str, ...] = ()
    discover_on_startup: bool = True
    tail_lines: int = Field(default=200, ge=0)
    reconnect_backoff_seconds: int = Field(default=5, ge=1)
    stream_inactivity_timeout_seconds: int = Field(default=30, ge=1)


class ResourceMonitorConfig(FrozenConfigModel):
    enabled: bool = True
    poll_interval_seconds: int = Field(default=15, ge=1)


class MonitorsConfig(FrozenConfigModel):
    event_queue_size: int = Field(default=2048, ge=1)
    docker: DockerMonitorConfig = Field(default_factory=DockerMonitorConfig)
    resources: ResourceMonitorConfig = Field(default_factory=ResourceMonitorConfig)


class BruteForceDetectorConfig(FrozenConfigModel):
    enabled: bool = True
    threshold: int = Field(default=25, ge=1)
    interval_seconds: int = Field(default=60, ge=1)
    cooldown_seconds: int = Field(default=300, ge=0)
    severity: SeverityName = "high"


class RequestFloodDetectorConfig(FrozenConfigModel):
    enabled: bool = True
    threshold: int = Field(default=300, ge=1)
    interval_seconds: int = Field(default=60, ge=1)
    cooldown_seconds: int = Field(default=300, ge=0)
    severity: SeverityName = "high"


class SuspiciousUserAgentDetectorConfig(FrozenConfigModel):
    enabled: bool = True
    signatures: tuple[str, ...] = (
        "sqlmap",
        "nikto",
        "masscan",
        "python-requests",
        "curl",
    )
    cooldown_seconds: int = Field(default=300, ge=0)
    severity: SeverityName = "medium"


class ResourceSpikeDetectorConfig(FrozenConfigModel):
    enabled: bool = True
    cpu_threshold_percent: float = Field(default=90.0, ge=0.0, le=100.0)
    memory_threshold_percent: float = Field(default=90.0, ge=0.0, le=100.0)
    sustained_seconds: int = Field(default=60, ge=1)
    cooldown_seconds: int = Field(default=600, ge=0)
    severity: SeverityName = "critical"


class DetectorsConfig(FrozenConfigModel):
    bruteforce: BruteForceDetectorConfig = Field(default_factory=BruteForceDetectorConfig)
    request_flood: RequestFloodDetectorConfig = Field(default_factory=RequestFloodDetectorConfig)
    suspicious_user_agent: SuspiciousUserAgentDetectorConfig = Field(
        default_factory=SuspiciousUserAgentDetectorConfig
    )
    resource_spike: ResourceSpikeDetectorConfig = Field(default_factory=ResourceSpikeDetectorConfig)


class FirewallResponderConfig(FrozenConfigModel):
    enabled: bool = True
    default_ban_seconds: int = Field(default=3600, ge=1)
    rule_prefix: str = "AegisSentinel"
    cooldown_seconds: int = Field(default=300, ge=0)
    minimum_severity: SeverityName = "high"


class SnapshotResponderConfig(FrozenConfigModel):
    enabled: bool = True
    recent_log_lines: int = Field(default=200, ge=1)
    include_container_metadata: bool = True


class ContainerStopResponderConfig(FrozenConfigModel):
    enabled: bool = False
    cooldown_seconds: int = Field(default=1800, ge=0)
    minimum_severity: SeverityName = "critical"


class RespondersConfig(FrozenConfigModel):
    firewall: FirewallResponderConfig = Field(default_factory=FirewallResponderConfig)
    snapshot: SnapshotResponderConfig = Field(default_factory=SnapshotResponderConfig)
    container_stop: ContainerStopResponderConfig = Field(
        default_factory=ContainerStopResponderConfig
    )


class DiscordAlertConfig(FrozenConfigModel):
    enabled: bool = False
    webhook_url: str | None = None
    cooldown_seconds: int = Field(default=300, ge=0)

    @model_validator(mode="after")
    def validate_enabled_configuration(self) -> DiscordAlertConfig:
        if self.enabled and not self.webhook_url:
            raise ValueError("Discord alerts require webhook_url when enabled")
        return self


class SmtpAlertConfig(FrozenConfigModel):
    enabled: bool = False
    host: str | None = None
    port: int = Field(default=25, ge=1, le=65535)
    username: str | None = None
    password_env_var: str | None = None
    from_address: str | None = None
    to_addresses: tuple[str, ...] = ()
    use_tls: bool = True
    cooldown_seconds: int = Field(default=300, ge=0)

    @model_validator(mode="after")
    def validate_enabled_configuration(self) -> SmtpAlertConfig:
        if not self.enabled:
            return self
        if not self.host:
            raise ValueError("SMTP alerts require host when enabled")
        if not self.from_address:
            raise ValueError("SMTP alerts require from_address when enabled")
        if not self.to_addresses:
            raise ValueError("SMTP alerts require at least one recipient when enabled")
        return self


class AlertsConfig(FrozenConfigModel):
    discord: DiscordAlertConfig = Field(default_factory=DiscordAlertConfig)
    smtp: SmtpAlertConfig = Field(default_factory=SmtpAlertConfig)


class RetentionConfig(FrozenConfigModel):
    incident_snapshot_days: int = Field(default=7, ge=1)
    incident_log_days: int = Field(default=14, ge=1)
    alert_history_days: int = Field(default=30, ge=1)
    ban_history_days: int = Field(default=30, ge=1)


class AegisConfig(FrozenConfigModel):
    paths: PathsConfig = Field(default_factory=PathsConfig)
    logging: LoggingConfig = Field(default_factory=LoggingConfig)
    runtime: RuntimeConfig = Field(default_factory=RuntimeConfig)
    monitors: MonitorsConfig = Field(default_factory=MonitorsConfig)
    parsers: ParsersConfig = Field(default_factory=ParsersConfig)
    detectors: DetectorsConfig = Field(default_factory=DetectorsConfig)
    responders: RespondersConfig = Field(default_factory=RespondersConfig)
    alerts: AlertsConfig = Field(default_factory=AlertsConfig)
    retention: RetentionConfig = Field(default_factory=RetentionConfig)
