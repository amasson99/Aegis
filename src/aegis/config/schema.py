from __future__ import annotations

import os
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field, field_validator


def default_state_dir() -> Path:
    local_app_data = os.environ.get("LOCALAPPDATA")
    if local_app_data:
        return Path(local_app_data) / "AegisSentinel"

    return Path.home() / ".local" / "share" / "AegisSentinel"


class PathsConfig(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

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


class LoggingConfig(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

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


class RuntimeConfig(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    dry_run_banner: bool = True


class AegisConfig(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    paths: PathsConfig = Field(default_factory=PathsConfig)
    logging: LoggingConfig = Field(default_factory=LoggingConfig)
    runtime: RuntimeConfig = Field(default_factory=RuntimeConfig)
