from __future__ import annotations

from datetime import datetime
from enum import StrEnum

from pydantic import Field, field_validator, model_validator

from aegis.models.common import FrozenModel, ensure_utc_datetime


class EventKind(StrEnum):
    LOG = "log"
    CONTAINER_LIFECYCLE = "container_lifecycle"
    HTTP_REQUEST = "http_request"
    AUTH_ATTEMPT = "auth_attempt"
    RESOURCE_SAMPLE = "resource_sample"


class SourceStream(StrEnum):
    STDOUT = "stdout"
    STDERR = "stderr"
    METRICS = "metrics"
    LIFECYCLE = "lifecycle"


class LifecycleAction(StrEnum):
    START = "start"
    STOP = "stop"
    DIE = "die"
    RESTART = "restart"
    KILL = "kill"
    HEALTH_STATUS = "health_status"


class LifecycleContext(FrozenModel):
    action: LifecycleAction
    actor: str | None = None
    attributes: dict[str, str] = Field(default_factory=dict)
    exit_code: int | None = Field(default=None, ge=0)
    health_status: str | None = None


class RequestContext(FrozenModel):
    client_ip: str | None = None
    method: str | None = None
    path: str | None = None
    status_code: int | None = Field(default=None, ge=100, le=599)
    user_agent: str | None = None


class AuthOutcome(StrEnum):
    SUCCESS = "success"
    FAILURE = "failure"


class AuthContext(FrozenModel):
    client_ip: str | None = None
    username: str | None = None
    outcome: AuthOutcome
    reason: str | None = None


class ResourceContext(FrozenModel):
    cpu_percent: float | None = Field(default=None, ge=0.0, le=100.0)
    memory_percent: float | None = Field(default=None, ge=0.0, le=100.0)
    memory_bytes: int | None = Field(default=None, ge=0)
    memory_limit_bytes: int | None = Field(default=None, ge=0)


class NormalizedEvent(FrozenModel):
    kind: EventKind
    observed_at: datetime
    container_id: str
    container_name: str
    source_stream: SourceStream
    raw_message: str | None = None
    lifecycle: LifecycleContext | None = None
    request: RequestContext | None = None
    auth: AuthContext | None = None
    resource: ResourceContext | None = None

    @field_validator("observed_at")
    @classmethod
    def validate_observed_at(cls, value: datetime) -> datetime:
        return ensure_utc_datetime(value)

    @model_validator(mode="after")
    def validate_payload_for_kind(self) -> NormalizedEvent:
        if self.kind is EventKind.CONTAINER_LIFECYCLE and self.lifecycle is None:
            raise ValueError("Container lifecycle events require lifecycle context")
        if self.kind is EventKind.HTTP_REQUEST and self.request is None:
            raise ValueError("HTTP request events require request context")
        if self.kind is EventKind.AUTH_ATTEMPT and self.auth is None:
            raise ValueError("Auth attempt events require auth context")
        if self.kind is EventKind.RESOURCE_SAMPLE and self.resource is None:
            raise ValueError("Resource sample events require resource context")
        return self
