"""Request/response schemas for the traffic module."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Self

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
)

from sekira.models import (
    TrafficRecord,
)


class TrafficRecordCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: str = Field(min_length=1, max_length=16)
    method: str | None = Field(default=None, max_length=16)
    host: str | None = Field(default=None, max_length=253)
    path: str | None = Field(default=None, max_length=4096)
    status_code: int | None = Field(default=None, ge=100, le=599)
    request_size: int = Field(default=0, ge=0)
    response_size: int = Field(default=0, ge=0)
    duration_ms: int = Field(default=0, ge=0)
    started_at: datetime | None = None
    request_headers: dict[str, Any] = Field(default_factory=dict)
    response_headers: dict[str, Any] = Field(default_factory=dict)
    request_preview: str | None = Field(default=None, max_length=64000)
    response_preview: str | None = Field(default=None, max_length=64000)
    run_id: uuid.UUID | None = None
    tool_call_id: uuid.UUID | None = None
    c2_session_id: uuid.UUID | None = None
    finding_id: uuid.UUID | None = None
    req_artifact_id: uuid.UUID | None = None
    resp_artifact_id: uuid.UUID | None = None
    pcap_artifact_id: uuid.UUID | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class TrafficRecordOut(BaseModel):
    id: int
    engagement_id: uuid.UUID
    run_id: uuid.UUID | None
    tool_call_id: uuid.UUID | None
    c2_session_id: uuid.UUID | None
    finding_id: uuid.UUID | None
    kind: str
    method: str | None
    host: str | None
    path: str | None
    status_code: int | None
    request_size: int
    response_size: int
    duration_ms: int
    started_at: datetime
    request_headers: dict[str, Any]
    response_headers: dict[str, Any]
    req_artifact_id: uuid.UUID | None
    resp_artifact_id: uuid.UUID | None
    pcap_artifact_id: uuid.UUID | None
    metadata: dict[str, Any]

    @classmethod
    def from_record(cls, record: TrafficRecord) -> Self:
        return cls(
            id=record.id,
            engagement_id=record.engagement_id,
            run_id=record.run_id,
            tool_call_id=record.tool_call_id,
            c2_session_id=record.c2_session_id,
            finding_id=record.finding_id,
            kind=record.kind,
            method=record.method,
            host=record.host,
            path=record.path,
            status_code=record.status_code,
            request_size=record.request_size,
            response_size=record.response_size,
            duration_ms=record.duration_ms,
            started_at=record.started_at,
            request_headers=record.request_headers or {},
            response_headers=record.response_headers or {},
            req_artifact_id=record.req_artifact_id,
            resp_artifact_id=record.resp_artifact_id,
            pcap_artifact_id=record.pcap_artifact_id,
            metadata=record.record_metadata or {},
        )
