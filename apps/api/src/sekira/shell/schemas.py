"""Request/response schemas for the shell module."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Self

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
)

from sekira.models import (
    CommandLog,
    ShellSession,
)


class ShellSessionCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    mode: str = Field(default="interactive", max_length=16)
    run_id: uuid.UUID | None = None
    c2_session_id: uuid.UUID | None = None
    target_asset_id: uuid.UUID | None = None


class ShellSessionOut(BaseModel):
    id: uuid.UUID
    engagement_id: uuid.UUID
    run_id: uuid.UUID | None
    c2_session_id: uuid.UUID | None
    container_id: str | None
    mode: str
    status: str
    created_by: uuid.UUID | None
    started_at: datetime | None
    ended_at: datetime | None
    created_at: datetime
    updated_at: datetime

    @classmethod
    def from_session(cls, session: ShellSession) -> Self:
        return cls(
            id=session.id,
            engagement_id=session.engagement_id,
            run_id=session.run_id,
            c2_session_id=session.c2_session_id,
            container_id=session.container_id,
            mode=session.mode,
            status=session.status,
            created_by=session.created_by,
            started_at=session.started_at,
            ended_at=session.ended_at,
            created_at=session.created_at,
            updated_at=session.updated_at,
        )


class CommandLogOut(BaseModel):
    id: int
    engagement_id: uuid.UUID
    shell_session_id: uuid.UUID
    run_id: uuid.UUID | None
    actor_type: str
    actor_id: str | None
    command: str
    cwd: str
    exit_code: int | None
    duration_ms: int
    stdout: str
    stderr: str
    redacted: bool
    created_at: datetime

    @classmethod
    def from_log(cls, log: CommandLog) -> Self:
        return cls(
            id=log.id,
            engagement_id=log.engagement_id,
            shell_session_id=log.shell_session_id,
            run_id=log.run_id,
            actor_type=log.actor_type,
            actor_id=log.actor_id,
            command=log.command,
            cwd=log.cwd,
            exit_code=log.exit_code,
            duration_ms=log.duration_ms,
            stdout=log.stdout,
            stderr=log.stderr,
            redacted=log.redacted,
            created_at=log.created_at,
        )


class ShellExecRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    command: str | list[str]
    cwd: str | None = Field(default=None, max_length=512)
    timeout_seconds: float | None = Field(default=None, gt=0, le=3600)
    # Matching approved approval record authorizes a high-impact executable.
    approval_id: uuid.UUID | None = None


class ShellExecOut(BaseModel):
    session_id: uuid.UUID
    command_log_id: int
    exit_code: int | None
    stdout: str
    stderr: str
    duration_ms: int
    truncated: bool
