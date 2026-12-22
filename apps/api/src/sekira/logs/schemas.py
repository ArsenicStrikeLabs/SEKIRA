"""Request/response schemas for the logs module."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Self

from pydantic import (
    BaseModel,
)

from sekira.models import (
    Log,
)


class LogOut(BaseModel):
    id: int
    engagement_id: uuid.UUID | None
    run_id: uuid.UUID | None
    source: str
    level: str
    message: str
    attrs: dict[str, Any]
    created_at: datetime

    @classmethod
    def from_log(cls, log: Log) -> Self:
        return cls(
            id=log.id,
            engagement_id=log.engagement_id,
            run_id=log.run_id,
            source=log.source,
            level=log.level,
            message=log.message,
            attrs=log.attrs or {},
            created_at=log.created_at,
        )


class LogsPageOut(BaseModel):
    items: list[LogOut]
    next_cursor: int | None = None
