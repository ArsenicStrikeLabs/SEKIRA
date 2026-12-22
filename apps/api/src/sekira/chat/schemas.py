"""Request/response schemas for the chat module."""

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
    AgentChatMessage,
    AgentThread,
)


class ThreadCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str = Field(min_length=1, max_length=200)


class ChatMessageCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    role: str = Field(default="user", max_length=16)
    content: str = Field(min_length=1, max_length=16000)
    tool_call_id: uuid.UUID | None = None
    token_count: int = Field(default=0, ge=0)


class ChatMessageOut(BaseModel):
    id: int
    thread_id: uuid.UUID
    role: str
    content: str
    tool_call_id: uuid.UUID | None
    token_count: int
    created_at: datetime

    @classmethod
    def from_message(cls, message: AgentChatMessage) -> Self:
        return cls(
            id=message.id,
            thread_id=message.thread_id,
            role=message.role,
            content=message.content,
            tool_call_id=message.tool_call_id,
            token_count=message.token_count,
            created_at=message.created_at,
        )


class ThreadOut(BaseModel):
    id: uuid.UUID
    engagement_id: uuid.UUID
    title: str
    created_by: uuid.UUID | None
    created_at: datetime
    updated_at: datetime

    @classmethod
    def from_thread(cls, thread: AgentThread) -> Self:
        return cls(
            id=thread.id,
            engagement_id=thread.engagement_id,
            title=thread.title,
            created_by=thread.created_by,
            created_at=thread.created_at,
            updated_at=thread.updated_at,
        )
