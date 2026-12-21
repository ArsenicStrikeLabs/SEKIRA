"""Per-engagement agent chat threads and message history.

Chat is an intake and collaboration surface, not a privilege escalation path.
Every thread is engagement-scoped and every message is persisted; RBAC and the
scope guard still apply to any action the agent takes. Assistant/user messages
are stored in ``agent_chat_messages`` and published as ``agent.chat.message``
in the caller's transaction. Chat history is bounded so prompts cannot grow
without limit.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from sekira_core.events import EventType
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from sekira.errors import AppError
from sekira.events.service import publish_event
from sekira.models import AgentChatMessage, AgentThread, ToolCall
from sekira.redaction import redact_text
from sekira.validation import ensure_no_nul

MAX_TITLE_LENGTH = 200
MAX_MESSAGE_LENGTH = 16_000
CHAT_ROLES: frozenset[str] = frozenset({"system", "user", "assistant", "tool"})


def _clean_title(value: str) -> str:
    normalized = redact_text(ensure_no_nul(value, "title")).strip()
    if not normalized or len(normalized) > MAX_TITLE_LENGTH:
        raise AppError(
            "validation_error",
            f"title must be between 1 and {MAX_TITLE_LENGTH} characters",
            status_code=422,
        )
    return normalized


def validate_chat_role(role: str) -> str:
    if role not in CHAT_ROLES:
        raise AppError(
            "validation_error",
            f"invalid chat role: {role!r}",
            status_code=422,
            details={"allowed": sorted(CHAT_ROLES)},
        )
    return role


async def create_thread(
    db: AsyncSession,
    *,
    engagement_id: uuid.UUID,
    title: str,
    created_by: uuid.UUID | None = None,
) -> AgentThread:
    """Create one chat thread for an engagement."""

    now = datetime.now(UTC)
    thread = AgentThread(
        id=uuid.uuid4(),
        engagement_id=engagement_id,
        title=_clean_title(title),
        created_by=created_by,
        created_at=now,
        updated_at=now,
    )
    db.add(thread)
    await db.flush()
    return thread


async def load_thread(
    db: AsyncSession, thread_id: uuid.UUID, *, engagement_id: uuid.UUID | None = None
) -> AgentThread:
    query = select(AgentThread).where(AgentThread.id == thread_id)
    if engagement_id is not None:
        query = query.where(AgentThread.engagement_id == engagement_id)
    thread = (await db.execute(query)).scalar_one_or_none()
    if thread is None:
        raise AppError("not_found", "chat thread not found", status_code=404)
    return thread


async def list_threads(db: AsyncSession, engagement_id: uuid.UUID) -> list[AgentThread]:
    rows = await db.execute(
        select(AgentThread)
        .where(AgentThread.engagement_id == engagement_id)
        .order_by(AgentThread.updated_at.desc(), AgentThread.id.desc())
    )
    return list(rows.scalars())


async def delete_thread(db: AsyncSession, thread: AgentThread) -> None:
    await db.delete(thread)
    await db.flush()


def _clean_content(content: str) -> str:
    normalized = ensure_no_nul(content, "content")
    if not normalized.strip():
        raise AppError("validation_error", "content must not be empty", status_code=422)
    if len(normalized) > MAX_MESSAGE_LENGTH:
        raise AppError(
            "validation_error",
            f"content must be at most {MAX_MESSAGE_LENGTH} characters",
            status_code=422,
        )
    return normalized


async def append_message(
    db: AsyncSession,
    *,
    thread: AgentThread,
    role: str,
    content: str,
    token_count: int = 0,
    tool_call_id: uuid.UUID | None = None,
    publish: bool = True,
) -> AgentChatMessage:
    """Persist one chat message and publish ``agent.chat.message``.

    ``content`` is redacted before storage so pasted credentials never reach
    the database or the SSE stream.
    """

    normalized_role = validate_chat_role(role)
    if normalized_role == "tool" and tool_call_id is None:
        raise AppError("validation_error", "tool messages require tool_call_id", status_code=422)
    if tool_call_id is not None:
        if normalized_role != "tool":
            raise AppError(
                "validation_error",
                "tool_call_id is only allowed for tool messages",
                status_code=422,
            )
        exists = (
            await db.execute(
                select(ToolCall.id).where(
                    ToolCall.id == tool_call_id,
                    ToolCall.engagement_id == thread.engagement_id,
                )
            )
        ).scalar_one_or_none()
        if exists is None:
            raise AppError("not_found", "tool call not found in this engagement", status_code=404)
    normalized_content = redact_text(_clean_content(content))
    now = datetime.now(UTC)
    message = AgentChatMessage(
        thread_id=thread.id,
        role=normalized_role,
        content=normalized_content,
        token_count=max(0, token_count),
        tool_call_id=tool_call_id,
        created_at=now,
    )
    db.add(message)
    thread.updated_at = now
    await db.flush()
    if publish:
        await publish_event(
            db,
            EventType.AGENT_CHAT_MESSAGE,
            {
                "thread_id": str(thread.id),
                "message_id": str(message.id),
                "role": normalized_role,
            },
            engagement_id=thread.engagement_id,
        )
    return message


async def list_messages(
    db: AsyncSession,
    *,
    thread_id: uuid.UUID,
    limit: int | None = None,
    before_id: int | None = None,
) -> list[AgentChatMessage]:
    """Return thread messages; with ``limit``/``before_id`` return the newest page."""

    query = select(AgentChatMessage).where(AgentChatMessage.thread_id == thread_id)
    if before_id is not None:
        query = query.where(AgentChatMessage.id < before_id)
    if limit is not None:
        # Newest N messages, returned oldest-first for prompt reconstruction.
        rows = await db.execute(query.order_by(AgentChatMessage.id.desc()).limit(limit))
        return list(reversed(list(rows.scalars())))
    rows = await db.execute(query.order_by(AgentChatMessage.id.asc()))
    return list(rows.scalars())


__all__ = [
    "CHAT_ROLES",
    "MAX_MESSAGE_LENGTH",
    "MAX_TITLE_LENGTH",
    "append_message",
    "create_thread",
    "delete_thread",
    "list_messages",
    "list_threads",
    "load_thread",
    "validate_chat_role",
]
