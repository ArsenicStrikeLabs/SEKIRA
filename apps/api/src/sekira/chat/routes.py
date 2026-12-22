"""Engagement chat threads and message history endpoints."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Query, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from sekira.access import require_engagement_read, require_engagement_write
from sekira.api.deps import get_current_auth, get_db, get_settings
from sekira.api.routing_helpers import client_ip
from sekira.audit import write_audit_log
from sekira.auth import AuthContext
from sekira.chat import (
    append_message,
    create_thread,
    delete_thread,
    list_messages,
    list_threads,
    load_thread,
)
from sekira.chat.schemas import (
    ChatMessageCreateRequest,
    ChatMessageOut,
    ThreadCreateRequest,
    ThreadOut,
)
from sekira.config import Settings
from sekira.errors import AppError

router = APIRouter(tags=["chat"])


@router.get("/engagements/{engagement_id}/threads", response_model=list[ThreadOut])
async def get_threads(
    engagement_id: uuid.UUID,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> list[ThreadOut]:
    await require_engagement_read(db, engagement_id, context)
    threads = await list_threads(db, engagement_id)
    return [ThreadOut.from_thread(thread) for thread in threads]


@router.post(
    "/engagements/{engagement_id}/threads",
    response_model=ThreadOut,
    status_code=status.HTTP_201_CREATED,
)
async def post_thread(
    engagement_id: uuid.UUID,
    payload: ThreadCreateRequest,
    request: Request,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> ThreadOut:
    await require_engagement_write(db, engagement_id, context)
    thread = await create_thread(
        db, engagement_id=engagement_id, title=payload.title, created_by=context.user.id
    )
    await write_audit_log(
        db,
        action="chat.thread.create",
        actor_type="user",
        actor_id=context.user.id,
        engagement_id=engagement_id,
        subject_type="agent_thread",
        subject_id=str(thread.id),
        attrs={"title": thread.title},
        ip=client_ip(request),
    )
    await db.commit()
    return ThreadOut.from_thread(thread)


@router.delete("/threads/{thread_id}", status_code=status.HTTP_204_NO_CONTENT)
async def remove_thread(
    thread_id: uuid.UUID,
    request: Request,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> None:
    thread = await load_thread(db, thread_id)
    await require_engagement_write(db, thread.engagement_id, context)
    await write_audit_log(
        db,
        action="chat.thread.delete",
        actor_type="user",
        actor_id=context.user.id,
        engagement_id=thread.engagement_id,
        subject_type="agent_thread",
        subject_id=str(thread.id),
        attrs={"title": thread.title},
        ip=client_ip(request),
    )
    await delete_thread(db, thread)
    await db.commit()


@router.get("/threads/{thread_id}/messages", response_model=list[ChatMessageOut])
async def get_thread_messages(
    thread_id: uuid.UUID,
    limit: int | None = Query(default=None, ge=1, le=200),
    before_id: int | None = Query(default=None, ge=1),
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> list[ChatMessageOut]:
    thread = await load_thread(db, thread_id)
    await require_engagement_read(db, thread.engagement_id, context)
    resolved_limit = min(limit or settings.chat_max_history_messages, 200)
    messages = await list_messages(
        db, thread_id=thread.id, limit=resolved_limit, before_id=before_id
    )
    return [ChatMessageOut.from_message(message) for message in messages]


@router.post(
    "/threads/{thread_id}/messages",
    response_model=ChatMessageOut,
    status_code=status.HTTP_201_CREATED,
)
async def post_thread_message(
    thread_id: uuid.UUID,
    payload: ChatMessageCreateRequest,
    request: Request,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> ChatMessageOut:
    thread = await load_thread(db, thread_id)
    await require_engagement_write(db, thread.engagement_id, context)
    if payload.role != "user":
        raise AppError(
            "validation_error",
            "only user messages may be posted to chat threads",
            status_code=422,
        )
    if payload.tool_call_id is not None:
        raise AppError(
            "validation_error",
            "tool_call_id is not allowed on user messages",
            status_code=422,
        )
    message = await append_message(
        db,
        thread=thread,
        role=payload.role,
        content=payload.content,
        token_count=payload.token_count,
        tool_call_id=payload.tool_call_id,
    )
    await write_audit_log(
        db,
        action="chat.message.create",
        actor_type="user",
        actor_id=context.user.id,
        engagement_id=thread.engagement_id,
        subject_type="agent_chat_message",
        subject_id=str(message.id),
        attrs={"thread_id": str(thread.id), "role": message.role},
        ip=client_ip(request),
    )
    await db.commit()
    return ChatMessageOut.from_message(message)
