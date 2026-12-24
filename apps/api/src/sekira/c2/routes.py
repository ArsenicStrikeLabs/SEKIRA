"""Real C2 session, check-in, operator shell, persistence, and stop/kill endpoints."""

from __future__ import annotations

import shlex
import uuid

from fastapi import APIRouter, Depends, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from sekira.access import require_engagement_read, require_engagement_write
from sekira.api.deps import get_current_auth, get_db
from sekira.api.routing_helpers import client_ip
from sekira.audit import write_audit_log
from sekira.auth import AuthContext
from sekira.c2 import (
    create_c2_session,
    install_persistence,
    list_c2_events,
    list_c2_sessions,
    load_c2_session,
    normalize_c2_command,
    normalize_c2_persistence_method,
    record_c2_checkin,
    terminate_c2_session,
)
from sekira.c2.schemas import (
    C2EventOut,
    C2PersistenceOut,
    C2PersistenceRequest,
    C2SessionCreateRequest,
    C2SessionOut,
)
from sekira.errors import AppError
from sekira.killswitch import kill_c2_session
from sekira.redaction import redact_text
from sekira.shell import create_shell_session
from sekira.shell.schemas import ShellSessionOut

router = APIRouter(tags=["c2"])


@router.get("/engagements/{engagement_id}/c2-sessions", response_model=list[C2SessionOut])
async def get_c2_sessions(
    engagement_id: uuid.UUID,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> list[C2SessionOut]:
    await require_engagement_read(db, engagement_id, context)
    sessions = await list_c2_sessions(db, engagement_id)
    return [C2SessionOut.from_session(session) for session in sessions]


@router.post(
    "/engagements/{engagement_id}/c2-sessions",
    response_model=C2SessionOut,
    status_code=status.HTTP_201_CREATED,
)
async def post_c2_session(
    engagement_id: uuid.UUID,
    payload: C2SessionCreateRequest,
    request: Request,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> C2SessionOut:
    await require_engagement_write(db, engagement_id, context)
    runtime = request.app.state.sandbox_runtime
    if runtime is None:
        raise AppError("service_unavailable", "sandbox runtime is not initialized", status_code=503)
    session = await create_c2_session(
        db,
        engagement_id=engagement_id,
        target_asset_id=payload.target_asset_id,
        protocol=payload.protocol,
        provider=payload.provider,
        action=payload.action,
        command=payload.command,
        metadata=payload.metadata,
        settings=request.app.state.settings,
        runtime=runtime,
        actor_type="user",
        actor_id=context.user.id,
        created_by=context.user.id,
    )
    await write_audit_log(
        db,
        action="c2.session.create",
        actor_type="user",
        actor_id=context.user.id,
        engagement_id=engagement_id,
        subject_type="c2_session",
        subject_id=str(session.id),
        attrs={
            "protocol": session.protocol,
            "provider": payload.provider,
            "action": payload.action,
            "real": True,
        },
        ip=client_ip(request),
    )
    await db.commit()
    await db.refresh(session)
    return C2SessionOut.from_session(session)


@router.get("/c2-sessions/{session_id}", response_model=C2SessionOut)
async def get_c2_session(
    session_id: uuid.UUID,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> C2SessionOut:
    session = await load_c2_session(db, session_id)
    await require_engagement_read(db, session.engagement_id, context)
    return C2SessionOut.from_session(session)


@router.get(
    "/engagements/{engagement_id}/c2-sessions/{session_id}/events", response_model=list[C2EventOut]
)
async def get_c2_session_events(
    engagement_id: uuid.UUID,
    session_id: uuid.UUID,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> list[C2EventOut]:
    await require_engagement_read(db, engagement_id, context)
    session = await load_c2_session(db, session_id, engagement_id=engagement_id)
    events = await list_c2_events(db, session.id)
    return [C2EventOut.from_event(event) for event in events]


@router.post("/c2-sessions/{session_id}/checkin", response_model=C2SessionOut)
async def post_c2_checkin(
    session_id: uuid.UUID,
    request: Request,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> C2SessionOut:
    session = await load_c2_session(db, session_id)
    await require_engagement_write(db, session.engagement_id, context)
    updated = await record_c2_checkin(db, session=session, context=context)
    await db.commit()
    await db.refresh(updated)
    return C2SessionOut.from_session(updated)


@router.post("/c2-sessions/{session_id}/stop", response_model=C2SessionOut)
async def post_c2_stop(
    session_id: uuid.UUID,
    request: Request,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> C2SessionOut:
    session = await load_c2_session(db, session_id)
    await require_engagement_write(db, session.engagement_id, context)
    runtime = request.app.state.sandbox_runtime
    if runtime is None:
        raise AppError("service_unavailable", "sandbox runtime is not initialized", status_code=503)
    updated = await terminate_c2_session(
        db,
        session=session,
        runtime=runtime,
        actor_type="user",
        actor_id=context.user.id,
        kill=False,
    )
    await db.commit()
    await db.refresh(updated)
    return C2SessionOut.from_session(updated)


@router.post(
    "/c2-sessions/{session_id}/shell",
    response_model=ShellSessionOut,
    status_code=status.HTTP_201_CREATED,
)
async def post_c2_shell(
    session_id: uuid.UUID,
    request: Request,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> ShellSessionOut:
    session = await load_c2_session(db, session_id)
    await require_engagement_write(db, session.engagement_id, context)
    if session.status not in {"listening", "checked_in", "shell_open"}:
        raise AppError("conflict", "C2 session is not active", status_code=409)
    runtime = request.app.state.sandbox_runtime
    if runtime is None:
        raise AppError("service_unavailable", "sandbox runtime is not initialized", status_code=503)
    shell = await create_shell_session(
        db,
        engagement_id=session.engagement_id,
        runtime=runtime,
        settings=request.app.state.settings,
        actor_type="user",
        actor_id=context.user.id,
        mode="interactive",
        c2_session_id=session.id,
    )
    await write_audit_log(
        db,
        action="c2.shell",
        actor_type="user",
        actor_id=context.user.id,
        engagement_id=session.engagement_id,
        subject_type="c2_session",
        subject_id=str(session.id),
        attrs={"shell_session_id": str(shell.id)},
        ip=client_ip(request),
    )
    await db.commit()
    await db.refresh(shell)
    return ShellSessionOut.from_session(shell)


@router.post(
    "/c2-sessions/{session_id}/persistence",
    response_model=C2PersistenceOut,
    status_code=status.HTTP_201_CREATED,
)
async def post_c2_persistence(
    session_id: uuid.UUID,
    payload: C2PersistenceRequest,
    request: Request,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> C2PersistenceOut:
    """Operator-triggered real persistence/backdoor deployment inside C2 container."""

    from sekira.access import require_operator

    session = await load_c2_session(db, session_id)
    await require_engagement_write(db, session.engagement_id, context)
    require_operator(context)
    runtime = request.app.state.sandbox_runtime
    if runtime is None:
        raise AppError("service_unavailable", "sandbox runtime is not initialized", status_code=503)
    method = normalize_c2_persistence_method(payload.method)
    command = normalize_c2_command(payload.command)
    result = await install_persistence(
        db,
        session=session,
        method=method,
        command=list(command),
        metadata=payload.metadata,
        runtime=runtime,
        settings=request.app.state.settings,
        actor_type="user",
        actor_id=context.user.id,
    )
    await db.commit()
    return C2PersistenceOut(
        event_id=result.event.id,
        c2_session_id=session.id,
        method=method,
        command=redact_text(shlex.join(command)),
        exit_code=result.exit_code,
        stdout=result.stdout,
        stderr=result.stderr,
        duration_ms=result.duration_ms,
    )


@router.post("/c2-sessions/{session_id}/killswitch", response_model=C2SessionOut)
@router.post("/c2-sessions/{session_id}/kill", response_model=C2SessionOut)
async def post_c2_kill(
    session_id: uuid.UUID,
    request: Request,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> C2SessionOut:
    from sekira.access import require_operator

    session = await load_c2_session(db, session_id)
    await require_engagement_write(db, session.engagement_id, context)
    require_operator(context)
    runtime = request.app.state.sandbox_runtime
    if runtime is None:
        raise AppError("service_unavailable", "sandbox runtime is not initialized", status_code=503)
    killed = await kill_c2_session(db, session=session, context=context, runtime=runtime)
    await db.commit()
    await db.refresh(killed)
    return C2SessionOut.from_session(killed)
