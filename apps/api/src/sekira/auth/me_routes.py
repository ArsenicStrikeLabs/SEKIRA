"""Current user and global notification stream."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Query, Request, Response, status
from sekira_core.roles import OPERATOR_ROLES, Role
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sse_starlette.sse import EventSourceResponse

from sekira.api.deps import get_current_auth, get_db, get_settings, get_stream_auth
from sekira.api.routing_helpers import client_ip
from sekira.audit import write_audit_log
from sekira.auth import AuthContext, revoke_sessions_for_user, revoke_user_session
from sekira.auth.schemas import (
    ChangePasswordRequest,
    SessionOut,
    TotpRotateRequest,
    TotpRotateResponse,
)
from sekira.config import Settings
from sekira.db import Database
from sekira.errors import AppError
from sekira.events.broadcaster import EventBroadcaster
from sekira.events.scope import StreamScope
from sekira.events.stream import parse_last_event_id, parse_types, stream_response
from sekira.models import EngagementMember
from sekira.models import Session as DbSession
from sekira.security import (
    decrypt_totp_secret,
    hash_password,
    validate_password_strength,
    verify_password,
    verify_totp_step,
)
from sekira.users import reset_user_totp
from sekira.users.schemas import UserOut

router = APIRouter(tags=["me"])


@router.get("/me", response_model=UserOut)
async def get_me(
    response: Response,
    context: AuthContext = Depends(get_current_auth),
) -> UserOut:
    # Caddy copies this header to the SPA request only after forward_auth succeeds.
    response.headers["X-Sekira-Authenticated"] = "1"
    return UserOut.from_user(context.user)


@router.patch("/me/password", response_model=UserOut)
async def change_my_password(
    payload: ChangePasswordRequest,
    request: Request,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> UserOut:
    """Self-service password change; other sessions are revoked."""

    current = payload.current_password.get_secret_value()
    new = payload.new_password.get_secret_value()
    if not verify_password(current, context.user.password_hash):
        raise AppError("invalid_credentials", "current password is incorrect", status_code=401)
    try:
        validate_password_strength(new)
    except ValueError as exc:
        raise AppError("validation_error", str(exc), status_code=422) from exc
    if verify_password(new, context.user.password_hash):
        raise AppError(
            "validation_error",
            "new password must differ from the current password",
            status_code=422,
        )
    context.user.password_hash = hash_password(new)
    revoked = await revoke_sessions_for_user(
        db, user_id=context.user.id, except_session_id=context.session.id
    )
    await write_audit_log(
        db,
        action="auth.password_change",
        actor_type="user",
        actor_id=context.user.id,
        subject_type="user",
        subject_id=str(context.user.id),
        attrs={"other_sessions_revoked": revoked},
        ip=client_ip(request),
    )
    await db.commit()
    return UserOut.from_user(context.user)


@router.post("/me/totp/rotate", response_model=TotpRotateResponse)
async def rotate_my_totp(
    payload: TotpRotateRequest,
    request: Request,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> TotpRotateResponse:
    """Self-service TOTP rotation after verifying the current authenticator code."""

    try:
        current_secret = decrypt_totp_secret(
            context.user.totp_secret_enc,
            settings.totp_encryption_key,
            previous_keys=settings.totp_keyring[1:],
        )
    except ValueError as exc:
        raise AppError(
            "service_unavailable", "TOTP secret is unavailable", status_code=503
        ) from exc
    step = verify_totp_step(
        current_secret,
        payload.code,
        settings.totp_valid_window,
        last_used_step=context.user.last_totp_step,
    )
    if step is None:
        raise AppError("invalid_credentials", "invalid or replayed TOTP code", status_code=401)
    rotated = await reset_user_totp(db, settings, user_id=context.user.id)
    revoked = await revoke_sessions_for_user(
        db, user_id=context.user.id, except_session_id=context.session.id
    )
    await write_audit_log(
        db,
        action="auth.totp_rotate",
        actor_type="user",
        actor_id=context.user.id,
        subject_type="user",
        subject_id=str(context.user.id),
        attrs={"other_sessions_revoked": revoked},
        ip=client_ip(request),
    )
    await db.commit()
    return TotpRotateResponse(
        totp_secret=rotated.totp_secret,
        otpauth_uri=rotated.otpauth_uri,
    )


@router.get("/me/sessions", response_model=list[SessionOut])
async def get_my_sessions(
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> list[SessionOut]:
    rows = (
        await db.execute(
            select(DbSession)
            .where(DbSession.user_id == context.user.id)
            .order_by(DbSession.created_at.desc(), DbSession.id.desc())
        )
    ).scalars()
    return [SessionOut.from_session(row, is_current=row.id == context.session.id) for row in rows]


@router.delete("/me/sessions/{session_id}", status_code=status.HTTP_204_NO_CONTENT)
async def revoke_my_session(
    session_id: uuid.UUID,
    response: Response,
    request: Request,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> Response:
    """Revoke one of the caller's own sessions."""

    removed = await revoke_user_session(db, user_id=context.user.id, session_id=session_id)
    if not removed:
        raise AppError("not_found", "session not found", status_code=404)
    await write_audit_log(
        db,
        action="auth.session_revoke",
        actor_type="user",
        actor_id=context.user.id,
        subject_type="session",
        subject_id=str(session_id),
        attrs={"self_service": True},
        ip=client_ip(request),
    )
    await db.commit()
    if session_id == context.session.id:
        response.delete_cookie(
            key=settings.session_cookie_name,
            path="/",
            httponly=True,
            secure=settings.session_cookie_secure,
            samesite="lax",
        )
        response.headers["Cache-Control"] = "no-store"
    response.status_code = status.HTTP_204_NO_CONTENT
    return response


@router.get("/me/stream", response_model=None)
async def me_stream(
    request: Request,
    types: str | None = Query(default=None),
    context: AuthContext = Depends(get_stream_auth),
    settings: Settings = Depends(get_settings),
) -> EventSourceResponse:
    database: Database = request.app.state.db
    async with database.sessionmaker() as session:
        engagement_ids = frozenset(
            (
                await session.execute(
                    select(EngagementMember.engagement_id).where(
                        EngagementMember.user_id == context.user.id
                    )
                )
            ).scalars()
        )
        await write_audit_log(
            session,
            action="sse.connect",
            actor_type="user",
            actor_id=context.user.id,
            subject_type="stream",
            subject_id="me",
            attrs={"stream": "me"},
            ip=client_ip(request),
        )
        await session.commit()
    scope = StreamScope(
        engagement_id=None,
        event_types=parse_types(types),
        engagement_ids=engagement_ids,
        allow_global_notifications=bool(context.roles & OPERATOR_ROLES),
        all_engagements=Role.ADMIN in context.roles,
    )
    broadcaster: EventBroadcaster = request.app.state.broadcaster
    return stream_response(
        request,
        settings=settings,
        db=database,
        broadcaster=broadcaster,
        scope=scope,
        last_event_id=parse_last_event_id(request.headers.get("last-event-id")),
        session_id=context.session.id,
        expected_roles=context.roles,
        user_id=context.user.id,
    )
