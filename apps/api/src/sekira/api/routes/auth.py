"""Login, logout, refresh, and session cookie handling."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request, Response, status
from sqlalchemy.ext.asyncio import AsyncSession

from sekira.api.deps import get_current_auth, get_db, get_settings
from sekira.api.schemas import LoginRequest, LoginResponse, UserOut
from sekira.audit import write_audit_log
from sekira.auth import (
    AuthContext,
    authenticate_user,
    issue_session,
    normalize_email,
    revoke_session_for_token,
    rotate_session,
)
from sekira.config import Settings
from sekira.errors import AppError
from sekira.login_guard import (
    check_login_allowed,
    clear_login_failures,
    record_login_failure,
)
from sekira.security import hash_password, password_needs_rehash

router = APIRouter(prefix="/auth", tags=["auth"])


def _client_ip(request: Request) -> str | None:
    return request.client.host if request.client else None


def _set_session_cookie(response: Response, settings: Settings, token: str) -> None:
    response.set_cookie(
        key=settings.session_cookie_name,
        value=token,
        max_age=settings.session_ttl_seconds,
        httponly=True,
        secure=settings.session_cookie_secure,
        samesite="lax",
        path="/",
    )
    response.headers["Cache-Control"] = "no-store"


def _clear_session_cookie(response: Response, settings: Settings) -> None:
    response.delete_cookie(
        key=settings.session_cookie_name,
        path="/",
        httponly=True,
        secure=settings.session_cookie_secure,
        samesite="lax",
    )
    response.headers["Cache-Control"] = "no-store"


@router.post("/login", response_model=LoginResponse)
async def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> LoginResponse:
    ip = _client_ip(request)
    email = str(payload.email)
    await check_login_allowed(db, settings, email=email, ip=ip)
    user = await authenticate_user(
        db,
        settings,
        email=email,
        password=payload.password.get_secret_value(),
        totp_code=payload.totp_code,
    )
    if user is None:
        await record_login_failure(db, settings, email=email, ip=ip)
        await write_audit_log(
            db,
            action="auth.login_failed",
            actor_type="anonymous",
            subject_type="user",
            subject_id=normalize_email(email)[:128],
            attrs={"reason": "invalid_credentials"},
            ip=ip,
        )
        await db.commit()
        raise AppError(
            "invalid_credentials",
            "invalid email, password, or TOTP code",
            status_code=401,
        )
    await clear_login_failures(db, email=email)
    if password_needs_rehash(user.password_hash):
        user.password_hash = hash_password(payload.password.get_secret_value())
    token = await issue_session(
        db,
        settings,
        user,
        ip=ip,
        user_agent=request.headers.get("user-agent"),
    )
    await write_audit_log(
        db,
        action="auth.login",
        actor_type="user",
        actor_id=user.id,
        subject_type="user",
        subject_id=str(user.id),
        attrs={"email": user.email},
        ip=ip,
    )
    await db.commit()
    _set_session_cookie(response, settings, token)
    return LoginResponse(user=UserOut.from_user(user))


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
async def logout(
    request: Request,
    response: Response,
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> Response:
    token = request.cookies.get(settings.session_cookie_name)
    revoked = await revoke_session_for_token(db, settings, token)
    if revoked is not None:
        user_id, session_id = revoked
        await write_audit_log(
            db,
            action="auth.logout",
            actor_type="user",
            actor_id=user_id,
            subject_type="session",
            subject_id=str(session_id),
            ip=_client_ip(request),
        )
        await db.commit()
    _clear_session_cookie(response, settings)
    response.status_code = status.HTTP_204_NO_CONTENT
    return response


@router.post("/refresh", response_model=LoginResponse)
async def refresh(
    request: Request,
    response: Response,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> LoginResponse:
    token = await rotate_session(db, settings, context)
    await write_audit_log(
        db,
        action="auth.refresh",
        actor_type="user",
        actor_id=context.user.id,
        subject_type="session",
        subject_id=str(context.session.id),
        ip=_client_ip(request),
    )
    await db.commit()
    _set_session_cookie(response, settings, token)
    return LoginResponse(user=UserOut.from_user(context.user))
