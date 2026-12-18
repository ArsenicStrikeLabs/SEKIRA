"""Login, logout, refresh, and session cookie handling."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request, Response, status
from sqlalchemy.ext.asyncio import AsyncSession

from sekira.api.deps import get_current_auth, get_db, get_settings
from sekira.api.schemas import LoginRequest, LoginResponse, UserOut
from sekira.auth import (
    AuthContext,
    authenticate_user,
    issue_session,
    load_auth_context,
    revoke_session,
    rotate_session,
)
from sekira.config import Settings
from sekira.errors import AppError
from sekira.security import hash_password, password_needs_rehash

router = APIRouter(prefix="/auth", tags=["auth"])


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
    user = await authenticate_user(
        db,
        settings,
        email=str(payload.email),
        password=payload.password.get_secret_value(),
        totp_code=payload.totp_code,
    )
    if user is None:
        raise AppError(
            "invalid_credentials",
            "invalid email, password, or TOTP code",
            status_code=401,
        )
    if password_needs_rehash(user.password_hash):
        user.password_hash = hash_password(payload.password.get_secret_value())
    token = await issue_session(
        db,
        settings,
        user,
        ip=request.client.host if request.client else None,
        user_agent=request.headers.get("user-agent"),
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
    context = await load_auth_context(db, settings, token)
    if context is not None:
        await revoke_session(db, context)
        await db.commit()
    _clear_session_cookie(response, settings)
    response.status_code = status.HTTP_204_NO_CONTENT
    return response


@router.post("/refresh", response_model=LoginResponse)
async def refresh(
    response: Response,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> LoginResponse:
    token = await rotate_session(db, settings, context)
    await db.commit()
    _set_session_cookie(response, settings, token)
    return LoginResponse(user=UserOut.from_user(context.user))
