"""Local authentication, session cookies, and RBAC context."""

from __future__ import annotations

import hashlib
import hmac
import secrets
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import jwt
from sekira_core.roles import Role
from sqlalchemy import delete, select, update
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from sekira.auth_context import AuthContext as AuthContext
from sekira.auth_context import normalize_email as normalize_email
from sekira.auth_context import require_roles as require_roles
from sekira.config import Settings
from sekira.errors import AppError
from sekira.models import Session as DbSession
from sekira.models import User
from sekira.security import (
    decrypt_totp_secret,
    dummy_password_hash,
    verify_password,
    verify_totp_step,
)


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _encode_session_token(
    settings: Settings,
    *,
    user_id: uuid.UUID,
    session_id: uuid.UUID,
    expires_at: datetime,
) -> str:
    now = datetime.now(UTC)
    payload: dict[str, Any] = {
        "iss": "sekira",
        "sub": str(user_id),
        "sid": str(session_id),
        "jti": secrets.token_urlsafe(16),
        "iat": int(now.timestamp()),
        "exp": int(expires_at.timestamp()),
    }
    return jwt.encode(payload, settings.secret_key, algorithm=settings.jwt_algorithm)


def _decode_session_token(settings: Settings, token: str) -> dict[str, Any] | None:
    for key in settings.jwt_verification_keys:
        try:
            payload = jwt.decode(
                token,
                key,
                algorithms=[settings.jwt_algorithm],
                issuer="sekira",
                options={"require": ["exp", "iat", "sub", "sid", "jti"]},
            )
        except jwt.PyJWTError:
            continue
        if isinstance(payload, dict):
            return payload
    return None


def _absolute_expiry(settings: Settings, created_at: datetime) -> datetime:
    if created_at.tzinfo is None:
        created_at = created_at.replace(tzinfo=UTC)
    return created_at + timedelta(seconds=settings.session_absolute_ttl_seconds)


async def authenticate_user(
    db: AsyncSession,
    settings: Settings,
    *,
    email: str,
    password: str,
    totp_code: str,
) -> User | None:
    """Validate email, password, and TOTP; return the active user on success."""

    normalized_email = normalize_email(email)
    result = await db.execute(
        select(User).options(selectinload(User.roles)).where(User.email == normalized_email)
    )
    user = result.scalar_one_or_none()
    if user is None or not user.is_active:
        # Keep timing similar to a real verification without revealing whether the
        # account exists.
        verify_password(password, dummy_password_hash())
        return None
    if not verify_password(password, user.password_hash):
        return None
    try:
        totp_secret = decrypt_totp_secret(
            user.totp_secret_enc,
            settings.totp_encryption_key,
            previous_keys=settings.totp_keyring[1:],
        )
    except ValueError:
        return None
    step = verify_totp_step(
        totp_secret,
        totp_code,
        settings.totp_valid_window,
        last_used_step=user.last_totp_step,
    )
    if step is None:
        return None
    result = await db.execute(
        update(User)
        .where(
            User.id == user.id,
            (User.last_totp_step.is_(None)) | (User.last_totp_step < step),
        )
        .values(last_totp_step=step)
        .execution_options(synchronize_session=False)
    )
    if getattr(result, "rowcount", 0) != 1:
        return None
    return user


async def issue_session(
    db: AsyncSession,
    settings: Settings,
    user: User,
    *,
    ip: str | None,
    user_agent: str | None,
) -> str:
    """Create a DB-backed JWT session and return the raw cookie token."""

    now = datetime.now(UTC)
    expires_at = now + timedelta(seconds=settings.session_ttl_seconds)
    db_session = DbSession(
        id=uuid.uuid4(),
        user_id=user.id,
        token_hash="pending",
        expires_at=expires_at,
        ip=ip,
        user_agent=user_agent[:1024] if user_agent else None,
        created_at=now,
    )
    token = _encode_session_token(
        settings,
        user_id=user.id,
        session_id=db_session.id,
        expires_at=expires_at,
    )
    db_session.token_hash = token_hash(token)
    db.add(db_session)
    await db.flush()
    return token


async def load_auth_context(
    db: AsyncSession, settings: Settings, token: str | None
) -> AuthContext | None:
    if not token:
        return None
    payload = _decode_session_token(settings, token)
    if payload is None:
        return None
    try:
        user_id = uuid.UUID(str(payload["sub"]))
        session_id = uuid.UUID(str(payload["sid"]))
    except (KeyError, ValueError):
        return None
    now = datetime.now(UTC)
    result = await db.execute(
        select(DbSession)
        .options(selectinload(DbSession.user).selectinload(User.roles))
        .where(DbSession.id == session_id, DbSession.user_id == user_id)
    )
    db_session = result.scalar_one_or_none()
    if db_session is None or not db_session.user.is_active:
        return None
    if db_session.expires_at <= now:
        return None
    if _absolute_expiry(settings, db_session.created_at) <= now:
        return None
    presented_hash = token_hash(token)
    if not hmac.compare_digest(db_session.token_hash, presented_hash):
        return None
    roles = frozenset(Role(role.name) for role in db_session.user.roles)
    return AuthContext(
        user=db_session.user,
        roles=roles,
        session=db_session,
        token_hash=presented_hash,
    )


async def session_still_valid(
    db: AsyncSession,
    settings: Settings,
    session_id: uuid.UUID,
    *,
    expected_roles: frozenset[Role] | None = None,
) -> bool:
    now = datetime.now(UTC)
    result = await db.execute(
        select(DbSession)
        .options(selectinload(DbSession.user).selectinload(User.roles))
        .where(DbSession.id == session_id)
    )
    db_session = result.scalar_one_or_none()
    if db_session is None or not db_session.user.is_active:
        return False
    if db_session.expires_at <= now or _absolute_expiry(settings, db_session.created_at) <= now:
        return False
    if expected_roles is not None:
        current_roles = frozenset(Role(role.name) for role in db_session.user.roles)
        if current_roles != expected_roles:
            return False
    return True


async def rotate_session(
    db: AsyncSession,
    settings: Settings,
    context: AuthContext,
) -> str:
    """Atomically rotate the cookie token of a valid session, keeping the row."""

    now = datetime.now(UTC)
    absolute_expiry = _absolute_expiry(settings, context.session.created_at)
    if absolute_expiry <= now:
        raise AppError(
            "unauthenticated", "session has reached its absolute lifetime", status_code=401
        )
    expires_at = min(now + timedelta(seconds=settings.session_ttl_seconds), absolute_expiry)
    token = _encode_session_token(
        settings,
        user_id=context.user.id,
        session_id=context.session.id,
        expires_at=expires_at,
    )
    result = await db.execute(
        update(DbSession)
        .where(
            DbSession.id == context.session.id,
            DbSession.token_hash == context.token_hash,
        )
        .values(token_hash=token_hash(token), expires_at=expires_at)
        .execution_options(synchronize_session=False)
    )
    if getattr(result, "rowcount", 0) != 1:
        raise AppError(
            "unauthenticated",
            "session was rotated or revoked",
            status_code=401,
        )
    return token


async def revoke_session_for_token(
    db: AsyncSession, settings: Settings, token: str | None
) -> tuple[uuid.UUID, uuid.UUID] | None:
    """Delete the session referenced by a signed token, even if already rotated."""

    if not token:
        return None
    payload = _decode_session_token(settings, token)
    if payload is None:
        return None
    try:
        user_id = uuid.UUID(str(payload["sub"]))
        session_id = uuid.UUID(str(payload["sid"]))
    except (KeyError, ValueError):
        return None
    result = await db.execute(
        delete(DbSession)
        .where(DbSession.id == session_id, DbSession.user_id == user_id)
        .returning(DbSession.id)
    )
    if result.scalar_one_or_none() is None:
        return None
    return user_id, session_id


async def revoke_sessions_for_user(
    db: AsyncSession,
    *,
    user_id: uuid.UUID,
    except_session_id: uuid.UUID | None = None,
) -> int:
    """Revoke one user's sessions, optionally keeping the current session."""

    statement = delete(DbSession).where(DbSession.user_id == user_id)
    if except_session_id is not None:
        statement = statement.where(DbSession.id != except_session_id)
    result = await db.execute(statement)
    return int(getattr(result, "rowcount", 0))


async def revoke_user_session(
    db: AsyncSession, *, user_id: uuid.UUID, session_id: uuid.UUID
) -> bool:
    """Revoke a single session belonging to ``user_id``."""

    result = await db.execute(
        delete(DbSession).where(DbSession.id == session_id, DbSession.user_id == user_id)
    )
    return int(getattr(result, "rowcount", 0)) > 0
