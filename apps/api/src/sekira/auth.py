"""Local authentication, session cookies, and RBAC context."""

from __future__ import annotations

import hashlib
import hmac
import secrets
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import jwt
from sekira_core.roles import Role
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from sekira.config import Settings
from sekira.errors import AppError
from sekira.models import Session as DbSession
from sekira.models import User
from sekira.security import (
    decrypt_totp_secret,
    dummy_password_hash,
    verify_password,
    verify_totp,
)


@dataclass(frozen=True, slots=True)
class AuthContext:
    user: User
    roles: frozenset[Role]
    session: DbSession


def normalize_email(email: str) -> str:
    return email.strip().lower()


def _token_hash(token: str) -> str:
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
    try:
        payload = jwt.decode(
            token,
            settings.secret_key,
            algorithms=[settings.jwt_algorithm],
            issuer="sekira",
            options={"require": ["exp", "iat", "sub", "sid", "jti"]},
        )
    except jwt.PyJWTError:
        return None
    if not isinstance(payload, dict):
        return None
    return payload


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
        totp_secret = decrypt_totp_secret(user.totp_secret_enc, settings.secret_key)
    except ValueError:
        return None
    if not verify_totp(totp_secret, totp_code, settings.totp_valid_window):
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
    db_session.token_hash = _token_hash(token)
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
    if not hmac.compare_digest(db_session.token_hash, _token_hash(token)):
        return None
    roles = frozenset(Role(role.name) for role in db_session.user.roles)
    return AuthContext(user=db_session.user, roles=roles, session=db_session)


async def rotate_session(
    db: AsyncSession,
    settings: Settings,
    context: AuthContext,
) -> str:
    """Rotate the cookie token of a valid session, keeping the same session row."""

    expires_at = datetime.now(UTC) + timedelta(seconds=settings.session_ttl_seconds)
    token = _encode_session_token(
        settings,
        user_id=context.user.id,
        session_id=context.session.id,
        expires_at=expires_at,
    )
    context.session.token_hash = _token_hash(token)
    context.session.expires_at = expires_at
    await db.flush()
    return token


async def revoke_session(db: AsyncSession, context: AuthContext) -> None:
    await db.execute(delete(DbSession).where(DbSession.id == context.session.id))


def require_roles(context: AuthContext, *allowed: Role) -> None:
    if not context.roles.intersection(allowed):
        raise AppError(
            "forbidden",
            "insufficient role for this operation",
            status_code=403,
            details={"required_roles": [role.value for role in allowed]},
        )
