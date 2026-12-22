"""Database-backed login throttling to protect password verification."""

from __future__ import annotations

import hashlib
import math
from datetime import UTC, datetime, timedelta

from sqlalchemy import delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from sekira.auth_context import normalize_email
from sekira.config import Settings
from sekira.errors import AppError
from sekira.models import LoginAttempt


def _key_hash(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def _keys(email: str, ip: str | None) -> tuple[str, str | None]:
    user_key = _key_hash(f"user:{normalize_email(email)}")
    ip_key = _key_hash(f"ip:{ip}") if ip else None
    return user_key, ip_key


async def _window_state(
    db: AsyncSession, scope: str, key_hash: str, cutoff: datetime
) -> tuple[int, datetime | None]:
    row = (
        await db.execute(
            select(func.count(LoginAttempt.id), func.min(LoginAttempt.attempted_at)).where(
                LoginAttempt.scope == scope,
                LoginAttempt.key_hash == key_hash,
                LoginAttempt.attempted_at >= cutoff,
            )
        )
    ).one()
    return int(row[0] or 0), row[1]


async def check_login_allowed(
    db: AsyncSession, settings: Settings, *, email: str, ip: str | None
) -> None:
    now = datetime.now(UTC)
    cutoff = now - timedelta(seconds=settings.login_failure_window_seconds)
    user_key, ip_key = _keys(email, ip)
    checks: list[tuple[str, str, int]] = [("user", user_key, settings.login_max_failures)]
    if ip_key is not None:
        checks.append(("ip", ip_key, settings.login_ip_max_failures))
    oldest_failure: datetime | None = None
    for scope, key_hash, limit in checks:
        count, oldest = await _window_state(db, scope, key_hash, cutoff)
        if (
            count >= limit
            and oldest is not None
            and (oldest_failure is None or oldest < oldest_failure)
        ):
            oldest_failure = oldest
    if oldest_failure is not None:
        retry_after = max(
            1,
            math.ceil(
                (
                    oldest_failure + timedelta(seconds=settings.login_failure_window_seconds) - now
                ).total_seconds()
            ),
        )
        raise AppError(
            "rate_limited",
            "too many login attempts; try again later",
            status_code=429,
            details={"retry_after_seconds": retry_after},
            headers={"Retry-After": str(retry_after)},
        )


async def record_login_failure(
    db: AsyncSession, settings: Settings, *, email: str, ip: str | None
) -> None:
    now = datetime.now(UTC)
    cutoff = now - timedelta(seconds=settings.login_failure_window_seconds)
    user_key, ip_key = _keys(email, ip)
    # Opportunistically prune expired rows for this key.
    await db.execute(
        delete(LoginAttempt).where(
            LoginAttempt.scope == "user",
            LoginAttempt.key_hash == user_key,
            LoginAttempt.attempted_at < cutoff,
        )
    )
    db.add(LoginAttempt(scope="user", key_hash=user_key, attempted_at=now))
    if ip_key is not None:
        db.add(LoginAttempt(scope="ip", key_hash=ip_key, attempted_at=now))


async def clear_login_failures(db: AsyncSession, *, email: str) -> None:
    user_key = _key_hash(f"user:{normalize_email(email)}")
    await db.execute(
        delete(LoginAttempt).where(
            LoginAttempt.scope == "user",
            LoginAttempt.key_hash == user_key,
        )
    )
