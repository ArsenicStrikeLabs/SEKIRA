"""FastAPI dependencies for database sessions, auth, and RBAC."""

from __future__ import annotations

from collections.abc import AsyncIterator, Callable, Coroutine
from typing import Any

from fastapi import Depends, Request
from sekira_core.roles import Role
from sqlalchemy.ext.asyncio import AsyncSession

from sekira.auth import AuthContext, load_auth_context
from sekira.auth import require_roles as check_roles
from sekira.config import Settings
from sekira.db import Database
from sekira.errors import AppError


def get_settings(request: Request) -> Settings:
    settings: Settings = request.app.state.settings
    return settings


async def get_db(request: Request) -> AsyncIterator[AsyncSession]:
    database: Database = request.app.state.db
    async with database.sessionmaker() as session:
        yield session


async def get_current_auth(
    request: Request,
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> AuthContext:
    token = request.cookies.get(settings.session_cookie_name)
    context = await load_auth_context(db, settings, token)
    if context is None:
        raise AppError(
            "unauthenticated",
            "a valid session is required",
            status_code=401,
        )
    return context


async def get_stream_auth(
    request: Request,
    settings: Settings = Depends(get_settings),
) -> AuthContext:
    """Auth for long-lived SSE responses.

    Uses a short-lived session so a database connection is not pinned for the
    lifetime of the stream.
    """

    database: Database = request.app.state.db
    token = request.cookies.get(settings.session_cookie_name)
    async with database.sessionmaker() as session:
        context = await load_auth_context(session, settings, token)
    if context is None:
        raise AppError(
            "unauthenticated",
            "a valid session is required",
            status_code=401,
        )
    return context


def require_roles(*allowed: Role) -> Callable[..., Coroutine[Any, Any, AuthContext]]:
    async def _dependency(
        context: AuthContext = Depends(get_current_auth),
    ) -> AuthContext:
        check_roles(context, *allowed)
        return context

    return _dependency
