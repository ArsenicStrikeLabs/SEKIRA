"""Liveness and dependency readiness probes."""

from __future__ import annotations

import asyncio
import logging
import time
from typing import Any

import httpx
from fastapi import APIRouter, Depends, Request
from redis.asyncio import Redis
from sekira_core.roles import Role
from sqlalchemy import text

from sekira import __version__
from sekira.api.deps import get_current_auth, get_settings
from sekira.auth import AuthContext, require_roles
from sekira.config import Settings
from sekira.db import Database
from sekira.errors import AppError

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/health", tags=["health"])


@router.get("/live")
async def live() -> dict[str, str]:
    return {"status": "ok", "service": "sekira-api", "version": __version__}


async def _check_http(client: httpx.AsyncClient, url: str) -> bool:
    try:
        response = await client.get(url)
    except httpx.HTTPError:
        return False
    return response.status_code == 200


async def _check_database(database: Database) -> bool:
    try:
        async with database.sessionmaker() as session:
            result = await session.execute(text("SELECT 1"))
            value: object = result.scalar_one()
            return value == 1
    except Exception:
        logger.warning("PostgreSQL readiness check failed", exc_info=True)
        return False


async def _check_redis(settings: Settings) -> bool:
    client = Redis.from_url(
        settings.redis_url,
        socket_connect_timeout=settings.health_timeout_seconds,
        socket_timeout=settings.health_timeout_seconds,
        decode_responses=True,
    )
    try:
        pong = await client.ping()
        return bool(pong)
    except Exception:
        logger.warning("Redis readiness check failed", exc_info=True)
        return False
    finally:
        await client.aclose()


async def collect_readiness(settings: Settings, database: Database) -> dict[str, str]:
    async with httpx.AsyncClient(timeout=settings.health_timeout_seconds) as client:

        async def http_check(url: str) -> bool:
            return await _check_http(client, url)

        minio_health_url = (
            settings.minio_health_url or f"{settings.minio_endpoint.rstrip('/')}/minio/health/live"
        )
        db_ok, redis_ok, minio_ok, openbao_ok = await asyncio.gather(
            _check_database(database),
            _check_redis(settings),
            http_check(minio_health_url),
            http_check(f"{settings.openbao_addr.rstrip('/')}/v1/sys/health"),
        )
    return {
        "database": "ok" if db_ok else "error",
        "redis": "ok" if redis_ok else "error",
        "minio": "ok" if minio_ok else "error",
        "openbao": "ok" if openbao_ok else "error",
    }


async def _cached_readiness(
    request: Request, settings: Settings, database: Database
) -> dict[str, str]:
    now = time.monotonic()
    cached = request.app.state.readiness_cache
    if cached is not None and cached[0] > now:
        return dict(cached[1])
    lock: asyncio.Lock | None = request.app.state.readiness_lock
    if lock is None:
        lock = asyncio.Lock()
        request.app.state.readiness_lock = lock
    async with lock:
        now = time.monotonic()
        cached = request.app.state.readiness_cache
        if cached is not None and cached[0] > now:
            return dict(cached[1])
        checks = await collect_readiness(settings, database)
        request.app.state.readiness_cache = (
            now + settings.health_cache_ttl_seconds,
            checks,
        )
        return checks


@router.get("/ready")
async def ready(
    request: Request,
    context: AuthContext = Depends(get_current_auth),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    require_roles(context, Role.ADMIN, Role.AUDITOR)
    database: Database = request.app.state.db
    checks = await _cached_readiness(request, settings, database)
    if any(status != "ok" for status in checks.values()):
        raise AppError(
            "service_unavailable",
            "one or more dependencies are not ready",
            status_code=503,
            details={"checks": checks},
        )
    return {"status": "ok", "checks": {name: {"status": status} for name, status in checks.items()}}
