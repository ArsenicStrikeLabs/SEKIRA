"""FastAPI application factory and process entrypoint."""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from urllib.parse import urlsplit

from fastapi import FastAPI, Request, Response
from starlette.middleware.base import RequestResponseEndpoint

from sekira import __version__
from sekira.api.router import build_api_router
from sekira.config import Settings, get_settings
from sekira.db import create_database
from sekira.errors import error_response, register_error_handlers
from sekira.events.broadcaster import EventBroadcaster

logger = logging.getLogger(__name__)


def _configure_logging(settings: Settings) -> None:
    logging.basicConfig(
        level=settings.log_level.upper(),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )


def _origin_allowed(origin: str, host: str, trusted_origins: frozenset[str]) -> bool:
    normalized = origin.rstrip("/")
    if normalized in trusted_origins:
        return True
    parsed = urlsplit(normalized)
    return bool(parsed.netloc and host and parsed.netloc.lower() == host.lower())


@asynccontextmanager
async def _lifespan(app: FastAPI) -> AsyncIterator[None]:
    settings: Settings = app.state.settings
    database = create_database(settings)
    app.state.db = database
    broadcaster = EventBroadcaster(database, settings)
    app.state.broadcaster = broadcaster
    broadcaster.start()
    try:
        yield
    finally:
        await broadcaster.stop()
        await database.dispose()


def create_app(settings: Settings | None = None) -> FastAPI:
    resolved = settings or get_settings()
    _configure_logging(resolved)

    docs_enabled = resolved.env != "production"
    app = FastAPI(
        title="SEKIRA API",
        version=__version__,
        description="Control-plane API for authorized adversary simulation.",
        docs_url=f"{resolved.api_prefix}/docs" if docs_enabled else None,
        redoc_url=None,
        openapi_url=f"{resolved.api_prefix}/openapi.json" if docs_enabled else None,
        lifespan=_lifespan,
    )
    app.state.settings = resolved
    app.state.db = None
    app.state.broadcaster = None

    register_error_handlers(app)

    @app.middleware("http")
    async def security_middleware(request: Request, call_next: RequestResponseEndpoint) -> Response:
        origin = request.headers.get("origin")
        if request.method not in {"GET", "HEAD", "OPTIONS"} and origin:
            host = request.headers.get("host", "")
            if not _origin_allowed(origin, host, resolved.trusted_origin_set):
                return error_response(
                    403,
                    "csrf_origin_denied",
                    "cross-origin request is not allowed",
                    None,
                )
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault(
            "Permissions-Policy", "camera=(), microphone=(), geolocation=()"
        )
        if not request.url.path.startswith(f"{resolved.api_prefix}/health"):
            response.headers.setdefault("Cache-Control", "no-store")
        return response

    app.include_router(build_api_router(resolved.api_prefix))

    @app.get("/healthz", include_in_schema=False)
    async def healthz() -> dict[str, str]:
        return {"status": "ok", "service": "sekira-api", "version": __version__}

    return app


app = create_app()
