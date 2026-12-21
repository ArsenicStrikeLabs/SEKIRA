"""FastAPI application factory and process entrypoint."""

from __future__ import annotations

import asyncio
import logging
import time
from collections import deque
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager, suppress

from fastapi import FastAPI, Request, Response
from starlette.middleware.base import RequestResponseEndpoint

from sekira import __version__
from sekira.agent.dispatcher import build_run_dispatcher
from sekira.api.router import build_api_router
from sekira.artifacts import build_object_store
from sekira.body_limit import BodyLimitMiddleware
from sekira.config import Settings, get_settings
from sekira.db import create_database
from sekira.errors import error_response, register_error_handlers
from sekira.events.broadcaster import EventBroadcaster
from sekira.llm import LiteLLMGateway
from sekira.maintenance import event_maintenance_loop
from sekira.sandbox import build_sandbox_runtime
from sekira.secrets import OpenBaoSecretStore
from sekira.shell import PtyRegistry

logger = logging.getLogger(__name__)

UNSAFE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
CSP_HEADER = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'"


def _configure_logging(settings: Settings) -> None:
    logging.basicConfig(
        level=settings.log_level.upper(),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )


def _origin_allowed(origin: str, trusted_origins: frozenset[str]) -> bool:
    normalized = origin.strip().rstrip("/")
    return bool(normalized) and normalized in trusted_origins


class _RateLimiter:
    """Small in-process sliding-window limiter for API requests."""

    def __init__(self, *, limit: int, window_seconds: int) -> None:
        self._limit = limit
        self._window = float(window_seconds)
        self._hits: dict[str, deque[float]] = {}

    def check(self, key: str) -> tuple[bool, int]:
        now = time.monotonic()
        cutoff = now - self._window
        hits = self._hits.setdefault(key, deque())
        while hits and hits[0] <= cutoff:
            hits.popleft()
        if len(hits) >= self._limit:
            retry = max(1, int(self._window - (now - hits[0])) + 1)
            return False, retry
        hits.append(now)
        return True, 0


@asynccontextmanager
async def _lifespan(app: FastAPI) -> AsyncIterator[None]:
    settings: Settings = app.state.settings
    database = create_database(settings)
    app.state.db = database
    app.state.readiness_lock = asyncio.Lock()
    app.state.secret_store = OpenBaoSecretStore(
        addr=settings.openbao_addr,
        token=settings.openbao_token,
        token_file=settings.openbao_token_file,
        timeout_seconds=settings.openbao_timeout_seconds,
    )
    app.state.llm_gateway = LiteLLMGateway()
    app.state.sandbox_runtime = build_sandbox_runtime(settings)
    app.state.object_store = build_object_store(settings)
    app.state.pty_registry = PtyRegistry()
    app.state.run_dispatcher = build_run_dispatcher(
        app_state=app.state, database=database, settings=settings
    )
    broadcaster = EventBroadcaster(database, settings)
    app.state.broadcaster = broadcaster
    broadcaster.start()
    maintenance_task = asyncio.create_task(
        event_maintenance_loop(database, settings), name="sekira-event-maintenance"
    )
    try:
        yield
    finally:
        maintenance_task.cancel()
        with suppress(asyncio.CancelledError):
            await maintenance_task
        with suppress(Exception):
            await app.state.run_dispatcher.close()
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
    app.state.readiness_lock = None
    app.state.readiness_cache = None
    app.state.secret_store = None
    app.state.llm_gateway = None
    app.state.sandbox_runtime = None
    app.state.object_store = None
    app.state.pty_registry = None
    app.state.run_dispatcher = None
    app.state.rate_limiter = _RateLimiter(
        limit=resolved.api_rate_limit_requests,
        window_seconds=resolved.api_rate_limit_window_seconds,
    )

    register_error_handlers(app)
    app.add_middleware(BodyLimitMiddleware, max_body_size=resolved.max_request_body_bytes)

    @app.middleware("http")
    async def security_middleware(request: Request, call_next: RequestResponseEndpoint) -> Response:
        if request.method in UNSAFE_METHODS:
            origin = request.headers.get("origin")
            if origin is None or not _origin_allowed(origin, resolved.trusted_origin_set):
                return error_response(
                    403,
                    "csrf_origin_denied",
                    "cross-origin request is not allowed",
                    None,
                )

        content_length = request.headers.get("content-length")
        if content_length is not None:
            try:
                length = int(content_length)
            except ValueError:
                length = 0
            if length > resolved.max_request_body_bytes:
                return error_response(
                    413,
                    "payload_too_large",
                    "request body is too large",
                    None,
                )

        if request.url.path.startswith(resolved.api_prefix):
            client = request.client.host if request.client else "unknown"
            limiter: _RateLimiter = request.app.state.rate_limiter
            allowed, retry_after = limiter.check(client)
            if not allowed:
                return error_response(
                    429,
                    "rate_limited",
                    "too many requests",
                    {"retry_after_seconds": retry_after},
                    headers={"Retry-After": str(retry_after)},
                )

        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault(
            "Permissions-Policy", "camera=(), microphone=(), geolocation=()"
        )
        response.headers.setdefault("Content-Security-Policy", CSP_HEADER)
        if not request.url.path.startswith(f"{resolved.api_prefix}/health"):
            response.headers.setdefault("Cache-Control", "no-store")
        return response

    app.include_router(build_api_router(resolved.api_prefix))

    @app.get("/healthz", include_in_schema=False)
    async def healthz() -> dict[str, str]:
        return {"status": "ok", "service": "sekira-api", "version": __version__}

    return app


app = create_app()
