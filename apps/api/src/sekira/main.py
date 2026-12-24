"""FastAPI application factory and process entrypoint."""

from __future__ import annotations

import asyncio
import logging
import secrets
import time
import uuid
from collections import deque
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager, suppress
from typing import Any

from fastapi import FastAPI, Request, Response
from sekira_core.events import EventType
from sekira_core.roles import Role
from starlette.middleware.base import RequestResponseEndpoint

from sekira import __version__
from sekira.agent.dispatcher import build_run_dispatcher
from sekira.api.router import build_api_router
from sekira.artifacts import build_object_store
from sekira.auth import load_auth_context
from sekira.body_limit import BodyLimitMiddleware
from sekira.config import Settings, get_settings
from sekira.db import create_database
from sekira.errors import error_response, register_error_handlers
from sekira.events.broadcaster import EventBroadcaster
from sekira.events.service import publish_event
from sekira.llm import LiteLLMGateway
from sekira.maintenance import event_maintenance_loop
from sekira.observability import (
    configure_observability,
    get_tracer,
    metrics_payload,
    record_http_request,
    shutdown_observability,
)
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


def _looks_like_uuid(segment: str) -> bool:
    try:
        uuid.UUID(segment)
    except ValueError:
        return False
    return True


def _resource_change_payload(
    request: Request, api_prefix: str
) -> tuple[dict[str, Any], uuid.UUID | None] | None:
    """Build a non-sensitive invalidation payload for a successful mutation.

    Engagement-scoped mutations are published with ``engagement_id`` so the SSE
    ACL restricts them to that engagement's members. Global mutations have no
    safe audience filter, so ``resource_id`` is omitted to avoid leaking UUIDs
    of resources the recipient cannot access.
    """

    prefix = f"{api_prefix.rstrip('/')}/"
    path = request.url.path
    if not path.startswith(prefix) or path.startswith(f"{prefix}auth/"):
        return None
    # High-frequency execution/check-in endpoints already have dedicated
    # engagement streams; do not fan them out to every authenticated session.
    if path.endswith(("/exec", "/checkin")):
        return None
    parts = [part for part in path[len(prefix) :].strip("/").split("/") if part]
    if not parts:
        return None
    engagement_id: uuid.UUID | None = None
    for index, part in enumerate(parts[:-1]):
        if part == "engagements" and _looks_like_uuid(parts[index + 1]):
            engagement_id = uuid.UUID(parts[index + 1])
            break
    resource_id = (
        next((part for part in reversed(parts) if _looks_like_uuid(part)), None)
        if engagement_id is not None
        else None
    )
    name_parts = [part for part in parts if not _looks_like_uuid(part)]
    resource = "/".join(name_parts[:3]) or parts[0]
    action = {
        "POST": "create",
        "PUT": "update",
        "PATCH": "update",
        "DELETE": "delete",
    }.get(request.method, "change")
    return {"resource": resource[:200], "action": action, "resource_id": resource_id}, engagement_id


async def _broadcast_resource_change(
    app: FastAPI, payload: dict[str, Any], *, engagement_id: uuid.UUID | None = None
) -> None:
    """Persist an ACL-scoped invalidation event after a successful mutation commits."""

    database = app.state.db
    if database is None:
        return
    try:
        async with database.sessionmaker() as session:
            await publish_event(
                session, EventType.RESOURCE_CHANGED, payload, engagement_id=engagement_id
            )
            await session.commit()
    except Exception:
        logger.warning("failed to publish resource.changed invalidation event", exc_info=True)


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
    configure_observability(settings, service_name=settings.otel_service_name)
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
        with suppress(Exception):
            shutdown_observability()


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
        async def dispatch() -> Response:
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
            if (
                request.method in UNSAFE_METHODS
                and 200 <= response.status_code < 300
                and (change := _resource_change_payload(request, resolved.api_prefix)) is not None
            ):
                payload, engagement_id = change
                await _broadcast_resource_change(request.app, payload, engagement_id=engagement_id)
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

        started = time.perf_counter()
        status_code = 500
        tracer = get_tracer("sekira.api")
        with tracer.start_as_current_span("http.request") as span:
            span.set_attribute("http.request.method", request.method)
            # Query strings may contain secrets; only the path is traced.
            span.set_attribute("url.path", request.url.path)
            try:
                response = await dispatch()
                status_code = response.status_code
                return response
            except Exception as exc:
                span.record_exception(exc)
                raise
            finally:
                route = getattr(request.scope.get("route"), "path", None) or "unmatched"
                span.set_attribute("http.route", route)
                span.set_attribute("http.response.status_code", status_code)
                record_http_request(
                    method=request.method,
                    route=route,
                    status=status_code,
                    duration_seconds=time.perf_counter() - started,
                )

    app.include_router(build_api_router(resolved.api_prefix))

    @app.get("/healthz", include_in_schema=False)
    async def healthz() -> dict[str, str]:
        return {"status": "ok", "service": "sekira-api", "version": __version__}

    async def _metrics_authorized(request: Request) -> bool:
        """Allow a configured bearer token or an admin/auditor session."""

        configured = resolved.metrics_token
        header = request.headers.get("authorization", "")
        if configured and secrets.compare_digest(header, f"Bearer {configured}"):
            return True
        database = request.app.state.db
        if database is None:
            return False
        token = request.cookies.get(resolved.session_cookie_name)
        async with database.sessionmaker() as session:
            context = await load_auth_context(session, resolved, token)
        return context is not None and bool(context.roles.intersection({Role.ADMIN, Role.AUDITOR}))

    @app.get("/metrics", include_in_schema=False)
    async def metrics(request: Request) -> Response:
        if not await _metrics_authorized(request):
            return error_response(401, "unauthenticated", "metrics require authentication", None)
        payload, content_type = metrics_payload()
        return Response(
            content=payload,
            media_type=content_type,
            headers={"Cache-Control": "no-store"},
        )

    return app


app = create_app()
