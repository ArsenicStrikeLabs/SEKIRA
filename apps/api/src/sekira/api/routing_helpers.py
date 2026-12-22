"""Small route helpers shared by run/objective endpoints."""

from __future__ import annotations

from datetime import UTC, datetime

from fastapi import Request
from sqlalchemy.ext.asyncio import AsyncSession

from sekira.artifacts import ObjectStore
from sekira.errors import AppError
from sekira.models import AgentRun


def client_ip(request: Request) -> str | None:
    """Return the caller's IP address from the request transport, if present."""

    return request.client.host if request.client else None


def require_object_store(request: Request) -> ObjectStore:
    """Return the lifespan-initialized artifact store or fail closed."""

    store: ObjectStore | None = getattr(request.app.state, "object_store", None)
    if store is None:
        raise AppError(
            "service_unavailable", "artifact object store is not initialized", status_code=503
        )
    return store


async def dispatch_run(request: Request, db: AsyncSession, run: AgentRun) -> None:
    """Hand a committed queued run to the configured dispatcher.

    A dispatcher failure is recorded on the run before the API error is
    returned, so operators never see a queued run with no executor.
    """

    dispatcher = request.app.state.run_dispatcher
    if dispatcher is None:
        raise AppError(
            "service_unavailable",
            "agent run dispatcher is not initialized",
            status_code=503,
        )
    try:
        await dispatcher.dispatch(run.id)
    except AppError as exc:
        run.status = "failed"
        run.error = f"dispatch failed: {exc.message}"
        run.ended_at = datetime.now(UTC)
        await db.flush()
        await db.commit()
        raise
    await db.refresh(run)
