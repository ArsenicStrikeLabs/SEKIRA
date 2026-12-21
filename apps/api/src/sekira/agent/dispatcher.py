"""Run dispatchers: ARQ worker in production, inline loop for tests/debugging."""

from __future__ import annotations

import uuid
from typing import Any, Protocol

from arq import create_pool
from arq.connections import ArqRedis, RedisSettings

from sekira.agent.runtime import execute_agent_run
from sekira.config import Settings
from sekira.db import Database
from sekira.errors import AppError


class RunDispatcher(Protocol):
    async def dispatch(self, run_id: uuid.UUID) -> None: ...

    async def close(self) -> None: ...


class InlineRunDispatcher:
    """Execute the agent loop in the API process after the run is committed."""

    def __init__(self, *, app_state: Any, database: Database, settings: Settings) -> None:
        self._app_state = app_state
        self._database = database
        self._settings = settings

    async def dispatch(self, run_id: uuid.UUID) -> None:
        gateway = self._app_state.llm_gateway
        secret_store = self._app_state.secret_store
        if gateway is None or secret_store is None:
            raise AppError(
                "service_unavailable",
                "agent runtime is not initialized",
                status_code=503,
            )
        await execute_agent_run(
            self._database,
            run_id=run_id,
            gateway=gateway,
            secret_store=secret_store,
            settings=self._settings,
            object_store=getattr(self._app_state, "object_store", None),
        )

    async def close(self) -> None:
        return None


class ArqRunDispatcher:
    """Enqueue runs onto the ARQ worker queue via Redis."""

    def __init__(self, redis_url: str) -> None:
        self._redis_url = redis_url
        self._pool: ArqRedis | None = None

    async def _pool_instance(self) -> ArqRedis:
        if self._pool is None:
            try:
                self._pool = await create_pool(RedisSettings.from_dsn(self._redis_url))
            except Exception as exc:
                raise AppError(
                    "service_unavailable",
                    "agent queue is unavailable",
                    status_code=503,
                ) from exc
        return self._pool

    async def dispatch(self, run_id: uuid.UUID) -> None:
        pool = await self._pool_instance()
        try:
            # Stable job id makes repeated dispatch of the same run idempotent.
            await pool.enqueue_job("run_agent_run", str(run_id), _job_id=f"agent-run:{run_id}")
        except Exception as exc:
            raise AppError(
                "service_unavailable",
                "could not enqueue agent run",
                status_code=503,
            ) from exc

    async def close(self) -> None:
        pool = self._pool
        self._pool = None
        if pool is not None:
            await pool.aclose()


def build_run_dispatcher(
    *, app_state: Any, database: Database, settings: Settings
) -> RunDispatcher:
    if settings.agent_execution_mode == "inline":
        return InlineRunDispatcher(app_state=app_state, database=database, settings=settings)
    return ArqRunDispatcher(settings.redis_url)
