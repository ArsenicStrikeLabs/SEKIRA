"""Worker tasks: heartbeat plumbing and Phase 1 agent run execution."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any, Protocol


class AsyncRedisLike(Protocol):
    async def set(self, name: str, value: str, *, ex: int) -> Any: ...
    async def get(self, name: str) -> Any: ...


async def health_ping(ctx: dict[str, Any]) -> dict[str, str]:
    """Write a fresh heartbeat to Redis for container and API health checks."""

    config = ctx["config"]
    redis: AsyncRedisLike = ctx["redis"]
    now = datetime.now(UTC)
    timestamp = now.isoformat()
    await redis.set(
        config.worker_heartbeat_key,
        timestamp,
        ex=config.worker_heartbeat_ttl_seconds,
    )
    return {"status": "ok", "timestamp": timestamp}


async def run_agent_run(ctx: dict[str, Any], run_id: str) -> dict[str, str]:
    """Execute a queued objective run with the shared agent runtime."""

    # Imported lazily so heartbeat-only worker tests do not require API-side
    # optional runtime dependencies during module import.
    from sekira.agent.runtime import execute_agent_run
    from sekira.observability import get_tracer

    tracer = get_tracer("sekira.worker")
    with tracer.start_as_current_span("agent.run") as span:
        span.set_attribute("run.id", run_id)
        database = ctx["db"]
        await execute_agent_run(
            database,
            run_id=uuid.UUID(run_id),
            gateway=ctx["llm_gateway"],
            secret_store=ctx["secret_store"],
            settings=ctx["config"],
            job_try=int(ctx.get("job_try", 1)),
        )
    return {"status": "processed", "run_id": run_id}
