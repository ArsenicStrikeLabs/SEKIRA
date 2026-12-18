"""Worker tasks (Phase 0 only health/heartbeat plumbing)."""

from __future__ import annotations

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
