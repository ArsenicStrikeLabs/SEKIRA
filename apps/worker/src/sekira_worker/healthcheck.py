"""Container healthcheck: verify a fresh worker heartbeat in Redis."""

from __future__ import annotations

import asyncio
import sys
from datetime import UTC, datetime

from redis.asyncio import Redis

from sekira_worker.config import get_worker_config


async def check() -> tuple[bool, str]:
    config = get_worker_config()
    client = Redis.from_url(
        config.redis_url,
        socket_connect_timeout=3,
        socket_timeout=3,
        decode_responses=True,
    )
    try:
        raw = await client.get(config.worker_heartbeat_key)
    finally:
        await client.aclose()
    if raw is None:
        return False, "worker heartbeat missing"
    try:
        heartbeat = datetime.fromisoformat(str(raw))
    except ValueError:
        return False, "worker heartbeat malformed"
    if heartbeat.tzinfo is None:
        heartbeat = heartbeat.replace(tzinfo=UTC)
    age = (datetime.now(UTC) - heartbeat).total_seconds()
    if age > config.worker_heartbeat_ttl_seconds:
        return False, f"worker heartbeat stale ({age:.0f}s)"
    return True, f"worker heartbeat fresh ({age:.0f}s)"


def main() -> int:
    try:
        healthy, message = asyncio.run(check())
    except Exception as exc:  # pragma: no cover - covered by container runtime
        print(f"worker unhealthy: {exc}", file=sys.stderr)
        return 1
    print(message)
    return 0 if healthy else 1


if __name__ == "__main__":
    raise SystemExit(main())
