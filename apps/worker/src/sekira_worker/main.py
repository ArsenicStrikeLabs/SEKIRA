"""ARQ worker entrypoint.

Run with::

    arq sekira_worker.main.WorkerSettings
"""

from __future__ import annotations

import logging
from typing import Any

from arq import cron
from arq.connections import RedisSettings

from sekira_worker.config import get_worker_config
from sekira_worker.tasks import health_ping

logger = logging.getLogger(__name__)
config = get_worker_config()


async def on_startup(ctx: dict[str, Any]) -> None:
    logging.basicConfig(
        level=config.log_level.upper(),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    ctx["config"] = config
    logger.info("SEKIRA worker started (env=%s)", config.env)
    await health_ping(ctx)


async def on_shutdown(ctx: dict[str, Any]) -> None:
    logger.info("SEKIRA worker stopped")


class WorkerSettings:
    functions = [health_ping]
    cron_jobs = [
        cron(health_ping, second={0, 30}, run_at_startup=True, unique=True),
    ]
    on_startup = on_startup
    on_shutdown = on_shutdown
    redis_settings = RedisSettings.from_dsn(config.redis_url)
    max_jobs = config.worker_max_jobs
    job_timeout = config.worker_job_timeout_seconds
    health_check_interval = config.worker_health_check_interval
    keep_result = 300
    max_tries = 3
