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
from sekira_worker.tasks import health_ping, run_agent_run

logger = logging.getLogger(__name__)
config = get_worker_config()


async def on_startup(ctx: dict[str, Any]) -> None:
    logging.basicConfig(
        level=config.log_level.upper(),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    ctx["config"] = config
    # Lazy imports keep the worker heartbeat path lightweight during tests.
    from sekira.db import create_database_for_url
    from sekira.llm import LiteLLMGateway
    from sekira.observability import configure_observability
    from sekira.secrets import OpenBaoSecretStore

    configure_observability(config)
    ctx["db"] = create_database_for_url(config.database_url)
    ctx["llm_gateway"] = LiteLLMGateway()
    ctx["secret_store"] = OpenBaoSecretStore(
        addr=config.openbao_addr,
        token=config.openbao_token,
        token_file=config.openbao_token_file,
        timeout_seconds=config.openbao_timeout_seconds,
    )
    logger.info("SEKIRA worker started (env=%s)", config.env)
    await health_ping(ctx)


async def on_shutdown(ctx: dict[str, Any]) -> None:
    database = ctx.get("db")
    if database is not None:
        await database.dispose()
    from sekira.observability import shutdown_observability

    shutdown_observability()
    logger.info("SEKIRA worker stopped")


class WorkerSettings:
    functions = [health_ping, run_agent_run]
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
