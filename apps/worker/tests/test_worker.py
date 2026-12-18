"""Worker config, heartbeat task, and healthcheck tests."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from pydantic import ValidationError
from sekira_worker import healthcheck
from sekira_worker.config import WorkerConfig
from sekira_worker.main import WorkerSettings
from sekira_worker.tasks import health_ping


class FakeRedis:
    def __init__(self) -> None:
        self.values: dict[str, str] = {}
        self.last_ex: int | None = None
        self.closed = False

    async def set(self, name: str, value: str, *, ex: int) -> bool:
        self.values[name] = value
        self.last_ex = ex
        return True

    async def get(self, name: str) -> str | None:
        return self.values.get(name)

    async def aclose(self) -> None:
        self.closed = True


def test_worker_config_validation() -> None:
    config = WorkerConfig()
    assert config.worker_heartbeat_key == "sekira:worker:heartbeat"
    assert config.worker_heartbeat_ttl_seconds > 0
    with pytest.raises(ValidationError):
        WorkerConfig(worker_max_jobs=0)
    with pytest.raises(ValidationError):
        WorkerConfig(redis_url=" ")


def test_worker_settings_wire_up_arq() -> None:
    assert health_ping in WorkerSettings.functions
    assert WorkerSettings.on_startup is not None
    assert WorkerSettings.on_shutdown is not None
    assert len(WorkerSettings.cron_jobs) == 1
    cron_job = WorkerSettings.cron_jobs[0]
    assert cron_job.coroutine is health_ping
    assert cron_job.run_at_startup is True
    assert WorkerSettings.redis_settings.host


@pytest.mark.asyncio
async def test_health_ping_writes_heartbeat_with_ttl() -> None:
    redis = FakeRedis()
    config = WorkerConfig(worker_heartbeat_ttl_seconds=42)
    result = await health_ping({"redis": redis, "config": config})
    assert result["status"] == "ok"
    assert config.worker_heartbeat_key in redis.values
    assert redis.last_ex == 42
    parsed = datetime.fromisoformat(redis.values[config.worker_heartbeat_key])
    assert abs((datetime.now(UTC) - parsed).total_seconds()) < 5


@pytest.mark.asyncio
async def test_healthcheck_reports_fresh_stale_and_missing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    redis = FakeRedis()
    monkeypatch.setattr(healthcheck.Redis, "from_url", staticmethod(lambda *args, **kwargs: redis))

    missing = await healthcheck.check()
    assert missing[0] is False
    assert "missing" in missing[1]
    assert redis.closed is True

    redis.closed = False
    now = datetime.now(UTC)
    redis.values["sekira:worker:heartbeat"] = now.isoformat()
    fresh = await healthcheck.check()
    assert fresh[0] is True

    stale = now - timedelta(seconds=200)
    redis.values["sekira:worker:heartbeat"] = stale.isoformat()
    stale_result = await healthcheck.check()
    assert stale_result[0] is False
    assert "stale" in stale_result[1]

    redis.values["sekira:worker:heartbeat"] = "not-a-date"
    malformed = await healthcheck.check()
    assert malformed[0] is False
    assert "malformed" in malformed[1]


def test_healthcheck_cli_exit_code(monkeypatch: pytest.MonkeyPatch) -> None:
    async def healthy() -> tuple[bool, str]:
        return True, "ok"

    monkeypatch.setattr(healthcheck, "check", healthy)
    assert healthcheck.main() == 0

    async def unhealthy() -> tuple[bool, str]:
        return False, "nope"

    monkeypatch.setattr(healthcheck, "check", unhealthy)
    assert healthcheck.main() == 1
