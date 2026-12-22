"""Worker configuration from ``SEKIRA_*`` environment variables.

Shared runtime defaults (database, Redis, OpenBao, sandbox, scope, agent budget,
and artifact limits) live in :class:`sekira.config.RuntimeConfigMixin` so the
API and worker cannot drift apart. This model only adds ARQ-specific fields.
"""

from __future__ import annotations

from functools import lru_cache
from typing import Literal

from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
from sekira.config import RuntimeConfigMixin


class WorkerConfig(RuntimeConfigMixin, BaseSettings):
    """ARQ worker settings layered on top of the shared runtime defaults."""

    model_config = SettingsConfigDict(
        env_prefix="SEKIRA_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    env: Literal["development", "test", "production"] = "development"
    otel_service_name: str = "sekira-worker"

    worker_heartbeat_ttl_seconds: int = 90
    worker_heartbeat_key: str = "sekira:worker:heartbeat"
    worker_max_jobs: int = 10
    worker_job_timeout_seconds: int = 300
    worker_health_check_interval: int = Field(default=30, ge=1)

    @field_validator("redis_url", "database_url", "openbao_addr")
    @classmethod
    def _non_empty(cls, value: str) -> str:
        """Reject blank connection endpoints."""

        if not value.strip():
            raise ValueError("must not be empty")
        return value

    @field_validator(
        "worker_heartbeat_ttl_seconds",
        "worker_max_jobs",
        "worker_job_timeout_seconds",
    )
    @classmethod
    def _positive_worker(cls, value: int | float) -> int | float:
        """Reject non-positive worker queue and heartbeat limits."""

        if value <= 0:
            raise ValueError("value must be positive")
        return value

    @model_validator(mode="after")
    def _validate_production(self) -> WorkerConfig:
        """Apply the same fail-closed production checks as the API."""

        if self.env == "production":
            self.validate_shared_production()
        return self


@lru_cache(maxsize=1)
def get_worker_config() -> WorkerConfig:
    """Return cached worker settings for the current process."""

    return WorkerConfig()
