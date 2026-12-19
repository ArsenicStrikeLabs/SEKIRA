"""Worker configuration from ``SEKIRA_*`` environment variables."""

from __future__ import annotations

from functools import lru_cache

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class WorkerConfig(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="SEKIRA_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    env: str = "development"
    redis_url: str = "redis://redis:6379/0"
    database_url: str = "postgresql+asyncpg://sekira:sekira@postgres:5432/sekira"
    openbao_addr: str = "http://openbao:8200"
    openbao_token: str = ""
    openbao_token_file: str = ""
    openbao_timeout_seconds: float = 5.0
    log_level: str = "INFO"
    otel_exporter_otlp_endpoint: str = ""
    worker_heartbeat_ttl_seconds: int = 90
    worker_heartbeat_key: str = "sekira:worker:heartbeat"
    worker_max_jobs: int = 10
    worker_job_timeout_seconds: int = 300
    worker_health_check_interval: int = Field(default=30, ge=1)
    # Agent runtime defaults; the API stores resolved limits on each run, but
    # the worker still needs the same observation/truncation settings.
    agent_default_max_iterations: int = 6
    agent_default_max_tokens: int = 20_000
    agent_default_max_cost_usd: float = 1.0
    agent_default_max_tool_calls: int = 10
    agent_default_max_duration_seconds: int = 300
    agent_max_observation_chars: int = 4_000

    @field_validator("redis_url", "database_url", "openbao_addr")
    @classmethod
    def _non_empty(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("must not be empty")
        return value

    @field_validator(
        "worker_heartbeat_ttl_seconds",
        "worker_max_jobs",
        "worker_job_timeout_seconds",
        "openbao_timeout_seconds",
        "agent_default_max_iterations",
        "agent_default_max_tokens",
        "agent_default_max_cost_usd",
        "agent_default_max_tool_calls",
        "agent_default_max_duration_seconds",
        "agent_max_observation_chars",
    )
    @classmethod
    def _positive(cls, value: int | float) -> int | float:
        if value <= 0:
            raise ValueError("value must be positive")
        return value


@lru_cache(maxsize=1)
def get_worker_config() -> WorkerConfig:
    return WorkerConfig()
