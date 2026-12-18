"""Application configuration loaded from ``SEKIRA_*`` environment variables."""

from __future__ import annotations

from functools import lru_cache
from typing import Literal

from pydantic import field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

Environment = Literal["development", "test", "production"]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="SEKIRA_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    env: Environment = "development"
    app_name: str = "SEKIRA"
    api_prefix: str = "/api/v1"

    # PostgreSQL is the only source of truth.
    database_url: str = "postgresql+asyncpg://sekira:sekira@postgres:5432/sekira"

    # Redis 7 is only the ARQ queue/cache and readiness dependency.
    redis_url: str = "redis://redis:6379/0"

    # MinIO evidence/artifact health endpoint (base URL).
    minio_endpoint: str = "http://minio:9000"

    # OpenBao KV v2 health endpoint (base URL) and deferred app token.
    openbao_addr: str = "http://openbao:8200"
    openbao_token: str = ""

    # Session/JWT signing secret. Must be at least 32 characters.
    secret_key: str
    jwt_algorithm: str = "HS256"
    session_cookie_name: str = "sekira_session"
    session_cookie_secure: bool = True
    session_ttl_seconds: int = 8 * 60 * 60

    # TOTP provisioning.
    totp_issuer: str = "SEKIRA"
    totp_valid_window: int = 1

    # Additional browser origins allowed to make unsafe requests.
    # Comma-separated values, e.g. "https://sekira.lab,https://localhost".
    trusted_origins: str = ""

    # SSE hub limits from the contract.
    sse_heartbeat_seconds: int = 15
    sse_retry_ms: int = 3000
    sse_replay_limit: int = 500
    sse_replay_window_seconds: int = 300
    sse_max_seconds: int = 3600
    sse_queue_size: int = 256

    # HTTP client timeouts for dependency/readiness probes.
    health_timeout_seconds: float = 2.0

    log_level: str = "INFO"
    otel_exporter_otlp_endpoint: str = ""

    @field_validator("secret_key")
    @classmethod
    def _validate_secret_key(cls, value: str) -> str:
        if len(value) < 32:
            raise ValueError("SEKIRA_SECRET_KEY must be at least 32 characters long")
        return value

    @field_validator("api_prefix")
    @classmethod
    def _validate_api_prefix(cls, value: str) -> str:
        if not value.startswith("/") or value.endswith("/"):
            raise ValueError("SEKIRA_API_PREFIX must start with '/' and not end with '/'")
        return value

    @field_validator("session_ttl_seconds")
    @classmethod
    def _validate_session_ttl(cls, value: int) -> int:
        if value < 60 or value > 7 * 24 * 60 * 60:
            raise ValueError("SEKIRA_SESSION_TTL_SECONDS must be between 60 and 604800")
        return value

    @field_validator(
        "sse_heartbeat_seconds",
        "sse_replay_limit",
        "sse_replay_window_seconds",
        "sse_max_seconds",
        "sse_queue_size",
        "health_timeout_seconds",
    )
    @classmethod
    def _validate_positive(cls, value: int | float) -> int | float:
        if value <= 0:
            raise ValueError("value must be positive")
        return value

    @field_validator("jwt_algorithm")
    @classmethod
    def _validate_jwt_algorithm(cls, value: str) -> str:
        if value != "HS256":
            raise ValueError("SEKIRA_JWT_ALGORITHM must be HS256 for v1")
        return value

    @model_validator(mode="after")
    def _validate_production(self) -> Settings:
        if self.env == "production" and not self.session_cookie_secure:
            raise ValueError("SEKIRA_SESSION_COOKIE_SECURE must be true in production")
        return self

    @property
    def trusted_origin_set(self) -> frozenset[str]:
        return frozenset(
            origin.strip().rstrip("/")
            for origin in self.trusted_origins.split(",")
            if origin.strip()
        )


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached process settings."""

    return Settings()
