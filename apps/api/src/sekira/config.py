"""Application configuration loaded from ``SEKIRA_*`` environment variables."""

from __future__ import annotations

from functools import lru_cache
from typing import Literal

from pydantic import field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

Environment = Literal["development", "test", "production"]

_PLACEHOLDER_MARKERS = (
    "change-me",
    "changeme",
    "change_me",
    "replace-me",
    "replace_me",
    "dev-only",
    "example-secret",
    "insecure",
)


def looks_like_placeholder(value: str) -> bool:
    lowered = value.strip().lower()
    if not lowered:
        return False
    if lowered in {"secret", "password", "token", "changeme"}:
        return True
    return any(marker in lowered for marker in _PLACEHOLDER_MARKERS)


def _split_csv(value: str) -> tuple[str, ...]:
    return tuple(part.strip() for part in value.split(",") if part.strip())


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
    # Optional owner/migration connection; runtime uses the least-privilege role.
    migration_database_url: str = ""

    # Redis 7 is only the ARQ queue/cache and readiness dependency.
    redis_url: str = "redis://redis:6379/0"

    # S3-compatible artifact store endpoint (base URL) and optional health URL.
    minio_endpoint: str = "http://minio:9000"
    minio_health_url: str = ""
    # Phase 3 artifact storage. ``memory`` is a test-only deterministic store
    # and is rejected in production; production uses the S3-compatible store.
    artifact_store_backend: Literal["s3", "memory"] = "s3"
    objectstore_access_key: str = ""
    objectstore_secret_key: str = ""
    objectstore_bucket: str = "sekira-artifacts"
    objectstore_region: str = "us-east-1"
    artifact_max_bytes: int = 524_288

    # OpenBao KV v2 endpoint and token used to resolve write-only LLM API keys.
    # The token may also be mounted from a file so it never appears in `ps`.
    openbao_addr: str = "http://openbao:8200"
    openbao_token: str = ""
    openbao_token_file: str = ""
    openbao_timeout_seconds: float = 5.0

    # Session/JWT signing secret. Must be at least 32 characters.
    secret_key: str
    jwt_algorithm: str = "HS256"
    # Previous JWT keys accepted during rotation; new tokens use secret_key.
    jwt_previous_secret_keys: str = ""
    session_cookie_name: str = "sekira_session"
    session_cookie_secure: bool = True
    session_ttl_seconds: int = 8 * 60 * 60
    session_absolute_ttl_seconds: int = 7 * 24 * 60 * 60

    # TOTP provisioning and independent at-rest encryption keyring.
    totp_issuer: str = "SEKIRA"
    totp_valid_window: int = 1
    totp_encryption_key: str
    totp_encryption_previous_keys: str = ""

    # Additional browser origins allowed to make unsafe requests.
    # Comma-separated values, e.g. "https://sekira.lab,https://localhost".
    trusted_origins: str = ""

    # Login throttling and request limits.
    login_max_failures: int = 5
    login_ip_max_failures: int = 20
    login_failure_window_seconds: int = 900
    max_request_body_bytes: int = 1_048_576
    api_rate_limit_requests: int = 120
    api_rate_limit_window_seconds: int = 60

    # SSE hub limits from the contract.
    sse_heartbeat_seconds: int = 15
    sse_retry_ms: int = 3000
    sse_replay_limit: int = 500
    sse_replay_window_seconds: int = 300
    sse_max_seconds: int = 3600
    sse_queue_size: int = 256
    sse_dispatch_queue_size: int = 1024
    sse_max_connections_per_user: int = 5
    sse_max_connections_total: int = 100
    sse_revalidate_seconds: float = 5.0

    # Event/log partition maintenance.
    event_partition_months_ahead: int = 12
    event_retention_days: int = 30
    log_partition_months_ahead: int = 12
    log_retention_days: int = 90

    # Agent execution. `worker` enqueues ARQ jobs; `inline` runs the same loop
    # in the API process and is intended for tests and single-process debugging.
    agent_execution_mode: Literal["worker", "inline"] = "worker"
    agent_default_max_iterations: int = 6
    agent_default_max_tokens: int = 20_000
    agent_default_max_cost_usd: float = 1.0
    agent_default_max_tool_calls: int = 10
    agent_default_max_duration_seconds: int = 300
    agent_max_observation_chars: int = 4_000
    llm_test_max_tokens: int = 256
    # Allow loopback/private base_url targets (e.g. local Ollama). Link-local
    # metadata endpoints remain blocked regardless of this flag.
    llm_allow_private_base_urls: bool = False

    # Phase 2 execution plane. Production uses rootless Podman with gVisor
    # (`runsc`); `simulated` is a deterministic non-executing backend for tests
    # and local UI development and is rejected in production.
    sandbox_backend: Literal["podman", "simulated"] = "podman"
    sandbox_podman_binary: str = "podman"
    sandbox_runtime: str = "runsc"
    sandbox_image: str = "sekira-sandbox:local"
    sandbox_network: str = "sandbox"
    sandbox_workspace_root: str = "/workspace"
    sandbox_workspace_size_mb: int = 64
    sandbox_timeout_seconds: float = 30.0
    sandbox_max_output_bytes: int = 65_536
    sandbox_max_command_length: int = 4_096
    sandbox_max_concurrent_sessions: int = 16
    sandbox_seccomp_profile: str = "/etc/sekira/seccomp.json"
    sandbox_apparmor_profile: str = "sekira-sandbox"
    sandbox_enable_wireguard: bool = True
    wireguard_config_dir: str = ""
    wireguard_gateway_endpoint: str = "10.89.30.1:51820"
    wireguard_gateway_public_key: str = ""
    wireguard_dns: str = "10.89.30.53"

    # Shell command policy and per-session rate limiting.
    shell_command_allowlist: str = (
        "echo,printf,pwd,id,whoami,uname,ls,cat,grep,find,head,tail,ip,hostname,"
        "ping,dig,nslookup,curl,wget,nmap,nc,sh"
    )
    shell_rate_limit_requests: int = 30
    shell_rate_limit_window_seconds: int = 60
    shell_max_timeout_seconds: int = 60

    # Scope guard: metadata/link-local/loopback are always blocked; these
    # additional control-plane networks and hostnames cannot be targeted even
    # if an allow rule accidentally matches them.
    scope_blocked_networks: str = "10.89.20.0/24"
    scope_blocked_hosts: str = (
        "api,worker,postgres,redis,openbao,objectstore,caddy,otel-collector,"
        "metadata,metadata.google.internal,localhost,localhost.localdomain"
    )

    # MCP runtime and audit retention controls.
    mcp_health_timeout_seconds: float = 10.0
    c2_max_sessions_per_engagement: int = 10
    c2_event_retention_days: int = 90
    audit_retention_days: int = 365

    # Phase 3 approvals, traffic retention, and playbook/chat bounds.
    approval_ttl_seconds: int = 3600
    traffic_retention_days: int = 90
    traffic_partition_months_ahead: int = 12
    traffic_max_preview_chars: int = 2048
    playbook_max_steps: int = 50
    chat_max_history_messages: int = 40

    # Phase 5 generated artifacts (reports and audit archives) are bounded
    # independently from evidence uploads because rendered PDFs can legitimately
    # exceed the evidence limit.
    report_max_bytes: int = 5_242_880

    # Phase 5 observability. Prometheus scrapes /metrics with this bearer token
    # (or an authenticated admin/auditor session); tracing is disabled when the
    # OTLP endpoint is empty.
    metrics_token: str = ""
    otel_service_name: str = "sekira-api"

    # HTTP client timeouts and readiness cache for dependency probes.
    health_timeout_seconds: float = 2.0
    health_cache_ttl_seconds: float = 5.0

    log_level: str = "INFO"
    otel_exporter_otlp_endpoint: str = ""

    @field_validator("secret_key", "totp_encryption_key")
    @classmethod
    def _validate_secret_key(cls, value: str) -> str:
        if len(value) < 32:
            raise ValueError("secret keys must be at least 32 characters long")
        return value

    @field_validator("jwt_previous_secret_keys", "totp_encryption_previous_keys")
    @classmethod
    def _validate_previous_keys(cls, value: str) -> str:
        for key in _split_csv(value):
            if len(key) < 32:
                raise ValueError("previous secret keys must be at least 32 characters long")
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
        "sse_dispatch_queue_size",
        "sse_max_connections_per_user",
        "sse_max_connections_total",
        "health_timeout_seconds",
        "health_cache_ttl_seconds",
        "sse_revalidate_seconds",
        "max_request_body_bytes",
        "api_rate_limit_requests",
        "api_rate_limit_window_seconds",
        "login_max_failures",
        "login_ip_max_failures",
        "login_failure_window_seconds",
        "event_partition_months_ahead",
        "event_retention_days",
        "log_partition_months_ahead",
        "log_retention_days",
        "session_absolute_ttl_seconds",
        "openbao_timeout_seconds",
        "agent_default_max_iterations",
        "agent_default_max_tokens",
        "agent_default_max_cost_usd",
        "agent_default_max_tool_calls",
        "agent_default_max_duration_seconds",
        "agent_max_observation_chars",
        "llm_test_max_tokens",
        "sandbox_workspace_size_mb",
        "sandbox_timeout_seconds",
        "sandbox_max_output_bytes",
        "sandbox_max_command_length",
        "sandbox_max_concurrent_sessions",
        "shell_rate_limit_requests",
        "shell_rate_limit_window_seconds",
        "shell_max_timeout_seconds",
        "mcp_health_timeout_seconds",
        "c2_max_sessions_per_engagement",
        "c2_event_retention_days",
        "audit_retention_days",
        "artifact_max_bytes",
        "report_max_bytes",
        "approval_ttl_seconds",
        "traffic_retention_days",
        "traffic_partition_months_ahead",
        "traffic_max_preview_chars",
        "playbook_max_steps",
        "chat_max_history_messages",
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
    def _validate_keys(self) -> Settings:
        if self.session_absolute_ttl_seconds < self.session_ttl_seconds:
            raise ValueError(
                "SEKIRA_SESSION_ABSOLUTE_TTL_SECONDS must be >= SEKIRA_SESSION_TTL_SECONDS"
            )
        if self.secret_key == self.totp_encryption_key:
            raise ValueError("SEKIRA_TOTP_ENCRYPTION_KEY must differ from SEKIRA_SECRET_KEY")
        return self

    @model_validator(mode="after")
    def _validate_production(self) -> Settings:
        if self.env != "production":
            return self
        if not self.session_cookie_secure:
            raise ValueError("SEKIRA_SESSION_COOKIE_SECURE must be true in production")
        for field_name in (
            "secret_key",
            "totp_encryption_key",
            "openbao_token",
            "metrics_token",
            "database_url",
            "redis_url",
        ):
            value = str(getattr(self, field_name))
            if looks_like_placeholder(value):
                raise ValueError(f"SEKIRA_{field_name.upper()} must not use a placeholder value")
        if not self.trusted_origin_set:
            raise ValueError("SEKIRA_TRUSTED_ORIGINS must be configured in production")
        if self.sandbox_backend == "simulated":
            raise ValueError("SEKIRA_SANDBOX_BACKEND=simulated is not allowed in production")
        if self.artifact_store_backend == "memory":
            raise ValueError("SEKIRA_ARTIFACT_STORE_BACKEND=memory is not allowed in production")
        if self.artifact_store_backend == "s3":
            for field_name in (
                "objectstore_access_key",
                "objectstore_secret_key",
                "objectstore_bucket",
            ):
                value = str(getattr(self, field_name)).strip()
                if not value or looks_like_placeholder(value):
                    raise ValueError(
                        f"SEKIRA_{field_name.upper()} must be set to a non-placeholder value "
                        "in production"
                    )
        return self

    @property
    def scope_blocked_network_set(self) -> tuple[str, ...]:
        """Additional control-plane CIDRs blocked by the scope guard."""

        return _split_csv(self.scope_blocked_networks)

    @property
    def scope_blocked_host_set(self) -> frozenset[str]:
        """Control-plane hostnames blocked by the scope guard."""

        return frozenset(host.strip().lower() for host in _split_csv(self.scope_blocked_hosts))

    @property
    def shell_allowlist_set(self) -> frozenset[str]:
        """Allowlisted command executable names (lowercase basenames)."""

        return frozenset(part.strip().lower() for part in _split_csv(self.shell_command_allowlist))

    @property
    def trusted_origin_set(self) -> frozenset[str]:
        return frozenset(origin.rstrip("/") for origin in _split_csv(self.trusted_origins))

    @property
    def jwt_verification_keys(self) -> tuple[str, ...]:
        return (self.secret_key, *_split_csv(self.jwt_previous_secret_keys))

    @property
    def totp_keyring(self) -> tuple[str, ...]:
        return (self.totp_encryption_key, *_split_csv(self.totp_encryption_previous_keys))


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached process settings."""

    return Settings()
