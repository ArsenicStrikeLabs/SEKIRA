"""Application configuration loaded from ``SEKIRA_*`` environment variables."""

from __future__ import annotations

from functools import lru_cache
from typing import Literal

from pydantic import BaseModel, ConfigDict, field_validator, model_validator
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
    """Split a comma-separated environment value into trimmed non-empty parts."""

    return tuple(part.strip() for part in value.split(",") if part.strip())


class RuntimeConfigMixin(BaseModel):
    """Configuration shared by the API server and the ARQ worker.

    Keeping shared defaults in one base model prevents the API ``Settings`` and
    the worker ``WorkerConfig`` from drifting when sandbox, scope, LLM budget,
    or runtime defaults change.
    """

    model_config = ConfigDict(extra="ignore")

    env: Environment = "development"

    # PostgreSQL is the only source of truth for both API and worker.
    database_url: str = "postgresql+asyncpg://sekira:sekira@postgres:5432/sekira"
    # Redis 8 is the ARQ queue/cache and readiness dependency.
    redis_url: str = "redis://redis:6379/0"

    # S3-compatible artifact store endpoint.
    minio_endpoint: str = "http://minio:9000"
    # Artifact storage. ``memory`` is a test-only deterministic store and is
    # rejected in production; production uses the S3-compatible store.
    artifact_store_backend: Literal["s3", "memory"] = "s3"
    objectstore_access_key: str = ""
    objectstore_secret_key: str = ""
    objectstore_bucket: str = "sekira-artifacts"
    objectstore_region: str = "us-east-1"
    artifact_max_bytes: int = 524_288

    # OpenBao KV v2 endpoint and token used to resolve write-only API keys.
    openbao_addr: str = "http://openbao:8200"
    openbao_token: str = ""
    openbao_token_file: str = ""
    openbao_timeout_seconds: float = 5.0

    # Long-horizon offensive-simulation run budgets and observation bounds.
    agent_default_max_iterations: int = 120
    agent_default_max_tokens: int = 2_000_000
    agent_default_max_cost_usd: float = 25.0
    agent_default_max_tool_calls: int = 250
    agent_default_max_duration_seconds: int = 14_400
    agent_max_observation_chars: int = 4_000
    agent_observation_history_limit: int = 8
    agent_invalid_response_retries: int = 1
    # ADR-0008 pragmatic planning/decision knobs.
    agent_htn_enabled: bool = True
    agent_htn_max_replans: int = 1
    agent_ast_enabled: bool = True
    # Best-of-N multiplies token spend; keep at 1 unless a larger budget is configured.
    agent_ast_bon_candidates: int = 1

    # Execution plane sandbox and network isolation.
    sandbox_backend: Literal["podman", "docker", "simulated"] = "podman"
    sandbox_podman_binary: str = "podman"
    # Local/dev verification backend only; production still requires podman+gVisor.
    sandbox_docker_binary: str = "docker"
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
        "ping,dig,nslookup,curl,wget,nmap,nc,redis-cli,sh"
    )
    shell_rate_limit_requests: int = 30
    shell_rate_limit_window_seconds: int = 60
    shell_max_timeout_seconds: int = 60

    # Scope guard control-plane exclusions.
    scope_blocked_networks: str = "10.89.20.0/24"
    scope_blocked_hosts: str = (
        "api,worker,postgres,redis,openbao,objectstore,caddy,otel-collector,"
        "metadata,metadata.google.internal,localhost,localhost.localdomain"
    )

    # MCP runtime and approval/playbook/traffic/chat bounds.
    mcp_health_timeout_seconds: float = 10.0
    c2_max_sessions_per_engagement: int = 10
    c2_event_retention_days: int = 90
    approval_ttl_seconds: int = 3600
    traffic_retention_days: int = 90
    traffic_partition_months_ahead: int = 12
    traffic_max_preview_chars: int = 2048
    playbook_max_steps: int = 50
    chat_max_history_messages: int = 40

    # Observability settings shared by both processes.
    log_level: str = "INFO"
    otel_exporter_otlp_endpoint: str = ""
    otel_service_name: str = "sekira-api"

    @field_validator(
        "openbao_timeout_seconds",
        "agent_default_max_iterations",
        "agent_default_max_tokens",
        "agent_default_max_cost_usd",
        "agent_default_max_tool_calls",
        "agent_default_max_duration_seconds",
        "agent_max_observation_chars",
        "agent_observation_history_limit",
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
        "artifact_max_bytes",
        "approval_ttl_seconds",
        "traffic_retention_days",
        "traffic_partition_months_ahead",
        "traffic_max_preview_chars",
        "playbook_max_steps",
        "chat_max_history_messages",
    )
    @classmethod
    def _validate_runtime_positive(cls, value: int | float) -> int | float:
        """Reject non-positive values for shared runtime limits."""

        if value <= 0:
            raise ValueError("value must be positive")
        return value

    @field_validator("agent_ast_bon_candidates")
    @classmethod
    def _validate_bon_candidates(cls, value: int) -> int:
        if value < 1 or value > 5:
            raise ValueError("agent_ast_bon_candidates must be between 1 and 5")
        return value

    @field_validator("agent_htn_max_replans")
    @classmethod
    def _validate_htn_replans(cls, value: int) -> int:
        if value < 0 or value > 10:
            raise ValueError("agent_htn_max_replans must be between 0 and 10")
        return value

    @field_validator("agent_invalid_response_retries")
    @classmethod
    def _validate_ast_retries(cls, value: int) -> int:
        if value < 0 or value > 3:
            raise ValueError("agent_invalid_response_retries must be between 0 and 3")
        return value

    @field_validator("database_url", "redis_url", "minio_endpoint", "openbao_addr")
    @classmethod
    def _validate_shared_endpoint(cls, value: str) -> str:
        """Reject blank connection endpoints in both API and worker settings."""

        if not value.strip():
            raise ValueError("must not be empty")
        return value

    def validate_shared_production(self) -> None:
        """Fail-closed checks shared by API and worker production settings."""

        if self.sandbox_backend == "simulated":
            raise ValueError("SEKIRA_SANDBOX_BACKEND=simulated is not allowed in production")
        if self.sandbox_backend == "docker":
            raise ValueError(
                "SEKIRA_SANDBOX_BACKEND=docker is for local verification only; "
                "production requires podman with gVisor"
            )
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
        for field_name in (
            "database_url",
            "redis_url",
            "minio_endpoint",
            "openbao_addr",
            "openbao_token",
        ):
            value = str(getattr(self, field_name))
            if looks_like_placeholder(value):
                raise ValueError(f"SEKIRA_{field_name.upper()} must not use a placeholder value")

    @property
    def shell_allowlist_set(self) -> frozenset[str]:
        """Allowlisted command executable names (lowercase basenames)."""

        return frozenset(part.strip().lower() for part in _split_csv(self.shell_command_allowlist))

    @property
    def scope_blocked_network_set(self) -> tuple[str, ...]:
        """Additional control-plane CIDRs blocked by the scope guard."""

        return _split_csv(self.scope_blocked_networks)

    @property
    def scope_blocked_host_set(self) -> frozenset[str]:
        """Control-plane hostnames blocked by the scope guard."""

        return frozenset(host.strip().lower() for host in _split_csv(self.scope_blocked_hosts))


class Settings(RuntimeConfigMixin, BaseSettings):
    """Control-plane API process settings with production fail-closed checks."""

    model_config = SettingsConfigDict(
        env_prefix="SEKIRA_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    app_name: str = "SEKIRA"
    api_prefix: str = "/api/v1"
    # Optional owner/migration connection; runtime uses the least-privilege role.
    migration_database_url: str = ""
    minio_health_url: str = ""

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

    # Agent execution mode. `worker` enqueues ARQ jobs; `inline` runs the same
    # loop in the API process for tests and single-process debugging.
    agent_execution_mode: Literal["worker", "inline"] = "worker"
    llm_test_max_tokens: int = 256
    # Allow loopback/private base_url targets (e.g. local Ollama). Link-local
    # metadata endpoints remain blocked regardless of this flag.
    llm_allow_private_base_urls: bool = False

    # Audit retention is API-only; MCP/C2 runtime limits are shared above.
    audit_retention_days: int = 365

    # Generated reports/audit archives have their own size bound.
    report_max_bytes: int = 5_242_880

    # Prometheus scrapes /metrics with this bearer token (or an admin/auditor
    # session); tracing is disabled when the OTLP endpoint is empty.
    metrics_token: str = ""

    # HTTP client timeouts and readiness cache for dependency probes.
    health_timeout_seconds: float = 2.0
    health_cache_ttl_seconds: float = 5.0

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
        "llm_test_max_tokens",
        "audit_retention_days",
        "report_max_bytes",
    )
    @classmethod
    def _validate_api_positive(cls, value: int | float) -> int | float:
        """Reject non-positive values for API-specific limits."""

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
        for field_name in ("secret_key", "totp_encryption_key", "metrics_token"):
            value = str(getattr(self, field_name))
            if looks_like_placeholder(value):
                raise ValueError(f"SEKIRA_{field_name.upper()} must not use a placeholder value")
        if not self.trusted_origin_set:
            raise ValueError("SEKIRA_TRUSTED_ORIGINS must be configured in production")
        self.validate_shared_production()
        return self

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
