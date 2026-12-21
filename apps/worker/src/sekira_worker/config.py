"""Worker configuration from ``SEKIRA_*`` environment variables."""

from __future__ import annotations

from functools import lru_cache
from typing import Literal

from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
from sekira.config import looks_like_placeholder


def _split_csv(value: str) -> tuple[str, ...]:
    return tuple(part.strip() for part in value.split(",") if part.strip())


class WorkerConfig(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="SEKIRA_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    env: Literal["development", "test", "production"] = "development"
    redis_url: str = "redis://redis:6379/0"
    database_url: str = "postgresql+asyncpg://sekira:sekira@postgres:5432/sekira"
    openbao_addr: str = "http://openbao:8200"
    openbao_token: str = ""
    openbao_token_file: str = ""
    openbao_timeout_seconds: float = 5.0
    log_level: str = "INFO"
    otel_exporter_otlp_endpoint: str = ""
    otel_service_name: str = "sekira-worker"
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
    # Phase 2 sandbox/shell/MCP execution settings used by worker tool calls.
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
    shell_command_allowlist: str = (
        "echo,printf,pwd,id,whoami,uname,ls,cat,grep,find,head,tail,ip,hostname,"
        "ping,dig,nslookup,curl,wget,nmap,nc,sh"
    )
    shell_rate_limit_requests: int = 30
    shell_rate_limit_window_seconds: int = 60
    shell_max_timeout_seconds: int = 60
    scope_blocked_networks: str = "10.89.20.0/24"
    scope_blocked_hosts: str = (
        "api,worker,postgres,redis,openbao,objectstore,caddy,otel-collector,"
        "metadata,metadata.google.internal,localhost,localhost.localdomain"
    )
    mcp_health_timeout_seconds: float = 10.0
    c2_max_sessions_per_engagement: int = 10
    # Phase 3 artifact store and approval defaults used by worker-side tools.
    minio_endpoint: str = "http://minio:9000"
    artifact_store_backend: Literal["s3", "memory"] = "s3"
    objectstore_access_key: str = ""
    objectstore_secret_key: str = ""
    objectstore_bucket: str = "sekira-artifacts"
    objectstore_region: str = "us-east-1"
    artifact_max_bytes: int = 524_288
    approval_ttl_seconds: int = 3600
    traffic_retention_days: int = 90
    traffic_partition_months_ahead: int = 12
    traffic_max_preview_chars: int = 2048
    playbook_max_steps: int = 50
    chat_max_history_messages: int = 40

    @property
    def shell_allowlist_set(self) -> frozenset[str]:
        """Allowlisted shell executable basenames."""

        return frozenset(part.lower() for part in _split_csv(self.shell_command_allowlist))

    @property
    def scope_blocked_network_set(self) -> tuple[str, ...]:
        """Additional control-plane networks blocked by the scope guard."""

        return _split_csv(self.scope_blocked_networks)

    @property
    def scope_blocked_host_set(self) -> frozenset[str]:
        """Control-plane hostnames blocked by the scope guard."""

        return frozenset(part.lower() for part in _split_csv(self.scope_blocked_hosts))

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
        "artifact_max_bytes",
        "approval_ttl_seconds",
        "traffic_retention_days",
        "traffic_partition_months_ahead",
        "traffic_max_preview_chars",
        "playbook_max_steps",
        "chat_max_history_messages",
    )
    @classmethod
    def _positive(cls, value: int | float) -> int | float:
        if value <= 0:
            raise ValueError("value must be positive")
        return value

    @model_validator(mode="after")
    def _validate_production(self) -> WorkerConfig:
        # Mirror API fail-closed behavior: production must never run the
        # non-executing simulated sandbox backend.
        if self.env == "production" and self.sandbox_backend == "simulated":
            raise ValueError("SEKIRA_SANDBOX_BACKEND=simulated is not allowed in production")
        if self.env == "production" and self.artifact_store_backend == "memory":
            raise ValueError("SEKIRA_ARTIFACT_STORE_BACKEND=memory is not allowed in production")
        if self.env == "production" and self.artifact_store_backend == "s3":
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


@lru_cache(maxsize=1)
def get_worker_config() -> WorkerConfig:
    return WorkerConfig()
