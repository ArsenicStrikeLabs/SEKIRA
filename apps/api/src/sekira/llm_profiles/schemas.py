"""Request/response schemas for the llm_profiles module."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Self

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    SecretStr,
    model_validator,
)
from sekira_core.domain import (
    AgentRole,
)
from sekira_core.model_ref import parse_model_ref

from sekira.api.schema_utils import _reject_explicit_nulls
from sekira.models import (
    LlmProfile,
)


class LLMProfileCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=128)
    model: str = Field(min_length=1, max_length=256)
    base_url: str | None = Field(default=None, max_length=512)
    api_key: SecretStr | None = None
    api_key_ref: str | None = Field(default=None, max_length=512)
    params: dict[str, Any] = Field(default_factory=dict)
    fallback: list[str] = Field(default_factory=list)
    roles: list[AgentRole] = Field(default_factory=list)
    is_default: bool = False
    engagement_id: uuid.UUID | None = None


class LLMProfileUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=1, max_length=128)
    model: str | None = Field(default=None, min_length=1, max_length=256)
    base_url: str | None = Field(default=None, max_length=512)
    api_key: SecretStr | None = None
    api_key_ref: str | None = Field(default=None, max_length=512)
    params: dict[str, Any] | None = None
    fallback: list[str] | None = None
    roles: list[AgentRole] | None = None
    is_default: bool | None = None

    @model_validator(mode="after")
    def _at_least_one_field(self) -> Self:
        if not self.model_fields_set:
            raise ValueError("at least one field must be provided")
        _reject_explicit_nulls(self, ("name", "model", "params", "fallback", "roles", "is_default"))
        return self


class LLMProfileOut(BaseModel):
    id: uuid.UUID
    engagement_id: uuid.UUID | None
    name: str
    model: str
    provider: str
    base_url: str | None
    configured: bool
    params: dict[str, Any]
    fallback: list[str]
    roles: list[str]
    is_default: bool
    created_by: uuid.UUID | None
    created_at: datetime
    updated_at: datetime

    @classmethod
    def from_profile(cls, profile: LlmProfile) -> Self:
        try:
            provider = parse_model_ref(profile.model).provider
        except ValueError:
            provider = "unknown"
        return cls(
            id=profile.id,
            engagement_id=profile.engagement_id,
            name=profile.name,
            model=profile.model,
            provider=provider,
            base_url=profile.base_url,
            configured=bool(profile.api_key_ref),
            params=profile.params or {},
            fallback=list(profile.fallback or []),
            roles=list(profile.roles or []),
            is_default=profile.is_default,
            created_by=profile.created_by,
            created_at=profile.created_at,
            updated_at=profile.updated_at,
        )


class LLMTestResponse(BaseModel):
    ok: bool
    status: str
    model: str
    provider: str | None
    latency_ms: int
    first_token_ms: int | None
    call_id: int | None
    message: str
    error: str | None


class LLMMetricsOut(BaseModel):
    request_count: int
    successes: int
    failures: int
    fallbacks: int
    input_tokens: int
    output_tokens: int
    cache_tokens: int
    total_tokens: int
    cost_usd: float
    avg_latency_ms: float
    p50_latency_ms: float
    p95_latency_ms: float
    avg_first_token_ms: float
    p50_first_token_ms: float
    p95_first_token_ms: float
    error_rate: float
    retry_rate: float
    success_rate: float


class LLMModelStatsOut(LLMMetricsOut):
    model: str
    provider: str


class LLMRoleStatsOut(LLMMetricsOut):
    role: str
