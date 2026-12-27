"""LLM call orchestration: fallback, budget, recording, and metrics rollup."""

from __future__ import annotations

import math
import time
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Protocol

from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sekira_core.model_ref import parse_model_ref
from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from sekira.errors import AppError
from sekira.llm import (
    LLMGateway,
    LLMMessage,
    LLMProviderError,
    LLMRequest,
    sanitize_error_text,
)
from sekira.log_writer import write_log
from sekira.models import LlmCall, LlmProfile, MetricDaily, TargetAsset
from sekira.observability import record_llm_call as record_llm_metric
from sekira.secrets import SecretStore, SecretStoreError

# Hard upper bounds for per-run budgets. These mirror the API schema limits
# and keep long-horizon adversary-simulation runs bounded.
MAX_BUDGET_ITERATIONS = 2_000
MAX_BUDGET_TOKENS = 50_000_000
MAX_BUDGET_COST_USD = 5_000.0
MAX_BUDGET_TOOL_CALLS = 10_000
MAX_BUDGET_DURATION_SECONDS = 604_800


class LLMGenerationParams(BaseModel):
    """Generation parameters stored in ``llm_profiles.params``."""

    model_config = ConfigDict(extra="forbid")

    temperature: float = Field(default=0.2, ge=0.0, le=2.0)
    max_tokens: int = Field(default=4096, ge=1, le=100_000)
    timeout_s: float = Field(default=90.0, gt=0.0, le=600.0)
    top_p: float | None = Field(default=None, gt=0.0, le=1.0)
    # Set false for reasoning-capable providers that otherwise spend the
    # entire max_tokens budget on hidden reasoning and return empty content.
    enable_thinking: bool | None = None


class BudgetExhausted(Exception):
    """Raised when a run hits one of its configured budget limits."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class AgentRuntimeSettings(Protocol):
    """Settings attributes needed to build default run budgets."""

    agent_default_max_iterations: int
    agent_default_max_tokens: int
    agent_default_max_cost_usd: float
    agent_default_max_tool_calls: int
    agent_default_max_duration_seconds: int
    agent_max_observation_chars: int
    agent_observation_history_limit: int
    agent_invalid_response_retries: int
    agent_htn_enabled: bool
    agent_htn_max_replans: int
    agent_ast_enabled: bool
    agent_ast_bon_candidates: int


@dataclass(slots=True)
class RunBudget:
    """Per-run limits stored in ``agent_runs.budget``."""

    max_iterations: int = 120
    max_tokens: int = 2_000_000
    max_cost_usd: float = 25.0
    max_tool_calls: int = 250
    max_duration_seconds: int = 14_400

    @classmethod
    def from_mapping(
        cls, raw: dict[str, Any] | None, *, defaults: RunBudget | None = None
    ) -> RunBudget:
        data = raw or {}
        base = defaults or cls()

        def _int(name: str, default: int, maximum: int) -> int:
            value = data.get(name, default)
            if (
                isinstance(value, bool)
                or not isinstance(value, int)
                or value <= 0
                or value > maximum
            ):
                raise AppError(
                    "validation_error",
                    f"budget.{name} must be an integer between 1 and {maximum}",
                    status_code=422,
                )
            return int(value)

        def _float(name: str, default: float, maximum: float) -> float:
            value = data.get(name, default)
            if (
                isinstance(value, bool)
                or not isinstance(value, int | float)
                or not math.isfinite(value)
                or value <= 0
                or value > maximum
            ):
                raise AppError(
                    "validation_error",
                    f"budget.{name} must be between 0 and {maximum}",
                    status_code=422,
                )
            return float(value)

        return cls(
            max_iterations=_int("max_iterations", base.max_iterations, MAX_BUDGET_ITERATIONS),
            max_tokens=_int("max_tokens", base.max_tokens, MAX_BUDGET_TOKENS),
            max_cost_usd=_float("max_cost_usd", base.max_cost_usd, MAX_BUDGET_COST_USD),
            max_tool_calls=_int("max_tool_calls", base.max_tool_calls, MAX_BUDGET_TOOL_CALLS),
            max_duration_seconds=_int(
                "max_duration_seconds",
                base.max_duration_seconds,
                MAX_BUDGET_DURATION_SECONDS,
            ),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "max_iterations": self.max_iterations,
            "max_tokens": self.max_tokens,
            "max_cost_usd": self.max_cost_usd,
            "max_tool_calls": self.max_tool_calls,
            "max_duration_seconds": self.max_duration_seconds,
        }


def default_run_budget(settings: AgentRuntimeSettings) -> RunBudget:
    """Build the default per-run budget from process settings.

    Owned by the LLM runtime module (the lowest layer that understands
    budgets) so the objectives module does not need to import the agent loop.
    """

    return RunBudget(
        max_iterations=settings.agent_default_max_iterations,
        max_tokens=settings.agent_default_max_tokens,
        max_cost_usd=settings.agent_default_max_cost_usd,
        max_tool_calls=settings.agent_default_max_tool_calls,
        max_duration_seconds=settings.agent_default_max_duration_seconds,
    )


@dataclass(slots=True)
class RunUsage:
    """Mutable usage counters persisted into ``agent_runs.usage``."""

    iterations: int = 0
    llm_calls: int = 0
    tool_calls: int = 0
    request_tokens: int = 0
    response_tokens: int = 0
    cache_tokens: int = 0
    cost_usd: float = 0.0
    duration_ms: int = 0

    @property
    def total_tokens(self) -> int:
        return self.request_tokens + self.response_tokens

    def to_dict(self) -> dict[str, Any]:
        return {
            "iterations": self.iterations,
            "llm_calls": self.llm_calls,
            "tool_calls": self.tool_calls,
            "request_tokens": self.request_tokens,
            "response_tokens": self.response_tokens,
            "cache_tokens": self.cache_tokens,
            "total_tokens": self.total_tokens,
            "cost_usd": round(self.cost_usd, 8),
            "duration_ms": self.duration_ms,
        }


@dataclass(slots=True)
class BudgetGuard:
    """Checks budgets before each model/tool iteration and tracks usage."""

    budget: RunBudget
    usage: RunUsage = field(default_factory=RunUsage)
    started_at: float = field(default_factory=time.monotonic)
    last_overrun: str | None = None

    def sync_duration(self) -> None:
        self.usage.duration_ms = int((time.monotonic() - self.started_at) * 1000)

    def _check_duration(self) -> None:
        if time.monotonic() - self.started_at >= self.budget.max_duration_seconds:
            raise BudgetExhausted("max_duration_seconds")

    def start_iteration(self) -> None:
        self._check_duration()
        if self.usage.iterations >= self.budget.max_iterations:
            raise BudgetExhausted("max_iterations")
        self.usage.iterations += 1

    def before_llm_attempt(self) -> None:
        self._check_duration()
        if self.usage.total_tokens >= self.budget.max_tokens:
            raise BudgetExhausted("max_tokens")
        if self.usage.cost_usd >= self.budget.max_cost_usd:
            raise BudgetExhausted("max_cost_usd")

    def max_tokens_for_request(self, configured: int) -> int:
        """Cap the per-request ``max_tokens`` to the remaining token budget."""

        remaining = self.budget.max_tokens - self.usage.total_tokens
        if remaining <= 0:
            raise BudgetExhausted("max_tokens")
        return max(1, min(configured, remaining))

    def before_tool_call(self) -> None:
        self._check_duration()
        if self.usage.tool_calls >= self.budget.max_tool_calls:
            raise BudgetExhausted("max_tool_calls")

    def record_llm_attempt(
        self,
        *,
        request_tokens: int,
        response_tokens: int,
        cache_tokens: int,
        cost_usd: float,
    ) -> None:
        """Record usage but hard-clamp run counters to the configured budget.

        Provider responses can exceed requested limits (or be misreported).
        The run usage remains bounded while the actual provider result is still
        preserved in ``llm_calls`` for auditing.
        """

        self.usage.llm_calls += 1
        remaining_tokens = max(
            0,
            self.budget.max_tokens - (self.usage.request_tokens + self.usage.response_tokens),
        )
        requested = max(0, request_tokens) + max(0, response_tokens)
        if requested > remaining_tokens:
            self.last_overrun = "max_tokens"
        if requested <= remaining_tokens:
            self.usage.request_tokens += max(0, request_tokens)
            self.usage.response_tokens += max(0, response_tokens)
        else:
            # Consume the remaining allowance proportionally without exceeding
            # either side of the token budget.
            self.usage.response_tokens += min(remaining_tokens, max(0, response_tokens))
            leftover = remaining_tokens - min(remaining_tokens, max(0, response_tokens))
            self.usage.request_tokens += min(leftover, max(0, request_tokens))
        self.usage.cache_tokens += max(0, cache_tokens)
        remaining_cost = max(0.0, self.budget.max_cost_usd - self.usage.cost_usd)
        if cost_usd > remaining_cost:
            self.last_overrun = self.last_overrun or "max_cost_usd"
        self.usage.cost_usd += min(max(0.0, cost_usd), remaining_cost)
        self.sync_duration()

    def record_tool_call(self) -> None:
        self.usage.tool_calls += 1
        self.sync_duration()


@dataclass(frozen=True, slots=True)
class LLMCallContext:
    """Database dimensions attached to llm_calls and metrics_daily."""

    engagement_id: uuid.UUID | None = None
    run_id: uuid.UUID | None = None
    company_id: uuid.UUID | None = None
    stage: str | None = None
    tactic: str | None = None
    technique: str | None = None


@dataclass(frozen=True, slots=True)
class LLMCompletion:
    content: str
    model: str
    provider: str
    request_tokens: int
    response_tokens: int
    cache_tokens: int
    cost_usd: float
    latency_ms: int
    first_token_ms: int | None
    role: str
    attempts: int
    call_id: int | None = None


def parse_profile_params(raw: dict[str, Any] | None) -> LLMGenerationParams:
    try:
        return LLMGenerationParams.model_validate(raw or {})
    except ValidationError as exc:
        raise AppError(
            "validation_error",
            "llm profile params are invalid",
            status_code=422,
            details={"error": str(exc)[:500]},
        ) from exc


async def resolve_profile_api_key(profile: LlmProfile, secret_store: SecretStore) -> str | None:
    """Resolve a profile's API key from OpenBao at call time."""

    if not profile.api_key_ref:
        return None
    try:
        data = await secret_store.read_secret(profile.api_key_ref)
    except SecretStoreError as exc:
        raise LLMProviderError(f"API key could not be resolved: {exc}") from exc
    for key_name in ("api_key", "value", "key"):
        value = data.get(key_name)
        if isinstance(value, str) and value.strip():
            return value.strip()
    raise LLMProviderError("OpenBao secret does not contain an api_key value")


async def _upsert_metrics_daily(
    db: AsyncSession,
    *,
    call: LlmCall,
    context: LLMCallContext,
) -> None:
    """Increment the daily rollup row for one recorded LLM attempt."""

    values: dict[str, Any] = {
        "day": call.created_at.date() if call.created_at is not None else None,
        "engagement_id": context.engagement_id,
        "company_id": context.company_id,
        "profile_id": call.profile_id,
        "model": call.model or "",
        "stage": context.stage,
        "tactic": context.tactic,
        "technique": context.technique,
        "llm_calls": 1,
        "input_tokens": call.request_tokens,
        "output_tokens": call.response_tokens,
        "cost_usd": call.cost_usd,
    }
    if values["day"] is None:
        values["day"] = datetime.now(UTC).date()
    # Coverage columns are a same-day snapshot of assets in scope/tested, so a
    # rollup row is never left at zero after activity against an engagement.
    if context.engagement_id is not None:
        asset_conditions = [TargetAsset.engagement_id == context.engagement_id]
        if context.company_id is not None:
            asset_conditions.append(TargetAsset.company_id == context.company_id)
        scope_count = (
            await db.execute(select(func.count(TargetAsset.id)).where(*asset_conditions))
        ).scalar_one()
        tested_count = (
            await db.execute(
                select(func.count(TargetAsset.id)).where(
                    *asset_conditions, TargetAsset.tested_at.is_not(None)
                )
            )
        ).scalar_one()
        values["assets_in_scope"] = int(scope_count or 0)
        values["assets_tested"] = int(tested_count or 0)
    statement = pg_insert(MetricDaily).values(**values)
    statement = statement.on_conflict_do_update(
        constraint="uq_metrics_daily_dimensions",
        set_={
            "llm_calls": MetricDaily.llm_calls + statement.excluded.llm_calls,
            "input_tokens": MetricDaily.input_tokens + statement.excluded.input_tokens,
            "output_tokens": MetricDaily.output_tokens + statement.excluded.output_tokens,
            "cost_usd": MetricDaily.cost_usd + statement.excluded.cost_usd,
            "assets_in_scope": statement.excluded.assets_in_scope,
            "assets_tested": statement.excluded.assets_tested,
        },
    )
    await db.execute(statement)


async def record_llm_call(
    db: AsyncSession,
    *,
    context: LLMCallContext,
    profile: LlmProfile,
    role: str,
    model: str,
    provider: str,
    status: str,
    request_tokens: int = 0,
    response_tokens: int = 0,
    cache_tokens: int = 0,
    cost_usd: float = 0.0,
    latency_ms: int = 0,
    first_token_ms: int | None = None,
    error: str | None = None,
    is_fallback: bool = False,
    attempt: int = 1,
) -> LlmCall:
    """Insert one attempt row and roll it into ``metrics_daily``."""

    row = LlmCall(
        engagement_id=context.engagement_id,
        run_id=context.run_id,
        profile_id=profile.id,
        model=model,
        provider=provider,
        role=role,
        request_tokens=max(0, request_tokens),
        response_tokens=max(0, response_tokens),
        cache_tokens=max(0, cache_tokens),
        cost_usd=max(0.0, cost_usd),
        latency_ms=max(0, latency_ms),
        first_token_ms=first_token_ms,
        status=status,
        error=sanitize_error_text(error) if error else None,
        is_fallback=is_fallback,
        attempt=attempt,
    )
    db.add(row)
    await db.flush()
    await _upsert_metrics_daily(db, call=row, context=context)
    record_llm_metric(model=row.model, status=row.status)
    return row


async def complete_with_fallback(
    db: AsyncSession,
    *,
    gateway: LLMGateway,
    secret_store: SecretStore,
    profile: LlmProfile,
    role: str,
    messages: list[LLMMessage],
    context: LLMCallContext,
    budget: BudgetGuard | None = None,
    use_fallback: bool = True,
    max_tokens_override: int | None = None,
    enable_thinking_override: bool | None = None,
) -> LLMCompletion:
    """Call a profile's primary model then fallbacks, recording every attempt."""

    params = parse_profile_params(profile.params)
    resolved_enable_thinking = (
        params.enable_thinking if enable_thinking_override is None else enable_thinking_override
    )
    fallback_models = list(profile.fallback or []) if use_fallback else []
    model_entries = [profile.model, *fallback_models]
    try:
        primary_ref = parse_model_ref(profile.model)
    except ValueError as exc:
        raise LLMProviderError(str(exc)) from exc

    # Secret resolution is lazy and provider-scoped: a missing primary secret
    # must not prevent a keyless fallback (e.g. local Ollama) from being tried.
    api_key: str | None = None
    api_key_loaded = False
    api_key_error: str | None = None
    last_error = "no model attempts configured"

    for index, model in enumerate(model_entries):
        is_fallback = index > 0
        if budget is not None:
            budget.before_llm_attempt()
        try:
            model_ref = parse_model_ref(model)
        except ValueError as exc:
            last_error = sanitize_error_text(str(exc))
            await record_llm_call(
                db,
                context=context,
                profile=profile,
                role=role,
                model=model,
                provider="unknown",
                status="error",
                error=last_error,
                is_fallback=is_fallback,
                attempt=index + 1,
            )
            continue

        same_provider_as_primary = model_ref.provider == primary_ref.provider
        attempt_api_key: str | None = None
        if same_provider_as_primary and profile.api_key_ref:
            if not api_key_loaded:
                try:
                    api_key = await resolve_profile_api_key(profile, secret_store)
                    api_key_loaded = True
                except LLMProviderError as exc:
                    api_key_error = sanitize_error_text(str(exc))
            if not api_key_loaded:
                last_error = api_key_error or "API key could not be resolved"
                await record_llm_call(
                    db,
                    context=context,
                    profile=profile,
                    role=role,
                    model=model_ref.raw,
                    provider=model_ref.provider,
                    status="error",
                    error=last_error,
                    is_fallback=is_fallback,
                    attempt=index + 1,
                )
                if budget is not None:
                    budget.record_llm_attempt(
                        request_tokens=0, response_tokens=0, cache_tokens=0, cost_usd=0.0
                    )
                await write_log(
                    db,
                    engagement_id=context.engagement_id,
                    run_id=context.run_id,
                    source="llm",
                    level="error",
                    message="LLM API key resolution failed",
                    attrs={
                        "profile_id": str(profile.id),
                        "role": role,
                        "model": model_ref.raw,
                        "error": last_error,
                    },
                )
                continue
            attempt_api_key = api_key

        configured_max_tokens = max_tokens_override or params.max_tokens
        max_tokens = (
            budget.max_tokens_for_request(configured_max_tokens)
            if budget is not None
            else configured_max_tokens
        )
        attempt_number = index + 1
        retried_stream_usage = False
        while True:
            request = LLMRequest(
                model=model_ref.raw,
                provider=model_ref.provider,
                messages=tuple(messages),
                role=role,
                temperature=params.temperature,
                max_tokens=max_tokens,
                top_p=params.top_p,
                timeout_s=params.timeout_s,
                enable_thinking=resolved_enable_thinking,
                base_url=profile.base_url if same_provider_as_primary else None,
                api_key=attempt_api_key if same_provider_as_primary else None,
                include_stream_usage=not retried_stream_usage,
            )
            started = time.perf_counter()
            try:
                response = await gateway.complete(request)
            except LLMProviderError as exc:
                latency_ms = int((time.perf_counter() - started) * 1000)
                last_error = sanitize_error_text(str(exc))
                await record_llm_call(
                    db,
                    context=context,
                    profile=profile,
                    role=role,
                    model=model_ref.raw,
                    provider=model_ref.provider,
                    status=exc.status,
                    latency_ms=latency_ms,
                    error=last_error,
                    is_fallback=is_fallback,
                    attempt=attempt_number,
                )
                if budget is not None:
                    budget.record_llm_attempt(
                        request_tokens=0, response_tokens=0, cache_tokens=0, cost_usd=0.0
                    )
                await write_log(
                    db,
                    engagement_id=context.engagement_id,
                    run_id=context.run_id,
                    source="llm",
                    level="warning",
                    message="LLM provider attempt failed",
                    attrs={
                        "model": model_ref.raw,
                        "role": role,
                        "status": exc.status,
                        "error": last_error,
                        "attempt": attempt_number,
                        "is_fallback": is_fallback,
                    },
                )
                # The stream_options compatibility retry is recorded as its
                # own attempt so llm_calls and retry statistics stay truthful.
                if exc.retry_without_stream_usage and not retried_stream_usage:
                    retried_stream_usage = True
                    attempt_number += 1
                    continue
                break
            except Exception as exc:
                latency_ms = int((time.perf_counter() - started) * 1000)
                last_error = sanitize_error_text(str(exc))
                await record_llm_call(
                    db,
                    context=context,
                    profile=profile,
                    role=role,
                    model=model_ref.raw,
                    provider=model_ref.provider,
                    status="error",
                    latency_ms=latency_ms,
                    error=last_error,
                    is_fallback=is_fallback,
                    attempt=attempt_number,
                )
                if budget is not None:
                    budget.record_llm_attempt(
                        request_tokens=0, response_tokens=0, cache_tokens=0, cost_usd=0.0
                    )
                await write_log(
                    db,
                    engagement_id=context.engagement_id,
                    run_id=context.run_id,
                    source="llm",
                    level="warning",
                    message="LLM provider attempt failed",
                    attrs={
                        "model": model_ref.raw,
                        "role": role,
                        "status": "error",
                        "error": last_error,
                        "attempt": attempt_number,
                        "is_fallback": is_fallback,
                    },
                )
                break

            overrun: str | None = None
            if budget is not None:
                actual_tokens = budget.usage.total_tokens + (
                    max(0, response.request_tokens) + max(0, response.response_tokens)
                )
                if actual_tokens > budget.budget.max_tokens:
                    overrun = "max_tokens"
                elif (
                    budget.usage.cost_usd + max(0.0, response.cost_usd) > budget.budget.max_cost_usd
                ):
                    overrun = "max_cost_usd"
            success_call = await record_llm_call(
                db,
                context=context,
                profile=profile,
                role=role,
                model=response.model,
                provider=response.provider,
                status="budget_exhausted" if overrun else "success",
                request_tokens=response.request_tokens,
                response_tokens=response.response_tokens,
                cache_tokens=response.cache_tokens,
                cost_usd=response.cost_usd,
                latency_ms=response.latency_ms,
                first_token_ms=response.first_token_ms,
                is_fallback=is_fallback,
                attempt=attempt_number,
            )
            if budget is not None:
                budget.record_llm_attempt(
                    request_tokens=response.request_tokens,
                    response_tokens=response.response_tokens,
                    cache_tokens=response.cache_tokens,
                    cost_usd=response.cost_usd,
                )
            await write_log(
                db,
                engagement_id=context.engagement_id,
                run_id=context.run_id,
                source="llm",
                level="warning" if overrun else "info",
                message=("LLM call exceeded budget" if overrun else "LLM call completed"),
                attrs={
                    "model": response.model,
                    "provider": response.provider,
                    "role": role,
                    "status": "budget_exhausted" if overrun else "success",
                    "request_tokens": response.request_tokens,
                    "response_tokens": response.response_tokens,
                    "cache_tokens": response.cache_tokens,
                    "cost_usd": round(response.cost_usd, 8),
                    "latency_ms": response.latency_ms,
                    "first_token_ms": response.first_token_ms,
                    "attempt": attempt_number,
                    "is_fallback": is_fallback,
                },
            )
            if overrun is not None:
                raise BudgetExhausted(overrun)
            return LLMCompletion(
                content=response.content,
                model=response.model,
                provider=response.provider,
                request_tokens=response.request_tokens,
                response_tokens=response.response_tokens,
                cache_tokens=response.cache_tokens,
                cost_usd=response.cost_usd,
                latency_ms=response.latency_ms,
                first_token_ms=response.first_token_ms,
                role=role,
                attempts=attempt_number,
                call_id=success_call.id,
            )

    raise LLMProviderError(f"all LLM attempts failed: {last_error}")
