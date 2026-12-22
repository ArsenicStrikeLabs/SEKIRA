"""Model-agnostic LiteLLM gateway and provider error normalization."""

from __future__ import annotations

import asyncio
import os
import re
import time
from dataclasses import dataclass
from typing import Any, Protocol

from sekira_core.model_ref import parse_model_ref

# Keep LiteLLM self-hosted and deterministic: use its bundled cost map and do
# not fetch provider pricing or telemetry over the internet at import time.
os.environ.setdefault("LITELLM_LOCAL_MODEL_COST_MAP", "True")
os.environ.setdefault("LITELLM_TELEMETRY", "False")

# Keep error text bounded and remove common credential fragments before it is
# written to llm_calls/logs; the central redaction pipeline adds full scrubbing.
_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)\bsk-[A-Za-z0-9_-]{6,}\b"),
    re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]+"),
    re.compile(r"(?i)\b(api[_-]?key|authorization|token)\s*[:=]\s*[^\s,;]+"),
)


def _redact_match(match: re.Match[str]) -> str:
    prefix = match.group(1) if match.lastindex else ""
    return f"{prefix}[redacted]" if prefix else "[redacted]"


def sanitize_error_text(value: str, *, limit: int = 500) -> str:
    """Return a bounded error string with obvious credential values masked."""

    # NUL bytes are not storable in PostgreSQL TEXT columns; provider error
    # strings are untrusted input, so strip them before logging/persisting.
    sanitized = value.replace("\x00", "").strip()
    for pattern in _SECRET_PATTERNS:
        sanitized = pattern.sub(_redact_match, sanitized)
    return sanitized[:limit]


@dataclass(frozen=True, slots=True)
class LLMMessage:
    role: str
    content: str


@dataclass(frozen=True, slots=True)
class LLMRequest:
    """Provider-neutral completion request passed to a gateway."""

    model: str
    provider: str
    messages: tuple[LLMMessage, ...]
    role: str
    temperature: float = 0.2
    max_tokens: int = 4096
    top_p: float | None = None
    timeout_s: float = 90.0
    base_url: str | None = None
    api_key: str | None = None
    # Optional provider-specific switch used to disable chain-of-thought token
    # generation on reasoning-capable OpenAI-compatible endpoints.
    enable_thinking: bool | None = None
    include_stream_usage: bool = True


@dataclass(frozen=True, slots=True)
class LLMResponse:
    """Normalized response captured from a provider attempt."""

    content: str
    model: str
    provider: str
    request_tokens: int = 0
    response_tokens: int = 0
    cache_tokens: int = 0
    cost_usd: float = 0.0
    latency_ms: int = 0
    first_token_ms: int | None = None


class LLMProviderError(RuntimeError):
    """Provider call failure with a normalized status for ``llm_calls``."""

    def __init__(
        self,
        message: str,
        *,
        status: str = "error",
        retry_without_stream_usage: bool = False,
    ) -> None:
        super().__init__(message)
        self.status = "timeout" if status == "timeout" else "error"
        # Signals the runtime to retry once without stream_options so the
        # retry is persisted as its own llm_calls attempt.
        self.retry_without_stream_usage = retry_without_stream_usage


class LLMGateway(Protocol):
    """Async completion gateway (LiteLLM in production, deterministic in tests)."""

    async def complete(self, request: LLMRequest) -> LLMResponse: ...


def _field(obj: Any, key: str, default: Any = None) -> Any:
    if isinstance(obj, dict):
        return obj.get(key, default)
    return getattr(obj, key, default)


def _usage_values(usage: Any) -> tuple[int, int, int]:
    """Extract input/output/cache tokens from LiteLLM/OpenAI usage shapes."""

    if usage is None:
        return 0, 0, 0
    prompt_tokens = int(_field(usage, "prompt_tokens", 0) or _field(usage, "input_tokens", 0) or 0)
    completion_tokens = int(
        _field(usage, "completion_tokens", 0) or _field(usage, "output_tokens", 0) or 0
    )
    cache_tokens = 0
    prompt_details = _field(usage, "prompt_tokens_details")
    if prompt_details is not None:
        cache_tokens = int(_field(prompt_details, "cached_tokens", 0) or 0)
    if not cache_tokens:
        cache_tokens = int(_field(usage, "cache_read_input_tokens", 0) or 0)
    return max(0, prompt_tokens), max(0, completion_tokens), max(0, cache_tokens)


# Conservative fallback rates (USD per 1M tokens) for custom/unpriced models so
# cost budgets remain enforceable when LiteLLM has no pricing entry.
DEFAULT_INPUT_COST_PER_MILLION = 0.50
DEFAULT_OUTPUT_COST_PER_MILLION = 1.50


def _fallback_cost(request_tokens: int, response_tokens: int) -> float:
    input_cost = max(0, request_tokens) / 1_000_000 * DEFAULT_INPUT_COST_PER_MILLION
    output_cost = max(0, response_tokens) / 1_000_000 * DEFAULT_OUTPUT_COST_PER_MILLION
    return max(0.0, input_cost + output_cost)


def _estimate_cost(
    *,
    model: str,
    prompt_text: str,
    completion: str,
    request_tokens: int,
    response_tokens: int,
) -> float:
    """Calculate provider cost with a conservative fallback for unpriced models."""

    try:
        import litellm
    except Exception:  # pragma: no cover - dependency is installed in production
        return _fallback_cost(request_tokens, response_tokens)
    try:
        cost = litellm.completion_cost(
            model=model,
            prompt=prompt_text,
            completion=completion,
        )
        if cost is not None and float(cost) > 0.0:
            return max(0.0, float(cost))
    except Exception:
        pass
    try:
        prompt_cost, completion_cost = litellm.cost_per_token(
            model=model,
            prompt_tokens=request_tokens,
            completion_tokens=response_tokens,
        )
        estimated = float(prompt_cost) + float(completion_cost)
        if estimated > 0.0:
            return estimated
    except Exception:
        pass
    return _fallback_cost(request_tokens, response_tokens)


class LiteLLMGateway:
    """Gateway backed by LiteLLM ``acompletion`` with streaming TTFT capture."""

    async def complete(self, request: LLMRequest) -> LLMResponse:
        # Validate provider/model again here so fallback entries cannot bypass
        # the save-time validation when a profile row is corrupted.
        try:
            model_ref = parse_model_ref(request.model)
        except ValueError as exc:
            raise LLMProviderError(str(exc)) from exc

        import litellm

        messages = [
            {"role": message.role, "content": message.content} for message in request.messages
        ]
        kwargs: dict[str, Any] = {
            "model": model_ref.raw,
            "messages": messages,
            "temperature": request.temperature,
            "max_tokens": request.max_tokens,
            "stream": True,
        }
        if request.include_stream_usage:
            kwargs["stream_options"] = {"include_usage": True}
        if request.top_p is not None:
            kwargs["top_p"] = request.top_p
        if request.base_url:
            kwargs["api_base"] = request.base_url
        if request.api_key:
            kwargs["api_key"] = request.api_key
        if request.enable_thinking is not None:
            kwargs["chat_template_kwargs"] = {"enable_thinking": request.enable_thinking}

        started = time.perf_counter()
        try:
            async with asyncio.timeout(request.timeout_s):
                try:
                    stream = await litellm.acompletion(**kwargs)
                except Exception as exc:
                    # Surface the compatibility case to the runtime so it can
                    # retry without stream_options and record both attempts.
                    if request.include_stream_usage and (
                        "stream_options" in str(exc).lower() or "include_usage" in str(exc).lower()
                    ):
                        raise LLMProviderError(
                            sanitize_error_text(str(exc)),
                            retry_without_stream_usage=True,
                        ) from exc
                    raise
                pieces: list[str] = []
                first_token_ms: int | None = None
                usage: Any = None
                async for chunk in stream:
                    choices = _field(chunk, "choices") or []
                    if choices:
                        delta = _field(choices[0], "delta") or {}
                        piece = _field(delta, "content") or ""
                        if piece:
                            if first_token_ms is None:
                                first_token_ms = int((time.perf_counter() - started) * 1000)
                            pieces.append(str(piece))
                    chunk_usage = _field(chunk, "usage")
                    if chunk_usage is not None:
                        usage = chunk_usage
        except TimeoutError as exc:
            raise LLMProviderError(
                f"provider request timed out after {request.timeout_s}s", status="timeout"
            ) from exc
        except LLMProviderError:
            raise
        except Exception as exc:
            status = "timeout" if "timeout" in type(exc).__name__.lower() else "error"
            raise LLMProviderError(sanitize_error_text(str(exc)), status=status) from exc

        content = "".join(pieces)
        latency_ms = int((time.perf_counter() - started) * 1000)
        request_tokens, response_tokens, cache_tokens = _usage_values(usage)
        if request_tokens == 0 and response_tokens == 0:
            try:
                request_tokens = int(litellm.token_counter(model=model_ref.raw, messages=messages))
                response_tokens = int(litellm.token_counter(model=model_ref.raw, text=content))
            except Exception:
                pass
        prompt_text = "\n".join(message.content for message in request.messages)
        cost_usd = _estimate_cost(
            model=model_ref.raw,
            prompt_text=prompt_text,
            completion=content,
            request_tokens=request_tokens,
            response_tokens=response_tokens,
        )
        return LLMResponse(
            content=content,
            model=model_ref.raw,
            provider=model_ref.provider,
            request_tokens=request_tokens,
            response_tokens=response_tokens,
            cache_tokens=cache_tokens,
            cost_usd=cost_usd,
            latency_ms=latency_ms,
            first_token_ms=first_token_ms if first_token_ms is not None else latency_ms,
        )
