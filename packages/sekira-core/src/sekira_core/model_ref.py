"""Validation of ``<provider>/<model>`` LLM references.

LiteLLM accepts provider-prefixed model names. SEKIRA stores exactly that
format in ``llm_profiles.model`` and validates it before any provider call so a
typo becomes a 422 response instead of a runtime failure.
"""

from __future__ import annotations

from dataclasses import dataclass

# Fixed provider prefixes from ``docs/dev/architecture/tech-stack.md``. A profile can
# still point at an OpenAI-compatible endpoint by using ``openai/`` plus a
# custom ``base_url``.
SUPPORTED_LLM_PROVIDERS: frozenset[str] = frozenset(
    {
        "openai",
        "anthropic",
        "gemini",
        "openrouter",
        "ollama",
        "vllm",
        "azure",
        "bedrock",
        "deepseek",
    }
)


@dataclass(frozen=True, slots=True)
class ModelRef:
    """A validated provider/model pair."""

    provider: str
    model: str
    raw: str


def parse_model_ref(value: str) -> ModelRef:
    """Return a validated :class:`ModelRef`.

    ``model`` keeps the part after the first ``/`` so provider namespaces such
    as ``openrouter/openai/gpt-4.1`` remain intact.
    """

    raw = value.strip()
    provider, separator, model = raw.partition("/")
    if not separator or not provider or not model:
        raise ValueError("model must use the <provider>/<model> format")
    if provider not in SUPPORTED_LLM_PROVIDERS:
        raise ValueError(
            f"unsupported provider {provider!r}; expected one of "
            f"{', '.join(sorted(SUPPORTED_LLM_PROVIDERS))}"
        )
    if model != model.strip() or any(char.isspace() for char in model):
        raise ValueError("model name must not contain whitespace")
    return ModelRef(provider=provider, model=model, raw=raw)
