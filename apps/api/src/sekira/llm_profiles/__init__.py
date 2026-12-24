"""LLM profile CRUD, role resolution, and test-connection service."""

from __future__ import annotations

import asyncio
import ipaddress
import socket
import uuid
from typing import Any
from urllib.parse import urlparse

from sekira_core.domain import AGENT_ROLE_VALUES, AgentRole
from sekira_core.model_ref import parse_model_ref
from sqlalchemy import false, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from sekira.auth import AuthContext
from sekira.config import Settings
from sekira.errors import AppError
from sekira.llm import LLMGateway, LLMMessage, LLMProviderError, sanitize_error_text
from sekira.llm_runtime import (
    LLMCallContext,
    LLMGenerationParams,
    complete_with_fallback,
    parse_profile_params,
)
from sekira.models import LlmCall, LlmProfile, SecretRef
from sekira.secrets import SecretStore, SecretStoreError, parse_secret_ref, profile_secret_ref
from sekira.validation import ensure_json_safe, ensure_no_nul

MAX_PROFILE_NAME_LENGTH = 128
MAX_FALLBACK_MODELS = 10


def validate_profile_name(value: str) -> str:
    normalized = ensure_no_nul(value, "profile name").strip()
    if not normalized:
        raise AppError("validation_error", "profile name must not be empty", status_code=422)
    if len(normalized) > MAX_PROFILE_NAME_LENGTH:
        raise AppError(
            "validation_error",
            f"profile name must be at most {MAX_PROFILE_NAME_LENGTH} characters",
            status_code=422,
        )
    return normalized


def validate_model(value: str) -> str:
    ensure_no_nul(value, "model")
    try:
        return parse_model_ref(value.strip()).raw
    except ValueError as exc:
        raise AppError("validation_error", str(exc), status_code=422) from exc


def validate_fallback(values: list[str]) -> list[str]:
    if len(values) > MAX_FALLBACK_MODELS:
        raise AppError(
            "validation_error",
            f"at most {MAX_FALLBACK_MODELS} fallback models are allowed",
            status_code=422,
        )
    normalized: list[str] = []
    seen: set[str] = set()
    for value in values:
        raw = validate_model(value)
        if raw in seen:
            raise AppError(
                "validation_error",
                "fallback models must not contain duplicates",
                status_code=422,
            )
        seen.add(raw)
        normalized.append(raw)
    return normalized


def validate_roles(values: list[str] | list[AgentRole]) -> list[str]:
    normalized: set[str] = set()
    for value in values:
        try:
            role = value if isinstance(value, AgentRole) else AgentRole(value)
        except ValueError as exc:
            raise AppError(
                "validation_error",
                f"unknown agent role: {value!r}",
                status_code=422,
                details={"allowed_roles": list(AGENT_ROLE_VALUES)},
            ) from exc
        normalized.add(role.value)
    return sorted(normalized)


async def validate_base_url(value: str | None, *, allow_private: bool = False) -> str | None:
    """Validate an optional provider base URL and reject SSRF-prone targets.

    Literal and DNS-resolved addresses are checked so loopback, private,
    link-local/metadata, multicast, and reserved ranges are refused unless the
    deployment explicitly opts into private endpoints for local model servers.
    """

    if value is None:
        return None
    stripped = ensure_no_nul(value, "base_url").strip()
    if not stripped:
        return None
    if any(character.isspace() for character in stripped):
        raise AppError("validation_error", "base_url must be an http(s) URL", status_code=422)
    # urlparse/parsed.port raise ValueError for malformed IPv6, non-numeric
    # ports, and out-of-range ports; translate those into 422 responses.
    try:
        parsed = urlparse(stripped)
        host = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise AppError(
            "validation_error",
            "base_url is malformed",
            status_code=422,
        ) from exc
    if parsed.scheme not in {"http", "https"} or not parsed.netloc or not host:
        raise AppError(
            "validation_error",
            "base_url must be an http(s) URL",
            status_code=422,
        )
    if port is not None and not 1 <= port <= 65535:
        raise AppError(
            "validation_error",
            "base_url port is invalid",
            status_code=422,
        )
    addresses: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    try:
        addresses.append(ipaddress.ip_address(host))
    except ValueError:
        # Resolve once at save time so hostnames pointing at metadata/private
        # networks are rejected just like literal IPs.
        loop = asyncio.get_running_loop()
        try:
            infos = await loop.getaddrinfo(
                host,
                port or (443 if parsed.scheme == "https" else 80),
                type=socket.SOCK_STREAM,
            )
        except OSError as exc:
            raise AppError(
                "validation_error",
                "base_url host could not be resolved",
                status_code=422,
            ) from exc
        for info in infos:
            try:
                addresses.append(ipaddress.ip_address(info[4][0]))
            except ValueError:
                continue
    if not addresses:
        raise AppError(
            "validation_error",
            "base_url host could not be resolved",
            status_code=422,
        )
    for address in addresses:
        # Link-local (including cloud metadata 169.254.169.254), multicast,
        # unspecified, and reserved addresses are never valid provider targets.
        if (
            address.is_link_local
            or address.is_multicast
            or address.is_unspecified
            or address.is_reserved
        ):
            raise AppError(
                "validation_error",
                "base_url must not target link-local, metadata, or reserved addresses",
                status_code=422,
            )
        if not allow_private and (address.is_loopback or address.is_private):
            raise AppError(
                "validation_error",
                "base_url must not target loopback or private network addresses",
                status_code=422,
            )
    return stripped


def validate_params(raw: dict[str, Any] | None) -> dict[str, Any]:
    ensure_json_safe(raw or {}, "params")
    try:
        return LLMGenerationParams.model_validate(raw or {}).model_dump(exclude_none=True)
    except Exception as exc:
        raise AppError(
            "validation_error",
            "llm profile params are invalid",
            status_code=422,
            details={"error": str(exc)[:500]},
        ) from exc


def validate_api_key_ref(value: str | None) -> str | None:
    if value is None:
        return None
    stripped = value.strip()
    if not stripped:
        return None
    try:
        return parse_secret_ref(stripped).canonical
    except ValueError as exc:
        raise AppError("validation_error", str(exc), status_code=422) from exc


def _secret_ref_name(profile_id: uuid.UUID) -> str:
    return f"llm-profile:{profile_id}"


async def _upsert_secret_ref(db: AsyncSession, profile_id: uuid.UUID, openbao_path: str) -> None:
    name = _secret_ref_name(profile_id)
    existing = (
        await db.execute(select(SecretRef).where(SecretRef.name == name))
    ).scalar_one_or_none()
    if existing is None:
        db.add(SecretRef(name=name, openbao_path=openbao_path))
    else:
        existing.openbao_path = openbao_path


async def list_profiles(
    db: AsyncSession,
    *,
    engagement_id: uuid.UUID | None = None,
    engagement_ids: frozenset[uuid.UUID] | None = None,
    include_global: bool = True,
) -> list[LlmProfile]:
    """List profiles ordered by scope, default flag, and creation time.

    ``engagement_ids=None`` means the caller is an admin and may see every
    profile; otherwise profiles in the supplied engagements are returned, plus
    global profiles when ``include_global`` is enabled (admin-managed settings).
    """

    statement = select(LlmProfile)
    if engagement_id is not None:
        scoped = LlmProfile.engagement_id == engagement_id
    elif engagement_ids is not None:
        scoped = LlmProfile.engagement_id.in_(engagement_ids) if engagement_ids else false()
    else:
        scoped = None
    if scoped is not None:
        statement = statement.where(
            scoped | LlmProfile.engagement_id.is_(None) if include_global else scoped
        )
    statement = statement.order_by(
        LlmProfile.engagement_id.is_(None).asc(),
        LlmProfile.is_default.desc(),
        LlmProfile.name.asc(),
    )
    return list((await db.execute(statement)).scalars())


async def get_profile(db: AsyncSession, profile_id: uuid.UUID) -> LlmProfile | None:
    return (
        await db.execute(select(LlmProfile).where(LlmProfile.id == profile_id))
    ).scalar_one_or_none()


async def create_profile(
    db: AsyncSession,
    *,
    context: AuthContext,
    secret_store: SecretStore,
    name: str,
    model: str,
    base_url: str | None = None,
    api_key: str | None = None,
    api_key_ref: str | None = None,
    params: dict[str, Any] | None = None,
    fallback: list[str] | None = None,
    roles: list[str] | list[AgentRole] | None = None,
    is_default: bool = False,
    engagement_id: uuid.UUID | None = None,
    allow_private_base_urls: bool = False,
) -> LlmProfile:
    """Create a profile, storing any write-only API key in OpenBao."""

    normalized_name = validate_profile_name(name)
    normalized_model = validate_model(model)
    normalized_base_url = await validate_base_url(base_url, allow_private=allow_private_base_urls)
    normalized_params = validate_params(params)
    normalized_fallback = validate_fallback(fallback or [])
    normalized_roles = validate_roles(roles or [])

    if isinstance(api_key, str):
        ensure_no_nul(api_key, "api_key")
    raw_key = api_key.strip() if isinstance(api_key, str) else None
    if raw_key is not None and not raw_key:
        raw_key = None
    if raw_key is not None and api_key_ref is not None:
        raise AppError(
            "validation_error",
            "provide either api_key or api_key_ref, not both",
            status_code=422,
        )
    normalized_ref = validate_api_key_ref(api_key_ref)

    profile_id = uuid.uuid4()
    profile = LlmProfile(
        id=profile_id,
        engagement_id=engagement_id,
        name=normalized_name,
        model=normalized_model,
        base_url=normalized_base_url,
        api_key_ref=normalized_ref,
        params=normalized_params,
        fallback=normalized_fallback,
        roles=normalized_roles,
        is_default=is_default,
        created_by=context.user.id,
    )
    db.add(profile)
    try:
        await db.flush()
    except IntegrityError as exc:
        raise AppError(
            "conflict", "an LLM profile with this name already exists", status_code=409
        ) from exc

    if raw_key is not None:
        ref = profile_secret_ref(profile_id)
        try:
            await secret_store.write_secret(ref, {"api_key": raw_key})
        except SecretStoreError as exc:
            raise AppError(
                "secret_store_unavailable",
                f"could not store LLM API key: {exc}",
                status_code=503,
            ) from exc
        profile.api_key_ref = ref
        await _upsert_secret_ref(db, profile_id, ref)
    elif normalized_ref is not None:
        await _upsert_secret_ref(db, profile_id, normalized_ref)

    if is_default:
        await _unset_other_defaults(db, profile_id=profile.id, engagement_id=engagement_id)
    await db.flush()
    # Server-default timestamps are not part of the INSERT RETURNING set after
    # a follow-up UPDATE flush; refresh so response mapping stays async-safe.
    await db.refresh(profile)
    return profile


async def _unset_other_defaults(
    db: AsyncSession, *, profile_id: uuid.UUID, engagement_id: uuid.UUID | None
) -> None:
    scope_condition = (
        LlmProfile.engagement_id.is_(None)
        if engagement_id is None
        else LlmProfile.engagement_id == engagement_id
    )
    await db.execute(
        update(LlmProfile)
        .where(LlmProfile.id != profile_id, scope_condition)
        .values(is_default=False)
        .execution_options(synchronize_session=False)
    )


async def update_profile(
    db: AsyncSession,
    *,
    profile: LlmProfile,
    secret_store: SecretStore,
    name: str | None = None,
    model: str | None = None,
    base_url: str | None = None,
    base_url_provided: bool = False,
    api_key: str | None = None,
    api_key_ref: str | None = None,
    api_key_ref_provided: bool = False,
    params: dict[str, Any] | None = None,
    fallback: list[str] | None = None,
    roles: list[str] | list[AgentRole] | None = None,
    is_default: bool | None = None,
    allow_private_base_urls: bool = False,
) -> LlmProfile:
    """Apply partial profile updates while keeping secrets write-only."""

    if api_key is not None and api_key_ref_provided and api_key_ref is not None:
        raise AppError(
            "validation_error",
            "provide either api_key or api_key_ref, not both",
            status_code=422,
        )
    if api_key is not None:
        ensure_no_nul(api_key, "api_key")
    if name is not None:
        profile.name = validate_profile_name(name)
    if model is not None:
        profile.model = validate_model(model)
    if base_url_provided:
        profile.base_url = await validate_base_url(base_url, allow_private=allow_private_base_urls)
    if params is not None:
        profile.params = validate_params(params)
    if fallback is not None:
        profile.fallback = validate_fallback(fallback)
    if roles is not None:
        profile.roles = validate_roles(roles)
    if api_key_ref_provided:
        normalized_ref = validate_api_key_ref(api_key_ref)
        profile.api_key_ref = normalized_ref
        if normalized_ref is not None:
            await _upsert_secret_ref(db, profile.id, normalized_ref)
    if api_key is not None:
        raw_key = api_key.strip()
        if not raw_key:
            raise AppError("validation_error", "api_key must not be empty", status_code=422)
        ref = profile.api_key_ref or profile_secret_ref(profile.id)
        try:
            parse_secret_ref(ref)
        except ValueError:
            ref = profile_secret_ref(profile.id)
        try:
            await secret_store.write_secret(ref, {"api_key": raw_key})
        except SecretStoreError as exc:
            raise AppError(
                "secret_store_unavailable",
                f"could not store LLM API key: {exc}",
                status_code=503,
            ) from exc
        profile.api_key_ref = ref
        await _upsert_secret_ref(db, profile.id, ref)
    if is_default is not None:
        profile.is_default = is_default
        if is_default:
            await _unset_other_defaults(
                db, profile_id=profile.id, engagement_id=profile.engagement_id
            )
    try:
        await db.flush()
    except IntegrityError as exc:
        raise AppError(
            "conflict", "an LLM profile with this name already exists", status_code=409
        ) from exc
    await db.refresh(profile)
    return profile


async def delete_profile(db: AsyncSession, profile: LlmProfile) -> None:
    """Delete profile metadata; any OpenBao secret remains for audit/rotation."""

    secret_ref = (
        await db.execute(select(SecretRef).where(SecretRef.name == _secret_ref_name(profile.id)))
    ).scalar_one_or_none()
    if secret_ref is not None:
        await db.delete(secret_ref)
    await db.delete(profile)
    await db.flush()


async def resolve_profile_for_role(
    db: AsyncSession, engagement_id: uuid.UUID, role: str
) -> LlmProfile | None:
    """Pick an engagement-scoped or global profile bound to the requested role."""

    rows = list(
        (
            await db.execute(
                select(LlmProfile)
                .where(
                    (LlmProfile.engagement_id == engagement_id)
                    | (LlmProfile.engagement_id.is_(None))
                )
                .order_by(
                    LlmProfile.engagement_id.is_(None).asc(),
                    LlmProfile.is_default.desc(),
                    LlmProfile.name.asc(),
                )
            )
        ).scalars()
    )
    for row in rows:
        if role in (row.roles or []):
            return row
    for row in rows:
        if row.is_default:
            return row
    return rows[0] if rows else None


async def test_profile_connection(
    db: AsyncSession,
    *,
    gateway: LLMGateway,
    secret_store: SecretStore,
    profile: LlmProfile,
    settings: Settings,
) -> dict[str, Any]:
    """Run a minimal completion against the primary model and record it."""

    context = LLMCallContext(engagement_id=profile.engagement_id)
    messages = [
        LLMMessage(
            role="system",
            content="You are a SEKIRA LLM connection test. Reply with the single word OK.",
        ),
        LLMMessage(role="user", content="ping"),
    ]
    try:
        parse_profile_params(profile.params)
        completion = await complete_with_fallback(
            db,
            gateway=gateway,
            secret_store=secret_store,
            profile=profile,
            role="test",
            messages=messages,
            context=context,
            use_fallback=False,
            max_tokens_override=settings.llm_test_max_tokens,
        )
        if not completion.content.strip():
            # Reasoning models can consume the test cap before emitting content;
            # treat an empty response as a failed connection test.
            return {
                "ok": False,
                "status": "empty_response",
                "model": completion.model,
                "provider": completion.provider,
                "latency_ms": completion.latency_ms,
                "first_token_ms": completion.first_token_ms,
                "call_id": completion.call_id,
                "message": "provider returned an empty response",
                "error": "empty response content",
            }
        return {
            "ok": True,
            "status": "success",
            "model": completion.model,
            "provider": completion.provider,
            "latency_ms": completion.latency_ms,
            "first_token_ms": completion.first_token_ms,
            "call_id": completion.call_id,
            "message": "connection successful",
            "error": None,
        }
    except (LLMProviderError, AppError) as exc:
        last_call = (
            await db.execute(
                select(LlmCall)
                .where(LlmCall.profile_id == profile.id, LlmCall.role == "test")
                .order_by(LlmCall.id.desc())
                .limit(1)
            )
        ).scalar_one_or_none()
        return {
            "ok": False,
            "status": last_call.status if last_call is not None else "error",
            "model": last_call.model if last_call is not None else profile.model,
            "provider": last_call.provider if last_call is not None else None,
            "latency_ms": last_call.latency_ms if last_call is not None else 0,
            "first_token_ms": last_call.first_token_ms if last_call is not None else None,
            "call_id": last_call.id if last_call is not None else None,
            "message": "connection failed",
            "error": sanitize_error_text(str(exc)),
        }
