"""LLM profile CRUD and test-connection endpoints (admin-managed settings)."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Query, Request, status
from sekira_core.roles import Role
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from sekira.access import require_engagement_read
from sekira.api.deps import get_current_auth, get_db
from sekira.api.routing_helpers import client_ip
from sekira.api.schemas import (
    LLMProfileCreateRequest,
    LLMProfileOut,
    LLMProfileUpdateRequest,
    LLMTestResponse,
)
from sekira.audit import write_audit_log
from sekira.auth import AuthContext, require_roles
from sekira.errors import AppError
from sekira.llm_profiles import (
    create_profile,
    delete_profile,
    get_profile,
    list_profiles,
    test_profile_connection,
    update_profile,
)
from sekira.models import Engagement, EngagementMember, LlmProfile

router = APIRouter(prefix="/llm-profiles", tags=["llm-profiles"])


def _require_admin(context: AuthContext) -> None:
    require_roles(context, Role.ADMIN)


async def _visible_engagement_ids(
    db: AsyncSession, context: AuthContext
) -> frozenset[uuid.UUID] | None:
    if Role.ADMIN in context.roles:
        return None
    return frozenset(
        (
            await db.execute(
                select(EngagementMember.engagement_id).where(
                    EngagementMember.user_id == context.user.id
                )
            )
        ).scalars()
    )


async def _load_profile(db: AsyncSession, profile_id: uuid.UUID) -> LlmProfile:
    profile = await get_profile(db, profile_id)
    if profile is None:
        raise AppError("not_found", "LLM profile not found", status_code=404)
    return profile


async def _ensure_profile_visible(
    db: AsyncSession, profile: LlmProfile, context: AuthContext
) -> None:
    if profile.engagement_id is None or Role.ADMIN in context.roles:
        return
    await require_engagement_read(db, profile.engagement_id, context)


@router.get("", response_model=list[LLMProfileOut])
async def get_llm_profiles(
    engagement_id: uuid.UUID | None = Query(default=None),
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> list[LLMProfileOut]:
    if engagement_id is not None:
        await require_engagement_read(db, engagement_id, context)
        profiles = await list_profiles(db, engagement_id=engagement_id)
    else:
        visible = await _visible_engagement_ids(db, context)
        profiles = await list_profiles(db, engagement_ids=visible)
    return [LLMProfileOut.from_profile(profile) for profile in profiles]


@router.post("", response_model=LLMProfileOut, status_code=status.HTTP_201_CREATED)
async def post_llm_profile(
    payload: LLMProfileCreateRequest,
    request: Request,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> LLMProfileOut:
    _require_admin(context)
    if payload.engagement_id is not None:
        engagement = (
            await db.execute(select(Engagement.id).where(Engagement.id == payload.engagement_id))
        ).scalar_one_or_none()
        if engagement is None:
            raise AppError("not_found", "engagement not found", status_code=404)
    secret_store = request.app.state.secret_store
    if secret_store is None:
        raise AppError("service_unavailable", "secret store is not initialized", status_code=503)
    api_key = payload.api_key.get_secret_value() if payload.api_key is not None else None
    profile = await create_profile(
        db,
        context=context,
        secret_store=secret_store,
        name=payload.name,
        model=payload.model,
        base_url=payload.base_url,
        api_key=api_key,
        api_key_ref=payload.api_key_ref,
        params=payload.params,
        fallback=payload.fallback,
        roles=list(payload.roles),
        is_default=payload.is_default,
        engagement_id=payload.engagement_id,
        allow_private_base_urls=request.app.state.settings.llm_allow_private_base_urls,
    )
    await write_audit_log(
        db,
        action="llm_profile.create",
        actor_type="user",
        actor_id=context.user.id,
        engagement_id=profile.engagement_id,
        subject_type="llm_profile",
        subject_id=str(profile.id),
        attrs={
            "name": profile.name,
            "model": profile.model,
            "configured": bool(profile.api_key_ref),
            "roles": profile.roles,
            "is_default": profile.is_default,
        },
        ip=client_ip(request),
    )
    await db.commit()
    return LLMProfileOut.from_profile(profile)


@router.get("/{profile_id}", response_model=LLMProfileOut)
async def get_llm_profile(
    profile_id: uuid.UUID,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> LLMProfileOut:
    profile = await _load_profile(db, profile_id)
    await _ensure_profile_visible(db, profile, context)
    return LLMProfileOut.from_profile(profile)


@router.patch("/{profile_id}", response_model=LLMProfileOut)
async def patch_llm_profile(
    profile_id: uuid.UUID,
    payload: LLMProfileUpdateRequest,
    request: Request,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> LLMProfileOut:
    _require_admin(context)
    profile = await _load_profile(db, profile_id)
    secret_store = request.app.state.secret_store
    if secret_store is None:
        raise AppError("service_unavailable", "secret store is not initialized", status_code=503)
    fields = payload.model_fields_set
    api_key = payload.api_key.get_secret_value() if payload.api_key is not None else None
    updated = await update_profile(
        db,
        profile=profile,
        secret_store=secret_store,
        name=payload.name,
        model=payload.model,
        base_url=payload.base_url,
        base_url_provided="base_url" in fields,
        api_key=api_key,
        api_key_ref=payload.api_key_ref,
        api_key_ref_provided="api_key_ref" in fields,
        params=payload.params,
        fallback=payload.fallback,
        roles=list(payload.roles) if payload.roles is not None else None,
        is_default=payload.is_default,
        allow_private_base_urls=request.app.state.settings.llm_allow_private_base_urls,
    )
    await write_audit_log(
        db,
        action="llm_profile.update",
        actor_type="user",
        actor_id=context.user.id,
        engagement_id=updated.engagement_id,
        subject_type="llm_profile",
        subject_id=str(updated.id),
        attrs={
            "fields": sorted(fields),
            "configured": bool(updated.api_key_ref),
            "is_default": updated.is_default,
        },
        ip=client_ip(request),
    )
    await db.commit()
    return LLMProfileOut.from_profile(updated)


@router.delete("/{profile_id}", status_code=status.HTTP_204_NO_CONTENT)
async def remove_llm_profile(
    profile_id: uuid.UUID,
    request: Request,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> None:
    _require_admin(context)
    profile = await _load_profile(db, profile_id)
    await write_audit_log(
        db,
        action="llm_profile.delete",
        actor_type="user",
        actor_id=context.user.id,
        engagement_id=profile.engagement_id,
        subject_type="llm_profile",
        subject_id=str(profile.id),
        attrs={"name": profile.name, "model": profile.model},
        ip=client_ip(request),
    )
    await delete_profile(db, profile)
    await db.commit()


@router.post("/{profile_id}/test", response_model=LLMTestResponse)
async def test_llm_profile(
    profile_id: uuid.UUID,
    request: Request,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> LLMTestResponse:
    _require_admin(context)
    profile = await _load_profile(db, profile_id)
    gateway = request.app.state.llm_gateway
    secret_store = request.app.state.secret_store
    if gateway is None or secret_store is None:
        raise AppError("service_unavailable", "LLM runtime is not initialized", status_code=503)
    result = await test_profile_connection(
        db,
        gateway=gateway,
        secret_store=secret_store,
        profile=profile,
        settings=request.app.state.settings,
    )
    await write_audit_log(
        db,
        action="llm_profile.test",
        actor_type="user",
        actor_id=context.user.id,
        engagement_id=profile.engagement_id,
        subject_type="llm_profile",
        subject_id=str(profile.id),
        attrs={
            "ok": result["ok"],
            "status": result["status"],
            "model": result["model"],
            "call_id": result["call_id"],
        },
        ip=client_ip(request),
    )
    await db.commit()
    return LLMTestResponse.model_validate(result)
