"""Engagement CRUD, scope resources, SSE stream, objectives, stats, and logs."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, Query, Request, status
from sekira_core.killchain import KillChainStage
from sekira_core.roles import Role
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sse_starlette.sse import EventSourceResponse

from sekira.access import (
    EngagementAccess,
    require_engagement_read,
    require_engagement_write,
    require_operator,
)
from sekira.api.deps import get_current_auth, get_db, get_settings, get_stream_auth
from sekira.api.routing_helpers import client_ip
from sekira.audit import write_audit_log
from sekira.auth import AuthContext
from sekira.config import Settings
from sekira.db import Database
from sekira.engagements import (
    add_engagement_member,
    create_company,
    create_engagement,
    create_scope_rule,
    create_target_asset,
    delete_company,
    delete_engagement,
    delete_scope_rule,
    delete_target_asset,
    get_engagement_member,
    list_engagement_member_candidates,
    list_engagement_members,
    list_engagements,
    remove_engagement_member,
    update_company,
    update_engagement,
    update_engagement_member_role,
    update_scope_rule,
    update_target_asset,
)
from sekira.engagements.schemas import (
    CompanyCreateRequest,
    CompanyOut,
    CompanyUpdateRequest,
    EngagementCreateRequest,
    EngagementMemberCandidateOut,
    EngagementMemberCreateRequest,
    EngagementMemberOut,
    EngagementMemberUpdateRequest,
    EngagementOut,
    EngagementUpdateRequest,
    ScopeRuleCreateRequest,
    ScopeRuleOut,
    ScopeRuleUpdateRequest,
    TargetAssetCreateRequest,
    TargetAssetOut,
    TargetAssetUpdateRequest,
)
from sekira.errors import AppError
from sekira.events.broadcaster import EventBroadcaster
from sekira.events.scope import StreamScope
from sekira.events.stream import parse_last_event_id, parse_types, stream_response
from sekira.killchain.schemas import (
    AttackCoverageOut,
    KillChainCoverageOut,
)
from sekira.logs import normalize_log_level
from sekira.logs.schemas import (
    LogOut,
    LogsPageOut,
)
from sekira.models import (
    Company,
    EngagementMember,
    Log,
    Objective,
    ScopeRule,
    TargetAsset,
    User,
)
from sekira.objectives import create_objective, resolve_default_run_budget
from sekira.objectives.schemas import (
    BudgetConfigOut,
    ObjectiveCreateRequest,
    ObjectiveOut,
    RunBudgetLimitsOut,
    RunBudgetValuesOut,
)
from sekira.stats import (
    StatsFilters,
    attack_coverage,
    engagement_coverage,
    killchain_coverage,
    llm_statistics,
)
from sekira.stats.schemas import (
    CoverageResponse,
    LLMStatsResponse,
)

router = APIRouter(prefix="/engagements", tags=["engagements"])


async def _load_company(
    db: AsyncSession, engagement_id: uuid.UUID, company_id: uuid.UUID
) -> Company:
    company = (
        await db.execute(
            select(Company).where(Company.id == company_id, Company.engagement_id == engagement_id)
        )
    ).scalar_one_or_none()
    if company is None:
        raise AppError("not_found", "company not found", status_code=404)
    return company


async def _load_asset(
    db: AsyncSession, engagement_id: uuid.UUID, asset_id: uuid.UUID
) -> TargetAsset:
    asset = (
        await db.execute(
            select(TargetAsset).where(
                TargetAsset.id == asset_id, TargetAsset.engagement_id == engagement_id
            )
        )
    ).scalar_one_or_none()
    if asset is None:
        raise AppError("not_found", "target asset not found", status_code=404)
    return asset


async def _load_rule(db: AsyncSession, engagement_id: uuid.UUID, rule_id: uuid.UUID) -> ScopeRule:
    rule = (
        await db.execute(
            select(ScopeRule).where(
                ScopeRule.id == rule_id, ScopeRule.engagement_id == engagement_id
            )
        )
    ).scalar_one_or_none()
    if rule is None:
        raise AppError("not_found", "scope rule not found", status_code=404)
    return rule


@router.get("", response_model=list[EngagementOut])
async def get_engagements(
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> list[EngagementOut]:
    engagements = await list_engagements(db, context=context)
    memberships: dict[uuid.UUID, str] = {}
    membership_rows = (
        await db.execute(
            select(EngagementMember.engagement_id, EngagementMember.role).where(
                EngagementMember.user_id == context.user.id
            )
        )
    ).all()
    for membership_engagement_id, membership_role in membership_rows:
        memberships[membership_engagement_id] = membership_role
    is_admin = Role.ADMIN in context.roles
    return [
        EngagementOut.from_engagement(
            engagement,
            access=EngagementAccess(
                engagement=engagement,
                membership_role=memberships.get(engagement.id),
                is_admin=is_admin,
                global_roles=context.roles,
            ),
        )
        for engagement in engagements
    ]


@router.post("", response_model=EngagementOut, status_code=status.HTTP_201_CREATED)
async def post_engagement(
    payload: EngagementCreateRequest,
    request: Request,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> EngagementOut:
    require_operator(context)
    engagement = await create_engagement(
        db,
        context=context,
        name=payload.name,
        client_name=payload.client_name,
        status=payload.status.value,
        starts_at=payload.starts_at,
        ends_at=payload.ends_at,
        roe_artifact_id=payload.roe_artifact_id,
        settings=payload.settings,
    )
    await write_audit_log(
        db,
        action="engagement.create",
        actor_type="user",
        actor_id=context.user.id,
        engagement_id=engagement.id,
        subject_type="engagement",
        subject_id=str(engagement.id),
        attrs={"name": engagement.name, "status": engagement.status},
        ip=client_ip(request),
    )
    await db.commit()
    _sync_member_stream_scope(request, context.user.id, engagement.id, is_member=True)
    access = EngagementAccess(
        engagement=engagement,
        membership_role="owner",
        is_admin=Role.ADMIN in context.roles,
        global_roles=context.roles,
    )
    return EngagementOut.from_engagement(engagement, access=access)


@router.get("/{engagement_id}", response_model=EngagementOut)
async def get_engagement(
    engagement_id: uuid.UUID,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> EngagementOut:
    access = await require_engagement_read(db, engagement_id, context)
    return EngagementOut.from_engagement(access.engagement, access=access)


@router.patch("/{engagement_id}", response_model=EngagementOut)
async def patch_engagement(
    engagement_id: uuid.UUID,
    payload: EngagementUpdateRequest,
    request: Request,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> EngagementOut:
    access = await require_engagement_write(db, engagement_id, context)
    fields = payload.model_fields_set
    engagement = await update_engagement(
        db,
        access.engagement,
        name=payload.name,
        client_name=payload.client_name,
        client_name_provided="client_name" in fields,
        status=payload.status.value if payload.status is not None else None,
        starts_at=payload.starts_at,
        starts_at_provided="starts_at" in fields,
        ends_at=payload.ends_at,
        ends_at_provided="ends_at" in fields,
        roe_artifact_id=payload.roe_artifact_id,
        roe_artifact_id_provided="roe_artifact_id" in fields,
        settings=payload.settings,
    )
    await write_audit_log(
        db,
        action="engagement.update",
        actor_type="user",
        actor_id=context.user.id,
        engagement_id=engagement.id,
        subject_type="engagement",
        subject_id=str(engagement.id),
        attrs={"fields": sorted(fields)},
        ip=client_ip(request),
    )
    await db.commit()
    return EngagementOut.from_engagement(engagement, access=access)


@router.delete("/{engagement_id}", status_code=status.HTTP_204_NO_CONTENT)
async def remove_engagement(
    engagement_id: uuid.UUID,
    request: Request,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> None:
    require_operator(context)
    access = await require_engagement_write(db, engagement_id, context)
    if not access.is_admin and access.membership_role != "owner":
        raise AppError(
            "forbidden",
            "only an engagement owner or admin can delete an engagement",
            status_code=403,
        )
    await write_audit_log(
        db,
        action="engagement.delete",
        actor_type="user",
        actor_id=context.user.id,
        engagement_id=engagement_id,
        subject_type="engagement",
        subject_id=str(engagement_id),
        attrs={"name": access.engagement.name},
        ip=client_ip(request),
    )
    await delete_engagement(db, access.engagement)
    await db.commit()


# --- Engagement members -----------------------------------------------------


def _require_member_manager(access: Any) -> None:
    if not access.is_admin and access.membership_role != "owner":
        raise AppError(
            "forbidden",
            "only an engagement owner or admin can manage members",
            status_code=403,
        )


def _sync_member_stream_scope(
    request: Request,
    user_id: uuid.UUID,
    engagement_id: uuid.UUID,
    *,
    is_member: bool,
) -> None:
    """Update open SSE subscription scopes immediately after membership changes."""

    broadcaster = getattr(request.app.state, "broadcaster", None)
    if broadcaster is not None:
        broadcaster.update_user_engagement_membership(
            user_id, engagement_id, is_member=is_member
        )


@router.get("/{engagement_id}/members", response_model=list[EngagementMemberOut])
async def get_engagement_members(
    engagement_id: uuid.UUID,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> list[EngagementMemberOut]:
    await require_engagement_read(db, engagement_id, context)
    rows = await list_engagement_members(db, engagement_id)
    return [
        EngagementMemberOut(
            engagement_id=member.engagement_id,
            user_id=member.user_id,
            email=email,
            nickname=nickname,
            role=member.role,
            created_at=member.created_at,
        )
        for member, email, nickname in rows
    ]


@router.get(
    "/{engagement_id}/member-candidates",
    response_model=list[EngagementMemberCandidateOut],
)
async def get_engagement_member_candidates(
    engagement_id: uuid.UUID,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> list[EngagementMemberCandidateOut]:
    access = await require_engagement_write(db, engagement_id, context)
    _require_member_manager(access)
    candidates = await list_engagement_member_candidates(db, engagement_id)
    return [
        EngagementMemberCandidateOut(
            id=user.id,
            email=user.email,
            nickname=user.nickname,
            roles=sorted(role.name for role in user.roles),
        )
        for user in candidates
    ]


@router.post(
    "/{engagement_id}/members",
    response_model=EngagementMemberOut,
    status_code=status.HTTP_201_CREATED,
)
async def post_engagement_member(
    engagement_id: uuid.UUID,
    payload: EngagementMemberCreateRequest,
    request: Request,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> EngagementMemberOut:
    access = await require_engagement_write(db, engagement_id, context)
    _require_member_manager(access)
    member, email, nickname = await add_engagement_member(
        db,
        engagement_id=engagement_id,
        email=payload.email,
        role=payload.role,
    )
    await write_audit_log(
        db,
        action="engagement.member.create",
        actor_type="user",
        actor_id=context.user.id,
        engagement_id=engagement_id,
        subject_type="engagement_member",
        subject_id=str(member.user_id),
        attrs={"email": email, "role": member.role},
        ip=client_ip(request),
    )
    await db.commit()
    _sync_member_stream_scope(request, member.user_id, engagement_id, is_member=True)
    return EngagementMemberOut(
        engagement_id=member.engagement_id,
        user_id=member.user_id,
        email=email,
        nickname=nickname,
        role=member.role,
        created_at=member.created_at,
    )


@router.patch("/{engagement_id}/members/{user_id}", response_model=EngagementMemberOut)
async def patch_engagement_member(
    engagement_id: uuid.UUID,
    user_id: uuid.UUID,
    payload: EngagementMemberUpdateRequest,
    request: Request,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> EngagementMemberOut:
    access = await require_engagement_write(db, engagement_id, context)
    _require_member_manager(access)
    member = await get_engagement_member(db, engagement_id, user_id)
    previous_role = member.role
    updated = await update_engagement_member_role(db, member=member, role=payload.role)
    user_email, user_nickname = (
        await db.execute(select(User.email, User.nickname).where(User.id == user_id))
    ).one()
    await write_audit_log(
        db,
        action="engagement.member.update",
        actor_type="user",
        actor_id=context.user.id,
        engagement_id=engagement_id,
        subject_type="engagement_member",
        subject_id=str(user_id),
        attrs={"previous_role": previous_role, "role": updated.role},
        ip=client_ip(request),
    )
    await db.commit()
    return EngagementMemberOut(
        engagement_id=updated.engagement_id,
        user_id=updated.user_id,
        email=user_email,
        nickname=user_nickname,
        role=updated.role,
        created_at=updated.created_at,
    )


@router.delete("/{engagement_id}/members/{user_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_engagement_member(
    engagement_id: uuid.UUID,
    user_id: uuid.UUID,
    request: Request,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> None:
    access = await require_engagement_write(db, engagement_id, context)
    _require_member_manager(access)
    member = await get_engagement_member(db, engagement_id, user_id)
    await write_audit_log(
        db,
        action="engagement.member.delete",
        actor_type="user",
        actor_id=context.user.id,
        engagement_id=engagement_id,
        subject_type="engagement_member",
        subject_id=str(user_id),
        attrs={"role": member.role},
        ip=client_ip(request),
    )
    await remove_engagement_member(db, member=member)
    await db.commit()
    _sync_member_stream_scope(request, user_id, engagement_id, is_member=False)


# --- SSE stream -------------------------------------------------------------


@router.get("/{engagement_id}/stream", response_model=None)
async def engagement_stream(
    engagement_id: uuid.UUID,
    request: Request,
    types: str | None = Query(default=None),
    context: AuthContext = Depends(get_stream_auth),
    settings: Settings = Depends(get_settings),
) -> EventSourceResponse:
    database: Database = request.app.state.db
    async with database.sessionmaker() as session:
        await require_engagement_read(session, engagement_id, context)
        await write_audit_log(
            session,
            action="sse.connect",
            actor_type="user",
            actor_id=context.user.id,
            engagement_id=engagement_id,
            subject_type="engagement",
            subject_id=str(engagement_id),
            attrs={"stream": "engagement"},
            ip=client_ip(request),
        )
        await session.commit()
    scope = StreamScope(engagement_id=engagement_id, event_types=parse_types(types))
    broadcaster: EventBroadcaster = request.app.state.broadcaster
    return stream_response(
        request,
        settings=settings,
        db=database,
        broadcaster=broadcaster,
        scope=scope,
        last_event_id=parse_last_event_id(request.headers.get("last-event-id")),
        session_id=context.session.id,
        expected_roles=context.roles,
        user_id=context.user.id,
    )


# --- Companies --------------------------------------------------------------


@router.get("/{engagement_id}/companies", response_model=list[CompanyOut])
async def get_companies(
    engagement_id: uuid.UUID,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> list[CompanyOut]:
    await require_engagement_read(db, engagement_id, context)
    companies = list(
        (
            await db.execute(
                select(Company)
                .where(Company.engagement_id == engagement_id)
                .order_by(Company.name.asc())
            )
        ).scalars()
    )
    return [CompanyOut.from_company(company) for company in companies]


@router.post(
    "/{engagement_id}/companies",
    response_model=CompanyOut,
    status_code=status.HTTP_201_CREATED,
)
async def post_company(
    engagement_id: uuid.UUID,
    payload: CompanyCreateRequest,
    request: Request,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> CompanyOut:
    await require_engagement_write(db, engagement_id, context)
    company = await create_company(
        db, engagement_id=engagement_id, name=payload.name, notes=payload.notes
    )
    await write_audit_log(
        db,
        action="company.create",
        actor_type="user",
        actor_id=context.user.id,
        engagement_id=engagement_id,
        subject_type="company",
        subject_id=str(company.id),
        attrs={"name": company.name},
        ip=client_ip(request),
    )
    await db.commit()
    return CompanyOut.from_company(company)


@router.patch("/{engagement_id}/companies/{company_id}", response_model=CompanyOut)
async def patch_company(
    engagement_id: uuid.UUID,
    company_id: uuid.UUID,
    payload: CompanyUpdateRequest,
    request: Request,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> CompanyOut:
    await require_engagement_write(db, engagement_id, context)
    company = await _load_company(db, engagement_id, company_id)
    updated = await update_company(
        db,
        company,
        name=payload.name,
        notes=payload.notes,
        notes_provided="notes" in payload.model_fields_set,
    )
    await write_audit_log(
        db,
        action="company.update",
        actor_type="user",
        actor_id=context.user.id,
        engagement_id=engagement_id,
        subject_type="company",
        subject_id=str(updated.id),
        attrs={"fields": sorted(payload.model_fields_set)},
        ip=client_ip(request),
    )
    await db.commit()
    return CompanyOut.from_company(updated)


@router.delete("/{engagement_id}/companies/{company_id}", status_code=status.HTTP_204_NO_CONTENT)
async def remove_company(
    engagement_id: uuid.UUID,
    company_id: uuid.UUID,
    request: Request,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> None:
    await require_engagement_write(db, engagement_id, context)
    company = await _load_company(db, engagement_id, company_id)
    await write_audit_log(
        db,
        action="company.delete",
        actor_type="user",
        actor_id=context.user.id,
        engagement_id=engagement_id,
        subject_type="company",
        subject_id=str(company_id),
        attrs={"name": company.name},
        ip=client_ip(request),
    )
    await delete_company(db, company)
    await db.commit()


# --- Target assets ----------------------------------------------------------


@router.get("/{engagement_id}/targets", response_model=list[TargetAssetOut])
async def get_targets(
    engagement_id: uuid.UUID,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> list[TargetAssetOut]:
    await require_engagement_read(db, engagement_id, context)
    assets = list(
        (
            await db.execute(
                select(TargetAsset)
                .where(TargetAsset.engagement_id == engagement_id)
                .order_by(TargetAsset.kind.asc(), TargetAsset.value.asc())
            )
        ).scalars()
    )
    return [TargetAssetOut.from_asset(asset) for asset in assets]


@router.post(
    "/{engagement_id}/targets",
    response_model=TargetAssetOut,
    status_code=status.HTTP_201_CREATED,
)
async def post_target(
    engagement_id: uuid.UUID,
    payload: TargetAssetCreateRequest,
    request: Request,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> TargetAssetOut:
    await require_engagement_write(db, engagement_id, context)
    asset = await create_target_asset(
        db,
        engagement_id=engagement_id,
        company_id=payload.company_id,
        kind=payload.kind.value,
        value=payload.value,
        status=payload.status.value,
        discovered_at=payload.discovered_at,
        tested_at=payload.tested_at,
        metadata=payload.metadata,
    )
    await write_audit_log(
        db,
        action="target.create",
        actor_type="user",
        actor_id=context.user.id,
        engagement_id=engagement_id,
        subject_type="target_asset",
        subject_id=str(asset.id),
        attrs={"kind": asset.kind, "value": asset.value},
        ip=client_ip(request),
    )
    await db.commit()
    return TargetAssetOut.from_asset(asset)


@router.patch("/{engagement_id}/targets/{asset_id}", response_model=TargetAssetOut)
async def patch_target(
    engagement_id: uuid.UUID,
    asset_id: uuid.UUID,
    payload: TargetAssetUpdateRequest,
    request: Request,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> TargetAssetOut:
    await require_engagement_write(db, engagement_id, context)
    asset = await _load_asset(db, engagement_id, asset_id)
    fields = payload.model_fields_set
    updated = await update_target_asset(
        db,
        asset,
        company_id=payload.company_id if "company_id" in fields else None,
        kind=payload.kind.value if payload.kind is not None else None,
        value=payload.value,
        status=payload.status.value if payload.status is not None else None,
        discovered_at=payload.discovered_at,
        discovered_at_provided="discovered_at" in fields,
        tested_at=payload.tested_at,
        tested_at_provided="tested_at" in fields,
        metadata=payload.metadata,
    )
    await write_audit_log(
        db,
        action="target.update",
        actor_type="user",
        actor_id=context.user.id,
        engagement_id=engagement_id,
        subject_type="target_asset",
        subject_id=str(updated.id),
        attrs={"fields": sorted(fields)},
        ip=client_ip(request),
    )
    await db.commit()
    return TargetAssetOut.from_asset(updated)


@router.delete("/{engagement_id}/targets/{asset_id}", status_code=status.HTTP_204_NO_CONTENT)
async def remove_target(
    engagement_id: uuid.UUID,
    asset_id: uuid.UUID,
    request: Request,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> None:
    await require_engagement_write(db, engagement_id, context)
    asset = await _load_asset(db, engagement_id, asset_id)
    await write_audit_log(
        db,
        action="target.delete",
        actor_type="user",
        actor_id=context.user.id,
        engagement_id=engagement_id,
        subject_type="target_asset",
        subject_id=str(asset_id),
        attrs={"kind": asset.kind, "value": asset.value},
        ip=client_ip(request),
    )
    await delete_target_asset(db, asset)
    await db.commit()


# --- Scope rules ------------------------------------------------------------


@router.get("/{engagement_id}/scope-rules", response_model=list[ScopeRuleOut])
async def get_scope_rules(
    engagement_id: uuid.UUID,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> list[ScopeRuleOut]:
    await require_engagement_read(db, engagement_id, context)
    rules = list(
        (
            await db.execute(
                select(ScopeRule)
                .where(ScopeRule.engagement_id == engagement_id)
                .order_by(ScopeRule.action.asc(), ScopeRule.target_pattern.asc())
            )
        ).scalars()
    )
    return [ScopeRuleOut.from_rule(rule) for rule in rules]


@router.post(
    "/{engagement_id}/scope-rules",
    response_model=ScopeRuleOut,
    status_code=status.HTTP_201_CREATED,
)
async def post_scope_rule(
    engagement_id: uuid.UUID,
    payload: ScopeRuleCreateRequest,
    request: Request,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> ScopeRuleOut:
    await require_engagement_write(db, engagement_id, context)
    rule = await create_scope_rule(
        db,
        engagement_id=engagement_id,
        action=payload.action,
        target_pattern=payload.target_pattern,
        ports=payload.ports,
        protocols=payload.protocols,
        note=payload.note,
    )
    await write_audit_log(
        db,
        action="scope_rule.create",
        actor_type="user",
        actor_id=context.user.id,
        engagement_id=engagement_id,
        subject_type="scope_rule",
        subject_id=str(rule.id),
        attrs={"action": rule.action, "target_pattern": rule.target_pattern},
        ip=client_ip(request),
    )
    await db.commit()
    return ScopeRuleOut.from_rule(rule)


@router.patch("/{engagement_id}/scope-rules/{rule_id}", response_model=ScopeRuleOut)
async def patch_scope_rule(
    engagement_id: uuid.UUID,
    rule_id: uuid.UUID,
    payload: ScopeRuleUpdateRequest,
    request: Request,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> ScopeRuleOut:
    await require_engagement_write(db, engagement_id, context)
    rule = await _load_rule(db, engagement_id, rule_id)
    fields = payload.model_fields_set
    updated = await update_scope_rule(
        db,
        rule,
        action=payload.action,
        target_pattern=payload.target_pattern,
        ports=payload.ports,
        protocols=payload.protocols,
        note=payload.note,
        note_provided="note" in fields,
    )
    await write_audit_log(
        db,
        action="scope_rule.update",
        actor_type="user",
        actor_id=context.user.id,
        engagement_id=engagement_id,
        subject_type="scope_rule",
        subject_id=str(updated.id),
        attrs={"fields": sorted(fields)},
        ip=client_ip(request),
    )
    await db.commit()
    return ScopeRuleOut.from_rule(updated)


@router.delete("/{engagement_id}/scope-rules/{rule_id}", status_code=status.HTTP_204_NO_CONTENT)
async def remove_scope_rule(
    engagement_id: uuid.UUID,
    rule_id: uuid.UUID,
    request: Request,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> None:
    await require_engagement_write(db, engagement_id, context)
    rule = await _load_rule(db, engagement_id, rule_id)
    await write_audit_log(
        db,
        action="scope_rule.delete",
        actor_type="user",
        actor_id=context.user.id,
        engagement_id=engagement_id,
        subject_type="scope_rule",
        subject_id=str(rule_id),
        attrs={"action": rule.action, "target_pattern": rule.target_pattern},
        ip=client_ip(request),
    )
    await delete_scope_rule(db, rule)
    await db.commit()


# --- Objectives -------------------------------------------------------------


@router.get("/{engagement_id}/budget-defaults", response_model=BudgetConfigOut)
async def get_budget_defaults(
    engagement_id: uuid.UUID,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> BudgetConfigOut:
    access = await require_engagement_read(db, engagement_id, context)
    defaults = resolve_default_run_budget(engagement=access.engagement, settings=settings)
    return BudgetConfigOut(
        defaults=RunBudgetValuesOut(**defaults.to_dict()),
        limits=RunBudgetLimitsOut.from_constants(),
    )


@router.get("/{engagement_id}/objectives", response_model=list[ObjectiveOut])
async def get_objectives(
    engagement_id: uuid.UUID,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> list[ObjectiveOut]:
    await require_engagement_read(db, engagement_id, context)
    objectives = list(
        (
            await db.execute(
                select(Objective)
                .where(Objective.engagement_id == engagement_id)
                .order_by(Objective.created_at.desc())
            )
        ).scalars()
    )
    return [ObjectiveOut.from_objective(objective) for objective in objectives]


@router.post(
    "/{engagement_id}/objectives",
    response_model=ObjectiveOut,
    status_code=status.HTTP_201_CREATED,
)
async def post_objective(
    engagement_id: uuid.UUID,
    payload: ObjectiveCreateRequest,
    request: Request,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> ObjectiveOut:
    await require_engagement_write(db, engagement_id, context)
    objective = await create_objective(
        db,
        engagement_id=engagement_id,
        context=context,
        title=payload.title,
        description=payload.description,
        target_stage=payload.target_stage,
        attack_tactic=payload.attack_tactic,
        attack_technique=payload.attack_technique,
        success_criteria=payload.success_criteria,
        constraints=payload.constraints,
        risk_level=payload.risk_level.value,
        status=payload.status.value,
        company_id=payload.company_id,
        finding_id=payload.finding_id,
        c2_session_id=payload.c2_session_id,
    )
    await write_audit_log(
        db,
        action="objective.create",
        actor_type="user",
        actor_id=context.user.id,
        engagement_id=engagement_id,
        subject_type="objective",
        subject_id=str(objective.id),
        attrs={
            "target_stage": objective.target_stage.value,
            "attack_tactic": objective.attack_tactic,
            "risk_level": objective.risk_level,
        },
        ip=client_ip(request),
    )
    await db.commit()
    return ObjectiveOut.from_objective(objective)


# --- Stats, coverage, logs --------------------------------------------------


@router.get("/{engagement_id}/stats", response_model=LLMStatsResponse)
async def get_engagement_stats(
    engagement_id: uuid.UUID,
    date_from: datetime | None = Query(default=None, alias="from"),
    date_to: datetime | None = Query(default=None, alias="to"),
    company_id: uuid.UUID | None = Query(default=None),
    stage: KillChainStage | None = Query(default=None),
    tactic: str | None = Query(default=None, max_length=16),
    model: str | None = Query(default=None, max_length=256),
    role: str | None = Query(default=None, max_length=32),
    profile_id: uuid.UUID | None = Query(default=None),
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> LLMStatsResponse:
    await require_engagement_read(db, engagement_id, context)
    if date_from is not None and date_to is not None and date_to < date_from:
        raise AppError("validation_error", "to must be after from", status_code=422)
    filters = StatsFilters(
        date_from=date_from,
        date_to=date_to,
        company_id=company_id,
        stage=stage,
        tactic=tactic,
        model=model,
        role=role,
        profile_id=profile_id,
    )
    stats = await llm_statistics(db, engagement_id, filters)
    return LLMStatsResponse.model_validate(stats)


@router.get("/{engagement_id}/coverage", response_model=CoverageResponse)
async def get_engagement_coverage(
    engagement_id: uuid.UUID,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> CoverageResponse:
    await require_engagement_read(db, engagement_id, context)
    coverage = await engagement_coverage(db, engagement_id)
    return CoverageResponse.model_validate(coverage)


@router.get("/{engagement_id}/killchain", response_model=KillChainCoverageOut)
async def get_engagement_killchain(
    engagement_id: uuid.UUID,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> KillChainCoverageOut:
    await require_engagement_read(db, engagement_id, context)
    return KillChainCoverageOut(stages=await killchain_coverage(db, engagement_id))


@router.get("/{engagement_id}/attack-coverage", response_model=AttackCoverageOut)
async def get_engagement_attack_coverage(
    engagement_id: uuid.UUID,
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> AttackCoverageOut:
    await require_engagement_read(db, engagement_id, context)
    coverage = await attack_coverage(db, engagement_id)
    return AttackCoverageOut.model_validate(coverage)


@router.get("/{engagement_id}/logs", response_model=LogsPageOut)
async def get_engagement_logs(
    engagement_id: uuid.UUID,
    level: str | None = Query(default=None),
    source: str | None = Query(default=None, max_length=32),
    run_id: uuid.UUID | None = Query(default=None),
    cursor: int | None = Query(default=None, ge=0),
    limit: int = Query(default=100, ge=1, le=500),
    context: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> LogsPageOut:
    await require_engagement_read(db, engagement_id, context)
    statement = select(Log).where(Log.engagement_id == engagement_id)
    if level is not None:
        try:
            normalized_level = normalize_log_level(level)
        except ValueError as exc:
            raise AppError("validation_error", str(exc), status_code=422) from exc
        statement = statement.where(Log.level == normalized_level)
    if source is not None:
        statement = statement.where(Log.source == source)
    if run_id is not None:
        statement = statement.where(Log.run_id == run_id)
    if cursor is not None:
        statement = statement.where(Log.id < cursor)
    statement = statement.order_by(Log.id.desc()).limit(limit)
    rows = list((await db.execute(statement)).scalars())
    next_cursor = rows[-1].id if len(rows) == limit and rows else None
    return LogsPageOut(
        items=[LogOut.from_log(row) for row in rows],
        next_cursor=next_cursor,
    )
