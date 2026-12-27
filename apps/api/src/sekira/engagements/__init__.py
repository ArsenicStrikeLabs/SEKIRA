"""Engagement, company, target asset, and scope rule CRUD services."""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime
from typing import Any

from sekira_core.domain import (
    EngagementStatus,
    ScopeAction,
    TargetAssetKind,
    TargetAssetStatus,
)
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from sekira.auth import AuthContext, normalize_email
from sekira.errors import AppError
from sekira.models import (
    Company,
    Engagement,
    EngagementMember,
    ScopeRule,
    TargetAsset,
    User,
)
from sekira.validation import (
    ensure_json_safe,
    ensure_no_nul,
    normalize_utc_datetime,
    validate_target_asset_value,
    validate_target_pattern,
)

ALLOWED_PROTOCOLS = frozenset({"tcp", "udp", "icmp", "any"})
MAX_TEXT_FIELD = 2_000
TESTED_ASSET_STATUSES = frozenset({"tested", "finding", "clean"})
UNTESTED_ASSET_STATUSES = frozenset({"new", "discovered"})


def _clean_required(value: str, field: str, *, max_length: int = MAX_TEXT_FIELD) -> str:
    normalized = ensure_no_nul(value, field).strip()
    if not normalized:
        raise AppError("validation_error", f"{field} must not be empty", status_code=422)
    if len(normalized) > max_length:
        raise AppError(
            "validation_error",
            f"{field} must be at most {max_length} characters",
            status_code=422,
        )
    return normalized


def _clean_optional(value: str | None, *, max_length: int = MAX_TEXT_FIELD) -> str | None:
    if value is None:
        return None
    normalized = ensure_no_nul(value, "field").strip()
    if not normalized:
        return None
    if len(normalized) > max_length:
        raise AppError(
            "validation_error",
            f"field must be at most {max_length} characters",
            status_code=422,
        )
    return normalized


def _validate_enum(value: str, enum_type: Any, field: str) -> str:
    try:
        return str(enum_type(value).value)
    except ValueError as exc:
        raise AppError(
            "validation_error",
            f"invalid {field}: {value!r}",
            status_code=422,
        ) from exc


def _validate_settings(value: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise AppError("validation_error", "settings must be a JSON object", status_code=422)
    # Recursively reject NUL bytes and NaN/Infinity before PostgreSQL sees the
    # JSONB value; both otherwise surface as an opaque 500 DataError.
    ensure_json_safe(value, "settings")
    try:
        json.dumps(value, allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise AppError(
            "validation_error", "settings must contain finite JSON", status_code=422
        ) from exc
    return value


def _validate_period(starts_at: datetime | None, ends_at: datetime | None) -> None:
    if starts_at is not None and ends_at is not None and ends_at < starts_at:
        raise AppError("validation_error", "ends_at must be after starts_at", status_code=422)


async def ensure_engagement_mutable(db: AsyncSession, engagement_id: uuid.UUID) -> Engagement:
    """Reject scope/data mutations on closed, archived, or out-of-period engagements."""

    engagement = await db.get(Engagement, engagement_id)
    if engagement is None:
        raise AppError("not_found", "engagement not found", status_code=404)
    if engagement.status not in {
        EngagementStatus.DRAFT.value,
        EngagementStatus.ACTIVE.value,
    }:
        raise AppError(
            "conflict",
            "engagement is closed or archived",
            status_code=409,
        )
    now = datetime.now(UTC)
    starts_at = normalize_utc_datetime(engagement.starts_at, "starts_at")
    ends_at = normalize_utc_datetime(engagement.ends_at, "ends_at")
    if starts_at is not None and now < starts_at:
        raise AppError("conflict", "engagement has not started yet", status_code=409)
    if ends_at is not None and now > ends_at:
        raise AppError("conflict", "engagement period has ended", status_code=409)
    return engagement


def _validate_asset_state(
    *,
    status: str,
    discovered_at: datetime | None,
    tested_at: datetime | None,
) -> None:
    """Keep coverage status and timestamps mutually consistent.

    A tested/covered asset must carry ``tested_at``, an untested asset must not,
    and testing cannot predate discovery. This prevents coverage statistics
    from counting invalid states as completed work.
    """

    if discovered_at is not None and tested_at is not None and tested_at < discovered_at:
        raise AppError(
            "validation_error",
            "tested_at must not be before discovered_at",
            status_code=422,
        )
    if status in TESTED_ASSET_STATUSES and tested_at is None:
        raise AppError(
            "validation_error",
            f"status {status!r} requires tested_at",
            status_code=422,
        )
    if status in UNTESTED_ASSET_STATUSES and tested_at is not None:
        raise AppError(
            "validation_error",
            f"status {status!r} must not have tested_at",
            status_code=422,
        )


async def _ensure_unique_engagement_name(
    db: AsyncSession,
    name: str,
    *,
    exclude_id: uuid.UUID | None = None,
) -> None:
    """Reject duplicate engagement names case-insensitively."""

    query = select(Engagement.id).where(func.lower(Engagement.name) == name.lower())
    if exclude_id is not None:
        query = query.where(Engagement.id != exclude_id)
    existing = (await db.execute(query)).scalar_one_or_none()
    if existing is not None:
        raise AppError("conflict", "engagement name already exists", status_code=409)


def _raise_if_duplicate_name(exc: IntegrityError) -> None:
    if "uq_engagements_name_lower" in str(getattr(exc, "orig", exc)):
        raise AppError("conflict", "engagement name already exists", status_code=409) from exc


async def create_engagement(
    db: AsyncSession,
    *,
    context: AuthContext,
    name: str,
    client_name: str | None = None,
    status: str = EngagementStatus.ACTIVE.value,
    starts_at: datetime | None = None,
    ends_at: datetime | None = None,
    roe_artifact_id: uuid.UUID | None = None,
    settings: dict[str, Any] | None = None,
) -> Engagement:
    """Create an engagement and enroll its creator as owner."""

    normalized_name = _clean_required(name, "name", max_length=256)
    await _ensure_unique_engagement_name(db, normalized_name)
    normalized_client = _clean_optional(client_name, max_length=256)
    normalized_status = _validate_enum(status, EngagementStatus, "status")
    starts_at = normalize_utc_datetime(starts_at, "starts_at")
    ends_at = normalize_utc_datetime(ends_at, "ends_at")
    _validate_period(starts_at, ends_at)
    normalized_settings = _validate_settings(settings or {})
    engagement_id = uuid.uuid4()
    engagement = Engagement(
        id=engagement_id,
        name=normalized_name,
        client_name=normalized_client,
        status=normalized_status,
        starts_at=starts_at,
        ends_at=ends_at,
        roe_artifact_id=roe_artifact_id,
        created_by=context.user.id,
        settings=normalized_settings,
    )
    db.add(engagement)
    db.add(
        EngagementMember(
            engagement_id=engagement_id,
            user_id=context.user.id,
            role="owner",
        )
    )
    try:
        await db.flush()
    except IntegrityError as exc:
        _raise_if_duplicate_name(exc)
        raise
    return engagement


async def update_engagement(
    db: AsyncSession,
    engagement: Engagement,
    *,
    name: str | None = None,
    client_name: str | None = None,
    client_name_provided: bool = False,
    status: str | None = None,
    starts_at: datetime | None = None,
    starts_at_provided: bool = False,
    ends_at: datetime | None = None,
    ends_at_provided: bool = False,
    roe_artifact_id: uuid.UUID | None = None,
    roe_artifact_id_provided: bool = False,
    settings: dict[str, Any] | None = None,
) -> Engagement:
    if name is not None:
        normalized_name = _clean_required(name, "name", max_length=256)
        await _ensure_unique_engagement_name(db, normalized_name, exclude_id=engagement.id)
        engagement.name = normalized_name
    if client_name_provided:
        engagement.client_name = _clean_optional(client_name, max_length=256)
    if status is not None:
        engagement.status = _validate_enum(status, EngagementStatus, "status")
    if starts_at_provided:
        engagement.starts_at = normalize_utc_datetime(starts_at, "starts_at")
    if ends_at_provided:
        engagement.ends_at = normalize_utc_datetime(ends_at, "ends_at")
    _validate_period(engagement.starts_at, engagement.ends_at)
    if roe_artifact_id_provided:
        engagement.roe_artifact_id = roe_artifact_id
    if settings is not None:
        engagement.settings = _validate_settings(settings)
    engagement.updated_at = datetime.now(UTC)
    try:
        await db.flush()
    except IntegrityError as exc:
        _raise_if_duplicate_name(exc)
        raise
    return engagement


async def delete_engagement(db: AsyncSession, engagement: Engagement) -> None:
    await db.delete(engagement)
    await db.flush()


ENGAGEMENT_MEMBER_ROLES = frozenset({"owner", "member", "viewer"})


def _validate_member_role(role: str) -> str:
    normalized = role.strip().lower()
    if normalized not in ENGAGEMENT_MEMBER_ROLES:
        raise AppError(
            "validation_error",
            f"invalid membership role: {role!r}",
            status_code=422,
            details={"allowed_roles": sorted(ENGAGEMENT_MEMBER_ROLES)},
        )
    return normalized


async def _owner_count(db: AsyncSession, engagement_id: uuid.UUID) -> int:
    owners = (
        await db.execute(
            select(EngagementMember.user_id).where(
                EngagementMember.engagement_id == engagement_id,
                EngagementMember.role == "owner",
            )
        )
    ).all()
    return len(owners)


async def list_engagement_members(
    db: AsyncSession, engagement_id: uuid.UUID
) -> list[tuple[EngagementMember, str, str]]:
    rows = (
        await db.execute(
            select(EngagementMember, User.email, User.nickname)
            .join(User, User.id == EngagementMember.user_id)
            .where(EngagementMember.engagement_id == engagement_id)
            .order_by(User.email.asc())
        )
    ).all()
    return [(member, email, nickname) for member, email, nickname in rows]


async def list_engagement_member_candidates(
    db: AsyncSession, engagement_id: uuid.UUID
) -> list[User]:
    """List active users that are not yet members of the engagement."""

    existing_members = select(EngagementMember.user_id).where(
        EngagementMember.engagement_id == engagement_id
    )
    result = await db.execute(
        select(User)
        .options(selectinload(User.roles))
        .where(User.is_active.is_(True), User.id.not_in(existing_members))
        .order_by(func.lower(User.nickname), User.email.asc())
    )
    return list(result.scalars())


async def get_engagement_member(
    db: AsyncSession, engagement_id: uuid.UUID, user_id: uuid.UUID
) -> EngagementMember:
    member = (
        await db.execute(
            select(EngagementMember).where(
                EngagementMember.engagement_id == engagement_id,
                EngagementMember.user_id == user_id,
            )
        )
    ).scalar_one_or_none()
    if member is None:
        raise AppError("not_found", "engagement member not found", status_code=404)
    return member


async def add_engagement_member(
    db: AsyncSession,
    *,
    engagement_id: uuid.UUID,
    email: str,
    role: str,
) -> tuple[EngagementMember, str, str]:
    normalized_role = _validate_member_role(role)
    normalized_email = normalize_email(email)
    user = (
        await db.execute(select(User).where(User.email == normalized_email))
    ).scalar_one_or_none()
    if user is None:
        raise AppError("not_found", "user not found", status_code=404)
    existing = (
        await db.execute(
            select(EngagementMember.user_id).where(
                EngagementMember.engagement_id == engagement_id,
                EngagementMember.user_id == user.id,
            )
        )
    ).scalar_one_or_none()
    if existing is not None:
        raise AppError("conflict", "user is already an engagement member", status_code=409)
    member = EngagementMember(
        engagement_id=engagement_id,
        user_id=user.id,
        role=normalized_role,
    )
    db.add(member)
    await db.flush()
    return member, user.email, user.nickname


async def update_engagement_member_role(
    db: AsyncSession,
    *,
    member: EngagementMember,
    role: str,
) -> EngagementMember:
    normalized_role = _validate_member_role(role)
    # Never leave an engagement without an owner; mirrors the invite/creator
    # invariant and keeps deletion/management permissioned.
    if (
        member.role == "owner"
        and normalized_role != "owner"
        and await _owner_count(db, member.engagement_id) <= 1
    ):
        raise AppError(
            "conflict",
            "engagement must retain at least one owner",
            status_code=409,
        )
    member.role = normalized_role
    await db.flush()
    return member


async def remove_engagement_member(db: AsyncSession, *, member: EngagementMember) -> None:
    if member.role == "owner" and await _owner_count(db, member.engagement_id) <= 1:
        raise AppError(
            "conflict",
            "engagement must retain at least one owner",
            status_code=409,
        )
    await db.delete(member)
    await db.flush()


async def list_engagements(db: AsyncSession, *, context: AuthContext) -> list[Engagement]:
    from sekira_core.roles import Role

    statement = select(Engagement).order_by(Engagement.created_at.desc(), Engagement.name)
    if Role.ADMIN not in context.roles:
        statement = statement.join(
            EngagementMember,
            EngagementMember.engagement_id == Engagement.id,
        ).where(EngagementMember.user_id == context.user.id)
    return list((await db.execute(statement)).scalars())


async def create_company(
    db: AsyncSession,
    *,
    engagement_id: uuid.UUID,
    name: str,
    notes: str | None = None,
) -> Company:
    await ensure_engagement_mutable(db, engagement_id)
    company = Company(
        id=uuid.uuid4(),
        engagement_id=engagement_id,
        name=_clean_required(name, "name", max_length=256),
        notes=_clean_optional(notes, max_length=4_000),
    )
    db.add(company)
    try:
        await db.flush()
    except IntegrityError as exc:
        raise AppError(
            "conflict", "company name already exists in this engagement", status_code=409
        ) from exc
    return company


async def update_company(
    db: AsyncSession,
    company: Company,
    *,
    name: str | None = None,
    notes: str | None = None,
    notes_provided: bool = False,
) -> Company:
    await ensure_engagement_mutable(db, company.engagement_id)
    if name is not None:
        company.name = _clean_required(name, "name", max_length=256)
    if notes_provided:
        company.notes = _clean_optional(notes, max_length=4_000)
    company.updated_at = datetime.now(UTC)
    try:
        await db.flush()
    except IntegrityError as exc:
        raise AppError(
            "conflict", "company name already exists in this engagement", status_code=409
        ) from exc
    return company


async def delete_company(db: AsyncSession, company: Company) -> None:
    await ensure_engagement_mutable(db, company.engagement_id)
    await db.delete(company)
    await db.flush()


async def _get_company_in_engagement(
    db: AsyncSession, *, engagement_id: uuid.UUID, company_id: uuid.UUID
) -> Company:
    company = (
        await db.execute(
            select(Company).where(Company.id == company_id, Company.engagement_id == engagement_id)
        )
    ).scalar_one_or_none()
    if company is None:
        raise AppError("not_found", "company not found", status_code=404)
    return company


async def create_target_asset(
    db: AsyncSession,
    *,
    engagement_id: uuid.UUID,
    company_id: uuid.UUID,
    kind: str,
    value: str,
    status: str = TargetAssetStatus.NEW.value,
    discovered_at: datetime | None = None,
    tested_at: datetime | None = None,
    metadata: dict[str, Any] | None = None,
) -> TargetAsset:
    await ensure_engagement_mutable(db, engagement_id)
    await _get_company_in_engagement(db, engagement_id=engagement_id, company_id=company_id)
    normalized_kind = _validate_enum(kind, TargetAssetKind, "kind")
    normalized_status = _validate_enum(status, TargetAssetStatus, "status")
    normalized_value = validate_target_asset_value(normalized_kind, value)
    discovered_at = normalize_utc_datetime(discovered_at, "discovered_at")
    tested_at = normalize_utc_datetime(tested_at, "tested_at")
    _validate_asset_state(
        status=normalized_status,
        discovered_at=discovered_at,
        tested_at=tested_at,
    )
    metadata_value = _validate_settings(metadata or {})
    asset = TargetAsset(
        id=uuid.uuid4(),
        engagement_id=engagement_id,
        company_id=company_id,
        kind=normalized_kind,
        value=normalized_value,
        discovered_at=discovered_at,
        tested_at=tested_at,
        status=normalized_status,
        asset_metadata=metadata_value,
    )
    db.add(asset)
    try:
        await db.flush()
    except IntegrityError as exc:
        raise AppError("conflict", "target asset already exists", status_code=409) from exc
    from sekira.graph import sync_target_asset_node

    await sync_target_asset_node(db, asset)
    return asset


async def update_target_asset(
    db: AsyncSession,
    asset: TargetAsset,
    *,
    company_id: uuid.UUID | None = None,
    kind: str | None = None,
    value: str | None = None,
    status: str | None = None,
    discovered_at: datetime | None = None,
    discovered_at_provided: bool = False,
    tested_at: datetime | None = None,
    tested_at_provided: bool = False,
    metadata: dict[str, Any] | None = None,
) -> TargetAsset:
    await ensure_engagement_mutable(db, asset.engagement_id)
    effective_kind = (
        _validate_enum(kind, TargetAssetKind, "kind") if kind is not None else asset.kind
    )
    # Always validate the effective (kind, value) pair so updating both fields
    # together cannot bypass semantic validation.
    if kind is not None or value is not None:
        effective_value = validate_target_asset_value(
            effective_kind, value if value is not None else asset.value
        )
    else:
        effective_value = asset.value
    effective_status = (
        _validate_enum(status, TargetAssetStatus, "status") if status is not None else asset.status
    )
    effective_discovered = (
        normalize_utc_datetime(discovered_at, "discovered_at")
        if discovered_at_provided
        else asset.discovered_at
    )
    effective_tested = (
        normalize_utc_datetime(tested_at, "tested_at") if tested_at_provided else asset.tested_at
    )
    _validate_asset_state(
        status=effective_status,
        discovered_at=effective_discovered,
        tested_at=effective_tested,
    )
    if company_id is not None:
        await _get_company_in_engagement(
            db, engagement_id=asset.engagement_id, company_id=company_id
        )
        asset.company_id = company_id
    asset.kind = effective_kind
    asset.value = effective_value
    asset.status = effective_status
    if discovered_at_provided:
        asset.discovered_at = effective_discovered
    if tested_at_provided:
        asset.tested_at = effective_tested
    if metadata is not None:
        asset.asset_metadata = _validate_settings(metadata)
    asset.updated_at = datetime.now(UTC)
    try:
        await db.flush()
    except IntegrityError as exc:
        raise AppError("conflict", "target asset already exists", status_code=409) from exc
    from sekira.graph import sync_target_asset_node

    await sync_target_asset_node(db, asset)
    return asset


async def delete_target_asset(db: AsyncSession, asset: TargetAsset) -> None:
    await ensure_engagement_mutable(db, asset.engagement_id)
    await db.delete(asset)
    await db.flush()
    from sekira_core.domain import GraphNodeKind

    from sekira.graph import delete_natural_node

    await delete_natural_node(
        db,
        engagement_id=asset.engagement_id,
        kind=GraphNodeKind.TARGET.value,
        key=f"asset:{asset.id}",
    )


def _normalize_ports(ports: list[int]) -> list[int]:
    normalized: set[int] = set()
    for port in ports:
        if port < 1 or port > 65_535:
            raise AppError("validation_error", "ports must be between 1 and 65535", status_code=422)
        normalized.add(port)
    return sorted(normalized)


def _normalize_protocols(protocols: list[str]) -> list[str]:
    normalized: set[str] = set()
    for protocol in protocols:
        value = protocol.strip().lower()
        if value not in ALLOWED_PROTOCOLS:
            raise AppError(
                "validation_error",
                f"unsupported protocol {protocol!r}",
                status_code=422,
                details={"allowed_protocols": sorted(ALLOWED_PROTOCOLS)},
            )
        normalized.add(value)
    return sorted(normalized)


async def create_scope_rule(
    db: AsyncSession,
    *,
    engagement_id: uuid.UUID,
    action: str,
    target_pattern: str,
    ports: list[int] | None = None,
    protocols: list[str] | None = None,
    note: str | None = None,
) -> ScopeRule:
    await ensure_engagement_mutable(db, engagement_id)
    normalized_pattern = validate_target_pattern(
        ensure_no_nul(target_pattern, "target_pattern").strip()
    )
    if len(normalized_pattern) > 512:
        raise AppError(
            "validation_error",
            "target_pattern must be at most 512 characters",
            status_code=422,
        )
    rule = ScopeRule(
        id=uuid.uuid4(),
        engagement_id=engagement_id,
        action=_validate_enum(action, ScopeAction, "action"),
        target_pattern=normalized_pattern,
        ports=_normalize_ports(ports or []),
        protocols=_normalize_protocols(protocols or []),
        note=_clean_optional(note, max_length=1_000),
    )
    db.add(rule)
    try:
        await db.flush()
    except IntegrityError as exc:
        raise AppError(
            "conflict",
            "an identical scope rule already exists in this engagement",
            status_code=409,
        ) from exc
    return rule


async def update_scope_rule(
    db: AsyncSession,
    rule: ScopeRule,
    *,
    action: str | None = None,
    target_pattern: str | None = None,
    ports: list[int] | None = None,
    protocols: list[str] | None = None,
    note: str | None = None,
    note_provided: bool = False,
) -> ScopeRule:
    await ensure_engagement_mutable(db, rule.engagement_id)
    if action is not None:
        rule.action = _validate_enum(action, ScopeAction, "action")
    if target_pattern is not None:
        normalized_pattern = validate_target_pattern(
            ensure_no_nul(target_pattern, "target_pattern").strip()
        )
        if len(normalized_pattern) > 512:
            raise AppError(
                "validation_error",
                "target_pattern must be at most 512 characters",
                status_code=422,
            )
        rule.target_pattern = normalized_pattern
    if ports is not None:
        rule.ports = _normalize_ports(ports)
    if protocols is not None:
        rule.protocols = _normalize_protocols(protocols)
    if note_provided:
        rule.note = _clean_optional(note, max_length=1_000)
    rule.updated_at = datetime.now(UTC)
    try:
        await db.flush()
    except IntegrityError as exc:
        raise AppError(
            "conflict",
            "an identical scope rule already exists in this engagement",
            status_code=409,
        ) from exc
    return rule


async def delete_scope_rule(db: AsyncSession, rule: ScopeRule) -> None:
    await ensure_engagement_mutable(db, rule.engagement_id)
    await db.delete(rule)
    await db.flush()
