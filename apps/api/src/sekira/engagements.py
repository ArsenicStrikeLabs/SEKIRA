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
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from sekira.auth import AuthContext
from sekira.errors import AppError
from sekira.models import (
    Company,
    Engagement,
    EngagementMember,
    ScopeRule,
    TargetAsset,
)

ALLOWED_PROTOCOLS = frozenset({"tcp", "udp", "icmp", "any"})
MAX_TEXT_FIELD = 2_000


def _clean_required(value: str, field: str, *, max_length: int = MAX_TEXT_FIELD) -> str:
    normalized = value.strip()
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
    normalized = value.strip()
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
    normalized_client = _clean_optional(client_name, max_length=256)
    normalized_status = _validate_enum(status, EngagementStatus, "status")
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
    await db.flush()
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
        engagement.name = _clean_required(name, "name", max_length=256)
    if client_name_provided:
        engagement.client_name = _clean_optional(client_name, max_length=256)
    if status is not None:
        engagement.status = _validate_enum(status, EngagementStatus, "status")
    if starts_at_provided:
        engagement.starts_at = starts_at
    if ends_at_provided:
        engagement.ends_at = ends_at
    _validate_period(engagement.starts_at, engagement.ends_at)
    if roe_artifact_id_provided:
        engagement.roe_artifact_id = roe_artifact_id
    if settings is not None:
        engagement.settings = _validate_settings(settings)
    engagement.updated_at = datetime.now(UTC)
    await db.flush()
    return engagement


async def delete_engagement(db: AsyncSession, engagement: Engagement) -> None:
    await db.delete(engagement)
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
    await _get_company_in_engagement(db, engagement_id=engagement_id, company_id=company_id)
    normalized_kind = _validate_enum(kind, TargetAssetKind, "kind")
    normalized_status = _validate_enum(status, TargetAssetStatus, "status")
    normalized_value = _clean_required(value, "value", max_length=1_024)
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
    if company_id is not None:
        await _get_company_in_engagement(
            db, engagement_id=asset.engagement_id, company_id=company_id
        )
        asset.company_id = company_id
    if kind is not None:
        asset.kind = _validate_enum(kind, TargetAssetKind, "kind")
    if value is not None:
        asset.value = _clean_required(value, "value", max_length=1_024)
    if status is not None:
        asset.status = _validate_enum(status, TargetAssetStatus, "status")
    if discovered_at_provided:
        asset.discovered_at = discovered_at
    if tested_at_provided:
        asset.tested_at = tested_at
    if metadata is not None:
        asset.asset_metadata = _validate_settings(metadata)
    asset.updated_at = datetime.now(UTC)
    try:
        await db.flush()
    except IntegrityError as exc:
        raise AppError("conflict", "target asset already exists", status_code=409) from exc
    return asset


async def delete_target_asset(db: AsyncSession, asset: TargetAsset) -> None:
    await db.delete(asset)
    await db.flush()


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
    rule = ScopeRule(
        id=uuid.uuid4(),
        engagement_id=engagement_id,
        action=_validate_enum(action, ScopeAction, "action"),
        target_pattern=_clean_required(target_pattern, "target_pattern", max_length=512),
        ports=_normalize_ports(ports or []),
        protocols=_normalize_protocols(protocols or []),
        note=_clean_optional(note, max_length=1_000),
    )
    db.add(rule)
    await db.flush()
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
    if action is not None:
        rule.action = _validate_enum(action, ScopeAction, "action")
    if target_pattern is not None:
        rule.target_pattern = _clean_required(target_pattern, "target_pattern", max_length=512)
    if ports is not None:
        rule.ports = _normalize_ports(ports)
    if protocols is not None:
        rule.protocols = _normalize_protocols(protocols)
    if note_provided:
        rule.note = _clean_optional(note, max_length=1_000)
    rule.updated_at = datetime.now(UTC)
    await db.flush()
    return rule


async def delete_scope_rule(db: AsyncSession, rule: ScopeRule) -> None:
    await db.delete(rule)
    await db.flush()
