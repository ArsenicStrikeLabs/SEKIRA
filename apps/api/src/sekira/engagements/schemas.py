"""Request/response schemas for the engagements module."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Self

from pydantic import (
    BaseModel,
    ConfigDict,
    EmailStr,
    Field,
    model_validator,
)
from sekira_core.domain import (
    EngagementStatus,
    TargetAssetKind,
    TargetAssetStatus,
)

from sekira.access import ENGAGEMENT_WRITE_ROLES, EngagementAccess
from sekira.api.schema_utils import _reject_explicit_nulls
from sekira.models import (
    Company,
    Engagement,
    ScopeRule,
    TargetAsset,
)


class EngagementCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=256)
    client_name: str | None = Field(default=None, max_length=256)
    status: EngagementStatus = EngagementStatus.ACTIVE
    starts_at: datetime | None = None
    ends_at: datetime | None = None
    roe_artifact_id: uuid.UUID | None = None
    settings: dict[str, Any] = Field(default_factory=dict)


class EngagementUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=1, max_length=256)
    client_name: str | None = Field(default=None, max_length=256)
    status: EngagementStatus | None = None
    starts_at: datetime | None = None
    ends_at: datetime | None = None
    roe_artifact_id: uuid.UUID | None = None
    settings: dict[str, Any] | None = None

    @model_validator(mode="after")
    def _at_least_one_field(self) -> Self:
        if not self.model_fields_set:
            raise ValueError("at least one field must be provided")
        _reject_explicit_nulls(self, ("name", "status", "settings"))
        return self


class EngagementOut(BaseModel):
    id: uuid.UUID
    name: str
    client_name: str | None
    status: str
    starts_at: datetime | None
    ends_at: datetime | None
    roe_artifact_id: uuid.UUID | None
    created_by: uuid.UUID | None
    settings: dict[str, Any]
    kill_switched_at: datetime | None = None
    kill_switched_by: uuid.UUID | None = None
    created_at: datetime
    updated_at: datetime
    membership_role: str | None = None
    effective_role: str | None = None
    can_write: bool = False

    @classmethod
    def from_engagement(
        cls,
        engagement: Engagement,
        *,
        access: EngagementAccess | None = None,
        membership_role: str | None = None,
    ) -> Self:
        if access is not None:
            membership_role = access.membership_role
            effective_role = access.effective_role
            can_write = access.can_write
        else:
            effective_role = membership_role
            can_write = membership_role in ENGAGEMENT_WRITE_ROLES
        return cls(
            id=engagement.id,
            name=engagement.name,
            client_name=engagement.client_name,
            status=engagement.status,
            starts_at=engagement.starts_at,
            ends_at=engagement.ends_at,
            roe_artifact_id=engagement.roe_artifact_id,
            created_by=engagement.created_by,
            settings=engagement.settings or {},
            kill_switched_at=getattr(engagement, "kill_switched_at", None),
            kill_switched_by=getattr(engagement, "kill_switched_by", None),
            created_at=engagement.created_at,
            updated_at=engagement.updated_at,
            membership_role=membership_role,
            effective_role=effective_role,
            can_write=can_write,
        )


class EngagementMemberCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: EmailStr
    role: str = Field(min_length=1, max_length=16)


class EngagementMemberUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    role: str = Field(min_length=1, max_length=16)


class EngagementMemberOut(BaseModel):
    engagement_id: uuid.UUID
    user_id: uuid.UUID
    email: str
    nickname: str
    role: str
    created_at: datetime


class EngagementMemberCandidateOut(BaseModel):
    id: uuid.UUID
    email: str
    nickname: str
    roles: list[str]


class CompanyCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=256)
    notes: str | None = Field(default=None, max_length=4000)


class CompanyUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=1, max_length=256)
    notes: str | None = Field(default=None, max_length=4000)

    @model_validator(mode="after")
    def _at_least_one_field(self) -> Self:
        if not self.model_fields_set:
            raise ValueError("at least one field must be provided")
        _reject_explicit_nulls(self, ("name",))
        return self


class CompanyOut(BaseModel):
    id: uuid.UUID
    engagement_id: uuid.UUID
    name: str
    notes: str | None
    created_at: datetime
    updated_at: datetime

    @classmethod
    def from_company(cls, company: Company) -> Self:
        return cls(
            id=company.id,
            engagement_id=company.engagement_id,
            name=company.name,
            notes=company.notes,
            created_at=company.created_at,
            updated_at=company.updated_at,
        )


class TargetAssetCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    company_id: uuid.UUID
    kind: TargetAssetKind
    value: str = Field(min_length=1, max_length=1024)
    status: TargetAssetStatus = TargetAssetStatus.NEW
    discovered_at: datetime | None = None
    tested_at: datetime | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class TargetAssetUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    company_id: uuid.UUID | None = None
    kind: TargetAssetKind | None = None
    value: str | None = Field(default=None, min_length=1, max_length=1024)
    status: TargetAssetStatus | None = None
    discovered_at: datetime | None = None
    tested_at: datetime | None = None
    metadata: dict[str, Any] | None = None

    @model_validator(mode="after")
    def _at_least_one_field(self) -> Self:
        if not self.model_fields_set:
            raise ValueError("at least one field must be provided")
        _reject_explicit_nulls(self, ("company_id", "kind", "value", "status", "metadata"))
        return self


class TargetAssetOut(BaseModel):
    id: uuid.UUID
    engagement_id: uuid.UUID
    company_id: uuid.UUID
    kind: str
    value: str
    status: str
    discovered_at: datetime | None
    tested_at: datetime | None
    metadata: dict[str, Any]
    created_at: datetime
    updated_at: datetime

    @classmethod
    def from_asset(cls, asset: TargetAsset) -> Self:
        return cls(
            id=asset.id,
            engagement_id=asset.engagement_id,
            company_id=asset.company_id,
            kind=asset.kind,
            value=asset.value,
            status=asset.status,
            discovered_at=asset.discovered_at,
            tested_at=asset.tested_at,
            metadata=asset.asset_metadata or {},
            created_at=asset.created_at,
            updated_at=asset.updated_at,
        )


class ScopeRuleCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    action: str
    target_pattern: str = Field(min_length=1, max_length=512)
    ports: list[int] = Field(default_factory=list)
    protocols: list[str] = Field(default_factory=list)
    note: str | None = Field(default=None, max_length=1000)


class ScopeRuleUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    action: str | None = None
    target_pattern: str | None = Field(default=None, min_length=1, max_length=512)
    ports: list[int] | None = None
    protocols: list[str] | None = None
    note: str | None = Field(default=None, max_length=1000)

    @model_validator(mode="after")
    def _at_least_one_field(self) -> Self:
        if not self.model_fields_set:
            raise ValueError("at least one field must be provided")
        _reject_explicit_nulls(self, ("action", "target_pattern", "ports", "protocols"))
        return self


class ScopeRuleOut(BaseModel):
    id: uuid.UUID
    engagement_id: uuid.UUID
    action: str
    target_pattern: str
    ports: list[int]
    protocols: list[str]
    note: str | None
    created_at: datetime
    updated_at: datetime

    @classmethod
    def from_rule(cls, rule: ScopeRule) -> Self:
        return cls(
            id=rule.id,
            engagement_id=rule.engagement_id,
            action=rule.action,
            target_pattern=rule.target_pattern,
            ports=rule.ports or [],
            protocols=rule.protocols or [],
            note=rule.note,
            created_at=rule.created_at,
            updated_at=rule.updated_at,
        )
