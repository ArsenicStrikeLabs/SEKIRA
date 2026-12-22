"""Request/response schemas for the mcp_servers module."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Self

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    model_validator,
)

from sekira.api.schema_utils import _reject_explicit_nulls
from sekira.models import (
    McpServer,
    McpToolPermission,
)


class McpToolPermissionInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tool_name: str = Field(min_length=1, max_length=128)
    permissions: list[str] = Field(default_factory=list)
    requires_approval: bool = False
    target_allowlist: list[str] = Field(default_factory=list)


class McpToolPermissionOut(BaseModel):
    tool_name: str
    permissions: list[str]
    requires_approval: bool
    target_allowlist: list[str]

    @classmethod
    def from_permission(cls, permission: McpToolPermission) -> Self:
        return cls(
            tool_name=permission.tool_name,
            permissions=list(permission.permissions or []),
            requires_approval=permission.requires_approval,
            target_allowlist=list(permission.target_allowlist or []),
        )


class McpServerCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=128)
    transport: str = Field(min_length=1, max_length=32)
    config: dict[str, Any] = Field(default_factory=dict)
    image: str | None = Field(default=None, max_length=512)
    engagement_id: uuid.UUID | None = None
    tool_permissions: list[McpToolPermissionInput] = Field(default_factory=list)


class McpServerUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=1, max_length=128)
    transport: str | None = Field(default=None, min_length=1, max_length=32)
    config: dict[str, Any] | None = None
    image: str | None = Field(default=None, max_length=512)
    tool_permissions: list[McpToolPermissionInput] | None = None

    @model_validator(mode="after")
    def _at_least_one_field(self) -> Self:
        if not self.model_fields_set:
            raise ValueError("at least one field must be provided")
        _reject_explicit_nulls(self, ("name", "transport", "config", "tool_permissions"))
        return self


class McpServerOut(BaseModel):
    id: uuid.UUID
    engagement_id: uuid.UUID | None
    name: str
    transport: str
    config: dict[str, Any]
    image: str | None
    status: str
    last_health_at: datetime | None
    created_by: uuid.UUID | None
    created_at: datetime
    updated_at: datetime
    tool_permissions: list[McpToolPermissionOut] = Field(default_factory=list)

    @classmethod
    def from_server(
        cls, server: McpServer, permissions: list[McpToolPermission] | None = None
    ) -> Self:
        return cls(
            id=server.id,
            engagement_id=server.engagement_id,
            name=server.name,
            transport=server.transport,
            config=server.config or {},
            image=server.image,
            status=server.status,
            last_health_at=server.last_health_at,
            created_by=server.created_by,
            created_at=server.created_at,
            updated_at=server.updated_at,
            tool_permissions=[
                McpToolPermissionOut.from_permission(item) for item in (permissions or [])
            ],
        )


class McpHealthOut(BaseModel):
    ok: bool
    status: str
    server_id: uuid.UUID
    checked_at: datetime
    error: str | None
