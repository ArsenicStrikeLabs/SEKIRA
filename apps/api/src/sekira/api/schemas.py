"""Pydantic request/response schemas for API v1."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Self

from pydantic import (
    BaseModel,
    ConfigDict,
    EmailStr,
    Field,
    SecretStr,
    field_validator,
    model_validator,
)
from sekira_core.roles import Role

from sekira.models import User


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    email: str
    roles: list[str]
    is_active: bool
    created_at: datetime

    @classmethod
    def from_user(cls, user: User) -> Self:
        return cls(
            id=user.id,
            email=user.email,
            roles=sorted(role.name for role in user.roles),
            is_active=user.is_active,
            created_at=user.created_at,
        )


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: EmailStr
    password: SecretStr = Field(min_length=1, max_length=128)
    totp_code: str = Field(min_length=6, max_length=6, pattern=r"^[0-9]{6}$")


class LoginResponse(BaseModel):
    user: UserOut


class CreateUserRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: EmailStr
    password: SecretStr = Field(min_length=1, max_length=128)
    roles: list[Role] = Field(min_length=1)

    @field_validator("roles")
    @classmethod
    def _unique_roles(cls, roles: list[Role]) -> list[Role]:
        if len(set(roles)) != len(roles):
            raise ValueError("roles must not contain duplicates")
        return roles


class UserCreatedResponse(BaseModel):
    user: UserOut
    totp_secret: str
    otpauth_uri: str


class UpdateUserRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    is_active: bool | None = None
    roles: list[Role] | None = None

    @field_validator("roles")
    @classmethod
    def _unique_roles(cls, roles: list[Role] | None) -> list[Role] | None:
        if roles is not None:
            if not roles:
                raise ValueError("roles must not be empty")
            if len(set(roles)) != len(roles):
                raise ValueError("roles must not contain duplicates")
        return roles

    @model_validator(mode="after")
    def _at_least_one_field(self) -> Self:
        if self.is_active is None and self.roles is None:
            raise ValueError("at least one field must be provided")
        return self


class ReadinessCheck(BaseModel):
    status: str


class ReadinessResponse(BaseModel):
    status: str
    checks: dict[str, ReadinessCheck]
