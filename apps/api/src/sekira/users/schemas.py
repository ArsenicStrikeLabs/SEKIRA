"""Request/response schemas for the users module."""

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

from sekira.models import (
    User,
)


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    email: str
    nickname: str
    roles: list[str]
    is_active: bool
    created_at: datetime

    @classmethod
    def from_user(cls, user: User) -> Self:
        return cls(
            id=user.id,
            email=user.email,
            nickname=user.nickname,
            roles=sorted(role.name for role in user.roles),
            is_active=user.is_active,
            created_at=user.created_at,
        )


def _normalize_nickname_field(value: str | None) -> str | None:
    if value is None:
        return None
    normalized = value.strip()
    if not normalized:
        raise ValueError("nickname must not be blank")
    if any(character.isspace() for character in normalized):
        raise ValueError("nickname must not contain spaces")
    return normalized


class CreateUserRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: EmailStr
    nickname: str = Field(min_length=1, max_length=256)
    password: SecretStr = Field(min_length=1, max_length=128)
    roles: list[Role] = Field(min_length=1)

    @field_validator("nickname")
    @classmethod
    def _clean_nickname(cls, nickname: str) -> str:
        normalized = _normalize_nickname_field(nickname)
        assert normalized is not None
        return normalized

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


class UserTotpResetResponse(BaseModel):
    totp_secret: str
    otpauth_uri: str


class UpdateUserRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    nickname: str | None = Field(default=None, min_length=1, max_length=256)
    is_active: bool | None = None
    roles: list[Role] | None = None

    @field_validator("nickname")
    @classmethod
    def _clean_nickname(cls, nickname: str | None) -> str | None:
        return _normalize_nickname_field(nickname)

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
        if self.nickname is None and self.is_active is None and self.roles is None:
            raise ValueError("at least one field must be provided")
        return self
