"""Request/response schemas for the auth module."""

from __future__ import annotations

from pydantic import (
    BaseModel,
    ConfigDict,
    EmailStr,
    Field,
    SecretStr,
)

from sekira.users.schemas import UserOut


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: EmailStr
    password: SecretStr = Field(min_length=1, max_length=128)
    totp_code: str = Field(min_length=6, max_length=6, pattern=r"^[0-9]{6}$")


class LoginResponse(BaseModel):
    user: UserOut
