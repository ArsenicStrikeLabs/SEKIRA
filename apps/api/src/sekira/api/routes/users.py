"""Admin-only local user management."""

from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, Request, status
from sekira_core.roles import Role
from sqlalchemy.ext.asyncio import AsyncSession

from sekira.api.deps import get_db, get_settings, require_roles
from sekira.api.schemas import (
    CreateUserRequest,
    UpdateUserRequest,
    UserCreatedResponse,
    UserOut,
)
from sekira.audit import write_audit_log
from sekira.auth import AuthContext
from sekira.config import Settings
from sekira.errors import AppError
from sekira.users import create_user, get_user, list_users, update_user

router = APIRouter(prefix="/users", tags=["users"])

AdminOnly = Annotated[AuthContext, Depends(require_roles(Role.ADMIN))]


def _client_ip(request: Request) -> str | None:
    return request.client.host if request.client else None


@router.get("", response_model=list[UserOut])
async def get_users(
    _context: AdminOnly,
    db: AsyncSession = Depends(get_db),
) -> list[UserOut]:
    return [UserOut.from_user(user) for user in await list_users(db)]


@router.post("", response_model=UserCreatedResponse, status_code=status.HTTP_201_CREATED)
async def post_user(
    payload: CreateUserRequest,
    request: Request,
    context: AdminOnly,
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> UserCreatedResponse:
    created = await create_user(
        db,
        settings,
        email=str(payload.email),
        password=payload.password.get_secret_value(),
        roles=payload.roles,
    )
    await write_audit_log(
        db,
        action="users.create",
        actor_type="user",
        actor_id=context.user.id,
        subject_type="user",
        subject_id=str(created.user.id),
        attrs={"email": created.user.email, "roles": sorted(r.name for r in created.user.roles)},
        ip=_client_ip(request),
    )
    await db.commit()
    return UserCreatedResponse(
        user=UserOut.from_user(created.user),
        totp_secret=created.totp_secret,
        otpauth_uri=created.otpauth_uri,
    )


@router.patch("/{user_id}", response_model=UserOut)
async def patch_user(
    user_id: uuid.UUID,
    payload: UpdateUserRequest,
    request: Request,
    context: AdminOnly,
    db: AsyncSession = Depends(get_db),
) -> UserOut:
    user = await get_user(db, user_id)
    if user is None:
        raise AppError("not_found", "user not found", status_code=404)
    updated = await update_user(
        db,
        user,
        actor_id=context.user.id,
        is_active=payload.is_active,
        roles=payload.roles,
    )
    await write_audit_log(
        db,
        action="users.update",
        actor_type="user",
        actor_id=context.user.id,
        subject_type="user",
        subject_id=str(updated.id),
        attrs={
            "is_active": updated.is_active,
            "roles": sorted(role.name for role in updated.roles),
        },
        ip=_client_ip(request),
    )
    await db.commit()
    return UserOut.from_user(updated)
