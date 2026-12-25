"""Admin-only local user management."""

from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, Request, status
from sekira_core.roles import Role
from sqlalchemy.ext.asyncio import AsyncSession

from sekira.api.deps import get_db, get_settings, require_roles
from sekira.api.routing_helpers import client_ip
from sekira.audit import write_audit_log
from sekira.auth import AuthContext, revoke_sessions_for_user
from sekira.config import Settings
from sekira.errors import AppError
from sekira.users import create_user, get_user, list_users, reset_user_totp, update_user
from sekira.users.schemas import (
    CreateUserRequest,
    UpdateUserRequest,
    UserCreatedResponse,
    UserOut,
    UserTotpResetResponse,
)

router = APIRouter(prefix="/users", tags=["users"])

AdminOnly = Annotated[AuthContext, Depends(require_roles(Role.ADMIN))]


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
        nickname=payload.nickname,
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
        attrs={
            "email": created.user.email,
            "nickname": created.user.nickname,
            "roles": sorted(r.name for r in created.user.roles),
        },
        ip=client_ip(request),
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
        nickname=payload.nickname,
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
            "nickname": updated.nickname,
            "is_active": updated.is_active,
            "roles": sorted(role.name for role in updated.roles),
        },
        ip=client_ip(request),
    )
    await db.commit()
    return UserOut.from_user(updated)


@router.post("/{user_id}/totp-reset", response_model=UserTotpResetResponse)
async def post_user_totp_reset(
    user_id: uuid.UUID,
    request: Request,
    context: AdminOnly,
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> UserTotpResetResponse:
    """Admin recovery: re-enroll a user's TOTP and revoke all their sessions."""

    reset = await reset_user_totp(db, settings, user_id=user_id)
    revoked = await revoke_sessions_for_user(db, user_id=user_id)
    await write_audit_log(
        db,
        action="users.totp_reset",
        actor_type="user",
        actor_id=context.user.id,
        subject_type="user",
        subject_id=str(user_id),
        attrs={"sessions_revoked": revoked},
        ip=client_ip(request),
    )
    await db.commit()
    return UserTotpResetResponse(
        totp_secret=reset.totp_secret,
        otpauth_uri=reset.otpauth_uri,
    )


@router.delete("/{user_id}/sessions", status_code=status.HTTP_204_NO_CONTENT)
async def delete_user_sessions(
    user_id: uuid.UUID,
    request: Request,
    context: AdminOnly,
    db: AsyncSession = Depends(get_db),
) -> None:
    """Admin recovery: revoke every session belonging to a user."""

    if await get_user(db, user_id) is None:
        raise AppError("not_found", "user not found", status_code=404)
    revoked = await revoke_sessions_for_user(db, user_id=user_id)
    await write_audit_log(
        db,
        action="users.sessions_revoke",
        actor_type="user",
        actor_id=context.user.id,
        subject_type="user",
        subject_id=str(user_id),
        attrs={"sessions_revoked": revoked},
        ip=client_ip(request),
    )
    await db.commit()
