"""User and role management services."""

from __future__ import annotations

import uuid
from dataclasses import dataclass

from email_validator import EmailNotValidError, validate_email
from sekira_core.roles import Role, normalize_roles
from sqlalchemy import func, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from sekira.auth import normalize_email
from sekira.config import Settings
from sekira.errors import AppError
from sekira.models import Role as RoleModel
from sekira.models import User
from sekira.security import (
    decrypt_totp_secret,
    encrypt_totp_secret,
    generate_totp_secret,
    hash_password,
    totp_provisioning_uri,
    validate_password_strength,
)


@dataclass(frozen=True, slots=True)
class CreatedUser:
    user: User
    totp_secret: str
    otpauth_uri: str


@dataclass(frozen=True, slots=True)
class TotpReset:
    user: User
    totp_secret: str
    otpauth_uri: str


def validate_email_address(email: str) -> str:
    try:
        normalized = validate_email(email, check_deliverability=False).normalized
    except EmailNotValidError as exc:
        raise AppError("validation_error", "invalid email address", status_code=422) from exc
    return normalize_email(normalized)


def normalize_nickname(nickname: str) -> str:
    normalized = nickname.strip()
    if not normalized:
        raise AppError("validation_error", "nickname is required", status_code=422)
    if any(character.isspace() for character in normalized):
        raise AppError("validation_error", "nickname must not contain spaces", status_code=422)
    if len(normalized) > 256:
        raise AppError(
            "validation_error", "nickname must be at most 256 characters", status_code=422
        )
    return normalized


async def _roles_by_name(db: AsyncSession, roles: frozenset[Role]) -> list[RoleModel]:
    result = await db.execute(select(RoleModel).where(RoleModel.name.in_([r.value for r in roles])))
    records = list(result.scalars())
    missing = roles - {Role(record.name) for record in records}
    if missing:
        raise AppError(
            "validation_error",
            "one or more roles do not exist",
            status_code=422,
            details={"unknown_roles": sorted(role.value for role in missing)},
        )
    return records


async def create_user(
    db: AsyncSession,
    settings: Settings,
    *,
    email: str,
    nickname: str,
    password: str,
    roles: list[str] | list[Role],
) -> CreatedUser:
    normalized_email = validate_email_address(email)
    normalized_nickname = normalize_nickname(nickname)
    try:
        role_set = normalize_roles(roles)
    except ValueError as exc:
        raise AppError("validation_error", str(exc), status_code=422) from exc
    if len(role_set) != 1:
        raise AppError("validation_error", "exactly one role is required", status_code=422)
    try:
        validate_password_strength(password)
    except ValueError as exc:
        raise AppError("validation_error", str(exc), status_code=422) from exc

    existing = await db.execute(select(User.id).where(User.email == normalized_email))
    if existing.scalar_one_or_none() is not None:
        raise AppError("conflict", "email already registered", status_code=409)
    existing_nickname = await db.execute(
        select(User.id).where(func.lower(User.nickname) == normalized_nickname.lower())
    )
    if existing_nickname.scalar_one_or_none() is not None:
        raise AppError("conflict", "nickname already registered", status_code=409)

    secret = generate_totp_secret()
    user = User(
        id=uuid.uuid4(),
        email=normalized_email,
        nickname=normalized_nickname,
        password_hash=hash_password(password),
        totp_secret_enc=encrypt_totp_secret(secret, settings.totp_encryption_key),
        is_active=True,
    )
    user.roles = await _roles_by_name(db, role_set)
    db.add(user)
    try:
        await db.flush()
    except IntegrityError as exc:
        raise AppError("conflict", "email or nickname already registered", status_code=409) from exc
    return CreatedUser(
        user=user,
        totp_secret=secret,
        otpauth_uri=totp_provisioning_uri(secret, user.email, settings.totp_issuer),
    )


async def list_users(db: AsyncSession) -> list[User]:
    result = await db.execute(select(User).options(selectinload(User.roles)).order_by(User.email))
    return list(result.scalars())


async def get_user(db: AsyncSession, user_id: uuid.UUID) -> User | None:
    result = await db.execute(
        select(User).options(selectinload(User.roles)).where(User.id == user_id)
    )
    return result.scalar_one_or_none()


async def update_user(
    db: AsyncSession,
    user: User,
    *,
    actor_id: uuid.UUID,
    nickname: str | None = None,
    is_active: bool | None = None,
    roles: list[str] | list[Role] | None = None,
) -> User:
    # Serialize role/activation changes so two admins cannot concurrently remove
    # each other and leave the system with zero active admins.
    await db.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": 72240102})
    locked = (
        await db.execute(
            select(User)
            .options(selectinload(User.roles))
            .where(User.id == user.id)
            .with_for_update()
        )
    ).scalar_one_or_none()
    if locked is None:
        raise AppError("not_found", "user not found", status_code=404)
    user = locked

    normalized_nickname = normalize_nickname(nickname) if nickname is not None else None
    if normalized_nickname is not None:
        duplicate_nickname = await db.execute(
            select(User.id).where(
                func.lower(User.nickname) == normalized_nickname.lower(),
                User.id != user.id,
            )
        )
        if duplicate_nickname.scalar_one_or_none() is not None:
            raise AppError("conflict", "nickname already registered", status_code=409)

    if user.id == actor_id and is_active is False:
        raise AppError("conflict", "you cannot deactivate your own account", status_code=409)
    role_set: frozenset[Role] | None = None
    if roles is not None:
        try:
            role_set = normalize_roles(roles)
        except ValueError as exc:
            raise AppError("validation_error", str(exc), status_code=422) from exc
        if len(role_set) != 1:
            raise AppError("validation_error", "exactly one role is required", status_code=422)
        if user.id == actor_id and Role.ADMIN not in role_set:
            raise AppError("conflict", "you cannot remove your own admin role", status_code=409)

    current_is_admin = any(role.name == Role.ADMIN.value for role in user.roles)
    was_active_admin = user.is_active and current_is_admin
    next_active = is_active if is_active is not None else user.is_active
    next_is_admin = (Role.ADMIN in role_set) if role_set is not None else current_is_admin
    if was_active_admin and not (next_active and next_is_admin):
        remaining = (
            await db.execute(
                text(
                    """
                    SELECT count(DISTINCT u.id)
                    FROM users u
                    JOIN user_roles ur ON ur.user_id = u.id
                    JOIN roles r ON r.id = ur.role_id
                    WHERE u.is_active
                      AND r.name = 'admin'
                      AND u.id <> :target_id
                    """
                ),
                {"target_id": user.id},
            )
        ).scalar_one()
        if int(remaining) == 0:
            raise AppError(
                "conflict",
                "cannot remove the last active admin",
                status_code=409,
            )

    if normalized_nickname is not None:
        user.nickname = normalized_nickname
    if is_active is not None:
        user.is_active = is_active
    if role_set is not None:
        user.roles = await _roles_by_name(db, role_set)
    await db.flush()
    await db.refresh(user, attribute_names=["roles"])
    return user


async def reset_user_totp(db: AsyncSession, settings: Settings, *, user_id: uuid.UUID) -> TotpReset:
    """Provision a fresh TOTP secret and invalidate previously used time steps."""

    result = await db.execute(
        select(User).options(selectinload(User.roles)).where(User.id == user_id).with_for_update()
    )
    user = result.scalar_one_or_none()
    if user is None:
        raise AppError("not_found", "user not found", status_code=404)
    secret = generate_totp_secret()
    user.totp_secret_enc = encrypt_totp_secret(secret, settings.totp_encryption_key)
    user.last_totp_step = None
    await db.flush()
    return TotpReset(
        user=user,
        totp_secret=secret,
        otpauth_uri=totp_provisioning_uri(secret, user.email, settings.totp_issuer),
    )


async def reencrypt_totp_secrets(db: AsyncSession, settings: Settings) -> int:
    """Re-encrypt every TOTP secret with the current primary encryption key."""

    result = await db.execute(select(User))
    users = list(result.scalars())
    updated = 0
    from sekira.security import totp_key_id

    primary_id = totp_key_id(settings.totp_encryption_key)
    for user in users:
        if user.totp_secret_enc.startswith(f"v1:{primary_id}:"):
            continue
        secret = decrypt_totp_secret(
            user.totp_secret_enc,
            settings.totp_encryption_key,
            previous_keys=settings.totp_keyring[1:],
        )
        user.totp_secret_enc = encrypt_totp_secret(secret, settings.totp_encryption_key)
        updated += 1
    await db.flush()
    return updated
