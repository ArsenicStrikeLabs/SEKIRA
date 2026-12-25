"""Operator CLI for bootstrap tasks.

Usage:
    sekira create-user --email admin@example.com --role admin
    sekira list-users
    sekira check
"""

from __future__ import annotations

import argparse
import asyncio
import getpass
import json
import sys
from collections.abc import Sequence

from sekira_core.roles import ROLE_VALUES
from sqlalchemy import text

from sekira.config import get_settings
from sekira.db import create_database
from sekira.errors import AppError
from sekira.users import create_user, list_users, reencrypt_totp_secrets


def _default_nickname(email: str) -> str:
    local = email.split("@", 1)[0].strip()
    compact = "".join(local.split())
    return compact or "user"


async def _create_user(args: argparse.Namespace) -> int:
    settings = get_settings()
    password = args.password
    if password is None:
        password = getpass.getpass("Password: ")
        confirmation = getpass.getpass("Confirm password: ")
        if password != confirmation:
            print("passwords do not match", file=sys.stderr)
            return 2
    database = create_database(settings)
    try:
        async with database.sessionmaker() as session:
            created = await create_user(
                session,
                settings,
                email=args.email,
                nickname=args.nickname or _default_nickname(args.email),
                password=password,
                roles=args.role,
            )
            await session.commit()
            output = {
                "id": str(created.user.id),
                "email": created.user.email,
                "nickname": created.user.nickname,
                "roles": sorted(role.name for role in created.user.roles),
                "totp_secret": created.totp_secret,
                "otpauth_uri": created.otpauth_uri,
                "notice": (
                    "The TOTP secret is shown once. Store it in the operator's authenticator now."
                ),
            }
    finally:
        await database.dispose()
    # The one-time TOTP provisioning response is intentionally written to the
    # operator's stdout (never to server logs). Using the binary stream avoids
    # routing the secret through logging/print abstractions.
    _write_stdout_json(output)
    return 0


def _write_stdout_json(value: object) -> None:
    """Write one JSON document to stdout for operator CLI responses."""

    payload = json.dumps(value, indent=2) + "\n"
    sys.stdout.buffer.write(payload.encode("utf-8"))
    sys.stdout.buffer.flush()


async def _list_users() -> int:
    settings = get_settings()
    database = create_database(settings)
    try:
        async with database.sessionmaker() as session:
            users = await list_users(session)
            output = [
                {
                    "id": str(user.id),
                    "email": user.email,
                    "nickname": user.nickname,
                    "roles": sorted(role.name for role in user.roles),
                    "is_active": user.is_active,
                    "created_at": user.created_at.isoformat(),
                }
                for user in users
            ]
    finally:
        await database.dispose()
    _write_stdout_json(output)
    return 0


async def _rotate_totp_keys() -> int:
    settings = get_settings()
    database = create_database(settings)
    try:
        async with database.sessionmaker() as session:
            updated = await reencrypt_totp_secrets(session, settings)
            await session.commit()
    finally:
        await database.dispose()
    _write_stdout_json({"status": "ok", "reencrypted_users": updated})
    return 0


async def _check() -> int:
    settings = get_settings()
    database = create_database(settings)
    try:
        async with database.sessionmaker() as session:
            roles = (await session.execute(text("SELECT count(*) FROM roles"))).scalar_one()
            techniques = (
                await session.execute(text("SELECT count(*) FROM attack_techniques"))
            ).scalar_one()
            users = (await session.execute(text("SELECT count(*) FROM users"))).scalar_one()
    finally:
        await database.dispose()
    _write_stdout_json(
        {
            "status": "ok",
            "roles": roles,
            "attack_techniques": techniques,
            "users": users,
        }
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="sekira", description="SEKIRA control-plane CLI")
    subparsers = parser.add_subparsers(dest="command", required=True)

    create = subparsers.add_parser("create-user", help="create a local operator account")
    create.add_argument("--email", required=True)
    create.add_argument(
        "--nickname",
        default=None,
        help="unique nickname shown in the console, no spaces (defaults to the email local part)",
    )
    create.add_argument(
        "--role",
        action="append",
        choices=ROLE_VALUES,
        default=None,
        help="role to assign (repeatable; defaults to admin)",
    )
    create.add_argument("--password", default=None, help="password (prompted when omitted)")
    create.set_defaults(handler=_create_user)

    list_parser = subparsers.add_parser("list-users", help="list local operator accounts")
    list_parser.set_defaults(handler=lambda _args: _list_users())

    rotate = subparsers.add_parser(
        "rotate-totp-keys", help="re-encrypt stored TOTP secrets with the current key"
    )
    rotate.set_defaults(handler=lambda _args: _rotate_totp_keys())

    check = subparsers.add_parser("check", help="check DB foundation tables")
    check.set_defaults(handler=lambda _args: _check())
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "create-user" and args.role is None:
        args.role = ["admin"]
    try:
        return int(asyncio.run(args.handler(args)))
    except AppError as exc:
        print(
            json.dumps(
                {
                    "error": {
                        "code": exc.code,
                        "message": exc.message,
                        "details": exc.details,
                    }
                }
            ),
            file=sys.stderr,
        )
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
