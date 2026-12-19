"""Ensure the least-privilege runtime role can log in on upgraded volumes."""

from __future__ import annotations

import asyncio
import os

import asyncpg
from sqlalchemy.engine import make_url


def _postgres_dsn(url: str) -> str:
    parsed = make_url(url)
    if not parsed.drivername.startswith("postgresql"):
        raise ValueError("database URL must be PostgreSQL")
    return parsed.set(drivername="postgresql").render_as_string(hide_password=False)


async def ensure_runtime_role(owner_url: str, app_password: str) -> None:
    connection = await asyncpg.connect(_postgres_dsn(owner_url))
    try:
        await connection.execute(
            """
            DO $$
            BEGIN
                IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sekira_app') THEN
                    CREATE ROLE sekira_app NOLOGIN;
                END IF;
            END
            $$
            """
        )
        statement = await connection.fetchval(
            "SELECT format('ALTER ROLE sekira_app LOGIN PASSWORD %L', $1::text)", app_password
        )
        await connection.execute(str(statement))
    finally:
        await connection.close()


def main() -> int:
    owner_url = os.environ.get("SEKIRA_MIGRATION_DATABASE_URL") or os.environ.get(
        "SEKIRA_DATABASE_URL", ""
    )
    app_password = os.environ.get("SEKIRA_APP_DATABASE_PASSWORD", "")
    if not owner_url or not app_password:
        return 0
    asyncio.run(ensure_runtime_role(owner_url, app_password))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
