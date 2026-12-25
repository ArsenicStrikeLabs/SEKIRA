"""Readiness probes and operator CLI tests."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import httpx
import pyotp
import pytest
from sqlalchemy import select

from sekira.api.routes import health as health_routes
from sekira.auth import authenticate_user
from sekira.config import Settings
from sekira.db import Database
from sekira.models import User

ROOT = Path(__file__).resolve().parents[3]


@pytest.mark.asyncio
async def test_live_and_ready_probes(
    api_client: httpx.AsyncClient,
    monkeypatch: pytest.MonkeyPatch,
    database: Database,
    settings: Settings,
    create_account: Any,
) -> None:
    live = await api_client.get("/api/v1/health/live")
    assert live.status_code == 200
    assert live.json()["status"] == "ok"
    assert live.json()["service"] == "sekira-api"
    assert (await api_client.get("/healthz")).status_code == 200

    async def fake_redis(_settings: Settings) -> bool:
        return True

    async def fake_http(_client: httpx.AsyncClient, _url: str) -> bool:
        return True

    monkeypatch.setattr(health_routes, "_check_redis", fake_redis)
    monkeypatch.setattr(health_routes, "_check_http", fake_http)
    account = await create_account()
    login = await api_client.post(
        "/api/v1/auth/login",
        json={
            "email": account.user.email,
            "password": "correct-horse-battery",
            "totp_code": pyotp.TOTP(account.totp_secret).now(),
        },
    )
    assert login.status_code == 200
    ready = await api_client.get("/api/v1/health/ready")
    assert ready.status_code == 200
    assert ready.json() == {
        "status": "ok",
        "checks": {
            "database": {"status": "ok"},
            "redis": {"status": "ok"},
            "minio": {"status": "ok"},
            "openbao": {"status": "ok"},
        },
    }

    async def failing_http(_client: httpx.AsyncClient, _url: str) -> bool:
        return False

    monkeypatch.setattr(health_routes, "_check_http", failing_http)
    # Expire the short readiness cache so the degraded probe runs fresh checks.
    import time as _time

    # Access the running app through the route request is indirect; reset TTL via new app is heavy.
    # Instead age the cached expiry in the test client's app state if available.
    cached = getattr(api_client._transport, "app", None)
    if cached is not None and cached.state.readiness_cache is not None:
        cached.state.readiness_cache = (_time.monotonic() - 1, cached.state.readiness_cache[1])
    degraded = await api_client.get("/api/v1/health/ready")
    assert degraded.status_code == 503
    body = degraded.json()
    assert body["error"]["code"] == "service_unavailable"
    assert body["error"]["details"]["checks"]["minio"] == "error"
    assert body["error"]["details"]["checks"]["database"] == "ok"


def _run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "sekira.cli", *args],
        cwd=ROOT,
        env=os.environ.copy(),
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


@pytest.mark.asyncio
async def test_cli_create_user_list_and_check(database: Database, settings: Settings) -> None:
    created = _run_cli(
        "create-user",
        "--email",
        "cli.operator@example.com",
        "--nickname",
        "CLI_Operator",
        "--password",
        "correct-horse-battery",
        "--role",
        "operator",
    )
    assert created.returncode == 0, created.stderr
    payload = json.loads(created.stdout)
    assert payload["email"] == "cli.operator@example.com"
    assert payload["nickname"] == "CLI_Operator"
    assert payload["roles"] == ["operator"]
    assert payload["totp_secret"]
    assert payload["otpauth_uri"].startswith("otpauth://totp/")

    async with database.sessionmaker() as session:
        user = (
            await session.execute(select(User).where(User.email == "cli.operator@example.com"))
        ).scalar_one()
        assert payload["totp_secret"] not in user.totp_secret_enc
        assert user.password_hash.startswith("$argon2id$")
        authenticated = await authenticate_user(
            session,
            settings,
            email="cli.operator@example.com",
            password="correct-horse-battery",
            totp_code=pyotp.TOTP(payload["totp_secret"]).now(),
        )
        assert authenticated is not None

    duplicate = _run_cli(
        "create-user",
        "--email",
        "cli.operator@example.com",
        "--password",
        "correct-horse-battery",
        "--role",
        "operator",
    )
    assert duplicate.returncode == 1
    error = json.loads(duplicate.stderr)
    assert error["error"]["code"] == "conflict"

    listed = _run_cli("list-users")
    assert listed.returncode == 0, listed.stderr
    listed_payload: list[dict[str, Any]] = json.loads(listed.stdout)
    assert [user["email"] for user in listed_payload] == ["cli.operator@example.com"]
    assert listed_payload[0]["nickname"] == "CLI_Operator"
    assert "totp_secret" not in listed_payload[0]

    checked = _run_cli("check")
    assert checked.returncode == 0, checked.stderr
    checked_payload = json.loads(checked.stdout)
    assert checked_payload["status"] == "ok"
    assert checked_payload["roles"] == 4
    assert checked_payload["attack_techniques"] > 700
    assert checked_payload["users"] == 1
