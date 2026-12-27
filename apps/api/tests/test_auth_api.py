"""Authentication, session cookie, TOTP, RBAC, and API error contract tests."""

from __future__ import annotations

from collections.abc import Callable, Coroutine
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pyotp
import pytest
from sqlalchemy import text

from sekira.config import Settings
from sekira.db import Database
from sekira.main import create_app
from sekira.users import CreatedUser


def _cookie_attrs(response: httpx.Response) -> str:
    return response.headers.get("set-cookie", "").lower()


def _totp_at(secret: str, step_offset: int = 0) -> str:
    moment = datetime.now(UTC) + timedelta(seconds=30 * step_offset)
    return pyotp.TOTP(secret).at(moment)


async def _login(
    client: httpx.AsyncClient,
    account: CreatedUser,
    password: str = "correct-horse-battery",
    totp_code: str | None = None,
    *,
    step_offset: int = 0,
) -> httpx.Response:
    return await client.post(
        "/api/v1/auth/login",
        json={
            "email": account.user.email,
            "password": password,
            "totp_code": totp_code or _totp_at(account.totp_secret, step_offset),
        },
    )


@pytest.mark.asyncio
async def test_login_me_refresh_and_logout_cookie_flow(
    api_client: httpx.AsyncClient,
    app: Any,
    create_account: Callable[..., Coroutine[Any, Any, CreatedUser]],
    settings: Settings,
    database: Database,
) -> None:
    account = await create_account()
    response = await _login(api_client, account)
    assert response.status_code == 200
    payload = response.json()
    assert payload["user"]["email"] == "admin@example.com"
    assert payload["user"]["nickname"] == "admin"
    assert payload["user"]["roles"] == ["admin"]
    cookie = _cookie_attrs(response)
    assert "httponly" in cookie
    assert "samesite=lax" in cookie
    assert "path=/" in cookie
    assert "; secure" not in cookie  # test settings disable Secure for http

    me = await api_client.get("/api/v1/me")
    assert me.status_code == 200
    assert me.json()["email"] == "admin@example.com"
    assert me.json()["nickname"] == "admin"
    assert me.headers["cache-control"] == "no-store"
    assert me.headers["x-sekira-authenticated"] == "1"

    old_token = api_client.cookies.get(settings.session_cookie_name)
    assert old_token
    refreshed = await api_client.post("/api/v1/auth/refresh")
    assert refreshed.status_code == 200
    new_token = api_client.cookies.get(settings.session_cookie_name)
    assert new_token and new_token != old_token
    assert (await api_client.get("/api/v1/me")).status_code == 200

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://testserver",
        headers={"cookie": f"{settings.session_cookie_name}={old_token}"},
    ) as stale_client:
        assert (await stale_client.get("/api/v1/me")).status_code == 401

    logout = await api_client.post("/api/v1/auth/logout")
    assert logout.status_code == 204
    assert "max-age=0" in _cookie_attrs(logout)
    assert (await api_client.get("/api/v1/me")).status_code == 401

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://testserver",
        headers={"cookie": f"{settings.session_cookie_name}={new_token}"},
    ) as stale_client:
        assert (await stale_client.get("/api/v1/me")).status_code == 401

    async with database.sessionmaker() as session:
        assert (await session.execute(text("SELECT count(*) FROM sessions"))).scalar_one() == 0


@pytest.mark.asyncio
async def test_wrong_password_wrong_totp_and_unknown_account_are_indistinguishable(
    api_client: httpx.AsyncClient,
    create_account: Callable[..., Coroutine[Any, Any, CreatedUser]],
) -> None:
    account = await create_account()
    responses = [
        await _login(api_client, account, password="wrong-password-123"),
        await _login(api_client, account, totp_code="000000"),
        await api_client.post(
            "/api/v1/auth/login",
            json={
                "email": "nobody@example.com",
                "password": "correct-horse-battery",
                "totp_code": "123456",
            },
        ),
    ]
    for response in responses:
        assert response.status_code == 401
        assert response.json()["error"]["code"] == "invalid_credentials"
        assert response.json()["error"]["message"] == "invalid email, password, or TOTP code"


@pytest.mark.asyncio
async def test_inactive_user_and_expired_session_are_rejected(
    api_client: httpx.AsyncClient,
    create_account: Callable[..., Coroutine[Any, Any, CreatedUser]],
    database: Database,
) -> None:
    account = await create_account()
    async with database.sessionmaker() as session:
        await session.execute(
            text("UPDATE users SET is_active = false WHERE id = :id"), {"id": account.user.id}
        )
        await session.commit()
    assert (await _login(api_client, account)).status_code == 401

    async with database.sessionmaker() as session:
        await session.execute(
            text("UPDATE users SET is_active = true WHERE id = :id"), {"id": account.user.id}
        )
        await session.commit()
    assert (await _login(api_client, account)).status_code == 200
    async with database.sessionmaker() as session:
        await session.execute(text("UPDATE sessions SET expires_at = now() - interval '1 second'"))
        await session.commit()
    assert (await api_client.get("/api/v1/me")).status_code == 401


@pytest.mark.asyncio
async def test_secure_cookie_attribute_when_configured(
    settings: Settings,
    create_account: Callable[..., Coroutine[Any, Any, CreatedUser]],
) -> None:
    secure_settings = settings.model_copy(update={"session_cookie_secure": True})
    application = create_app(secure_settings)
    account = await create_account()
    async with application.router.lifespan_context(application):
        transport = httpx.ASGITransport(app=application)
        async with httpx.AsyncClient(
            transport=transport,
            base_url="http://testserver",
            headers={"origin": "http://testserver"},
        ) as client:
            response = await _login(client, account)
            assert response.status_code == 200
            assert "; secure" in _cookie_attrs(response)


@pytest.mark.asyncio
async def test_rbac_admin_only_user_management_and_totp_provisioning(
    api_client: httpx.AsyncClient,
    create_account: Callable[..., Coroutine[Any, Any, CreatedUser]],
) -> None:
    viewer = await create_account(email="viewer@example.com", roles=["viewer"])
    operator = await create_account(email="operator@example.com", roles=["operator"])
    auditor = await create_account(email="auditor@example.com", roles=["auditor"])
    admin = await create_account(email="admin@example.com", roles=["admin"])

    for account in (viewer, operator, auditor):
        assert (await _login(api_client, account)).status_code == 200
        assert (await api_client.get("/api/v1/users")).status_code == 403
        assert (await api_client.get("/api/v1/me")).status_code == 200

    assert (await _login(api_client, admin)).status_code == 200
    users = await api_client.get("/api/v1/users")
    assert users.status_code == 200
    assert {user["email"] for user in users.json()} == {
        "viewer@example.com",
        "operator@example.com",
        "auditor@example.com",
        "admin@example.com",
    }

    created = await api_client.post(
        "/api/v1/users",
        json={
            "email": "new.operator@example.com",
            "nickname": "NewOperator",
            "password": "another-long-password",
            "roles": ["operator"],
        },
    )
    assert created.status_code == 201, created.text
    payload = created.json()
    assert payload["user"]["nickname"] == "NewOperator"
    assert payload["user"]["roles"] == ["operator"]
    assert payload["totp_secret"]
    assert payload["otpauth_uri"].startswith("otpauth://totp/")

    # The newly provisioned account can complete TOTP login.
    code = pyotp.TOTP(payload["totp_secret"]).now()
    login = await api_client.post(
        "/api/v1/auth/login",
        json={
            "email": "new.operator@example.com",
            "password": "another-long-password",
            "totp_code": code,
        },
    )
    assert login.status_code == 200

    # Switch back to the admin and exercise the update path.
    assert (await _login(api_client, admin, step_offset=1)).status_code == 200
    viewer_id = viewer.user.id
    renamed = await api_client.patch(
        f"/api/v1/users/{viewer_id}", json={"nickname": "RenamedViewer"}
    )
    assert renamed.status_code == 200
    assert renamed.json()["nickname"] == "RenamedViewer"
    promoted = await api_client.patch(f"/api/v1/users/{viewer_id}", json={"roles": ["operator"]})
    assert promoted.status_code == 200
    assert promoted.json()["roles"] == ["operator"]
    deactivated = await api_client.patch(f"/api/v1/users/{viewer_id}", json={"is_active": False})
    assert deactivated.status_code == 200
    assert deactivated.json()["is_active"] is False
    assert (
        await api_client.patch(
            "/api/v1/users/00000000-0000-0000-0000-000000000000", json={"is_active": False}
        )
    ).status_code == 404
    self_deactivate = await api_client.patch(
        f"/api/v1/users/{admin.user.id}", json={"is_active": False}
    )
    assert self_deactivate.status_code == 409
    self_demote = await api_client.patch(
        f"/api/v1/users/{admin.user.id}", json={"roles": ["viewer"]}
    )
    assert self_demote.status_code == 409


@pytest.mark.asyncio
async def test_user_input_validation_and_conflicts(
    api_client: httpx.AsyncClient,
    create_account: Callable[..., Coroutine[Any, Any, CreatedUser]],
) -> None:
    admin = await create_account()
    assert (await _login(api_client, admin)).status_code == 200

    duplicate = await api_client.post(
        "/api/v1/users",
        json={
            "email": "admin@example.com",
            "nickname": "Duplicate",
            "password": "another-long-password",
            "roles": ["viewer"],
        },
    )
    assert duplicate.status_code == 409
    assert duplicate.json()["error"]["code"] == "conflict"

    duplicate_nickname = await api_client.post(
        "/api/v1/users",
        json={
            "email": "duplicate.nick@example.com",
            "nickname": "ADMIN",
            "password": "another-long-password",
            "roles": ["viewer"],
        },
    )
    assert duplicate_nickname.status_code == 409
    assert duplicate_nickname.json()["error"]["code"] == "conflict"

    missing_nickname = await api_client.post(
        "/api/v1/users",
        json={
            "email": "noname@example.com",
            "password": "another-long-password",
            "roles": ["viewer"],
        },
    )
    assert missing_nickname.status_code == 422
    assert missing_nickname.json()["error"]["code"] == "validation_error"

    blank_nickname = await api_client.post(
        "/api/v1/users",
        json={
            "email": "blankname@example.com",
            "nickname": "   ",
            "password": "another-long-password",
            "roles": ["viewer"],
        },
    )
    assert blank_nickname.status_code == 422
    assert blank_nickname.json()["error"]["code"] == "validation_error"

    spaced_nickname = await api_client.post(
        "/api/v1/users",
        json={
            "email": "spaced@example.com",
            "nickname": "No Spaces",
            "password": "another-long-password",
            "roles": ["viewer"],
        },
    )
    assert spaced_nickname.status_code == 422
    assert spaced_nickname.json()["error"]["code"] == "validation_error"

    weak = await api_client.post(
        "/api/v1/users",
        json={
            "email": "weak@example.com",
            "nickname": "WeakUser",
            "password": "short",
            "roles": ["viewer"],
        },
    )
    assert weak.status_code == 422
    assert weak.json()["error"]["code"] == "validation_error"

    bad_role = await api_client.post(
        "/api/v1/users",
        json={
            "email": "badrole@example.com",
            "nickname": "BadRole",
            "password": "another-long-password",
            "roles": ["root"],
        },
    )
    assert bad_role.status_code == 422
    multi_role = await api_client.post(
        "/api/v1/users",
        json={
            "email": "multi@example.com",
            "nickname": "MultiRole",
            "password": "another-long-password",
            "roles": ["admin", "viewer"],
        },
    )
    assert multi_role.status_code == 422
    assert "exactly one role" in multi_role.text
    multi_role_update = await api_client.patch(
        f"/api/v1/users/{admin.user.id}",
        json={"roles": ["admin", "viewer"]},
    )
    assert multi_role_update.status_code == 422
    assert "exactly one role" in multi_role_update.text
    bad_email = await api_client.post(
        "/api/v1/users",
        json={
            "email": "not-an-email",
            "nickname": "BadEmail",
            "password": "another-long-password",
            "roles": ["viewer"],
        },
    )
    assert bad_email.status_code == 422
    extra = await api_client.post(
        "/api/v1/users",
        json={
            "email": "extra@example.com",
            "nickname": "Extra",
            "password": "another-long-password",
            "roles": ["viewer"],
            "is_active": True,
        },
    )
    assert extra.status_code == 422
    assert extra.json()["error"]["code"] == "validation_error"


@pytest.mark.asyncio
async def test_origin_csrf_guard_and_security_headers(
    api_client: httpx.AsyncClient,
    create_account: Callable[..., Coroutine[Any, Any, CreatedUser]],
) -> None:
    account = await create_account()
    response = await _login(api_client, account)
    assert response.status_code == 200

    # A hostile Origin is rejected before the route runs.
    hostile = await api_client.post(
        "/api/v1/auth/logout",
        headers={"origin": "https://evil.example"},
    )
    assert hostile.status_code == 403
    assert hostile.json()["error"]["code"] == "csrf_origin_denied"

    same_origin = await api_client.post(
        "/api/v1/auth/login",
        headers={"origin": "http://testserver"},
        json={
            "email": account.user.email,
            "password": "correct-horse-battery",
            "totp_code": _totp_at(account.totp_secret, 1),
        },
    )
    assert same_origin.status_code == 200

    assert (await api_client.post("/api/v1/auth/logout")).status_code == 204
    unauth = await api_client.get("/api/v1/me")
    assert unauth.status_code == 401
    assert unauth.json() == {
        "error": {
            "code": "unauthenticated",
            "message": "a valid session is required",
            "details": None,
        }
    }

    live = await api_client.get("/api/v1/health/live")
    assert live.status_code == 200
    assert live.headers["x-content-type-options"] == "nosniff"
    assert live.headers["x-frame-options"] == "DENY"
    assert live.headers["referrer-policy"] == "no-referrer"

    not_found = await api_client.get("/api/v1/does-not-exist")
    assert not_found.status_code == 404
    assert not_found.json()["error"]["code"] == "not_found"
    method = await api_client.delete("/api/v1/me")
    assert method.status_code == 405
    assert method.json()["error"]["code"] == "method_not_allowed"


@pytest.mark.asyncio
async def test_login_validation_error_shape(api_client: httpx.AsyncClient) -> None:
    response = await api_client.post("/api/v1/auth/login", json={"email": "nope"})
    assert response.status_code == 422
    body = response.json()
    assert body["error"]["code"] == "validation_error"
    assert isinstance(body["error"]["details"], list)
    assert any(entry["loc"][-1] == "password" for entry in body["error"]["details"])


@pytest.mark.asyncio
async def test_self_service_password_change_and_session_revocation(
    api_client: httpx.AsyncClient,
    app: Any,
    create_account: Callable[..., Coroutine[Any, Any, CreatedUser]],
) -> None:
    account = await create_account(email="self-service@example.com", roles=["operator"])
    other = await create_account(email="other-user@example.com", roles=["viewer"])

    assert (await _login(api_client, account)).status_code == 200
    async with (
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
            headers={"origin": "http://testserver"},
        ) as second_client,
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
            headers={"origin": "http://testserver"},
        ) as other_client,
    ):
        assert (await _login(second_client, account, step_offset=1)).status_code == 200
        assert (await _login(other_client, other)).status_code == 200

        sessions = await api_client.get("/api/v1/me/sessions")
        assert sessions.status_code == 200
        assert len(sessions.json()) == 2
        assert sum(item["is_current"] for item in sessions.json()) == 1

        other_session = (await other_client.get("/api/v1/me/sessions")).json()[0]
        foreign_revoke = await api_client.delete(f"/api/v1/me/sessions/{other_session['id']}")
        assert foreign_revoke.status_code == 404

        wrong_current = await api_client.patch(
            "/api/v1/me/password",
            json={"current_password": "not-the-password", "new_password": "a-new-password-123"},
        )
        assert wrong_current.status_code == 401
        weak = await api_client.patch(
            "/api/v1/me/password",
            json={"current_password": "correct-horse-battery", "new_password": "short"},
        )
        assert weak.status_code == 422
        same = await api_client.patch(
            "/api/v1/me/password",
            json={
                "current_password": "correct-horse-battery",
                "new_password": "correct-horse-battery",
            },
        )
        assert same.status_code == 422

        changed = await api_client.patch(
            "/api/v1/me/password",
            json={
                "current_password": "correct-horse-battery",
                "new_password": "a-new-password-123",
            },
        )
        assert changed.status_code == 200, changed.text
        # Other sessions are revoked, the current session remains usable.
        assert (await second_client.get("/api/v1/me")).status_code == 401
        assert (await api_client.get("/api/v1/me")).status_code == 200
        remaining = await api_client.get("/api/v1/me/sessions")
        assert [item["is_current"] for item in remaining.json()] == [True]

        # Revoking the current session clears the cookie and invalidates auth.
        current_id = remaining.json()[0]["id"]
        revoked = await api_client.delete(f"/api/v1/me/sessions/{current_id}")
        assert revoked.status_code == 204
        assert (await api_client.get("/api/v1/me")).status_code == 401


@pytest.mark.asyncio
async def test_self_totp_rotation_and_admin_recovery(
    api_client: httpx.AsyncClient,
    app: Any,
    create_account: Callable[..., Coroutine[Any, Any, CreatedUser]],
) -> None:
    user = await create_account(email="totp-user@example.com", roles=["operator"])
    admin = await create_account(email="totp-admin@example.com", roles=["admin"])
    assert (await _login(api_client, user)).status_code == 200

    wrong_code = "000000" if _totp_at(user.totp_secret, 0) != "000000" else "111111"
    bad_rotate = await api_client.post("/api/v1/me/totp/rotate", json={"code": wrong_code})
    assert bad_rotate.status_code == 401

    rotated = await api_client.post(
        "/api/v1/me/totp/rotate", json={"code": _totp_at(user.totp_secret, 1)}
    )
    assert rotated.status_code == 200, rotated.text
    new_secret = rotated.json()["totp_secret"]
    assert new_secret != user.totp_secret
    assert rotated.json()["otpauth_uri"].startswith("otpauth://totp/")
    # The rotating session remains valid; a new login uses the rotated secret.
    assert (await api_client.get("/api/v1/me")).status_code == 200

    async with (
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
            headers={"origin": "http://testserver"},
        ) as user_client,
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
            headers={"origin": "http://testserver"},
        ) as admin_client,
    ):
        assert (await _login(admin_client, admin)).status_code == 200
        assert (
            await user_client.post(
                "/api/v1/auth/login",
                json={
                    "email": user.user.email,
                    "password": "correct-horse-battery",
                    "totp_code": _totp_at(new_secret, 0),
                },
            )
        ).status_code == 200

        forbidden = await user_client.post(f"/api/v1/users/{user.user.id}/totp-reset")
        assert forbidden.status_code == 403
        forbidden_sessions = await user_client.delete(f"/api/v1/users/{user.user.id}/sessions")
        assert forbidden_sessions.status_code == 403

        reset = await admin_client.post(f"/api/v1/users/{user.user.id}/totp-reset")
        assert reset.status_code == 200, reset.text
        assert reset.json()["totp_secret"] not in {user.totp_secret, new_secret}
        # Resetting TOTP revokes all existing sessions for that user.
        assert (await api_client.get("/api/v1/me")).status_code == 401
        assert (await user_client.get("/api/v1/me")).status_code == 401

        reset_secret = reset.json()["totp_secret"]
        assert (
            await user_client.post(
                "/api/v1/auth/login",
                json={
                    "email": user.user.email,
                    "password": "correct-horse-battery",
                    "totp_code": _totp_at(reset_secret, 0),
                },
            )
        ).status_code == 200
        revoke_all = await admin_client.delete(f"/api/v1/users/{user.user.id}/sessions")
        assert revoke_all.status_code == 204
        assert (await user_client.get("/api/v1/me")).status_code == 401
        assert (
            await admin_client.delete("/api/v1/users/00000000-0000-0000-0000-000000000000/sessions")
        ).status_code == 404
