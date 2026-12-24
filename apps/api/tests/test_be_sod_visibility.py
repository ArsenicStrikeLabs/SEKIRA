"""Regression tests for BE separation-of-duties and visibility hardening."""

from __future__ import annotations

import uuid
from collections.abc import Callable, Coroutine
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pyotp
import pytest

from sekira.config import Settings
from sekira.db import Database
from sekira.users import CreatedUser

ORIGIN = {"origin": "http://testserver"}


async def _login(client: httpx.AsyncClient, account: CreatedUser, *, offset: int = 0) -> None:
    moment = datetime.now(UTC) + timedelta(seconds=30 * offset)
    response = await client.post(
        "/api/v1/auth/login",
        headers=ORIGIN,
        json={
            "email": account.user.email,
            "password": "correct-horse-battery",
            "totp_code": pyotp.TOTP(account.totp_secret).at(moment),
        },
    )
    assert response.status_code == 200, response.text


def _client(app: Any) -> httpx.AsyncClient:
    return httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://testserver",
        headers=ORIGIN,
    )


async def _create_ready_engagement(
    client: httpx.AsyncClient, *, name: str = "SoD Engagement"
) -> dict[str, Any]:
    created = await client.post(
        "/api/v1/engagements",
        headers=ORIGIN,
        json={
            "name": name,
            "client_name": "SoD Lab",
            "status": "active",
            "starts_at": "2026-12-01T00:00:00Z",
            "ends_at": "2027-12-31T00:00:00Z",
            "roe_artifact_id": str(uuid.UUID(int=77)),
        },
    )
    assert created.status_code == 201, created.text
    engagement = created.json()
    engagement_id = engagement["id"]
    company = await client.post(
        f"/api/v1/engagements/{engagement_id}/companies",
        headers=ORIGIN,
        json={"name": "SoD Company"},
    )
    assert company.status_code == 201, company.text
    target = await client.post(
        f"/api/v1/engagements/{engagement_id}/targets",
        headers=ORIGIN,
        json={
            "company_id": company.json()["id"],
            "kind": "host",
            "value": "sod.lab.test",
        },
    )
    assert target.status_code == 201, target.text
    rule = await client.post(
        f"/api/v1/engagements/{engagement_id}/scope-rules",
        headers=ORIGIN,
        json={"action": "allow", "target_pattern": "sod.lab.test"},
    )
    assert rule.status_code == 201, rule.text
    return {
        "engagement": engagement,
        "engagement_id": engagement_id,
        "target_id": target.json()["id"],
    }


async def _add_member(
    client: httpx.AsyncClient,
    engagement_id: str,
    account: CreatedUser,
    role: str,
) -> None:
    response = await client.post(
        f"/api/v1/engagements/{engagement_id}/members",
        headers=ORIGIN,
        json={"email": account.user.email, "role": role},
    )
    assert response.status_code in {200, 201}, response.text


@pytest.mark.asyncio
async def test_engagement_effective_permissions_and_approval_sod(
    api_client: httpx.AsyncClient,
    app: Any,
    create_account: Callable[..., Coroutine[Any, Any, CreatedUser]],
) -> None:
    admin = await create_account(email="sod-admin@example.com", roles=["admin"])
    member = await create_account(email="sod-operator-member@example.com", roles=["operator"])
    owner = await create_account(email="sod-operator-owner@example.com", roles=["operator"])
    auditor = await create_account(email="sod-auditor@example.com", roles=["auditor"])
    await _login(api_client, admin)
    created = await _create_ready_engagement(api_client)
    engagement_id = created["engagement_id"]
    for account, role in ((member, "member"), (owner, "owner"), (auditor, "owner")):
        await _add_member(api_client, engagement_id, account, role)

    # Effective permissions combine global role and membership role.
    admin_view = await api_client.get(f"/api/v1/engagements/{engagement_id}")
    assert admin_view.json()["effective_role"] == "admin"
    assert admin_view.json()["can_write"] is True
    listing = await api_client.get("/api/v1/engagements")
    listed = next(item for item in listing.json() if item["id"] == engagement_id)
    assert listed["effective_role"] == "admin"
    assert listed["can_write"] is True

    async with (
        _client(app) as member_client,
        _client(app) as owner_client,
        _client(app) as auditor_client,
    ):
        await _login(member_client, member)
        await _login(owner_client, owner)
        await _login(auditor_client, auditor)

        member_view = await member_client.get(f"/api/v1/engagements/{engagement_id}")
        assert member_view.status_code == 200
        assert member_view.json()["membership_role"] == "member"
        assert member_view.json()["effective_role"] == "member"
        assert member_view.json()["can_write"] is True

        # Auditor has an owner membership row but stays read-only globally.
        auditor_view = await auditor_client.get(f"/api/v1/engagements/{engagement_id}")
        assert auditor_view.status_code == 200
        assert auditor_view.json()["membership_role"] == "owner"
        assert auditor_view.json()["effective_role"] == "owner"
        assert auditor_view.json()["can_write"] is False
        denied_write = await auditor_client.post(
            f"/api/v1/engagements/{engagement_id}/companies",
            headers=ORIGIN,
            json={"name": "Auditor Company"},
        )
        assert denied_write.status_code == 403

        # Admin requests a high-impact action; the admin cannot self-approve.
        shell = await api_client.post(
            f"/api/v1/engagements/{engagement_id}/shell-sessions",
            headers=ORIGIN,
            json={"mode": "interactive"},
        )
        assert shell.status_code == 201, shell.text
        session_id = shell.json()["id"]
        requested = await api_client.post(
            f"/api/v1/shell-sessions/{session_id}/exec",
            headers=ORIGIN,
            json={"command": "rm -rf /workspace"},
        )
        assert requested.status_code == 403
        approval_id = requested.json()["error"]["details"]["approval_id"]

        self_decision = await api_client.post(
            f"/api/v1/approvals/{approval_id}/decide",
            headers=ORIGIN,
            json={"decision": "approved"},
        )
        assert self_decision.status_code == 403
        assert self_decision.json()["error"]["code"] == "self_approval_forbidden"

        # A non-owner engagement member cannot approve.
        member_decision = await member_client.post(
            f"/api/v1/approvals/{approval_id}/decide",
            headers=ORIGIN,
            json={"decision": "approved"},
        )
        assert member_decision.status_code == 403
        assert member_decision.json()["error"]["code"] == "forbidden"

        auditor_decision = await auditor_client.post(
            f"/api/v1/approvals/{approval_id}/decide",
            headers=ORIGIN,
            json={"decision": "approved"},
        )
        assert auditor_decision.status_code == 403

        # An engagement owner (who is not the requester) may approve.
        owner_decision = await owner_client.post(
            f"/api/v1/approvals/{approval_id}/decide",
            headers=ORIGIN,
            json={"decision": "approved", "reason": "owner approval"},
        )
        assert owner_decision.status_code == 200, owner_decision.text
        assert owner_decision.json()["decided_by"] == str(owner.user.id)

        # An operator member requests another action; still cannot self-approve.
        member_request = await member_client.post(
            f"/api/v1/shell-sessions/{session_id}/exec",
            headers=ORIGIN,
            json={"command": "rm -rf /tmp/other"},
        )
        assert member_request.status_code == 403
        member_approval_id = member_request.json()["error"]["details"]["approval_id"]
        member_self = await member_client.post(
            f"/api/v1/approvals/{member_approval_id}/decide",
            headers=ORIGIN,
            json={"decision": "denied", "reason": "self decision"},
        )
        assert member_self.status_code == 403
        assert member_self.json()["error"]["code"] == "forbidden"


@pytest.mark.asyncio
async def test_global_llm_profiles_readiness_archive_and_report_visibility(
    api_client: httpx.AsyncClient,
    app: Any,
    create_account: Callable[..., Coroutine[Any, Any, CreatedUser]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from sekira.api.routes import health as health_routes

    admin = await create_account(email="vis-admin@example.com", roles=["admin"])
    operator = await create_account(email="vis-operator@example.com", roles=["operator"])
    auditor = await create_account(email="vis-auditor@example.com", roles=["auditor"])
    viewer = await create_account(email="vis-viewer@example.com", roles=["viewer"])
    await _login(api_client, admin)
    created = await _create_ready_engagement(api_client, name="Visibility Engagement")
    engagement_id = created["engagement_id"]
    await _add_member(api_client, engagement_id, operator, "member")
    await _add_member(api_client, engagement_id, auditor, "owner")

    global_profile = await api_client.post(
        "/api/v1/llm-profiles",
        headers=ORIGIN,
        json={
            "name": "global-admin-only",
            "model": "openai/gpt-4.1-mini",
            "roles": ["planner"],
        },
    )
    assert global_profile.status_code == 201, global_profile.text
    profile_id = global_profile.json()["id"]

    async def fake_readiness(settings: Settings, database: Database) -> dict[str, str]:
        return {"database": "ok", "redis": "ok", "minio": "ok", "openbao": "ok"}

    monkeypatch.setattr(health_routes, "collect_readiness", fake_readiness)
    app.state.readiness_cache = None

    async with (
        _client(app) as operator_client,
        _client(app) as auditor_client,
        _client(app) as viewer_client,
    ):
        await _login(operator_client, operator)
        await _login(auditor_client, auditor)
        await _login(viewer_client, viewer)

        for client in (operator_client, auditor_client, viewer_client):
            listed = await client.get("/api/v1/llm-profiles")
            assert listed.status_code == 200
            assert listed.json() == []
            hidden = await client.get(f"/api/v1/llm-profiles/{profile_id}")
            assert hidden.status_code == 403
        assert (await api_client.get(f"/api/v1/llm-profiles/{profile_id}")).status_code == 200

        # Readiness details are operational: admin/auditor only.
        assert (await api_client.get("/api/v1/health/ready")).status_code == 200
        assert (await auditor_client.get("/api/v1/health/ready")).status_code == 200
        assert (await operator_client.get("/api/v1/health/ready")).status_code == 403
        assert (await viewer_client.get("/api/v1/health/ready")).status_code == 403

        # Auditors can read/verify audit logs but cannot write archives.
        logs = await auditor_client.get(f"/api/v1/engagements/{engagement_id}/audit-logs")
        assert logs.status_code == 200
        archive = f"/api/v1/engagements/{engagement_id}/audit-logs/archive"
        assert (await auditor_client.post(archive, headers=ORIGIN)).status_code == 403
        assert (await viewer_client.post(archive, headers=ORIGIN)).status_code == 403
        assert (await api_client.post(archive, headers=ORIGIN)).status_code == 201

        # Report generation is an operator action; auditor/viewer are denied.
        reports = f"/api/v1/engagements/{engagement_id}/reports"
        report_body = {"title": "SoD Report", "format": "json"}
        assert (
            await auditor_client.post(reports, headers=ORIGIN, json=report_body)
        ).status_code == 403
        assert (
            await viewer_client.post(reports, headers=ORIGIN, json=report_body)
        ).status_code == 403
        operator_report = await operator_client.post(reports, headers=ORIGIN, json=report_body)
        assert operator_report.status_code == 201, operator_report.text
        assert (await operator_client.get(reports)).status_code == 200


@pytest.mark.asyncio
async def test_execution_gates_revalidated_on_followup_actions(
    api_client: httpx.AsyncClient,
    create_account: Callable[..., Coroutine[Any, Any, CreatedUser]],
) -> None:
    admin = await create_account(email="gate-admin@example.com", roles=["admin"])
    await _login(api_client, admin)
    created = await _create_ready_engagement(api_client, name="Gate Revalidation")
    engagement_id = created["engagement_id"]
    target_id = created["target_id"]

    shell = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/shell-sessions",
        headers=ORIGIN,
        json={"mode": "interactive"},
    )
    assert shell.status_code == 201, shell.text
    shell_id = shell.json()["id"]
    c2 = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/c2-sessions",
        headers=ORIGIN,
        json={
            "target_asset_id": target_id,
            "protocol": "tcp",
            "provider": "sliver",
            "action": "plant",
            "command": ["echo", "gate-c2-listener"],
        },
    )
    assert c2.status_code == 201, c2.text
    c2_id = c2.json()["id"]

    killswitch = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/kill-switch", headers=ORIGIN
    )
    assert killswitch.status_code == 200, killswitch.text
    killed_exec = await api_client.post(
        f"/api/v1/shell-sessions/{shell_id}/exec",
        headers=ORIGIN,
        json={"command": "echo hello"},
    )
    assert killed_exec.status_code == 409
    assert killed_exec.json()["error"]["code"] == "killswitch_active"
    killed_checkin = await api_client.post(f"/api/v1/c2-sessions/{c2_id}/checkin", headers=ORIGIN)
    assert killed_checkin.status_code == 409
    assert killed_checkin.json()["error"]["code"] == "killswitch_active"
    assert (
        await api_client.post(
            f"/api/v1/engagements/{engagement_id}/kill-switch/reset", headers=ORIGIN
        )
    ).status_code == 200

    closed = await api_client.patch(
        f"/api/v1/engagements/{engagement_id}",
        headers=ORIGIN,
        json={"status": "closed"},
    )
    assert closed.status_code == 200, closed.text
    closed_exec = await api_client.post(
        f"/api/v1/shell-sessions/{shell_id}/exec",
        headers=ORIGIN,
        json={"command": "echo hello"},
    )
    assert closed_exec.status_code == 409
    closed_checkin = await api_client.post(f"/api/v1/c2-sessions/{c2_id}/checkin", headers=ORIGIN)
    assert closed_checkin.status_code == 409
    closed_persistence = await api_client.post(
        f"/api/v1/c2-sessions/{c2_id}/persistence",
        headers=ORIGIN,
        json={"method": "systemd", "command": ["echo", "persist"]},
    )
    assert closed_persistence.status_code == 409
