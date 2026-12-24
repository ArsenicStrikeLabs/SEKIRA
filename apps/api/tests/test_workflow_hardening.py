"""Workflow audit regression tests for gaps fixed after the initial merge."""

from __future__ import annotations

import base64
import json
import uuid
from collections.abc import Callable, Coroutine
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID

import httpx
import pyotp
import pytest
from pydantic import ValidationError
from sekira_worker.config import WorkerConfig
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError

from sekira.agent.tools import TOOLS, ToolContext, validate_tool_arguments
from sekira.approvals import consume_approval, load_approval
from sekira.config import Settings, get_settings
from sekira.db import Database
from sekira.errors import AppError
from sekira.llm import LLMResponse
from sekira.models import AgentRun, Objective, SkillVersion
from sekira.skills import add_skill_version, create_skill
from sekira.users import CreatedUser

ORIGIN = {"origin": "http://testserver"}
_LOGIN_OFFSETS: dict[UUID, int] = {}


async def _login(client: httpx.AsyncClient, account: CreatedUser) -> None:
    offset = _LOGIN_OFFSETS.get(account.user.id, 0)
    assert offset <= 1
    _LOGIN_OFFSETS[account.user.id] = offset + 1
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


async def _create_engagement(
    client: httpx.AsyncClient,
    *,
    pattern: str = "dummy.lab.test",
    roe: bool = True,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "name": f"Workflow Audit {uuid.uuid4().hex[:6]}",
        "client_name": "Audit Lab",
        "status": "active",
        "starts_at": "2026-12-01T00:00:00Z",
        "ends_at": "2027-12-31T00:00:00Z",
    }
    if roe:
        payload["roe_artifact_id"] = str(UUID(int=99))
    response = await client.post("/api/v1/engagements", headers=ORIGIN, json=payload)
    assert response.status_code == 201, response.text
    engagement = response.json()
    engagement_id = engagement["id"]
    company = await client.post(
        f"/api/v1/engagements/{engagement_id}/companies",
        headers=ORIGIN,
        json={"name": "Audit Company"},
    )
    assert company.status_code == 201, company.text
    company_id = company.json()["id"]
    target = await client.post(
        f"/api/v1/engagements/{engagement_id}/targets",
        headers=ORIGIN,
        json={"company_id": company_id, "kind": "host", "value": "dummy.lab.test"},
    )
    assert target.status_code == 201, target.text
    rule = await client.post(
        f"/api/v1/engagements/{engagement_id}/scope-rules",
        headers=ORIGIN,
        json={"action": "allow", "target_pattern": pattern},
    )
    assert rule.status_code == 201, rule.text
    return {
        "engagement": engagement,
        "company_id": company_id,
        "target_id": target.json()["id"],
    }


async def _create_gated_playbook(client: httpx.AsyncClient, *, slug: str) -> None:
    response = await client.post(
        "/api/v1/playbooks",
        headers=ORIGIN,
        json={
            "yaml": f"""
id: {slug}
name: Gated Audit Playbook
inputs: [target]
steps:
  - id: gate
    uses: internal:noop
    approval_gate: true
  - id: after
    uses: internal:noop
    depends_on: [gate]
    with:
      target: "{{{{ inputs.target }}}}"
"""
        },
    )
    assert response.status_code == 201, response.text


@pytest.mark.asyncio
async def test_database_grants_and_constraints(
    api_client: httpx.AsyncClient,
    database: Database,
    create_account: Callable[..., Coroutine[Any, Any, CreatedUser]],
) -> None:
    admin = await create_account(email="workflow-audit-db@example.com", roles=["admin"])
    await _login(api_client, admin)
    created = await _create_engagement(api_client)
    engagement_id = UUID(created["engagement"]["id"])
    settings = get_settings()

    # Runtime-role probes prove the service paths that UPDATE skill/playbook rows.
    async with database.sessionmaker() as session:
        await session.execute(text("SET LOCAL ROLE sekira_app"))
        skill, _ = await create_skill(
            session, slug="audit-runtime-skill", name="Audit Runtime Skill"
        )
        version = await add_skill_version(session, skill=skill, version="1.1.0", content="# audit")
        assert version.version == "1.1.0"
        await session.commit()

    # Approval fingerprint partial index exists.
    async with database.sessionmaker() as session:
        index_name = (
            await session.execute(
                text(
                    "SELECT indexname FROM pg_indexes "
                    "WHERE tablename = 'approvals' AND indexname = "
                    "'uq_approvals_pending_fingerprint'"
                )
            )
        ).scalar_one_or_none()
        assert index_name is not None
        assert await session.scalar(
            text("SELECT has_table_privilege('sekira_app', 'playbooks', 'UPDATE')")
        )
        assert await session.scalar(
            text("SELECT has_table_privilege('sekira_app', 'skills', 'UPDATE')")
        )
        # New audit migration constraints and columns exist.
        constraints = set(
            (
                await session.execute(
                    text(
                        "SELECT conname FROM pg_constraint WHERE conname IN ("
                        "'fk_traffic_records_req_artifact',"
                        "'fk_agent_chat_messages_tool_call',"
                        "'ck_playbook_runs_definition')"
                    )
                )
            ).scalars()
        )
        assert constraints == {
            "fk_traffic_records_req_artifact",
            "fk_agent_chat_messages_tool_call",
            "ck_playbook_runs_definition",
        }
        assert (
            await session.execute(text("SELECT to_regclass('public.traffic_records_default')"))
        ).scalar_one() is None

    # Skill versions are immutable even for the owner role.
    async with database.sessionmaker() as session:
        version_row = (await session.execute(select(SkillVersion))).scalars().first()
        assert version_row is not None
        with pytest.raises(DBAPIError):
            await session.execute(
                text("UPDATE skill_versions SET content = 'rewritten' WHERE id = :id"),
                {"id": version_row.id},
            )
        await session.rollback()

    # FKs reject orphan traffic artifact references at the database layer.
    async with database.sessionmaker() as session:
        with pytest.raises(DBAPIError):
            await session.execute(
                text(
                    "INSERT INTO traffic_records "
                    "(engagement_id, kind, host, started_at, req_artifact_id) "
                    "VALUES (:engagement_id, 'http', 'dummy.lab.test', now(), :artifact_id)"
                ),
                {"engagement_id": engagement_id, "artifact_id": uuid.uuid4()},
            )
        await session.rollback()

    # Playbook replace works under the runtime role.
    async with database.sessionmaker() as session:
        await session.execute(text("SET LOCAL ROLE sekira_app"))
        from sekira.playbooks import create_playbook

        await create_playbook(
            session,
            document={
                "id": "audit-runtime-playbook",
                "steps": [{"id": "one", "uses": "internal:noop"}],
            },
            settings=settings,
        )
        replaced = await create_playbook(
            session,
            document={
                "id": "audit-runtime-playbook",
                "version": 2,
                "steps": [{"id": "one", "uses": "internal:noop"}],
            },
            settings=settings,
            replace=True,
        )
        assert replaced.version == 2
        await session.commit()


@pytest.mark.asyncio
async def test_traffic_refs_previews_and_partitions(
    api_client: httpx.AsyncClient,
    database: Database,
    create_account: Callable[..., Coroutine[Any, Any, CreatedUser]],
) -> None:
    admin = await create_account(email="workflow-audit-traffic@example.com", roles=["admin"])
    await _login(api_client, admin)
    created = await _create_engagement(api_client)
    other = await _create_engagement(api_client)
    engagement_id = created["engagement"]["id"]
    settings = get_settings()

    foreign_finding = await api_client.post(
        f"/api/v1/engagements/{other['engagement']['id']}/findings",
        headers=ORIGIN,
        json={"title": "Foreign finding"},
    )
    assert foreign_finding.status_code == 201, foreign_finding.text
    cross_engagement = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/traffic",
        headers=ORIGIN,
        json={"kind": "http", "finding_id": foreign_finding.json()["id"]},
    )
    assert cross_engagement.status_code == 404

    too_far = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/traffic",
        headers=ORIGIN,
        json={
            "kind": "http",
            "started_at": (datetime.now(UTC) + timedelta(days=1500)).isoformat(),
        },
    )
    assert too_far.status_code == 422

    long_preview = "x" * 10_000
    response = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/traffic",
        headers=ORIGIN,
        json={
            "kind": "http",
            "method": "GET",
            "host": "dummy.lab.test",
            "path": "/login?token=supersecret",
            "metadata": {"request_preview": long_preview},
        },
    )
    assert response.status_code == 201, response.text
    record = response.json()
    assert len(record["metadata"]["request_preview"]) <= settings.traffic_max_preview_chars
    assert "supersecret" not in record["path"]
    assert "[REDACTED]" in record["path"]

    future = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/traffic",
        headers=ORIGIN,
        json={
            "kind": "dns",
            "host": "dummy.lab.test",
            "started_at": (datetime.now(UTC) + timedelta(days=70)).isoformat(),
        },
    )
    assert future.status_code == 201, future.text

    async with database.sessionmaker() as session:
        assert (
            await session.execute(text("SELECT to_regclass('public.traffic_records_default')"))
        ).scalar_one() is None
        future_month = (datetime.now(UTC) + timedelta(days=70)).strftime("%Y%m")
        assert (
            await session.execute(
                text(f"SELECT to_regclass('public.traffic_records_{future_month}')")
            )
        ).scalar_one() is not None


@pytest.mark.asyncio
async def test_approval_redaction_lock_and_expiry(
    api_client: httpx.AsyncClient,
    app: Any,
    database: Database,
    create_account: Callable[..., Coroutine[Any, Any, CreatedUser]],
) -> None:
    admin = await create_account(email="workflow-audit-approval@example.com", roles=["admin"])
    approver = await create_account(email="workflow-audit-approver@example.com", roles=["admin"])
    await _login(api_client, admin)
    created = await _create_engagement(api_client)
    engagement_id = created["engagement"]["id"]

    shell = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/shell-sessions",
        headers=ORIGIN,
        json={"mode": "interactive"},
    )
    assert shell.status_code == 201, shell.text
    denied = await api_client.post(
        f"/api/v1/shell-sessions/{shell.json()['id']}/exec",
        headers=ORIGIN,
        json={"command": "rm -rf /workspace/password=hunter2"},
    )
    assert denied.status_code == 403
    approval_id = denied.json()["error"]["details"]["approval_id"]
    detail = await api_client.get(f"/api/v1/approvals/{approval_id}")
    assert detail.status_code == 200
    assert "hunter2" not in json.dumps(detail.json())
    assert "[REDACTED]" in detail.json()["target"]

    # Separation of duties: the requester cannot approve their own action.
    self_approval = await api_client.post(
        f"/api/v1/approvals/{approval_id}/decide",
        headers=ORIGIN,
        json={"decision": "approved"},
    )
    assert self_approval.status_code == 403
    assert self_approval.json()["error"]["code"] == "self_approval_forbidden"

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://testserver",
        headers={"origin": "http://testserver"},
    ) as approver_client:
        await _login(approver_client, approver)
        approved = await approver_client.post(
            f"/api/v1/approvals/{approval_id}/decide",
            headers=ORIGIN,
            json={"decision": "approved"},
        )
    assert approved.status_code == 200, approved.text

    # Two stale session reads cannot both consume the same approval.
    async with database.sessionmaker() as session1, database.sessionmaker() as session2:
        approval1 = await load_approval(session1, UUID(approval_id))
        approval2 = await load_approval(session2, UUID(approval_id))
        scope = {
            "subject_type": "shell_command",
            "subject_id": approval1.subject_id,
            "action": approval1.action,
            "target": approval1.target,
            "arguments": approval1.arguments,
        }
        await consume_approval(session1, approval=approval1, **scope)
        await session1.commit()
        with pytest.raises(AppError) as second:
            await consume_approval(session2, approval=approval2, **scope)
        assert second.value.code == "approval_required"
        await session2.rollback()
    async with database.sessionmaker() as session:
        stored = await load_approval(session, UUID(approval_id))
        assert stored.status == "consumed"

    # Expired gate fails the run and its dependent steps.
    await _create_gated_playbook(api_client, slug="audit-expiry-playbook")
    run_response = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/playbooks/audit-expiry-playbook/run",
        headers=ORIGIN,
        json={"inputs": {"target": "dummy.lab.test"}},
    )
    assert run_response.status_code == 201, run_response.text
    run = run_response.json()
    gate_approval_id = next(
        step["approval_id"] for step in run["steps"] if step["step_key"] == "gate"
    )
    async with database.sessionmaker() as session:
        approval = await load_approval(session, UUID(gate_approval_id))
        approval.expires_at = datetime.now(UTC) - timedelta(seconds=1)
        await session.commit()
    expired_detail = await api_client.get(f"/api/v1/approvals/{gate_approval_id}")
    assert expired_detail.json()["status"] == "expired"
    expired_run = await api_client.get(f"/api/v1/playbook-runs/{run['id']}")
    assert expired_run.json()["status"] == "failed"
    statuses = {step["step_key"]: step["status"] for step in expired_run.json()["steps"]}
    assert statuses["gate"] == "failed"
    assert statuses["after"] == "skipped"


@pytest.mark.asyncio
async def test_playbook_validation_snapshot_and_gates(
    api_client: httpx.AsyncClient,
    create_account: Callable[..., Coroutine[Any, Any, CreatedUser]],
) -> None:
    admin = await create_account(email="workflow-audit-playbook@example.com", roles=["admin"])
    await _login(api_client, admin)
    created = await _create_engagement(api_client)
    engagement_id = created["engagement"]["id"]

    invalid_definitions = [
        {
            "id": "bad-criteria",
            "steps": [{"id": "one", "uses": "internal:noop", "success_criteria": "contains foo"}],
        },
        {
            "id": "bad-technique",
            "attack_technique": "T1595",
            "steps": [{"id": "one", "uses": "internal:noop"}],
        },
        {"id": "bad-action", "steps": [{"id": "one", "uses": "internal:explode"}]},
        {
            "id": "bad-long-step",
            "steps": [{"id": "s" * 100, "uses": "internal:noop", "approval_gate": True}],
        },
        {"id": "ns/slash-playbook", "steps": [{"id": "one", "uses": "internal:noop"}]},
    ]
    for definition in invalid_definitions:
        response = await api_client.post(
            "/api/v1/playbooks", headers=ORIGIN, json={"definition": definition}
        )
        assert response.status_code == 422, (definition["id"], response.text)

    await _create_gated_playbook(api_client, slug="audit-snapshot-playbook")
    started = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/playbooks/audit-snapshot-playbook/run",
        headers=ORIGIN,
        json={"inputs": {"target": "dummy.lab.test"}},
    )
    assert started.status_code == 201, started.text
    run = started.json()
    gate_approval_id = next(
        step["approval_id"] for step in run["steps"] if step["step_key"] == "gate"
    )

    # Replace the playbook while the run is paused; the run must use its snapshot.
    replaced = await api_client.post(
        "/api/v1/playbooks",
        headers=ORIGIN,
        json={
            "replace": True,
            "definition": {
                "id": "audit-snapshot-playbook",
                "version": 2,
                "steps": [{"id": "brand-new", "uses": "internal:noop"}],
            },
        },
    )
    assert replaced.status_code == 201, replaced.text
    approved = await api_client.post(
        f"/api/v1/approvals/{gate_approval_id}/decide",
        headers=ORIGIN,
        json={"decision": "approved"},
    )
    assert approved.status_code == 200, approved.text
    resumed = await api_client.get(f"/api/v1/playbook-runs/{run['id']}")
    assert resumed.json()["status"] == "succeeded"
    assert {step["step_key"] for step in resumed.json()["steps"]} == {"gate", "after"}

    # Denied gates fail the run and skip dependents.
    await _create_gated_playbook(api_client, slug="audit-deny-playbook")
    denied_run_response = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/playbooks/audit-deny-playbook/run",
        headers=ORIGIN,
        json={"inputs": {"target": "dummy.lab.test"}},
    )
    denied_run = denied_run_response.json()
    denied_gate = next(
        step["approval_id"] for step in denied_run["steps"] if step["step_key"] == "gate"
    )
    denied = await api_client.post(
        f"/api/v1/approvals/{denied_gate}/decide",
        headers=ORIGIN,
        json={"decision": "denied", "reason": "not authorized"},
    )
    assert denied.status_code == 200, denied.text
    denied_status = await api_client.get(f"/api/v1/playbook-runs/{denied_run['id']}")
    assert denied_status.json()["status"] == "failed"
    denied_steps = {step["step_key"]: step["status"] for step in denied_status.json()["steps"]}
    assert denied_steps["after"] == "skipped"

    # Cancelling a waiting run cancels its pending approval.
    await _create_gated_playbook(api_client, slug="audit-cancel-playbook")
    cancel_run = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/playbooks/audit-cancel-playbook/run",
        headers=ORIGIN,
        json={"inputs": {"target": "dummy.lab.test"}},
    )
    cancel_approval_id = next(
        step["approval_id"] for step in cancel_run.json()["steps"] if step["step_key"] == "gate"
    )
    cancelled = await api_client.post(
        f"/api/v1/playbook-runs/{cancel_run.json()['id']}/cancel", headers=ORIGIN
    )
    assert cancelled.status_code == 200, cancelled.text
    cancelled_approval = await api_client.get(f"/api/v1/approvals/{cancel_approval_id}")
    assert cancelled_approval.json()["status"] == "cancelled"

    # Inputs/outputs are redacted and falsy template values keep their type.
    redaction_playbook = await api_client.post(
        "/api/v1/playbooks",
        headers=ORIGIN,
        json={
            "definition": {
                "id": "audit-redaction-playbook",
                "inputs": ["secret"],
                "steps": [
                    {
                        "id": "echo",
                        "uses": "internal:noop",
                        "with": {"value": "{{ inputs.secret }}"},
                    }
                ],
            }
        },
    )
    assert redaction_playbook.status_code == 201, redaction_playbook.text
    redacted_run = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/playbooks/audit-redaction-playbook/run",
        headers=ORIGIN,
        json={"inputs": {"secret": "password=hunter2"}},
    )
    assert redacted_run.status_code == 201, redacted_run.text
    assert "hunter2" not in json.dumps(redacted_run.json())
    assert "[REDACTED]" in redacted_run.json()["steps"][0]["output"]["payload"]["value"]
    falsy_playbook = await api_client.post(
        "/api/v1/playbooks",
        headers=ORIGIN,
        json={
            "definition": {
                "id": "audit-falsy-playbook",
                "steps": [
                    {
                        "id": "zero",
                        "uses": "internal:noop",
                        "with": {"value": 0},
                        "success_criteria": "payload.value == 0",
                    }
                ],
            }
        },
    )
    assert falsy_playbook.status_code == 201, falsy_playbook.text
    falsy_run = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/playbooks/audit-falsy-playbook/run",
        headers=ORIGIN,
        json={},
    )
    assert falsy_run.status_code == 201, falsy_run.text
    assert falsy_run.json()["status"] == "succeeded"

    # Kill switch and missing RoE block new runs.
    active = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/killswitch", headers=ORIGIN
    )
    assert active.status_code == 200, active.text
    blocked = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/playbooks/audit-snapshot-playbook/run",
        headers=ORIGIN,
        json={"inputs": {"target": "dummy.lab.test"}},
    )
    assert blocked.status_code == 409
    assert blocked.json()["error"]["code"] == "killswitch_active"

    no_roe = await _create_engagement(api_client, roe=False)
    no_roe_run = await api_client.post(
        f"/api/v1/engagements/{no_roe['engagement']['id']}/playbooks/audit-snapshot-playbook/run",
        headers=ORIGIN,
        json={"inputs": {"target": "dummy.lab.test"}},
    )
    assert no_roe_run.status_code == 409


@pytest.mark.asyncio
async def test_finding_rules_owner_and_delete(
    api_client: httpx.AsyncClient,
    create_account: Callable[..., Coroutine[Any, Any, CreatedUser]],
) -> None:
    admin = await create_account(email="workflow-audit-findings@example.com", roles=["admin"])
    await _login(api_client, admin)
    created = await _create_engagement(api_client)
    engagement_id = created["engagement"]["id"]

    no_reason = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/findings",
        headers=ORIGIN,
        json={"title": "False positive without reason", "status": "false_positive"},
    )
    assert no_reason.status_code == 422
    with_reason = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/findings",
        headers=ORIGIN,
        json={
            "title": "False positive",
            "status": "false_positive",
            "false_positive_reason": "Simulated banner",
        },
    )
    assert with_reason.status_code == 201, with_reason.text

    confirmed = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/findings",
        headers=ORIGIN,
        json={
            "title": "Confirmed finding",
            "status": "confirmed",
            "evidence": [{"note": "curl transcript"}],
            "reproduction_steps": "password=hunter2 curl -H 'Authorization: Bearer abcdefghijk'",
        },
    )
    assert confirmed.status_code == 201, confirmed.text
    finding = confirmed.json()
    assert finding["verified_by"] == str(admin.user.id)
    assert "hunter2" not in finding["reproduction_steps"]
    assert "abcdefghijk" not in finding["reproduction_steps"]

    clear_evidence = await api_client.patch(
        f"/api/v1/findings/{finding['id']}", headers=ORIGIN, json={"evidence": []}
    )
    assert clear_evidence.status_code == 422
    clear_reason = await api_client.patch(
        f"/api/v1/findings/{with_reason.json()['id']}",
        headers=ORIGIN,
        json={"false_positive_reason": ""},
    )
    assert clear_reason.status_code == 422
    # Nullable text fields can be cleared explicitly instead of being ignored.
    cleared = await api_client.patch(
        f"/api/v1/findings/{finding['id']}",
        headers=ORIGIN,
        json={
            "category": None,
            "cwe": None,
            "owasp": None,
            "description": None,
            "impact": None,
            "remediation": None,
            "reproduction_steps": None,
        },
    )
    assert cleared.status_code == 200, cleared.text
    for field_name in (
        "category",
        "cwe",
        "owasp",
        "description",
        "impact",
        "remediation",
        "reproduction_steps",
    ):
        assert cleared.json()[field_name] is None
    null_attack = await api_client.patch(
        f"/api/v1/findings/{finding['id']}",
        headers=ORIGIN,
        json={"attack_tactic": None},
    )
    assert null_attack.status_code == 422
    false_positive_confirmed = await api_client.patch(
        f"/api/v1/findings/{finding['id']}",
        headers=ORIGIN,
        json={"status": "false_positive", "false_positive_reason": "not reproducible"},
    )
    assert false_positive_confirmed.status_code == 200, false_positive_confirmed.text
    assert false_positive_confirmed.json()["verified_by"] is None
    assert false_positive_confirmed.json()["verified_at"] is None
    invalid_owner = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/findings",
        headers=ORIGIN,
        json={"title": "Bad owner", "owner_id": str(uuid.uuid4())},
    )
    assert invalid_owner.status_code == 404
    listed = await api_client.get(f"/api/v1/engagements/{engagement_id}/findings?limit=1")
    assert listed.status_code == 200
    assert len(listed.json()) == 1
    deleted = await api_client.delete(f"/api/v1/findings/{finding['id']}", headers=ORIGIN)
    assert deleted.status_code == 204
    gone = await api_client.get(f"/api/v1/findings/{finding['id']}")
    assert gone.status_code == 404
    # Objective finding_id must belong to the same engagement.
    other = await _create_engagement(api_client)
    other_finding = await api_client.post(
        f"/api/v1/engagements/{other['engagement']['id']}/findings",
        headers=ORIGIN,
        json={"title": "Foreign finding", "severity": "low"},
    )
    assert other_finding.status_code == 201, other_finding.text
    foreign_objective = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/objectives",
        headers=ORIGIN,
        json={
            "title": "Bad finding reference",
            "target_stage": "reconnaissance",
            "finding_id": other_finding.json()["id"],
        },
    )
    assert foreign_objective.status_code == 404
    own_finding = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/findings",
        headers=ORIGIN,
        json={"title": "Own finding", "severity": "low"},
    )
    assert own_finding.status_code == 201
    own_objective = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/objectives",
        headers=ORIGIN,
        json={
            "title": "Own finding reference",
            "target_stage": "reconnaissance",
            "finding_id": own_finding.json()["id"],
        },
    )
    assert own_objective.status_code == 201, own_objective.text
    assert own_objective.json()["finding_id"] == own_finding.json()["id"]


@pytest.mark.asyncio
async def test_chat_roles_history_and_run_link(
    api_client: httpx.AsyncClient,
    create_account: Callable[..., Coroutine[Any, Any, CreatedUser]],
) -> None:
    admin = await create_account(email="workflow-audit-chat@example.com", roles=["admin"])
    await _login(api_client, admin)
    created = await _create_engagement(api_client)
    engagement_id = created["engagement"]["id"]

    thread = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/threads",
        headers=ORIGIN,
        json={"title": "title password=hunter2"},
    )
    assert thread.status_code == 201, thread.text
    thread_id = thread.json()["id"]
    assert "hunter2" not in thread.json()["title"]

    for role in ("system", "assistant", "tool"):
        rejected = await api_client.post(
            f"/api/v1/threads/{thread_id}/messages",
            headers=ORIGIN,
            json={"role": role, "content": "spoof"},
        )
        assert rejected.status_code == 422
    bad_tool = await api_client.post(
        f"/api/v1/threads/{thread_id}/messages",
        headers=ORIGIN,
        json={
            "role": "user",
            "content": "ok",
            "tool_call_id": str(uuid.uuid4()),
        },
    )
    assert bad_tool.status_code == 422

    for content in ("first", "second", "third"):
        response = await api_client.post(
            f"/api/v1/threads/{thread_id}/messages",
            headers=ORIGIN,
            json={"role": "user", "content": content},
        )
        assert response.status_code == 201, response.text
    newest = await api_client.get(f"/api/v1/threads/{thread_id}/messages?limit=1")
    assert [item["content"] for item in newest.json()] == ["third"]
    older = await api_client.get(
        f"/api/v1/threads/{thread_id}/messages?limit=2&before_id={newest.json()[0]['id']}"
    )
    assert [item["content"] for item in older.json()] == ["first", "second"]

    objective = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/objectives",
        headers=ORIGIN,
        json={
            "title": "Chat-linked objective",
            "target_stage": "reconnaissance",
            "status": "active",
        },
    )
    assert objective.status_code == 201, objective.text
    run = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/runs",
        headers=ORIGIN,
        json={"objective_id": objective.json()["id"], "thread_id": thread_id},
    )
    assert run.status_code == 201, run.text
    assert run.json()["thread_id"] == thread_id


@pytest.mark.asyncio
async def test_artifacts_config_and_skill_manifest(
    api_client: httpx.AsyncClient,
    database: Database,
    create_account: Callable[..., Coroutine[Any, Any, CreatedUser]],
) -> None:
    admin = await create_account(email="workflow-audit-artifacts@example.com", roles=["admin"])
    await _login(api_client, admin)
    created = await _create_engagement(api_client)
    engagement_id = created["engagement"]["id"]

    unicode_upload = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/artifacts",
        headers=ORIGIN,
        json={
            "filename": "évidence-😀.txt",
            "content_type": "text/plain",
            "content_base64": base64.b64encode(b"hello").decode(),
        },
    )
    assert unicode_upload.status_code == 201, unicode_upload.text
    download = await api_client.get(f"/api/v1/artifacts/{unicode_upload.json()['id']}/download")
    assert download.status_code == 200
    assert "filename*=UTF-8''" in download.headers["content-disposition"]
    unsafe = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/artifacts",
        headers=ORIGIN,
        json={
            "filename": 'a"; x=y.txt',
            "content_base64": base64.b64encode(b"x").decode(),
        },
    )
    assert unsafe.status_code == 422
    listed = await api_client.get(f"/api/v1/engagements/{engagement_id}/artifacts?limit=1")
    assert listed.status_code == 200
    assert len(listed.json()) == 1

    skill = await api_client.post(
        "/api/v1/skills",
        headers=ORIGIN,
        json={
            "slug": "audit-manifest-skill",
            "name": "Outer Name",
            "risk_level": "low",
            "tags": ["outer"],
            "manifest": {
                "id": "audit-manifest-skill",
                "name": "Inner Name",
                "risk_level": "critical",
                "tags": ["inner"],
            },
        },
    )
    assert skill.status_code == 201, skill.text
    assert skill.json()["risk_level"] == "low"
    assert skill.json()["latest_version"]["manifest"]["risk_level"] == "low"
    assert skill.json()["latest_version"]["manifest"]["name"] == "Outer Name"
    assert skill.json()["latest_version"]["manifest"]["tags"] == ["outer"]
    new_version = await api_client.post(
        f"/api/v1/skills/{skill.json()['id']}/versions",
        headers=ORIGIN,
        json={
            "version": "1.1.0",
            "manifest": {
                "id": "audit-manifest-skill",
                "name": "Inner Version",
                "risk_level": "critical",
                "tags": ["inner"],
            },
            "content": "# v2",
        },
    )
    assert new_version.status_code == 201, new_version.text
    assert new_version.json()["manifest"]["name"] == "Outer Name"
    assert new_version.json()["manifest"]["risk_level"] == "low"
    assert new_version.json()["manifest"]["tags"] == ["outer"]
    bad_attack = await api_client.post(
        "/api/v1/skills",
        headers=ORIGIN,
        json={
            "slug": "audit-bad-attack",
            "name": "Bad Attack",
            "manifest": {"attack_technique": "T1595"},
        },
    )
    assert bad_attack.status_code == 422
    invalid_technique = await api_client.post(
        "/api/v1/skills",
        headers=ORIGIN,
        json={
            "slug": "audit-bad-technique",
            "name": "Bad Technique",
            "manifest": {"killchain_stage": "reconnaissance", "attack_technique": "T9999"},
        },
    )
    assert invalid_technique.status_code == 422

    # Production object-store credentials must be explicit and non-placeholder.
    base = {
        "env": "production",
        "secret_key": "s" * 40,
        "totp_encryption_key": "t" * 40,
        "session_cookie_secure": True,
        "trusted_origins": "https://sekira.example",
    }
    for access, secret in (("", ""), ("change-me", "change-me")):
        with pytest.raises(ValidationError):
            Settings(**base, objectstore_access_key=access, objectstore_secret_key=secret)
    with pytest.raises(ValidationError):
        WorkerConfig(
            env="production",
            objectstore_access_key="",
            objectstore_secret_key="",
            sandbox_backend="podman",
        )
    for shared_bad in (
        {"database_url": "postgresql+asyncpg://change-me@postgres:5432/sekira"},
        {"database_url": " "},
        {"redis_url": "redis://:change-me@redis:6379/0"},
        {"redis_url": " "},
        {"openbao_addr": " "},
        {"openbao_token": "change-me-token"},
        {"sandbox_backend": "docker"},
        {"artifact_store_backend": "memory"},
    ):
        payload = {
            "env": "production",
            "objectstore_access_key": "access",
            "objectstore_secret_key": "secret",
            "objectstore_bucket": "bucket",
            "sandbox_backend": "podman",
            **shared_bad,
        }
        with pytest.raises(ValidationError):
            WorkerConfig(**payload)
        api_payload = {
            **payload,
            "secret_key": "s" * 40,
            "totp_encryption_key": "t" * 40,
            "session_cookie_secure": True,
            "trusted_origins": "https://sekira.example",
        }
        with pytest.raises(ValidationError):
            Settings(**api_payload)


class _FakeSecretStore:
    async def read_secret(self, ref: str) -> dict[str, Any]:
        return {}

    async def write_secret(self, ref: str, data: dict[str, Any]) -> None:
        return None


class _FakeGateway:
    def __init__(self, *, planner_content: str, executor_contents: list[str]) -> None:
        self.planner_content = planner_content
        self.executor_contents = list(executor_contents)

    async def complete(self, request: Any) -> LLMResponse:
        if request.role == "planner":
            content = self.planner_content
        elif request.role == "executor":
            content = (
                self.executor_contents.pop(0)
                if self.executor_contents
                else json.dumps({"tool": None, "final": "done"})
            )
        else:
            content = "OK"
        return LLMResponse(
            content=content,
            model=request.model,
            provider=request.provider,
            request_tokens=10,
            response_tokens=5,
            cache_tokens=0,
            cost_usd=0.001,
            latency_ms=5,
            first_token_ms=1,
        )


@pytest.mark.asyncio
async def test_run_chat_mirroring(
    api_client: httpx.AsyncClient,
    app: Any,
    create_account: Callable[..., Coroutine[Any, Any, CreatedUser]],
) -> None:
    admin = await create_account(email="workflow-audit-mirror@example.com", roles=["admin"])
    app.state.secret_store = _FakeSecretStore()
    app.state.llm_gateway = _FakeGateway(
        planner_content=json.dumps(
            {
                "summary": "audit chat mirror",
                "steps": [
                    {
                        "stage": "reconnaissance",
                        "tactic": "TA0043",
                        "action": "record planner output",
                        "success_criteria": "assistant messages mirrored",
                        "risk_level": "low",
                    }
                ],
            }
        ),
        executor_contents=[json.dumps({"thought": "done", "tool": None, "final": "done"})],
    )
    await _login(api_client, admin)
    created = await _create_engagement(api_client)
    engagement_id = created["engagement"]["id"]
    profile = await api_client.post(
        "/api/v1/llm-profiles",
        headers=ORIGIN,
        json={
            "name": "workflow-audit-mirror",
            "model": "openai/gpt-4.1-mini",
            "roles": ["planner", "executor"],
            "is_default": True,
        },
    )
    assert profile.status_code == 201, profile.text
    thread = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/threads",
        headers=ORIGIN,
        json={"title": "Mirror thread"},
    )
    thread_id = thread.json()["id"]
    objective = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/objectives",
        headers=ORIGIN,
        json={
            "title": "Mirror objective",
            "target_stage": "reconnaissance",
            "status": "active",
        },
    )
    assert objective.status_code == 201, objective.text
    execution = await api_client.post(
        f"/api/v1/objectives/{objective.json()['id']}/execute",
        headers=ORIGIN,
        json={"thread_id": thread_id},
    )
    assert execution.status_code == 200, execution.text
    assert execution.json()["thread_id"] == thread_id
    messages = await api_client.get(f"/api/v1/threads/{thread_id}/messages")
    assert any(message["role"] == "assistant" for message in messages.json())


@pytest.mark.asyncio
async def test_playbook_tool_links_agent_run(
    api_client: httpx.AsyncClient,
    database: Database,
    create_account: Callable[..., Coroutine[Any, Any, CreatedUser]],
) -> None:
    admin = await create_account(email="workflow-audit-tool@example.com", roles=["admin"])
    await _login(api_client, admin)
    created = await _create_engagement(api_client)
    engagement_id = UUID(created["engagement"]["id"])
    playbook = await api_client.post(
        "/api/v1/playbooks",
        headers=ORIGIN,
        json={
            "definition": {
                "id": "audit-tool-playbook",
                "steps": [{"id": "one", "uses": "internal:noop"}],
            }
        },
    )
    assert playbook.status_code == 201, playbook.text
    objective_response = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/objectives",
        headers=ORIGIN,
        json={
            "title": "Tool link objective",
            "target_stage": "reconnaissance",
            "status": "active",
        },
    )
    assert objective_response.status_code == 201, objective_response.text
    objective_id = UUID(objective_response.json()["id"])

    async with database.sessionmaker() as session:
        objective = await session.get(Objective, objective_id)
        assert objective is not None
        run = AgentRun(
            id=uuid.uuid4(),
            engagement_id=engagement_id,
            objective_id=objective_id,
            status="queued",
        )
        session.add(run)
        await session.flush()
        context = ToolContext(
            engagement_id=engagement_id,
            run_id=run.id,
            objective=objective,
            settings=get_settings(),
        )
        tool = TOOLS["playbook.run"]
        arguments = validate_tool_arguments(tool, {"slug": "audit-tool-playbook", "inputs": {}})
        result = await tool.handler(session, context, arguments)
        await session.commit()
        assert result["status"] == "succeeded"
        linked = await session.get(AgentRun, run.id)
        assert linked is not None
        assert str(linked.playbook_run_id) == result["playbook_run_id"]


@pytest.mark.asyncio
async def test_playbook_step_retry_and_timeout_are_executed(
    api_client: httpx.AsyncClient,
    monkeypatch: pytest.MonkeyPatch,
    create_account: Callable[..., Coroutine[Any, Any, CreatedUser]],
) -> None:
    import asyncio

    import sekira.playbooks as playbooks_module

    admin = await create_account(email="workflow-playbook-retry@example.com", roles=["admin"])
    await _login(api_client, admin)
    created = await _create_engagement(api_client)
    engagement_id = created["engagement"]["id"]

    original = playbooks_module._run_internal_action
    calls = {"count": 0}

    async def flaky_action(
        db: Any, *, run: Any, step_definition: Any, payload: dict[str, Any]
    ) -> dict[str, Any]:
        calls["count"] += 1
        if calls["count"] == 1:
            raise AppError("conflict", "transient step failure", status_code=409)
        return await original(db, run=run, step_definition=step_definition, payload=payload)

    monkeypatch.setattr(playbooks_module, "_run_internal_action", flaky_action)
    retry_playbook = """
id: retry-playbook
name: Retry Playbook
steps:
  - id: flaky
    uses: internal:noop
    retry: 1
"""
    created_pb = await api_client.post(
        "/api/v1/playbooks", headers=ORIGIN, json={"yaml": retry_playbook}
    )
    assert created_pb.status_code == 201, created_pb.text
    run = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/playbooks/retry-playbook/run",
        headers=ORIGIN,
        json={},
    )
    assert run.status_code == 201, run.text
    body = run.json()
    assert body["status"] == "succeeded", body
    assert body["steps"][0]["attempt"] == 2
    assert calls["count"] == 2

    async def slow_action(
        db: Any, *, run: Any, step_definition: Any, payload: dict[str, Any]
    ) -> dict[str, Any]:
        await asyncio.sleep(2)
        return {"ok": True}

    monkeypatch.setattr(playbooks_module, "_run_internal_action", slow_action)
    timeout_playbook = """
id: timeout-playbook
name: Timeout Playbook
steps:
  - id: slow
    uses: internal:noop
    timeout_seconds: 1
"""
    created_timeout = await api_client.post(
        "/api/v1/playbooks", headers=ORIGIN, json={"yaml": timeout_playbook}
    )
    assert created_timeout.status_code == 201, created_timeout.text
    timed = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/playbooks/timeout-playbook/run",
        headers=ORIGIN,
        json={},
    )
    assert timed.status_code == 201, timed.text
    timed_body = timed.json()
    assert timed_body["status"] == "failed", timed_body
    assert "timed out" in timed_body["steps"][0]["error"]
