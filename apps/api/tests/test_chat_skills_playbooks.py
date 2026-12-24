"""Integration tests: chat, skills, playbooks, approvals, findings, traffic, and artifacts."""

from __future__ import annotations

import base64
import hashlib
import json
import uuid
from collections.abc import Callable, Coroutine
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID

import httpx
import pyotp
import pytest
from sekira_core.catalog import load_attack_catalog
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError

from sekira.agent.tools import TOOLS, ToolContext, validate_tool_arguments
from sekira.approvals import (
    approval_is_expired,
    consume_approval,
    create_approval,
    decide_approval,
    expire_stale_approvals,
    load_approval,
)
from sekira.artifacts import InMemoryObjectStore, decode_artifact_content
from sekira.config import get_settings
from sekira.db import Database
from sekira.errors import AppError
from sekira.maintenance import run_event_maintenance
from sekira.mcp_servers import call_mcp_tool, get_mcp_server
from sekira.models import (
    AgentRun,
    Approval,
    AuditLog,
    Event,
    Finding,
    Objective,
    TrafficRecord,
)
from sekira.sandbox import SimulatedSandboxRuntime
from sekira.users import CreatedUser

ORIGIN = {"origin": "http://testserver"}
_LOGIN_OFFSETS: dict[UUID, int] = {}


def _technique_for(tactic: str) -> str:
    for item in load_attack_catalog().techniques:
        if item.tactic == tactic and "." not in item.technique:
            return item.technique
    raise AssertionError(f"no technique for {tactic}")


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


async def _logout(client: httpx.AsyncClient) -> None:
    response = await client.post("/api/v1/auth/logout", headers=ORIGIN)
    assert response.status_code == 204


async def _create_engagement(
    client: httpx.AsyncClient, *, pattern: str = "dummy.lab.test"
) -> dict[str, Any]:
    response = await client.post(
        "/api/v1/engagements",
        headers=ORIGIN,
        json={
            "name": f"Workflow Lab {uuid.uuid4().hex[:6]}",
            "client_name": "Acme Lab",
            "status": "active",
            "starts_at": "2026-12-01T00:00:00Z",
            "ends_at": "2027-12-31T00:00:00Z",
            "roe_artifact_id": str(UUID(int=99)),
        },
    )
    assert response.status_code == 201, response.text
    engagement = response.json()
    engagement_id = engagement["id"]
    company = await client.post(
        f"/api/v1/engagements/{engagement_id}/companies",
        headers=ORIGIN,
        json={"name": "Lab Company"},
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


async def _event_types(database: Database, engagement_id: str) -> list[str]:
    async with database.sessionmaker() as session:
        rows = await session.execute(
            select(Event.type).where(Event.engagement_id == UUID(engagement_id))
        )
        return list(rows.scalars())


@pytest.mark.asyncio
async def test_chat_skills_findings_and_events(
    api_client: httpx.AsyncClient,
    database: Database,
    create_account: Callable[..., Coroutine[Any, Any, CreatedUser]],
) -> None:
    admin = await create_account(email="workflow-chat-admin@example.com", roles=["admin"])
    await _login(api_client, admin)
    created = await _create_engagement(api_client)
    engagement_id = created["engagement"]["id"]

    # --- Chat threads and redacted messages ---------------------------------
    thread_response = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/threads",
        headers=ORIGIN,
        json={"title": "Initial reconnaissance chat"},
    )
    assert thread_response.status_code == 201, thread_response.text
    thread = thread_response.json()
    thread_id = thread["id"]
    threads = await api_client.get(f"/api/v1/engagements/{engagement_id}/threads")
    assert threads.status_code == 200
    assert [item["id"] for item in threads.json()] == [thread_id]

    message = await api_client.post(
        f"/api/v1/threads/{thread_id}/messages",
        headers=ORIGIN,
        json={"role": "user", "content": "Use Authorization: Bearer topsecret-token please"},
    )
    assert message.status_code == 201, message.text
    stored_message = message.json()
    assert "topsecret" not in stored_message["content"]
    assert "[REDACTED]" in stored_message["content"]
    bad_role = await api_client.post(
        f"/api/v1/threads/{thread_id}/messages",
        headers=ORIGIN,
        json={"role": "root", "content": "hello"},
    )
    assert bad_role.status_code == 422
    messages = await api_client.get(f"/api/v1/threads/{thread_id}/messages")
    assert messages.status_code == 200
    assert len(messages.json()) == 1
    assert messages.json()[0]["role"] == "user"

    # --- Skills with immutable versions -------------------------------------
    skill_create = await api_client.post(
        "/api/v1/skills",
        headers=ORIGIN,
        json={
            "slug": "web-recon",
            "name": "Web Recon",
            "description": "Reconnaissance guidance",
            "risk_level": "low",
            "tags": ["recon", "web"],
            "version": "1.0.0",
            "manifest": {
                "id": "web-recon",
                "name": "Web Recon",
                "risk_level": "low",
                "allowed_tools": ["shell.exec"],
                "tags": ["recon"],
            },
            "content": "# Web recon\nCheck headers and robots.txt.",
        },
    )
    assert skill_create.status_code == 201, skill_create.text
    skill = skill_create.json()
    assert skill["latest_version"]["version"] == "1.0.0"
    assert len(skill["latest_version"]["checksum"]) == 64
    duplicate_skill = await api_client.post(
        "/api/v1/skills",
        headers=ORIGIN,
        json={"slug": "web-recon", "name": "Duplicate"},
    )
    assert duplicate_skill.status_code == 409
    version_create = await api_client.post(
        f"/api/v1/skills/{skill['id']}/versions",
        headers=ORIGIN,
        json={
            "version": "1.1.0",
            "manifest": {"id": "web-recon", "name": "Web Recon", "risk_level": "low"},
            "content": "# Web recon v2\nAdded TLS notes.",
        },
    )
    assert version_create.status_code == 201, version_create.text
    duplicate_version = await api_client.post(
        f"/api/v1/skills/{skill['id']}/versions",
        headers=ORIGIN,
        json={"version": "1.1.0", "manifest": {}, "content": "dupe"},
    )
    assert duplicate_version.status_code == 409
    versions = await api_client.get(f"/api/v1/skills/{skill['id']}/versions")
    assert versions.status_code == 200
    assert {item["version"] for item in versions.json()} == {"1.0.0", "1.1.0"}
    filtered = await api_client.get("/api/v1/skills?tag=recon&risk_level=low")
    assert filtered.status_code == 200
    assert [item["slug"] for item in filtered.json()] == ["web-recon"]

    # --- Findings with validation, evidence, and ATT&CK metadata -----------
    technique = _technique_for("TA0043")
    finding_create = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/findings",
        headers=ORIGIN,
        json={
            "title": "Exposed admin panel",
            "severity": "high",
            "cvss": 8.1,
            "killchain_stage": "reconnaissance",
            "attack_tactic": "TA0043",
            "attack_technique": technique,
            "description": "Admin panel reachable from scope host",
            "evidence": [{"note": "password=hunter2 visible in response"}],
        },
    )
    assert finding_create.status_code == 201, finding_create.text
    finding = finding_create.json()
    assert finding["killchain_stage"] == "reconnaissance"
    assert finding["attack_technique"] == technique
    assert "hunter2" not in json.dumps(finding["evidence"])

    confirmed_without_evidence = await api_client.patch(
        f"/api/v1/findings/{finding['id']}",
        headers=ORIGIN,
        json={"status": "confirmed", "evidence": []},
    )
    assert confirmed_without_evidence.status_code == 422
    confirmed = await api_client.patch(
        f"/api/v1/findings/{finding['id']}",
        headers=ORIGIN,
        json={
            "status": "confirmed",
            "evidence": [{"artifact_id": str(UUID(int=7)), "note": "screenshot"}],
        },
    )
    assert confirmed.status_code == 404  # artifact must belong to the engagement
    confirmed = await api_client.patch(
        f"/api/v1/findings/{finding['id']}",
        headers=ORIGIN,
        json={"status": "confirmed", "evidence": [{"note": "curl transcript"}]},
    )
    assert confirmed.status_code == 200, confirmed.text
    assert confirmed.json()["status"] == "confirmed"
    assert confirmed.json()["verified_by"] == str(admin.user.id)
    false_positive_no_reason = await api_client.patch(
        f"/api/v1/findings/{finding['id']}",
        headers=ORIGIN,
        json={"status": "false_positive"},
    )
    assert false_positive_no_reason.status_code == 422
    false_positive = await api_client.patch(
        f"/api/v1/findings/{finding['id']}",
        headers=ORIGIN,
        json={"status": "false_positive", "false_positive_reason": "Simulated banner"},
    )
    assert false_positive.status_code == 200, false_positive.text
    invalid_stage = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/findings",
        headers=ORIGIN,
        json={
            "title": "Bad stage",
            "killchain_stage": "reconnaissance",
            "attack_tactic": "TA0001",
        },
    )
    assert invalid_stage.status_code == 422
    listed = await api_client.get(
        f"/api/v1/engagements/{engagement_id}/findings?severity=high&status=false_positive"
    )
    assert listed.status_code == 200
    assert [item["id"] for item in listed.json()] == [finding["id"]]

    event_types = await _event_types(database, engagement_id)
    assert "agent.chat.message" in event_types
    assert "finding.updated" in event_types


@pytest.mark.asyncio
async def test_approval_shell_and_mcp_flow(
    api_client: httpx.AsyncClient,
    app: Any,
    database: Database,
    create_account: Callable[..., Coroutine[Any, Any, CreatedUser]],
) -> None:
    admin = await create_account(email="workflow-approval-admin@example.com", roles=["admin"])
    approver = await create_account(email="workflow-approval-approver@example.com", roles=["admin"])
    await _login(api_client, admin)
    approver_client = httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://testserver",
        headers={"origin": "http://testserver"},
    )
    await approver_client.__aenter__()
    await _login(approver_client, approver)
    created = await _create_engagement(api_client)
    engagement_id = created["engagement"]["id"]

    shell_response = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/shell-sessions",
        headers=ORIGIN,
        json={"mode": "interactive"},
    )
    assert shell_response.status_code == 201, shell_response.text
    session_id = shell_response.json()["id"]

    # First high-impact attempt is denied and opens a pending approval.
    first = await api_client.post(
        f"/api/v1/shell-sessions/{session_id}/exec",
        headers=ORIGIN,
        json={"command": "rm -rf /workspace"},
    )
    assert first.status_code == 403
    assert first.json()["error"]["code"] == "approval_required"
    approval_id = first.json()["error"]["details"]["approval_id"]
    # Repeating the same attempt reuses the open approval (dedupe).
    second = await api_client.post(
        f"/api/v1/shell-sessions/{session_id}/exec",
        headers=ORIGIN,
        json={"command": "rm -rf /workspace"},
    )
    assert second.status_code == 403
    assert second.json()["error"]["details"]["approval_id"] == approval_id

    approvals = await api_client.get(
        f"/api/v1/engagements/{engagement_id}/approvals?status=pending"
    )
    assert approvals.status_code == 200
    assert [item["id"] for item in approvals.json()] == [approval_id]

    self_approval = await api_client.post(
        f"/api/v1/approvals/{approval_id}/decide",
        headers=ORIGIN,
        json={"decision": "approved", "reason": "self approval"},
    )
    assert self_approval.status_code == 403
    assert self_approval.json()["error"]["code"] == "self_approval_forbidden"

    deny_without_reason = await approver_client.post(
        f"/api/v1/approvals/{approval_id}/decide",
        headers=ORIGIN,
        json={"decision": "denied"},
    )
    assert deny_without_reason.status_code == 422

    approved = await approver_client.post(
        f"/api/v1/approvals/{approval_id}/decide",
        headers=ORIGIN,
        json={"decision": "approved", "reason": "authorized cleanup"},
    )
    assert approved.status_code == 200, approved.text
    assert approved.json()["status"] == "approved"
    assert approved.json()["decided_by"] == str(approver.user.id)
    decide_again = await approver_client.post(
        f"/api/v1/approvals/{approval_id}/decide",
        headers=ORIGIN,
        json={"decision": "denied", "reason": "late change"},
    )
    assert decide_again.status_code == 409

    # The approved record authorizes exactly one execution of the exact command.
    executed = await api_client.post(
        f"/api/v1/shell-sessions/{session_id}/exec",
        headers=ORIGIN,
        json={"command": "rm -rf /workspace", "approval_id": approval_id},
    )
    assert executed.status_code == 200, executed.text
    replay = await api_client.post(
        f"/api/v1/shell-sessions/{session_id}/exec",
        headers=ORIGIN,
        json={"command": "rm -rf /workspace", "approval_id": approval_id},
    )
    assert replay.status_code == 403
    assert replay.json()["error"]["code"] == "approval_required"

    # A mismatched command cannot consume an approval issued for another one.
    mismatch_request = await api_client.post(
        f"/api/v1/shell-sessions/{session_id}/exec",
        headers=ORIGIN,
        json={"command": "rm -rf /tmp/other"},
    )
    assert mismatch_request.status_code == 403
    mismatch_approval = mismatch_request.json()["error"]["details"]["approval_id"]
    approved_mismatch = await approver_client.post(
        f"/api/v1/approvals/{mismatch_approval}/decide",
        headers=ORIGIN,
        json={"decision": "approved"},
    )
    assert approved_mismatch.status_code == 200
    wrong_command = await api_client.post(
        f"/api/v1/shell-sessions/{session_id}/exec",
        headers=ORIGIN,
        json={"command": "rm -rf /tmp/different", "approval_id": mismatch_approval},
    )
    assert wrong_command.status_code == 403
    assert wrong_command.json()["error"]["code"] == "approval_required"

    # MCP tools marked requires_approval follow the same workflow.
    settings = get_settings()
    server_create = await api_client.post(
        "/api/v1/mcp-servers",
        headers=ORIGIN,
        json={
            "name": "workflow-mcp",
            "transport": "stdio",
            "config": {"command": ["echo", "mcp"]},
            "image": "sekira-sandbox:local",
            "tool_permissions": [
                {
                    "tool_name": "danger",
                    "permissions": ["execute"],
                    "requires_approval": True,
                    "target_allowlist": [],
                }
            ],
        },
    )
    assert server_create.status_code == 201, server_create.text
    server_id = UUID(server_create.json()["id"])
    runtime = SimulatedSandboxRuntime(settings)
    async with database.sessionmaker() as session:
        server = await get_mcp_server(session, server_id)
        with pytest.raises(AppError) as denied:
            await call_mcp_tool(
                session,
                engagement_id=UUID(engagement_id),
                server=server,
                tool_name="danger",
                arguments={"x": 1},
                runtime=runtime,
                secret_store=None,
                settings=settings,
                actor_type="user",
                actor_id=admin.user.id,
            )
        assert denied.value.code == "approval_required"
        mcp_approval_id = UUID(denied.value.details["approval_id"])
    async with database.sessionmaker() as session:
        approval = await load_approval(session, mcp_approval_id)
        await decide_approval(
            session,
            approval=approval,
            decision="approved",
            reason=None,
            actor_id=approver.user.id,
        )
        await session.commit()
    async with database.sessionmaker() as session:
        server = await get_mcp_server(session, server_id)
        result = await call_mcp_tool(
            session,
            engagement_id=UUID(engagement_id),
            server=server,
            tool_name="danger",
            arguments={"x": 1},
            runtime=runtime,
            secret_store=None,
            settings=settings,
            actor_type="user",
            actor_id=admin.user.id,
            approval_id=mcp_approval_id,
        )
        await session.commit()
        assert result["untrusted"] is True
        approval_row = await load_approval(session, mcp_approval_id)
        assert approval_row.consumed_at is not None

    await approver_client.aclose()
    event_types = await _event_types(database, engagement_id)
    assert "approval.requested" in event_types
    assert "approval.decided" in event_types


@pytest.mark.asyncio
async def test_playbooks_validation_gates_and_skills(
    api_client: httpx.AsyncClient,
    database: Database,
    create_account: Callable[..., Coroutine[Any, Any, CreatedUser]],
) -> None:
    admin = await create_account(email="workflow-playbook-admin@example.com", roles=["admin"])
    await _login(api_client, admin)
    created = await _create_engagement(api_client)
    engagement_id = created["engagement"]["id"]

    skill = await api_client.post(
        "/api/v1/skills",
        headers=ORIGIN,
        json={"slug": "tls-audit", "name": "TLS Audit", "version": "1.0.0"},
    )
    assert skill.status_code == 201, skill.text

    cycle_yaml = """
id: cycle-playbook
name: Cycle
steps:
  - id: one
    uses: internal:noop
    depends_on: [two]
  - id: two
    uses: internal:noop
    depends_on: [one]
"""
    cycle = await api_client.post(
        "/api/v1/playbooks",
        headers=ORIGIN,
        json={"yaml": cycle_yaml},
    )
    assert cycle.status_code == 422

    playbook_yaml = """
id: recon-playbook
version: 1
name: Recon Playbook
description: Skill guidance then record a finding
inputs: [target]
steps:
  - id: load-skill
    uses: skill:tls-audit
    with:
      target: "{{ inputs.target }}"
  - id: record-finding
    uses: internal:create_finding
    depends_on: [load-skill]
    with:
      title: "TLS issue on {{ inputs.target }}"
      severity: medium
      evidence:
        - note: "from playbook"
"""
    created_playbook = await api_client.post(
        "/api/v1/playbooks",
        headers=ORIGIN,
        json={"yaml": playbook_yaml},
    )
    assert created_playbook.status_code == 201, created_playbook.text
    playbook = created_playbook.json()
    assert playbook["slug"] == "recon-playbook"
    assert len(playbook["definition"]["steps"]) == 2
    duplicate = await api_client.post(
        "/api/v1/playbooks",
        headers=ORIGIN,
        json={"yaml": playbook_yaml},
    )
    assert duplicate.status_code == 409
    playbooks = await api_client.get("/api/v1/playbooks")
    assert playbooks.status_code == 200
    assert [item["slug"] for item in playbooks.json()] == ["recon-playbook"]

    missing_inputs = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/playbooks/recon-playbook/run",
        headers=ORIGIN,
        json={"inputs": {}},
    )
    assert missing_inputs.status_code == 422

    run_response = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/playbooks/recon-playbook/run",
        headers=ORIGIN,
        json={"inputs": {"target": "dummy.lab.test"}},
    )
    assert run_response.status_code == 201, run_response.text
    run = run_response.json()
    assert run["status"] == "succeeded", run
    assert [step["status"] for step in run["steps"]] == ["succeeded", "succeeded"]
    skill_step = next(step for step in run["steps"] if step["step_key"] == "load-skill")
    assert skill_step["output"]["skill_slug"] == "tls-audit"
    finding_step = next(step for step in run["steps"] if step["step_key"] == "record-finding")
    finding_id = finding_step["output"]["finding_id"]
    findings = await api_client.get(f"/api/v1/engagements/{engagement_id}/findings")
    assert finding_id in {item["id"] for item in findings.json()}

    gated_yaml = """
id: gated-playbook
name: Gated Playbook
inputs: [target]
steps:
  - id: gate
    uses: internal:noop
    approval_gate: true
  - id: after-gate
    uses: internal:create_finding
    depends_on: [gate]
    with:
      title: "Approved finding for {{ inputs.target }}"
      severity: low
"""
    gated = await api_client.post(
        "/api/v1/playbooks",
        headers=ORIGIN,
        json={"yaml": gated_yaml},
    )
    assert gated.status_code == 201, gated.text

    gated_run_response = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/playbooks/gated-playbook/run",
        headers=ORIGIN,
        json={"inputs": {"target": "dummy.lab.test"}},
    )
    assert gated_run_response.status_code == 201, gated_run_response.text
    gated_run = gated_run_response.json()
    assert gated_run["status"] == "waiting_approval"
    gate_step = next(step for step in gated_run["steps"] if step["step_key"] == "gate")
    assert gate_step["status"] == "waiting_approval"
    gate_approval_id = gate_step["approval_id"]
    assert gate_approval_id

    pending = await api_client.get(f"/api/v1/engagements/{engagement_id}/approvals?status=pending")
    assert gate_approval_id in {item["id"] for item in pending.json()}
    decide = await api_client.post(
        f"/api/v1/approvals/{gate_approval_id}/decide",
        headers=ORIGIN,
        json={"decision": "approved"},
    )
    assert decide.status_code == 200, decide.text
    resumed = await api_client.get(f"/api/v1/playbook-runs/{gated_run['id']}")
    assert resumed.status_code == 200
    assert resumed.json()["status"] == "succeeded"
    assert [step["status"] for step in resumed.json()["steps"]] == ["succeeded", "succeeded"]

    # Cancel a waiting run; pending steps become cancelled.
    second_gated = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/playbooks/gated-playbook/run",
        headers=ORIGIN,
        json={"inputs": {"target": "dummy.lab.test"}},
    )
    assert second_gated.status_code == 201
    cancel = await api_client.post(
        f"/api/v1/playbook-runs/{second_gated.json()['id']}/cancel",
        headers=ORIGIN,
    )
    assert cancel.status_code == 200, cancel.text
    assert cancel.json()["status"] == "cancelled"
    assert all(step["status"] == "cancelled" for step in cancel.json()["steps"])

    # Denying a gate fails the run and skips/fails dependent steps.
    third_gated = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/playbooks/gated-playbook/run",
        headers=ORIGIN,
        json={"inputs": {"target": "dummy.lab.test"}},
    )
    third_run = third_gated.json()
    third_gate = next(step for step in third_run["steps"] if step["step_key"] == "gate")
    deny = await api_client.post(
        f"/api/v1/approvals/{third_gate['approval_id']}/decide",
        headers=ORIGIN,
        json={"decision": "denied", "reason": "not authorized"},
    )
    assert deny.status_code == 200, deny.text
    denied_run = await api_client.get(f"/api/v1/playbook-runs/{third_run['id']}")
    assert denied_run.json()["status"] == "failed"

    # An approval requested by an internal step is a standalone decision: it
    # must not try to resume a step that already succeeded.
    request_approval_playbook = """
id: request-approval-playbook
name: Request Approval Playbook
steps:
  - id: ask
    uses: internal:request_approval
    with:
      target: dummy.lab.test
      rationale: future high-impact action
"""
    requested = await api_client.post(
        "/api/v1/playbooks",
        headers=ORIGIN,
        json={"yaml": request_approval_playbook},
    )
    assert requested.status_code == 201, requested.text
    requested_run = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/playbooks/request-approval-playbook/run",
        headers=ORIGIN,
        json={"inputs": {}},
    )
    assert requested_run.status_code == 201, requested_run.text
    assert requested_run.json()["status"] == "succeeded"
    ask_step = next(step for step in requested_run.json()["steps"] if step["step_key"] == "ask")
    standalone_approval = ask_step["output"]["approval_id"]
    decided_standalone = await api_client.post(
        f"/api/v1/approvals/{standalone_approval}/decide",
        headers=ORIGIN,
        json={"decision": "approved"},
    )
    assert decided_standalone.status_code == 200, decided_standalone.text
    assert decided_standalone.json()["status"] == "approved"
    still_done = await api_client.get(f"/api/v1/playbook-runs/{requested_run.json()['id']}")
    assert still_done.json()["status"] == "succeeded"

    event_types = await _event_types(database, engagement_id)
    assert "playbook.run.updated" in event_types
    assert "playbook.step.updated" in event_types


@pytest.mark.asyncio
async def test_traffic_artifacts_and_append_only(
    api_client: httpx.AsyncClient,
    database: Database,
    create_account: Callable[..., Coroutine[Any, Any, CreatedUser]],
) -> None:
    admin = await create_account(email="workflow-traffic-admin@example.com", roles=["admin"])
    await _login(api_client, admin)
    created = await _create_engagement(api_client)
    engagement_id = created["engagement"]["id"]

    content = b"hello evidence"
    digest = hashlib.sha256(content).hexdigest()
    upload = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/artifacts",
        headers=ORIGIN,
        json={
            "filename": "evidence.txt",
            "content_type": "text/plain",
            "content_base64": base64.b64encode(content).decode(),
        },
    )
    assert upload.status_code == 201, upload.text
    artifact = upload.json()
    assert artifact["sha256"] == digest
    assert artifact["size_bytes"] == len(content)
    download = await api_client.get(f"/api/v1/artifacts/{artifact['id']}/download")
    assert download.status_code == 200
    assert download.content == content
    assert download.headers["x-content-sha256"] == digest
    traversal = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/artifacts",
        headers=ORIGIN,
        json={
            "filename": "../escape.txt",
            "content_base64": base64.b64encode(b"x").decode(),
        },
    )
    assert traversal.status_code == 422
    bad_base64 = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/artifacts",
        headers=ORIGIN,
        json={"filename": "bad.bin", "content_base64": "not base64!!"},
    )
    assert bad_base64.status_code == 422

    traffic = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/traffic",
        headers=ORIGIN,
        json={
            "kind": "http",
            "method": "post",
            "host": "DUMMY.LAB.TEST",
            "path": "/login",
            "status_code": 401,
            "request_size": 120,
            "response_size": 512,
            "duration_ms": 42,
            "request_headers": {
                "Authorization": "Bearer supersecret",
                "X-Test": "kept",
            },
            "response_headers": {"Set-Cookie": "session=abc123"},
            "request_preview": "username=admin&password=hunter2",
            "response_preview": "invalid credentials",
            "metadata": {"token": "abc123", "note": "login attempt"},
            "req_artifact_id": artifact["id"],
        },
    )
    assert traffic.status_code == 201, traffic.text
    record = traffic.json()
    assert record["method"] == "POST"
    assert record["host"] == "dummy.lab.test"
    assert "supersecret" not in json.dumps(record["request_headers"])
    assert "abc123" not in json.dumps(record["response_headers"])
    assert "hunter2" not in record["metadata"]["request_preview"]
    assert record["metadata"]["token"] == "[REDACTED]"
    assert record["metadata"]["note"] == "login attempt"

    listed = await api_client.get(
        f"/api/v1/engagements/{engagement_id}/traffic?host=dummy.lab.test&method=POST&kind=http"
    )
    assert listed.status_code == 200
    assert [item["id"] for item in listed.json()] == [record["id"]]
    detail = await api_client.get(f"/api/v1/traffic/{record['id']}")
    assert detail.status_code == 200
    assert detail.json()["path"] == "/login"
    missing_artifact = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/traffic",
        headers=ORIGIN,
        json={"kind": "http", "pcap_artifact_id": str(uuid.uuid4())},
    )
    assert missing_artifact.status_code == 404

    # A future-month record lands in a dynamically created partition; triggers
    # cloned onto that partition must also reject mutation.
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
    future_id = future.json()["id"]

    # traffic_records is append-only: UPDATE and DELETE are rejected by trigger.
    async with database.sessionmaker() as session:
        with pytest.raises(DBAPIError):
            await session.execute(
                text("UPDATE traffic_records SET host = 'changed' WHERE id = :id"),
                {"id": record["id"]},
            )
        await session.rollback()
    async with database.sessionmaker() as session:
        with pytest.raises(DBAPIError):
            await session.execute(
                text("UPDATE traffic_records SET host = 'changed' WHERE id = :id"),
                {"id": future_id},
            )
        await session.rollback()
    async with database.sessionmaker() as session:
        with pytest.raises(DBAPIError):
            await session.execute(
                text("DELETE FROM traffic_records WHERE id = :id"), {"id": record["id"]}
            )
        await session.rollback()
    async with database.sessionmaker() as session:
        stored = (
            await session.execute(select(TrafficRecord).where(TrafficRecord.id == record["id"]))
        ).scalar_one()
        assert stored.host == "dummy.lab.test"

    async with database.sessionmaker() as session:
        actions = list(
            (
                await session.execute(
                    select(AuditLog.action).where(AuditLog.engagement_id == UUID(engagement_id))
                )
            ).scalars()
        )
    assert "artifact.create" in actions
    assert "artifact.download" in actions
    assert "traffic.create" in actions
    event_types = await _event_types(database, engagement_id)
    assert "traffic.record" in event_types


@pytest.mark.asyncio
async def test_agent_tools_and_rbac(
    api_client: httpx.AsyncClient,
    database: Database,
    create_account: Callable[..., Coroutine[Any, Any, CreatedUser]],
) -> None:
    admin = await create_account(email="workflow-tools-admin@example.com", roles=["admin"])
    viewer = await create_account(email="workflow-tools-viewer@example.com", roles=["viewer"])
    await _login(api_client, admin)
    created = await _create_engagement(api_client)
    engagement_id = UUID(created["engagement"]["id"])

    objective_response = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/objectives",
        headers=ORIGIN,
        json={"title": "Workflow tools objective", "target_stage": "reconnaissance"},
    )
    assert objective_response.status_code == 201, objective_response.text
    objective_id = UUID(objective_response.json()["id"])

    # --- Agent tools run through the service layer ---------------------------
    settings = get_settings()
    technique = _technique_for("TA0043")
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
            settings=settings,
            object_store=InMemoryObjectStore(),
        )

        async def call(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
            tool = TOOLS[name]
            validated = validate_tool_arguments(tool, arguments)
            return await tool.handler(session, context, validated)

        with pytest.raises(AppError) as missing_skill:
            await call("skill.load", {"slug": "missing-skill"})
        assert missing_skill.value.code == "not_found"

        finding = await call(
            "finding.create",
            {
                "title": "Agent finding",
                "severity": "high",
                "killchain_stage": "reconnaissance",
                "attack_technique": technique,
                "evidence": [{"note": "tool output"}],
            },
        )
        finding_id = finding["finding_id"]
        updated = await call(
            "finding.update",
            {"finding_id": finding_id, "status": "confirmed", "severity": "critical"},
        )
        assert updated["status"] == "confirmed"

        artifact = await call(
            "artifact.store",
            {
                "filename": "agent.txt",
                "content_type": "text/plain",
                "content_base64": base64.b64encode(b"agent artifact").decode(),
            },
        )
        assert artifact["size_bytes"] == len(b"agent artifact")

        traffic = await call(
            "traffic.record",
            {
                "kind": "http",
                "method": "GET",
                "host": "dummy.lab.test",
                "path": "/agent",
                "status_code": 200,
                "response_preview": "password=agentsecret",
            },
        )
        assert traffic["traffic_id"] > 0

        approval = await call(
            "approval.request",
            {
                "subject_type": "agent_action",
                "subject_id": "workflow-tool-test",
                "action": "shell.exec",
                "target": "rm",
                "arguments": {"command": "rm -rf /workspace"},
                "risk_level": "high",
            },
        )
        assert approval["status"] == "pending"

        transition = await call(
            "killchain.transition",
            {
                "to_stage": "resource_development",
                "attack_technique": _technique_for("TA0042"),
            },
        )
        assert transition["from_stage"] == "reconnaissance"
        assert transition["to_stage"] == "resource_development"
        assert objective.target_stage.value == "resource_development"

        progress = await call("objective.update_progress", {"progress": 0.5})
        assert progress["progress"] == 0.5
        await session.commit()

    catalog_names = set(TOOLS)
    assert {
        "skill.load",
        "playbook.run",
        "finding.create",
        "finding.update",
        "artifact.store",
        "traffic.record",
        "approval.request",
        "killchain.transition",
        "objective.update_progress",
    } <= catalog_names

    async with database.sessionmaker() as session:
        finding_row = await session.get(Finding, UUID(finding_id))
        assert finding_row is not None and finding_row.status == "confirmed"
        approval_rows = list((await session.execute(select(Approval))).scalars())
        assert any(row.subject_id == "workflow-tool-test" for row in approval_rows)

    # --- Viewer RBAC: reads allowed, writes denied ---------------------------
    member = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/members",
        headers=ORIGIN,
        json={"email": viewer.user.email, "role": "viewer"},
    )
    assert member.status_code == 201, member.text
    await _logout(api_client)
    await _login(api_client, viewer)

    for path in (
        f"/api/v1/engagements/{engagement_id}/threads",
        f"/api/v1/engagements/{engagement_id}/findings",
        f"/api/v1/engagements/{engagement_id}/traffic",
        f"/api/v1/engagements/{engagement_id}/approvals",
        f"/api/v1/engagements/{engagement_id}/artifacts",
        "/api/v1/skills",
        "/api/v1/playbooks",
    ):
        response = await api_client.get(path)
        assert response.status_code == 200, (path, response.text)

    denied_writes = [
        (
            "post",
            f"/api/v1/engagements/{engagement_id}/threads",
            {"title": "viewer thread"},
        ),
        (
            "post",
            f"/api/v1/engagements/{engagement_id}/findings",
            {"title": "viewer finding"},
        ),
        (
            "post",
            f"/api/v1/engagements/{engagement_id}/traffic",
            {"kind": "http", "host": "dummy.lab.test"},
        ),
        ("post", "/api/v1/skills", {"slug": "viewer-skill", "name": "Viewer"}),
        (
            "post",
            "/api/v1/playbooks",
            {
                "definition": {
                    "id": "viewer-playbook",
                    "steps": [{"id": "one", "uses": "internal:noop"}],
                }
            },
        ),
        (
            "post",
            f"/api/v1/engagements/{engagement_id}/playbooks/recon-playbook/run",
            {"inputs": {}},
        ),
    ]
    for method, path, body in denied_writes:
        response = await getattr(api_client, method)(path, headers=ORIGIN, json=body)
        assert response.status_code == 403, (path, response.text)

    # Approval decisions require write access.
    async with database.sessionmaker() as session:
        approval = await load_approval(session, UUID(approval["approval_id"]))
    decision = await api_client.post(
        f"/api/v1/approvals/{approval.id}/decide",
        headers=ORIGIN,
        json={"decision": "approved"},
    )
    assert decision.status_code == 403


@pytest.mark.asyncio
async def test_traffic_partition_retention(
    api_client: httpx.AsyncClient,
    database: Database,
    create_account: Callable[..., Coroutine[Any, Any, CreatedUser]],
) -> None:
    admin = await create_account(email="workflow-partition-admin@example.com", roles=["admin"])
    await _login(api_client, admin)
    created = await _create_engagement(api_client)
    engagement_id = created["engagement"]["id"]

    async with database.sessionmaker() as session:
        await session.execute(
            text(
                "CREATE TABLE traffic_records_202001 PARTITION OF traffic_records "
                "FOR VALUES FROM ('2020-01-01T00:00:00Z') TO ('2020-02-01T00:00:00Z')"
            )
        )
        await session.execute(
            text(
                "INSERT INTO traffic_records (engagement_id, kind, host, started_at) "
                "VALUES (:engagement_id, 'http', 'old.lab.test', '2020-01-15T00:00:00Z')"
            ),
            {"engagement_id": UUID(engagement_id)},
        )
        await session.commit()

    await run_event_maintenance(database, get_settings())

    async with database.sessionmaker() as session:
        expired = (
            await session.execute(text("SELECT to_regclass('public.traffic_records_202001')"))
        ).scalar_one()
        assert expired is None
        # A current/future partition remains available for new records.
        current = (
            await session.execute(
                text(
                    "SELECT to_regclass('public.traffic_records_' || "
                    "to_char(date_trunc('month', now()), 'YYYYMM'))"
                )
            )
        ).scalar_one()
        assert current is not None


@pytest.mark.asyncio
async def test_approval_expiry_and_artifact_limits(
    api_client: httpx.AsyncClient,
    database: Database,
    create_account: Callable[..., Coroutine[Any, Any, CreatedUser]],
) -> None:
    admin = await create_account(email="workflow-expiry-admin@example.com", roles=["admin"])
    await _login(api_client, admin)
    created = await _create_engagement(api_client)
    engagement_id = UUID(created["engagement"]["id"])

    with pytest.raises(AppError) as bad_ttl:
        decode_artifact_content("aGVsbG8=", max_bytes=2)
    assert bad_ttl.value.code == "payload_too_large"
    with pytest.raises(AppError) as bad_b64:
        decode_artifact_content("not-base64!!", max_bytes=10)
    assert bad_b64.value.code == "validation_error"

    async with database.sessionmaker() as session:
        with pytest.raises(AppError) as invalid_ttl:
            await create_approval(
                session,
                engagement_id=engagement_id,
                subject_type="test",
                subject_id="ttl-check",
                action="test.action",
                ttl_seconds=0,
            )
        assert invalid_ttl.value.code == "validation_error"

        approval = await create_approval(
            session,
            engagement_id=engagement_id,
            subject_type="test",
            subject_id="expiry-check",
            action="test.action",
            arguments={"password": "hunter2"},
            ttl_seconds=1,
        )
        # Arguments are redacted in storage and fingerprinting.
        assert approval.arguments == {"password": "[REDACTED]"}
        await decide_approval(
            session,
            approval=approval,
            decision="approved",
            reason=None,
            actor_id=admin.user.id,
        )
        approval.expires_at = datetime.now(UTC) - timedelta(seconds=5)
        await session.flush()
        with pytest.raises(AppError) as expired:
            await consume_approval(
                session,
                approval=approval,
                subject_type="test",
                subject_id="expiry-check",
                action="test.action",
                arguments={"password": "hunter2"},
            )
        assert expired.value.code == "approval_required"
        assert approval.status == "expired"
        assert approval.consumed_at is None

        pending = await create_approval(
            session,
            engagement_id=engagement_id,
            subject_type="test",
            subject_id="stale-check",
            action="test.action",
            ttl_seconds=60,
        )
        pending.expires_at = datetime.now(UTC) - timedelta(seconds=1)
        await session.flush()
        assert approval_is_expired(pending)
        expired_count = await expire_stale_approvals(session, engagement_id=engagement_id)
        assert expired_count >= 1
        await session.commit()
        reloaded = await load_approval(session, pending.id)
        assert reloaded.status == "expired"
