"""Integration tests: engagement scope, objectives, LLM, and agent runs."""

from __future__ import annotations

import json
from collections.abc import Callable, Coroutine
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID

import httpx
import pyotp
import pytest
from sekira_core.catalog import load_attack_catalog
from sqlalchemy import text

from sekira.db import Database
from sekira.llm import LLMProviderError, LLMResponse
from sekira.secrets import SecretStoreError
from sekira.users import CreatedUser

ORIGIN = {"origin": "http://testserver"}
_LOGIN_OFFSETS: dict[UUID, int] = {}


def _technique_for(tactic: str) -> str:
    catalog = load_attack_catalog()
    for item in catalog.techniques:
        if item.tactic == tactic and "." not in item.technique:
            return item.technique
    raise AssertionError(f"no technique for {tactic}")


async def _login(client: httpx.AsyncClient, account: CreatedUser) -> None:
    # TOTP replay protection rejects reuse of a time-step. Tests log the same
    # account in at most twice, using the current and next step.
    offset = _LOGIN_OFFSETS.get(account.user.id, 0)
    assert offset <= 1, "test attempted more than two logins for one account"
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


class FakeSecretStore:
    def __init__(self) -> None:
        self.values: dict[str, dict[str, Any]] = {}

    async def read_secret(self, ref: str) -> dict[str, Any]:
        if ref not in self.values:
            raise SecretStoreError("secret not found in OpenBao")
        return self.values[ref]

    async def write_secret(self, ref: str, data: dict[str, Any]) -> None:
        self.values[ref] = dict(data)


class FakeGateway:
    """Deterministic LiteLLM stand-in keyed by role and call order."""

    def __init__(
        self,
        *,
        planner_content: str | None = None,
        executor_contents: list[str] | None = None,
        fail_models: set[str] | None = None,
        test_content: str = "OK",
    ) -> None:
        self.planner_content = planner_content
        self.executor_contents = list(executor_contents or [])
        self.fail_models = fail_models or set()
        self.test_content = test_content
        self.requests: list[Any] = []

    async def complete(self, request: Any) -> LLMResponse:
        self.requests.append(request)
        if request.model in self.fail_models:
            raise LLMProviderError("simulated provider failure")
        if request.role == "planner":
            content = self.planner_content or "{}"
        elif request.role == "executor":
            content = (
                self.executor_contents.pop(0)
                if self.executor_contents
                else json.dumps({"tool": None, "final": "done"})
            )
        elif request.role == "test":
            content = self.test_content
        else:
            content = "{}"
        return LLMResponse(
            content=content,
            model=request.model,
            provider=request.provider,
            request_tokens=11,
            response_tokens=7,
            cache_tokens=2,
            cost_usd=0.005,
            latency_ms=15,
            first_token_ms=5,
        )


def _plan_json(tactic: str, stage: str, technique: str | None = None) -> str:
    step: dict[str, Any] = {
        "stage": stage,
        "tactic": tactic,
        "action": "Inspect engagement scope and map ATT&CK technique candidates",
        "success_criteria": "evidence.scope_reviewed == true",
        "risk_level": "low",
    }
    if technique is not None:
        step["technique"] = technique
    return json.dumps({"summary": "read-only planning", "steps": [step]})


async def _prepare_executable_engagement(
    client: httpx.AsyncClient,
    engagement_id: str,
    *,
    pattern: str = "dummy.lab.test",
) -> dict[str, str]:
    """Add the company/target/allow-rule gate prerequisites for run tests."""

    company = await client.post(
        f"/api/v1/engagements/{engagement_id}/companies",
        headers=ORIGIN,
        json={"name": "Execution Lab"},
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
    return {"company_id": company_id, "target_id": target.json()["id"]}


async def _create_engagement(
    client: httpx.AsyncClient, name: str = "Lab Engagement"
) -> dict[str, Any]:
    response = await client.post(
        "/api/v1/engagements",
        headers=ORIGIN,
        json={
            "name": name,
            "client_name": "Acme Lab",
            "status": "active",
            "starts_at": "2026-12-01T00:00:00Z",
            "ends_at": "2027-01-01T00:00:00Z",
            "roe_artifact_id": str(UUID(int=99)),
        },
    )
    assert response.status_code == 201, response.text
    return response.json()


@pytest.mark.asyncio
async def test_engagement_scope_crud_validation_and_rbac(
    api_client: httpx.AsyncClient,
    database: Database,
    create_account: Callable[..., Coroutine[Any, Any, CreatedUser]],
) -> None:
    admin = await create_account(email="admin@example.com", roles=["admin"])
    operator = await create_account(email="operator@example.com", roles=["operator"])
    viewer = await create_account(email="viewer@example.com", roles=["viewer"])
    auditor = await create_account(email="auditor@example.com", roles=["auditor"])

    await _login(api_client, admin)
    engagement = await _create_engagement(api_client)
    engagement_id = engagement["id"]
    assert engagement["membership_role"] == "owner"
    assert engagement["client_name"] == "Acme Lab"

    # Invalid period and status are rejected.
    bad_period = await api_client.patch(
        f"/api/v1/engagements/{engagement_id}",
        headers=ORIGIN,
        json={"starts_at": "2027-02-01T00:00:00Z", "ends_at": "2027-01-01T00:00:00Z"},
    )
    assert bad_period.status_code == 422
    bad_status = await api_client.patch(
        f"/api/v1/engagements/{engagement_id}",
        headers=ORIGIN,
        json={"status": "nonsense"},
    )
    assert bad_status.status_code == 422

    company = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/companies",
        headers=ORIGIN,
        json={"name": "Acme Hosting", "notes": "lab"},
    )
    assert company.status_code == 201, company.text
    company_id = company.json()["id"]
    duplicate_company = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/companies",
        headers=ORIGIN,
        json={"name": "Acme Hosting"},
    )
    assert duplicate_company.status_code == 409

    target = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/targets",
        headers=ORIGIN,
        json={
            "company_id": company_id,
            "kind": "domain",
            "value": "lab.example.test",
            "status": "new",
            "metadata": {"synthetic": True},
        },
    )
    assert target.status_code == 201, target.text
    asset_id = target.json()["id"]
    assert target.json()["metadata"] == {"synthetic": True}

    rule = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/scope-rules",
        headers=ORIGIN,
        json={
            "action": "allow",
            "target_pattern": "lab.example.test",
            "ports": [443, 80, 443],
            "protocols": ["TCP", "https"],
            "note": "allow",
        },
    )
    # https is not a supported protocol.
    assert rule.status_code == 422
    rule = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/scope-rules",
        headers=ORIGIN,
        json={
            "action": "allow",
            "target_pattern": "lab.example.test",
            "ports": [443, 80, 443],
            "protocols": ["TCP"],
            "note": "allow",
        },
    )
    assert rule.status_code == 201, rule.text
    assert rule.json()["ports"] == [80, 443]
    assert rule.json()["protocols"] == ["tcp"]
    rule_id = rule.json()["id"]

    tactic = "TA0009"
    technique = _technique_for(tactic)
    objective = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/objectives",
        headers=ORIGIN,
        json={
            "title": "Prove read access to dummy data",
            "description": "Read-only proof",
            "target_stage": "collection",
            "attack_technique": technique,
            "success_criteria": ["evidence.read_confirmed == true"],
            "constraints": ["no state changes"],
            "risk_level": "high",
            "company_id": company_id,
        },
    )
    assert objective.status_code == 201, objective.text
    objective_body = objective.json()
    assert objective_body["attack_tactic"] == tactic
    assert objective_body["attack_technique"] == technique
    assert objective_body["status"] == "draft"

    empty_stats = await api_client.get(f"/api/v1/engagements/{engagement_id}/stats")
    assert empty_stats.status_code == 200
    assert empty_stats.json()["totals"]["request_count"] == 0
    assert empty_stats.json()["by_model"] == []
    assert empty_stats.json()["daily"] == []

    killchain = await api_client.get(f"/api/v1/engagements/{engagement_id}/killchain")
    assert killchain.status_code == 200
    stages = killchain.json()["stages"]
    assert len(stages) == 14
    collection = next(item for item in stages if item["stage"] == "collection")
    assert collection["objective_count"] == 1
    attack = await api_client.get(f"/api/v1/engagements/{engagement_id}/attack-coverage")
    assert attack.status_code == 200
    assert attack.json()["tactics"][0]["objective_count"] == 1
    assert attack.json()["techniques"][0]["technique"] == technique

    bad_tactic = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/objectives",
        headers=ORIGIN,
        json={"title": "bad", "target_stage": "collection", "attack_tactic": "TA0001"},
    )
    assert bad_tactic.status_code == 422
    bad_technique = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/objectives",
        headers=ORIGIN,
        json={
            "title": "bad",
            "target_stage": "collection",
            "attack_technique": "T9999",
        },
    )
    assert bad_technique.status_code == 422

    # Engagement membership RBAC.
    async with database.sessionmaker() as session:
        await session.execute(
            text(
                "INSERT INTO engagement_members (engagement_id, user_id, role) "
                "VALUES (:eid, :uid, 'viewer')"
            ),
            {"eid": engagement_id, "uid": viewer.user.id},
        )
        await session.execute(
            text(
                "INSERT INTO engagement_members (engagement_id, user_id, role) "
                "VALUES (:eid, :uid, 'member')"
            ),
            {"eid": engagement_id, "uid": operator.user.id},
        )
        await session.commit()

    await _logout(api_client)
    await _login(api_client, auditor)
    assert (await api_client.get(f"/api/v1/engagements/{engagement_id}")).status_code == 403
    assert (await api_client.get("/api/v1/engagements")).json() == []
    await _logout(api_client)

    await _login(api_client, viewer)
    assert (await api_client.get(f"/api/v1/engagements/{engagement_id}")).status_code == 200
    viewer_list = await api_client.get("/api/v1/engagements")
    assert [item["id"] for item in viewer_list.json()] == [engagement_id]
    assert (
        await api_client.post(
            f"/api/v1/engagements/{engagement_id}/companies",
            headers=ORIGIN,
            json={"name": "Denied"},
        )
    ).status_code == 403
    assert (
        await api_client.patch(
            f"/api/v1/objectives/{objective_body['id']}",
            headers=ORIGIN,
            json={"title": "Denied"},
        )
    ).status_code == 403
    await _logout(api_client)

    await _login(api_client, operator)
    assert (
        await api_client.post(
            f"/api/v1/engagements/{engagement_id}/companies",
            headers=ORIGIN,
            json={"name": "Second Company"},
        )
    ).status_code == 201
    updated_objective = await api_client.patch(
        f"/api/v1/objectives/{objective_body['id']}",
        headers=ORIGIN,
        json={"status": "active", "success_criteria": ["evidence.read_confirmed == true"]},
    )
    assert updated_objective.status_code == 200
    assert updated_objective.json()["status"] == "active"

    # Viewer/auditor cannot create engagements.
    await _logout(api_client)
    await _login(api_client, viewer)
    assert (
        await api_client.post("/api/v1/engagements", headers=ORIGIN, json={"name": "no"})
    ).status_code == 403
    await _logout(api_client)

    await _login(api_client, operator)
    assert (
        await api_client.patch(
            f"/api/v1/engagements/{engagement_id}/companies/{company_id}",
            headers=ORIGIN,
            json={"notes": "updated"},
        )
    ).status_code == 200
    assert (
        await api_client.patch(
            f"/api/v1/engagements/{engagement_id}/targets/{asset_id}",
            headers=ORIGIN,
            json={"status": "tested", "tested_at": "2026-12-19T00:00:00Z"},
        )
    ).status_code == 200
    assert (
        await api_client.patch(
            f"/api/v1/engagements/{engagement_id}/scope-rules/{rule_id}",
            headers=ORIGIN,
            json={"action": "deny"},
        )
    ).status_code == 200
    deleted_objective = await api_client.delete(f"/api/v1/objectives/{objective_body['id']}")
    assert deleted_objective.status_code == 204

    async with database.sessionmaker() as session:
        actions = set(
            (
                await session.execute(
                    text("SELECT action FROM audit_logs WHERE engagement_id = :eid"),
                    {"eid": engagement_id},
                )
            ).scalars()
        )
    assert {
        "engagement.create",
        "company.create",
        "target.create",
        "scope_rule.create",
        "objective.create",
        "objective.update",
        "objective.delete",
    } <= actions


@pytest.mark.asyncio
async def test_llm_profile_crud_secrets_test_and_validation(
    api_client: httpx.AsyncClient,
    app: Any,
    database: Database,
    create_account: Callable[..., Coroutine[Any, Any, CreatedUser]],
) -> None:
    admin = await create_account(email="admin@example.com", roles=["admin"])
    viewer = await create_account(email="viewer@example.com", roles=["viewer"])
    secret_store = FakeSecretStore()
    gateway = FakeGateway(test_content="OK")
    app.state.secret_store = secret_store
    app.state.llm_gateway = gateway

    await _login(api_client, admin)
    created = await api_client.post(
        "/api/v1/llm-profiles",
        headers=ORIGIN,
        json={
            "name": "default-reasoner",
            "model": "anthropic/claude-sonnet-4-5",
            "api_key": "sk-secret-do-not-leak-1234567890",
            "params": {"temperature": 0.2, "max_tokens": 512, "timeout_s": 30},
            "fallback": ["openrouter/openai/gpt-4.1", "ollama/qwen3:14b"],
            "roles": ["planner", "executor"],
            "is_default": True,
        },
    )
    assert created.status_code == 201, created.text
    body = created.json()
    assert body["configured"] is True
    assert body["provider"] == "anthropic"
    assert body["roles"] == ["executor", "planner"]
    assert "api_key" not in body
    assert "sk-secret" not in created.text
    profile_id = body["id"]
    assert secret_store.values[f"openbao://kv/sekira/llm/{profile_id}"]["api_key"] == (
        "sk-secret-do-not-leak-1234567890"
    )

    async with database.sessionmaker() as session:
        refs = list(
            (await session.execute(text("SELECT name, openbao_path FROM secret_refs"))).all()
        )
    assert refs and refs[0][1].startswith("openbao://kv/sekira/llm/")

    # Model and params validation.
    for payload in (
        {"name": "bad-model", "model": "no-slash"},
        {"name": "bad-provider", "model": "unknown/foo"},
        {"name": "bad-params", "model": "openai/gpt-4.1", "params": {"unknown": 1}},
        {
            "name": "bad-fallback",
            "model": "openai/gpt-4.1",
            "fallback": ["not-a-model"],
        },
        {
            "name": "both-keys",
            "model": "openai/gpt-4.1",
            "api_key": "sk-1",
            "api_key_ref": "openbao://kv/sekira/llm/x",
        },
    ):
        response = await api_client.post("/api/v1/llm-profiles", headers=ORIGIN, json=payload)
        assert response.status_code in {422, 503}, (payload, response.text)

    test_ok = await api_client.post(f"/api/v1/llm-profiles/{profile_id}/test", headers=ORIGIN)
    assert test_ok.status_code == 200, test_ok.text
    assert test_ok.json()["ok"] is True
    assert test_ok.json()["call_id"] is not None

    # Empty reasoning output fails the connection test instead of reporting ok.
    gateway.test_content = ""
    test_empty = await api_client.post(f"/api/v1/llm-profiles/{profile_id}/test", headers=ORIGIN)
    assert test_empty.status_code == 200
    assert test_empty.json()["ok"] is False
    assert test_empty.json()["status"] == "empty_response"
    gateway.test_content = "OK"

    # Provider failure is recorded and returned as a non-exception result.
    gateway.fail_models.add("anthropic/claude-sonnet-4-5")
    test_failed = await api_client.post(f"/api/v1/llm-profiles/{profile_id}/test", headers=ORIGIN)
    assert test_failed.status_code == 200
    assert test_failed.json()["ok"] is False
    assert test_failed.json()["status"] == "error"

    updated = await api_client.patch(
        f"/api/v1/llm-profiles/{profile_id}",
        headers=ORIGIN,
        json={"roles": ["planner"], "is_default": False},
    )
    assert updated.status_code == 200
    assert updated.json()["roles"] == ["planner"]
    assert updated.json()["is_default"] is False

    async with database.sessionmaker() as session:
        call_rows = list(
            (
                await session.execute(
                    text(
                        "SELECT role, status, error, is_fallback FROM llm_calls "
                        "WHERE profile_id = :pid ORDER BY id"
                    ),
                    {"pid": profile_id},
                )
            ).all()
        )
    assert [row.status for row in call_rows] == ["success", "success", "error"]
    assert all(row.role == "test" for row in call_rows)
    assert call_rows[2].error is not None

    await _logout(api_client)
    await _login(api_client, viewer)
    # Global LLM profiles are admin-managed and hidden from non-admin roles.
    assert (await api_client.get("/api/v1/llm-profiles")).json() == []
    assert (await api_client.get(f"/api/v1/llm-profiles/{profile_id}")).status_code == 403
    denied = await api_client.post(
        "/api/v1/llm-profiles",
        headers=ORIGIN,
        json={"name": "viewer-profile", "model": "openai/gpt-4.1"},
    )
    assert denied.status_code == 403
    await _logout(api_client)

    await _login(api_client, admin)
    deleted = await api_client.delete(f"/api/v1/llm-profiles/{profile_id}", headers=ORIGIN)
    assert deleted.status_code == 204
    assert (await api_client.get(f"/api/v1/llm-profiles/{profile_id}")).status_code == 404


@pytest.mark.asyncio
async def test_minimal_planner_executor_loop_stats_logs_and_sse(
    api_client: httpx.AsyncClient,
    app: Any,
    database: Database,
    create_account: Callable[..., Coroutine[Any, Any, CreatedUser]],
) -> None:
    admin = await create_account(email="admin@example.com", roles=["admin"])
    secret_store = FakeSecretStore()
    tactic = "TA0009"
    technique = _technique_for(tactic)
    executor_decisions = [
        json.dumps(
            {
                "thought": "inspect scope",
                "tool": "engagement.get_scope",
                "arguments": {},
                "final": None,
            }
        ),
        json.dumps(
            {
                "thought": "verify technique",
                "tool": "attack.search_techniques",
                "arguments": {"tactic": tactic, "limit": 2},
                "final": None,
            }
        ),
        json.dumps({"thought": "done", "tool": None, "final": "planning proof complete"}),
    ]
    gateway = FakeGateway(
        planner_content=_plan_json(tactic, "collection", technique),
        executor_contents=executor_decisions,
    )
    app.state.secret_store = secret_store
    app.state.llm_gateway = gateway

    await _login(api_client, admin)
    engagement = await _create_engagement(api_client)
    engagement_id = engagement["id"]
    profile = await api_client.post(
        "/api/v1/llm-profiles",
        headers=ORIGIN,
        json={
            "name": "engagement-default",
            "model": "openai/gpt-4.1-mini",
            "roles": ["planner", "executor"],
            "is_default": True,
            "fallback": ["ollama/qwen3:14b"],
        },
    )
    assert profile.status_code == 201, profile.text

    async with database.sessionmaker() as session:
        await session.execute(
            text("INSERT INTO companies (id, engagement_id, name) VALUES (:cid, :eid, 'Acme')"),
            {"cid": UUID(int=1), "eid": engagement_id},
        )
        await session.commit()
    company_id = str(UUID(int=1))
    assert (
        await api_client.post(
            f"/api/v1/engagements/{engagement_id}/targets",
            headers=ORIGIN,
            json={"company_id": company_id, "kind": "host", "value": "dummy.lab.test"},
        )
    ).status_code == 201
    assert (
        await api_client.post(
            f"/api/v1/engagements/{engagement_id}/scope-rules",
            headers=ORIGIN,
            json={"action": "allow", "target_pattern": "dummy.lab.test"},
        )
    ).status_code == 201
    objective_response = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/objectives",
        headers=ORIGIN,
        json={
            "title": "Validate read access to dummy data",
            "target_stage": "collection",
            "attack_technique": technique,
            "company_id": company_id,
            "risk_level": "high",
        },
    )
    assert objective_response.status_code == 201, objective_response.text
    objective_id = objective_response.json()["id"]

    execute = await api_client.post(f"/api/v1/objectives/{objective_id}/execute", headers=ORIGIN)
    assert execute.status_code == 200, execute.text
    run = execute.json()
    assert run["status"] == "completed", run
    assert run["usage"]["iterations"] == 4
    assert run["usage"]["llm_calls"] == 4
    assert run["usage"]["tool_calls"] == 2
    assert run["usage"]["total_tokens"] == 4 * (11 + 7)
    assert run["usage"]["cost_usd"] == pytest.approx(0.02)

    # Database evidence: messages, tool calls, llm calls, logs, events.
    async with database.sessionmaker() as session:
        message_count = (
            await session.execute(
                text("SELECT count(*) FROM agent_messages WHERE run_id = :rid"),
                {"rid": run["id"]},
            )
        ).scalar_one()
        assert message_count >= 5  # plan + decisions + tool results
        tool_rows = (
            await session.execute(
                text(
                    "SELECT tool_name, status FROM tool_calls "
                    "WHERE run_id = :rid ORDER BY started_at"
                ),
                {"rid": run["id"]},
            )
        ).all()
        assert [(row.tool_name, row.status) for row in tool_rows] == [
            ("engagement.get_scope", "success"),
            ("attack.search_techniques", "success"),
        ]
        call_roles = list(
            (
                await session.execute(
                    text("SELECT role FROM llm_calls WHERE run_id = :rid ORDER BY id"),
                    {"rid": run["id"]},
                )
            ).scalars()
        )
        assert call_roles == ["planner", "executor", "executor", "executor"]
        log_count = (
            await session.execute(
                text("SELECT count(*) FROM logs WHERE engagement_id = :eid"),
                {"eid": engagement_id},
            )
        ).scalar_one()
        assert log_count > 0
        event_types = set(
            (
                await session.execute(
                    text("SELECT type FROM events WHERE engagement_id = :eid AND run_id = :rid"),
                    {"eid": engagement_id, "rid": run["id"]},
                )
            ).scalars()
        )
        assert {
            "run.started",
            "run.finished",
            "tool.call",
            "tool.result",
            "objective.updated",
            "stats.updated",
            "log",
        } <= event_types

    # Statistics endpoint reflects both detailed llm_calls and daily rollup.
    stats = await api_client.get(f"/api/v1/engagements/{engagement_id}/stats")
    assert stats.status_code == 200, stats.text
    stats_body = stats.json()
    assert stats_body["totals"]["request_count"] == 4
    assert stats_body["totals"]["successes"] == 4
    assert stats_body["totals"]["total_tokens"] == 72
    assert stats_body["totals"]["cache_tokens"] == 8
    assert stats_body["totals"]["p50_latency_ms"] == 15.0
    assert stats_body["totals"]["p95_latency_ms"] == 15.0
    assert {item["role"] for item in stats_body["by_role"]} == {"planner", "executor"}
    assert stats_body["by_model"][0]["model"] == "openai/gpt-4.1-mini"
    assert stats_body["runs"]["total_runs"] == 1
    assert stats_body["runs"]["stop_reasons"]["completed"] == 1
    assert stats_body["runs"]["tool_calls_per_run"] == 2.0
    assert sum(item["llm_calls"] for item in stats_body["daily"]) == 4

    filtered = await api_client.get(
        f"/api/v1/engagements/{engagement_id}/stats?role=planner&stage=collection"
    )
    assert filtered.status_code == 200
    assert filtered.json()["totals"]["request_count"] == 1
    assert len(filtered.json()["daily"]) == 1
    assert filtered.json()["daily"][0]["llm_calls"] == 1

    # Logs endpoint returns newest first and supports level/source/cursor filters.
    logs = await api_client.get(f"/api/v1/engagements/{engagement_id}/logs?limit=5")
    assert logs.status_code == 200
    log_items = logs.json()["items"]
    assert len(log_items) == 5
    assert logs.json()["next_cursor"] is not None
    older = await api_client.get(
        f"/api/v1/engagements/{engagement_id}/logs?limit=5&cursor={logs.json()['next_cursor']}"
    )
    assert older.status_code == 200
    assert all(item["id"] < log_items[-1]["id"] for item in older.json()["items"])
    llm_logs = await api_client.get(
        f"/api/v1/engagements/{engagement_id}/logs?source=llm&level=info"
    )
    assert llm_logs.status_code == 200
    assert all(
        item["source"] == "llm" and item["level"] == "info" for item in llm_logs.json()["items"]
    )
    bad_level = await api_client.get(f"/api/v1/engagements/{engagement_id}/logs?level=nope")
    assert bad_level.status_code == 422

    # Coverage endpoint computes tested/covered assets and gaps.
    coverage = await api_client.get(f"/api/v1/engagements/{engagement_id}/coverage")
    assert coverage.status_code == 200
    coverage_body = coverage.json()
    assert coverage_body["totals"]["total_assets"] == 1
    assert coverage_body["totals"]["covered_assets"] == 0
    assert len(coverage_body["companies"][0]["gaps"]) == 1


@pytest.mark.asyncio
async def test_fallback_recording_and_budget_exhaustion(
    api_client: httpx.AsyncClient,
    app: Any,
    database: Database,
    create_account: Callable[..., Coroutine[Any, Any, CreatedUser]],
) -> None:
    admin = await create_account(email="admin@example.com", roles=["admin"])
    secret_store = FakeSecretStore()
    tactic = "TA0043"
    technique = _technique_for(tactic)
    gateway = FakeGateway(
        planner_content=_plan_json(tactic, "reconnaissance", technique),
        executor_contents=[],
        fail_models={"anthropic/claude-sonnet-4-5"},
    )
    # For the fallback test, planner falls back to ollama which succeeds;
    # executor then finishes immediately.
    app.state.secret_store = secret_store
    app.state.llm_gateway = gateway

    await _login(api_client, admin)
    engagement = await _create_engagement(api_client)
    engagement_id = engagement["id"]
    await _prepare_executable_engagement(api_client, engagement_id)
    profile = await api_client.post(
        "/api/v1/llm-profiles",
        headers=ORIGIN,
        json={
            "name": "fallback-profile",
            "model": "anthropic/claude-sonnet-4-5",
            "fallback": ["ollama/qwen3:14b"],
            "roles": ["planner", "executor"],
            "is_default": True,
        },
    )
    assert profile.status_code == 201, profile.text
    objective = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/objectives",
        headers=ORIGIN,
        json={
            "title": "Map scope",
            "target_stage": "reconnaissance",
            "attack_technique": technique,
        },
    )
    assert objective.status_code == 201, objective.text
    objective_id = objective.json()["id"]

    # max_iterations=1 allows the planner call then exhausts the budget before
    # the executor can run; the failed primary attempt is still recorded.
    executed = await api_client.post(
        f"/api/v1/objectives/{objective_id}/execute",
        headers=ORIGIN,
        json={"budget": {"max_iterations": 1}},
    )
    assert executed.status_code == 200, executed.text
    run = executed.json()
    assert run["status"] == "budget_exhausted", run
    assert "max_iterations" in (run["error"] or "")

    async with database.sessionmaker() as session:
        calls = list(
            (
                await session.execute(
                    text(
                        "SELECT role, status, is_fallback, provider FROM llm_calls "
                        "WHERE run_id = :rid ORDER BY id"
                    ),
                    {"rid": run["id"]},
                )
            ).all()
        )
    # Planner: failed primary then successful fallback.
    assert [(row.role, row.status, row.is_fallback) for row in calls] == [
        ("planner", "error", False),
        ("planner", "success", True),
    ]

    stats = await api_client.get(f"/api/v1/engagements/{engagement_id}/stats")
    body = stats.json()
    assert body["totals"]["failures"] == 1
    assert body["totals"]["fallbacks"] == 1
    assert body["totals"]["retry_rate"] == pytest.approx(0.5)
    assert body["runs"]["stop_reasons"]["budget_exhausted"] == 1

    # Cancelling a queued run is idempotent and emits terminal state.
    second = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/objectives",
        headers=ORIGIN,
        json={
            "title": "Cancel me",
            "target_stage": "reconnaissance",
            "attack_technique": technique,
        },
    )
    second_id = second.json()["id"]
    cancelled = await api_client.post(f"/api/v1/objectives/{second_id}/cancel", headers=ORIGIN)
    assert cancelled.status_code == 200
    assert cancelled.json()["status"] == "cancelled"
    cannot_execute = await api_client.post(
        f"/api/v1/objectives/{second_id}/execute", headers=ORIGIN
    )
    assert cannot_execute.status_code == 409

    # Missing OpenBao secret surfaces as a failed run and a recorded llm_call.
    missing_profile = await api_client.post(
        "/api/v1/llm-profiles",
        headers=ORIGIN,
        json={
            "name": "missing-secret",
            "model": "openai/gpt-4.1",
            "api_key_ref": "openbao://kv/sekira/llm/missing",
            "roles": ["planner", "executor"],
            "is_default": True,
        },
    )
    assert missing_profile.status_code == 201, missing_profile.text
    third = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/objectives",
        headers=ORIGIN,
        json={
            "title": "Secret unavailable",
            "target_stage": "reconnaissance",
            "attack_technique": technique,
        },
    )
    third_id = third.json()["id"]
    failed = await api_client.post(f"/api/v1/objectives/{third_id}/execute", headers=ORIGIN)
    assert failed.status_code == 200
    assert failed.json()["status"] == "failed"
    assert "API key" in (failed.json()["error"] or "")


@pytest.mark.asyncio
async def test_run_get_list_and_cancel_endpoints(
    api_client: httpx.AsyncClient,
    app: Any,
    database: Database,
    create_account: Callable[..., Coroutine[Any, Any, CreatedUser]],
) -> None:
    admin = await create_account(email="admin@example.com", roles=["admin"])
    app.state.secret_store = FakeSecretStore()
    await _login(api_client, admin)
    engagement = await _create_engagement(api_client)
    engagement_id = engagement["id"]
    await _prepare_executable_engagement(api_client, engagement_id)
    profile = await api_client.post(
        "/api/v1/llm-profiles",
        headers=ORIGIN,
        json={
            "name": "run-profile",
            "model": "ollama/qwen3:14b",
            "roles": ["planner", "executor"],
            "is_default": True,
        },
    )
    assert profile.status_code == 201
    objective = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/objectives",
        headers=ORIGIN,
        json={"title": "Run listing", "target_stage": "reconnaissance"},
    )
    objective_id = objective.json()["id"]

    # Create a queued run directly, without executing it, to exercise cancel.
    queued = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/runs",
        headers=ORIGIN,
        json={"objective_id": objective_id, "budget": {"max_iterations": 2}},
    )
    # Inline mode executes immediately; either way the run is readable.
    assert queued.status_code in {200, 201}, queued.text
    run_id = queued.json()["id"]
    fetched = await api_client.get(f"/api/v1/runs/{run_id}")
    assert fetched.status_code == 200
    runs = await api_client.get(f"/api/v1/engagements/{engagement_id}/runs")
    assert runs.status_code == 200
    assert [item["id"] for item in runs.json()] == [run_id]

    # Force a queued row to verify cancel behavior/events without a worker.
    async with database.sessionmaker() as session:
        await session.execute(
            text("UPDATE agent_runs SET status = 'queued', ended_at = NULL WHERE id = :rid"),
            {"rid": run_id},
        )
        await session.commit()
    cancelled = await api_client.post(f"/api/v1/runs/{run_id}/cancel", headers=ORIGIN)
    assert cancelled.status_code == 200
    assert cancelled.json()["status"] == "cancelled"
    again = await api_client.post(f"/api/v1/runs/{run_id}/cancel", headers=ORIGIN)
    assert again.status_code == 200
    assert again.json()["status"] == "cancelled"
    async with database.sessionmaker() as session:
        finished = (
            await session.execute(
                text("SELECT count(*) FROM events WHERE type = 'run.finished' AND run_id = :rid"),
                {"rid": run_id},
            )
        ).scalar_one()
    assert finished >= 1


@pytest.mark.asyncio
async def test_live_logs_over_engagement_sse_stream(
    settings: Any,
    live_server_factory: Callable[[Any | None], Coroutine[Any, Any, tuple[str, Any]]],
    create_account: Callable[..., Coroutine[Any, Any, CreatedUser]],
) -> None:
    import asyncio

    from sekira.main import create_app

    application = create_app(settings)
    base_url, app = await live_server_factory(application)
    secret_store = FakeSecretStore()
    tactic = "TA0043"
    technique = _technique_for(tactic)
    gateway = FakeGateway(
        planner_content=_plan_json(tactic, "reconnaissance", technique),
        executor_contents=[json.dumps({"tool": None, "final": "done"})],
    )
    app.state.secret_store = secret_store
    app.state.llm_gateway = gateway
    # Wait for the broadcaster LISTEN connection so live fan-out is observed.
    for _ in range(200):
        if app.state.broadcaster.connected:
            break
        await asyncio.sleep(0.025)
    else:  # pragma: no cover
        raise AssertionError("SSE broadcaster did not connect")

    admin = await create_account(email="admin@example.com", roles=["admin"])
    async with httpx.AsyncClient(
        base_url=base_url, headers={"origin": "http://testserver"}
    ) as setup_client:
        await _login(setup_client, admin)
        engagement = await _create_engagement(setup_client)
        engagement_id = engagement["id"]
        await _prepare_executable_engagement(setup_client, engagement_id)
        profile = await setup_client.post(
            "/api/v1/llm-profiles",
            headers=ORIGIN,
            json={
                "name": "sse-profile",
                "model": "openai/gpt-4.1-mini",
                "roles": ["planner", "executor"],
                "is_default": True,
            },
        )
        assert profile.status_code == 201, profile.text
        objective = await setup_client.post(
            f"/api/v1/engagements/{engagement_id}/objectives",
            headers=ORIGIN,
            json={
                "title": "Live log stream",
                "target_stage": "reconnaissance",
                "attack_technique": technique,
            },
        )
        assert objective.status_code == 201
        objective_id = objective.json()["id"]
        cookie_value = setup_client.cookies.get("sekira_session")
        assert cookie_value

    async with httpx.AsyncClient(
        base_url=base_url, headers={"origin": "http://testserver"}
    ) as executor_client:
        executor_client.cookies.set("sekira_session", cookie_value)
        async with executor_client.stream(
            "GET",
            f"/api/v1/engagements/{engagement_id}/stream?types=log",
        ) as response:
            assert response.status_code == 200
            await asyncio.sleep(0.25)
            async with httpx.AsyncClient(
                base_url=base_url, headers={"origin": "http://testserver"}
            ) as run_client:
                run_client.cookies.set("sekira_session", cookie_value)
                execute = await run_client.post(
                    f"/api/v1/objectives/{objective_id}/execute", headers=ORIGIN
                )
            assert execute.status_code == 200, execute.text
            assert execute.json()["status"] == "completed"
            lines = response.aiter_lines()
            event_name = None
            payload = None
            for _ in range(20):
                frame_event = None
                frame_data = None
                async for line in lines:
                    if line == "":
                        if frame_data is not None:
                            break
                        continue
                    if line.startswith("event: "):
                        frame_event = line[len("event: ") :]
                    elif line.startswith("data: "):
                        frame_data = line[len("data: ") :]
                if frame_event == "log":
                    event_name = frame_event
                    payload = json.loads(frame_data or "{}")
                    break
            assert event_name == "log"
            assert payload is not None
            assert payload["type"] == "log"
            assert payload["engagement_id"] == engagement_id
            assert payload["data"]["source"] in {"agent", "llm", "tool"}


@pytest.mark.asyncio
async def test_logs_partition_append_only_and_runtime_grants(
    database: Database,
) -> None:
    from sqlalchemy.exc import DBAPIError

    async with database.sessionmaker() as session:
        partition_count = (
            await session.execute(
                text("SELECT count(*) FROM pg_inherits WHERE inhparent = 'logs'::regclass")
            )
        ).scalar_one()
        assert partition_count >= 3
        log_id = (
            await session.execute(
                text(
                    "INSERT INTO logs (source, level, message, attrs) "
                    "VALUES ('test', 'info', 'probe', '{}'::jsonb) RETURNING id"
                )
            )
        ).scalar_one()
        await session.commit()

    async with database.sessionmaker() as session:
        with pytest.raises(DBAPIError, match="append-only"):
            await session.execute(
                text("UPDATE logs SET message = 'changed' WHERE id = :id"),
                {"id": log_id},
            )
        await session.rollback()
        with pytest.raises(DBAPIError, match="append-only"):
            await session.execute(text("DELETE FROM logs WHERE id = :id"), {"id": log_id})
        await session.rollback()

    async with database.sessionmaker() as session:
        grants = (
            await session.execute(
                text(
                    "SELECT table_name, privilege_type FROM information_schema.role_table_grants "
                    "WHERE grantee = 'sekira_app' AND table_name IN "
                    "('companies','target_assets','scope_rules','objectives','llm_profiles',"
                    "'llm_calls','agent_runs','agent_messages','tool_calls','metrics_daily','logs')"
                )
            )
        ).all()
        covered = {row.table_name for row in grants}
        assert {
            "companies",
            "target_assets",
            "scope_rules",
            "objectives",
            "llm_profiles",
            "llm_calls",
            "agent_runs",
            "agent_messages",
            "tool_calls",
            "metrics_daily",
            "logs",
        } <= covered
        assert not any(
            row.table_name in {"llm_calls", "logs"} and row.privilege_type == "DELETE"
            for row in grants
        )


@pytest.mark.asyncio
async def test_openbao_secret_store_kv_v2_request_shapes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from sekira.secrets import OpenBaoSecretStore, parse_secret_ref, profile_secret_ref

    parsed = parse_secret_ref("openbao://kv/sekira/llm/demo")
    assert parsed.mount == "kv"
    assert parsed.path == "sekira/llm/demo"
    assert parsed.canonical == "openbao://kv/sekira/llm/demo"
    assert profile_secret_ref(UUID(int=7)).startswith("openbao://kv/sekira/llm/")
    with pytest.raises(ValueError, match="openbao://"):
        parse_secret_ref("kv/sekira/llm/demo")
    with pytest.raises(ValueError, match="path is invalid"):
        parse_secret_ref("openbao://kv/sekira/../secret")

    calls: list[dict[str, Any]] = []

    class FakeResponse:
        def __init__(self, status_code: int, payload: dict[str, Any]) -> None:
            self.status_code = status_code
            self._payload = payload

        def json(self) -> dict[str, Any]:
            return self._payload

    class FakeAsyncClient:
        def __init__(self, *, timeout: float) -> None:
            self.timeout = timeout

        async def __aenter__(self) -> FakeAsyncClient:
            return self

        async def __aexit__(self, *_args: object) -> None:
            return None

        async def request(
            self,
            method: str,
            url: str,
            *,
            headers: dict[str, str],
            json: dict[str, Any] | None = None,
        ) -> FakeResponse:
            calls.append({"method": method, "url": url, "headers": headers, "json": json})
            if method == "GET":
                return FakeResponse(200, {"data": {"data": {"api_key": "resolved"}}})
            return FakeResponse(200, {})

    monkeypatch.setattr("sekira.secrets.httpx.AsyncClient", FakeAsyncClient)
    store = OpenBaoSecretStore(addr="http://openbao.test:8200/", token="test-token")
    await store.write_secret("openbao://kv/sekira/llm/demo", {"api_key": "secret-value"})
    resolved = await store.read_secret("openbao://kv/sekira/llm/demo")
    assert resolved == {"api_key": "resolved"}
    assert calls[0] == {
        "method": "POST",
        "url": "http://openbao.test:8200/v1/kv/data/sekira/llm/demo",
        "headers": {"X-Vault-Token": "test-token"},
        "json": {"data": {"api_key": "secret-value"}},
    }
    assert calls[1]["method"] == "GET"

    empty = OpenBaoSecretStore(addr="http://openbao.test:8200")
    with pytest.raises(SecretStoreError, match="token is not configured"):
        await empty.read_secret("openbao://kv/sekira/llm/demo")


@pytest.mark.asyncio
async def test_budget_defaults_endpoint_reads_runtime_config_and_engagement_caps(
    api_client: httpx.AsyncClient,
    app: Any,
    create_account: Callable[..., Coroutine[Any, Any, CreatedUser]],
) -> None:
    admin = await create_account(email="budget-config@example.com", roles=["admin"])
    await _login(api_client, admin)
    engagement = await _create_engagement(api_client, name="Budget Config")
    engagement_id = engagement["id"]

    initial = await api_client.get(f"/api/v1/engagements/{engagement_id}/budget-defaults")
    assert initial.status_code == 200, initial.text
    assert initial.json()["defaults"] == {
        "max_iterations": 120,
        "max_tokens": 2_000_000,
        "max_cost_usd": 25.0,
        "max_tool_calls": 250,
        "max_duration_seconds": 14_400,
    }
    assert initial.json()["limits"] == {
        "max_iterations": 2_000,
        "max_tokens": 50_000_000,
        "max_cost_usd": 5_000.0,
        "max_tool_calls": 10_000,
        "max_duration_seconds": 604_800,
    }

    original_settings = app.state.settings
    app.state.settings = original_settings.model_copy(
        update={
            "agent_default_max_iterations": 42,
            "agent_default_max_tokens": 12_345,
            "agent_default_max_cost_usd": 4.5,
            "agent_default_max_tool_calls": 21,
            "agent_default_max_duration_seconds": 900,
        }
    )
    try:
        configured = await api_client.get(f"/api/v1/engagements/{engagement_id}/budget-defaults")
        assert configured.status_code == 200, configured.text
        assert configured.json()["defaults"] == {
            "max_iterations": 42,
            "max_tokens": 12_345,
            "max_cost_usd": 4.5,
            "max_tool_calls": 21,
            "max_duration_seconds": 900,
        }

        updated = await api_client.patch(
            f"/api/v1/engagements/{engagement_id}",
            headers=ORIGIN,
            json={"settings": {"budget": {"max_iterations": 15, "max_tokens": 6_000}}},
        )
        assert updated.status_code == 200, updated.text
        capped = await api_client.get(f"/api/v1/engagements/{engagement_id}/budget-defaults")
        assert capped.status_code == 200, capped.text
        assert capped.json()["defaults"] == {
            "max_iterations": 15,
            "max_tokens": 6_000,
            "max_cost_usd": 4.5,
            "max_tool_calls": 21,
            "max_duration_seconds": 900,
        }
    finally:
        app.state.settings = original_settings


@pytest.mark.asyncio
async def test_engagement_name_unique_and_member_candidates(
    api_client: httpx.AsyncClient,
    create_account: Callable[..., Coroutine[Any, Any, CreatedUser]],
) -> None:
    admin = await create_account(email="admin-uniq@example.com", roles=["admin"])
    viewer = await create_account(email="viewer-uniq@example.com", roles=["viewer"])
    candidate = await create_account(
        email="candidate-uniq@example.com",
        nickname="CandidateUniq",
        roles=["viewer"],
    )
    await _login(api_client, admin)
    engagement = await _create_engagement(api_client, name="Unique Name")

    duplicate = await api_client.post(
        "/api/v1/engagements",
        headers=ORIGIN,
        json={"name": " unique name "},
    )
    assert duplicate.status_code == 409, duplicate.text
    assert duplicate.json()["error"]["message"] == "engagement name already exists"

    other = await _create_engagement(api_client, name="Other Name")
    renamed = await api_client.patch(
        f"/api/v1/engagements/{other['id']}",
        headers=ORIGIN,
        json={"name": "UNIQUE NAME"},
    )
    assert renamed.status_code == 409, renamed.text
    assert renamed.json()["error"]["message"] == "engagement name already exists"

    candidates = await api_client.get(
        f"/api/v1/engagements/{engagement['id']}/member-candidates"
    )
    assert candidates.status_code == 200, candidates.text
    items = {item["email"]: item for item in candidates.json()}
    assert candidate.user.email in items
    assert items[candidate.user.email]["nickname"] == "CandidateUniq"
    assert items[candidate.user.email]["roles"] == ["viewer"]
    assert admin.user.email not in items

    added = await api_client.post(
        f"/api/v1/engagements/{engagement['id']}/members",
        headers=ORIGIN,
        json={"email": candidate.user.email, "role": "viewer"},
    )
    assert added.status_code == 201, added.text
    assert added.json()["nickname"] == "CandidateUniq"

    candidates_after = await api_client.get(
        f"/api/v1/engagements/{engagement['id']}/member-candidates"
    )
    assert candidates_after.status_code == 200
    assert all(item["email"] != candidate.user.email for item in candidates_after.json())

    await _logout(api_client)
    await _login(api_client, viewer)
    forbidden = await api_client.get(
        f"/api/v1/engagements/{engagement['id']}/member-candidates"
    )
    assert forbidden.status_code == 403
