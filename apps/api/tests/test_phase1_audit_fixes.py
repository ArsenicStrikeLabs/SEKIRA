"""Regression tests for Phase 1 audit findings."""

from __future__ import annotations

import asyncio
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
from sqlalchemy.exc import IntegrityError

from sekira.db import Database
from sekira.llm import LLMProviderError, LLMResponse
from sekira.secrets import SecretStoreError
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
    def __init__(
        self,
        *,
        planner_content: str,
        executor_contents: list[str] | None = None,
        request_tokens: int = 11,
        response_tokens: int = 7,
        cost_usd: float = 0.005,
        retry_once: bool = False,
    ) -> None:
        self.planner_content = planner_content
        self.executor_contents = list(executor_contents or [])
        self.request_tokens = request_tokens
        self.response_tokens = response_tokens
        self.cost_usd = cost_usd
        self.retry_once = retry_once
        self.requests: list[Any] = []

    async def complete(self, request: Any) -> LLMResponse:
        self.requests.append(request)
        if self.retry_once and len(self.requests) == 1:
            raise LLMProviderError(
                "unsupported stream_options",
                retry_without_stream_usage=True,
            )
        content = (
            self.planner_content
            if request.role in {"planner", "test"}
            else (
                self.executor_contents.pop(0)
                if self.executor_contents
                else '{"tool": null, "final": "done"}'
            )
        )
        return LLMResponse(
            content=content,
            model=request.model,
            provider=request.provider,
            request_tokens=self.request_tokens,
            response_tokens=self.response_tokens,
            cache_tokens=2,
            cost_usd=self.cost_usd,
            latency_ms=15,
            first_token_ms=5,
        )


def _plan_json(tactic: str, stage: str) -> str:
    return json.dumps(
        {
            "summary": "read-only planning",
            "steps": [
                {
                    "stage": stage,
                    "tactic": tactic,
                    "action": "Inspect scope",
                    "risk_level": "low",
                }
            ],
        }
    )


async def _create_engagement(
    client: httpx.AsyncClient,
    *,
    name: str = "Audit Engagement",
    starts_at: str = "2026-12-01T00:00:00Z",
    ends_at: str = "2027-01-01T00:00:00Z",
) -> dict[str, Any]:
    response = await client.post(
        "/api/v1/engagements",
        headers=ORIGIN,
        json={
            "name": name,
            "status": "active",
            "starts_at": starts_at,
            "ends_at": ends_at,
            "roe_artifact_id": str(UUID(int=99)),
        },
    )
    assert response.status_code == 201, response.text
    return response.json()


async def _prepare_prereqs(client: httpx.AsyncClient, engagement_id: str) -> dict[str, str]:
    company = await client.post(
        f"/api/v1/engagements/{engagement_id}/companies",
        headers=ORIGIN,
        json={"name": "Audit Lab"},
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
        json={"action": "allow", "target_pattern": "dummy.lab.test"},
    )
    assert rule.status_code == 201, rule.text
    return {"company_id": company_id, "target_id": target.json()["id"]}


async def _create_profile(
    client: httpx.AsyncClient, *, name: str = "audit-profile", **overrides: Any
) -> dict[str, Any]:
    payload = {
        "name": name,
        "model": "openai/gpt-4.1-mini",
        "roles": ["planner", "executor"],
        "is_default": True,
    }
    payload.update(overrides)
    response = await client.post("/api/v1/llm-profiles", headers=ORIGIN, json=payload)
    assert response.status_code == 201, response.text
    return response.json()


@pytest.mark.asyncio
async def test_phase1_input_validation_scope_targets_nul_and_nulls(
    api_client: httpx.AsyncClient,
    create_account: Callable[..., Coroutine[Any, Any, CreatedUser]],
) -> None:
    admin = await create_account(email="admin@example.com", roles=["admin"])
    await _login(api_client, admin)
    engagement = await _create_engagement(api_client)
    engagement_id = engagement["id"]

    # Scope patterns reject wildcards, catch-all CIDRs, paths, and duplicates.
    for pattern in ("*", "0.0.0.0/0", "not a host or cidr", "example.com/../secret"):
        response = await api_client.post(
            f"/api/v1/engagements/{engagement_id}/scope-rules",
            headers=ORIGIN,
            json={"action": "allow", "target_pattern": pattern},
        )
        assert response.status_code == 422, (pattern, response.text)
    first_rule = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/scope-rules",
        headers=ORIGIN,
        json={"action": "allow", "target_pattern": "10.10.0.0/24", "ports": [443]},
    )
    assert first_rule.status_code == 201, first_rule.text
    duplicate_rule = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/scope-rules",
        headers=ORIGIN,
        json={"action": "allow", "target_pattern": "10.10.0.0/24", "ports": [443]},
    )
    assert duplicate_rule.status_code == 409, duplicate_rule.text

    company = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/companies",
        headers=ORIGIN,
        json={"name": "Validation Co"},
    )
    assert company.status_code == 201
    company_id = company.json()["id"]
    invalid_targets = [
        {"kind": "ip", "value": "not-an-ip"},
        {"kind": "cidr", "value": "hello"},
        {"kind": "url", "value": "not a url"},
        {
            "kind": "host",
            "value": "dummy.lab.test",
            "discovered_at": "2026-12-02T00:00:00Z",
            "tested_at": "2026-12-01T00:00:00Z",
        },
        {"kind": "host", "value": "dummy.lab.test", "status": "tested"},
    ]
    for payload in invalid_targets:
        response = await api_client.post(
            f"/api/v1/engagements/{engagement_id}/targets",
            headers=ORIGIN,
            json={"company_id": company_id, **payload},
        )
        assert response.status_code == 422, (payload, response.text)

    tactic = "TA0043"
    technique = _technique_for(tactic)
    objective = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/objectives",
        headers=ORIGIN,
        json={
            "title": "Valid objective",
            "target_stage": "reconnaissance",
            "attack_technique": technique,
        },
    )
    assert objective.status_code == 201, objective.text
    objective_id = objective.json()["id"]

    too_many = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/objectives",
        headers=ORIGIN,
        json={
            "title": "Too many",
            "target_stage": "reconnaissance",
            "success_criteria": ["x"] * 100,
        },
    )
    assert too_many.status_code == 422
    too_long = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/objectives",
        headers=ORIGIN,
        json={
            "title": "Too long",
            "target_stage": "reconnaissance",
            "constraints": ["x" * 3001],
        },
    )
    assert too_long.status_code == 422

    # NUL bytes and non-finite budget values return 422, never 500.
    nul_name = await api_client.post(
        "/api/v1/engagements", headers=ORIGIN, json={"name": "bad\u0000name"}
    )
    assert nul_name.status_code == 422
    nul_settings = await api_client.post(
        "/api/v1/engagements",
        headers=ORIGIN,
        json={"name": "NUL settings", "settings": {"x": "\u0000"}},
    )
    assert nul_settings.status_code == 422
    nul_objective = await api_client.patch(
        f"/api/v1/objectives/{objective_id}",
        headers=ORIGIN,
        json={"title": "bad\u0000title"},
    )
    assert nul_objective.status_code == 422
    infinity = await api_client.post(
        f"/api/v1/objectives/{objective_id}/execute",
        headers={**ORIGIN, "content-type": "application/json"},
        content='{"budget": {"max_cost_usd": Infinity}}',
    )
    assert infinity.status_code == 422
    huge_budget = await api_client.post(
        f"/api/v1/objectives/{objective_id}/execute",
        headers=ORIGIN,
        json={"budget": {"max_iterations": 1_000_000}},
    )
    assert huge_budget.status_code == 422

    # Explicit null for required PATCH fields is a validation error, not no-op.
    null_name = await api_client.patch(
        f"/api/v1/engagements/{engagement_id}",
        headers=ORIGIN,
        json={"name": None},
    )
    assert null_name.status_code == 422
    null_title = await api_client.patch(
        f"/api/v1/objectives/{objective_id}",
        headers=ORIGIN,
        json={"title": None},
    )
    assert null_title.status_code == 422


@pytest.mark.asyncio
async def test_phase1_global_viewer_cannot_write_and_members_api(
    api_client: httpx.AsyncClient,
    create_account: Callable[..., Coroutine[Any, Any, CreatedUser]],
) -> None:
    admin = await create_account(email="admin@example.com", roles=["admin"])
    viewer = await create_account(email="viewer@example.com", roles=["viewer"])
    operator = await create_account(email="operator@example.com", roles=["operator"])
    await _login(api_client, admin)
    engagement = await _create_engagement(api_client)
    engagement_id = engagement["id"]

    added = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/members",
        headers=ORIGIN,
        json={"email": viewer.user.email, "role": "member"},
    )
    assert added.status_code == 201, added.text
    members = await api_client.get(f"/api/v1/engagements/{engagement_id}/members")
    assert members.status_code == 200
    assert {row["email"] for row in members.json()} == {admin.user.email, viewer.user.email}

    operator_added = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/members",
        headers=ORIGIN,
        json={"email": operator.user.email, "role": "member"},
    )
    assert operator_added.status_code == 201
    patched = await api_client.patch(
        f"/api/v1/engagements/{engagement_id}/members/{operator.user.id}",
        headers=ORIGIN,
        json={"role": "viewer"},
    )
    assert patched.status_code == 200
    assert patched.json()["role"] == "viewer"
    removed = await api_client.delete(
        f"/api/v1/engagements/{engagement_id}/members/{operator.user.id}",
        headers=ORIGIN,
    )
    assert removed.status_code == 204
    # The last owner cannot be removed or demoted.
    last_owner = await api_client.delete(
        f"/api/v1/engagements/{engagement_id}/members/{admin.user.id}",
        headers=ORIGIN,
    )
    assert last_owner.status_code == 409

    await _logout(api_client)
    await _login(api_client, viewer)
    assert (await api_client.get(f"/api/v1/engagements/{engagement_id}")).status_code == 200
    denied = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/companies",
        headers=ORIGIN,
        json={"name": "Viewer Denied"},
    )
    assert denied.status_code == 403


@pytest.mark.asyncio
async def test_phase1_execution_gates_terminal_state_and_metrics_coverage(
    api_client: httpx.AsyncClient,
    app: Any,
    database: Database,
    create_account: Callable[..., Coroutine[Any, Any, CreatedUser]],
) -> None:
    admin = await create_account(email="admin@example.com", roles=["admin"])
    tactic = "TA0043"
    technique = _technique_for(tactic)
    app.state.secret_store = FakeSecretStore()
    gateway = FakeGateway(planner_content=_plan_json(tactic, "reconnaissance"))
    app.state.llm_gateway = gateway
    await _login(api_client, admin)

    # Missing prerequisites block execution.
    empty_engagement = await _create_engagement(api_client, name="Empty")
    empty_objective = await api_client.post(
        f"/api/v1/engagements/{empty_engagement['id']}/objectives",
        headers=ORIGIN,
        json={"title": "No scope", "target_stage": "reconnaissance"},
    )
    assert empty_objective.status_code == 201
    blocked = await api_client.post(
        f"/api/v1/objectives/{empty_objective.json()['id']}/execute", headers=ORIGIN
    )
    assert blocked.status_code == 409

    # Closed engagement cannot accept new objectives or execute.
    closed_engagement = await _create_engagement(api_client, name="Closed")
    closed_id = closed_engagement["id"]
    closed_patch = await api_client.patch(
        f"/api/v1/engagements/{closed_id}", headers=ORIGIN, json={"status": "closed"}
    )
    assert closed_patch.status_code == 200
    closed_objective = await api_client.post(
        f"/api/v1/engagements/{closed_id}/objectives",
        headers=ORIGIN,
        json={"title": "Closed objective", "target_stage": "reconnaissance"},
    )
    assert closed_objective.status_code == 409

    # Expired engagement cannot execute an objective created while active.
    expired = await _create_engagement(api_client, name="Expired")
    expired_id = expired["id"]
    await _prepare_prereqs(api_client, expired_id)
    expired_objective = await api_client.post(
        f"/api/v1/engagements/{expired_id}/objectives",
        headers=ORIGIN,
        json={"title": "Expired objective", "target_stage": "reconnaissance"},
    )
    assert expired_objective.status_code == 201
    assert (
        await api_client.patch(
            f"/api/v1/engagements/{expired_id}",
            headers=ORIGIN,
            json={
                "starts_at": "2019-01-01T00:00:00Z",
                "ends_at": "2020-01-01T00:00:00Z",
            },
        )
    ).status_code == 200
    expired_execute = await api_client.post(
        f"/api/v1/objectives/{expired_objective.json()['id']}/execute", headers=ORIGIN
    )
    assert expired_execute.status_code == 409

    # Full execution: completed run closes objective as achieved and fills
    # daily coverage columns.
    engagement = await _create_engagement(api_client, name="Lifecycle")
    engagement_id = engagement["id"]
    prereqs = await _prepare_prereqs(api_client, engagement_id)
    tested_target = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/targets",
        headers=ORIGIN,
        json={
            "company_id": prereqs["company_id"],
            "kind": "host",
            "value": "tested.lab.test",
            "status": "clean",
            "discovered_at": "2026-12-01T00:00:00Z",
            "tested_at": "2026-12-02T00:00:00Z",
        },
    )
    assert tested_target.status_code == 201, tested_target.text
    await _create_profile(api_client)
    objective = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/objectives",
        headers=ORIGIN,
        json={
            "title": "Complete lifecycle",
            "target_stage": "reconnaissance",
            "attack_technique": technique,
        },
    )
    objective_id = objective.json()["id"]
    executed = await api_client.post(f"/api/v1/objectives/{objective_id}/execute", headers=ORIGIN)
    assert executed.status_code == 200, executed.text
    run = executed.json()
    assert run["status"] == "completed"
    assert (await api_client.get(f"/api/v1/objectives/{objective_id}")).json()["status"] == (
        "achieved"
    )
    # Terminal objectives are immutable and cannot be re-run.
    assert (
        await api_client.post(f"/api/v1/objectives/{objective_id}/cancel", headers=ORIGIN)
    ).status_code == 409
    assert (
        await api_client.post(f"/api/v1/objectives/{objective_id}/execute", headers=ORIGIN)
    ).status_code == 409
    assert (
        await api_client.patch(
            f"/api/v1/objectives/{objective_id}",
            headers=ORIGIN,
            json={"title": "Changed"},
        )
    ).status_code == 409

    async with database.sessionmaker() as session:
        metric = (
            await session.execute(
                text(
                    "SELECT assets_in_scope, assets_tested FROM metrics_daily "
                    "WHERE engagement_id = :eid LIMIT 1"
                ),
                {"eid": engagement_id},
            )
        ).one()
        assert metric.assets_in_scope == 2
        assert metric.assets_tested == 1
        message_roles = set(
            (
                await session.execute(
                    text("SELECT role FROM agent_messages WHERE run_id = :rid"),
                    {"rid": run["id"]},
                )
            ).scalars()
        )
        assert {"system", "user", "assistant"} <= message_roles

    messages = await api_client.get(f"/api/v1/runs/{run['id']}/messages")
    assert messages.status_code == 200
    assert any(item["role"] == "system" for item in messages.json())
    tool_calls = await api_client.get(f"/api/v1/runs/{run['id']}/tool-calls")
    assert tool_calls.status_code == 200


@pytest.mark.asyncio
async def test_phase1_planner_stage_and_approval_gates(
    api_client: httpx.AsyncClient,
    app: Any,
    database: Database,
    create_account: Callable[..., Coroutine[Any, Any, CreatedUser]],
) -> None:
    admin = await create_account(email="admin@example.com", roles=["admin"])
    app.state.secret_store = FakeSecretStore()
    gateway = FakeGateway(planner_content=_plan_json("TA0043", "reconnaissance"))
    app.state.llm_gateway = gateway
    await _login(api_client, admin)
    engagement = await _create_engagement(api_client)
    engagement_id = engagement["id"]
    await _prepare_prereqs(api_client, engagement_id)
    await _create_profile(api_client)

    wrong_stage = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/objectives",
        headers=ORIGIN,
        json={"title": "Needs collection", "target_stage": "collection"},
    )
    failed = await api_client.post(
        f"/api/v1/objectives/{wrong_stage.json()['id']}/execute", headers=ORIGIN
    )
    assert failed.status_code == 200
    assert failed.json()["status"] == "failed"
    assert "target_stage" in (failed.json()["error"] or "")

    # Critical-stage plans are accepted; execution reaches the approval gate.
    technique = _technique_for("TA0040")
    gateway.planner_content = _plan_json("TA0040", "impact")
    gateway.executor_contents = [
        json.dumps(
            {
                "thought": "attempt critical transition",
                "tool": "killchain.transition",
                "arguments": {"to_stage": "impact", "attack_technique": technique},
            }
        ),
        json.dumps({"thought": "done", "tool": None, "final": "approval requested"}),
    ]
    impact_objective = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/objectives",
        headers=ORIGIN,
        json={"title": "Impact approval flow", "target_stage": "impact"},
    )
    assert impact_objective.status_code == 201
    executed = await api_client.post(
        f"/api/v1/objectives/{impact_objective.json()['id']}/execute", headers=ORIGIN
    )
    assert executed.status_code == 200
    assert executed.json()["status"] == "completed"
    async with database.sessionmaker() as session:
        approval_count = int(
            (
                await session.execute(
                    text(
                        "SELECT count(*) FROM approvals WHERE engagement_id = :eid "
                        "AND action = 'killchain.transition' AND status = 'pending'"
                    ),
                    {"eid": engagement_id},
                )
            ).scalar_one()
        )
        tool_summaries = list(
            (
                await session.execute(
                    text(
                        "SELECT result_summary FROM tool_calls "
                        "WHERE tool_name = 'killchain.transition' AND engagement_id = :eid"
                    ),
                    {"eid": engagement_id},
                )
            ).scalars()
        )
        assert approval_count == 1
        assert any("approval_id" in (summary or "") for summary in tool_summaries)


@pytest.mark.asyncio
async def test_phase1_llm_base_url_secret_refs_fallback_budget_and_retry(
    api_client: httpx.AsyncClient,
    app: Any,
    database: Database,
    create_account: Callable[..., Coroutine[Any, Any, CreatedUser]],
) -> None:
    admin = await create_account(email="admin@example.com", roles=["admin"])
    secret_store = FakeSecretStore()
    app.state.secret_store = secret_store
    await _login(api_client, admin)

    # SSRF-prone base URLs and out-of-scope secret refs are rejected.
    for payload in (
        {
            "name": "metadata",
            "model": "openai/gpt-4.1",
            "base_url": "http://169.254.169.254/latest/meta-data",
        },
        {
            "name": "loopback",
            "model": "openai/gpt-4.1",
            "base_url": "http://127.0.0.1:8200/v1",
        },
        {
            "name": "bad-mount",
            "model": "openai/gpt-4.1",
            "api_key_ref": "openbao://sys/seal",
        },
        {
            "name": "traversal",
            "model": "openai/gpt-4.1",
            "api_key_ref": "openbao://../foo",
        },
        {
            "name": "outside-prefix",
            "model": "openai/gpt-4.1",
            "api_key_ref": "openbao://kv/sekira/root-token",
        },
    ):
        response = await api_client.post("/api/v1/llm-profiles", headers=ORIGIN, json=payload)
        assert response.status_code == 422, (payload, response.text)

    engagement = await _create_engagement(api_client)
    engagement_id = engagement["id"]
    await _prepare_prereqs(api_client, engagement_id)
    tactic = "TA0043"

    # Missing primary secret must not block a keyless fallback provider.
    gateway = FakeGateway(planner_content=_plan_json(tactic, "reconnaissance"))
    app.state.llm_gateway = gateway
    await _create_profile(
        api_client,
        name="missing-primary",
        model="openai/gpt-4.1",
        api_key_ref="openbao://kv/sekira/llm/missing",
        fallback=["ollama/qwen3:14b"],
    )
    objective = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/objectives",
        headers=ORIGIN,
        json={"title": "Fallback works", "target_stage": "reconnaissance"},
    )
    objective_id = objective.json()["id"]
    executed = await api_client.post(f"/api/v1/objectives/{objective_id}/execute", headers=ORIGIN)
    assert executed.status_code == 200, executed.text
    assert executed.json()["status"] == "completed"
    async with database.sessionmaker() as session:
        planner_calls = (
            await session.execute(
                text(
                    "SELECT status, is_fallback FROM llm_calls "
                    "WHERE run_id = :rid AND role = 'planner' ORDER BY id"
                ),
                {"rid": executed.json()["id"]},
            )
        ).all()
    assert [(row.status, row.is_fallback) for row in planner_calls] == [
        ("error", False),
        ("success", True),
    ]

    # Switch to a keyless default profile for budget/retry checks.
    await _create_profile(api_client, name="keyless", model="ollama/qwen3:14b")

    # Budget is pre-capped on request max_tokens and post-clamped on usage.
    class OverBudgetGateway(FakeGateway):
        async def complete(self, request: Any) -> LLMResponse:
            self.requests.append(request)
            return LLMResponse(
                content=_plan_json(tactic, "reconnaissance"),
                model=request.model,
                provider=request.provider,
                request_tokens=500_000,
                response_tokens=500_000,
                cache_tokens=0,
                cost_usd=250.0,
                latency_ms=15,
                first_token_ms=5,
            )

    over_gateway = OverBudgetGateway(planner_content="")
    app.state.llm_gateway = over_gateway
    budget_objective = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/objectives",
        headers=ORIGIN,
        json={"title": "Budget cap", "target_stage": "reconnaissance"},
    )
    budget_run = await api_client.post(
        f"/api/v1/objectives/{budget_objective.json()['id']}/execute",
        headers=ORIGIN,
        json={
            "budget": {
                "max_tokens": 10,
                "max_cost_usd": 0.01,
                "max_iterations": 5,
            }
        },
    )
    assert budget_run.status_code == 200, budget_run.text
    assert budget_run.json()["status"] == "budget_exhausted"
    assert budget_run.json()["usage"]["total_tokens"] <= 10
    assert budget_run.json()["usage"]["cost_usd"] <= 0.01
    assert over_gateway.requests[0].max_tokens == 10

    # stream_options retry is recorded as a separate attempt.
    retry_gateway = FakeGateway(
        planner_content=_plan_json(tactic, "reconnaissance"), retry_once=True
    )
    app.state.llm_gateway = retry_gateway
    retry_objective = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/objectives",
        headers=ORIGIN,
        json={"title": "Retry recorded", "target_stage": "reconnaissance"},
    )
    retry_run = await api_client.post(
        f"/api/v1/objectives/{retry_objective.json()['id']}/execute", headers=ORIGIN
    )
    assert retry_run.status_code == 200, retry_run.text
    assert retry_run.json()["status"] == "completed"
    assert retry_gateway.requests[0].include_stream_usage is True
    assert retry_gateway.requests[1].include_stream_usage is False
    async with database.sessionmaker() as session:
        attempts = (
            await session.execute(
                text(
                    "SELECT status, attempt FROM llm_calls "
                    "WHERE run_id = :rid AND role = 'planner' ORDER BY id"
                ),
                {"rid": retry_run.json()["id"]},
            )
        ).all()
    assert [(row.status, row.attempt) for row in attempts] == [
        ("error", 1),
        ("success", 2),
    ]


@pytest.mark.asyncio
async def test_phase1_active_run_unique_index_and_stale_retry(
    api_client: httpx.AsyncClient,
    app: Any,
    database: Database,
    create_account: Callable[..., Coroutine[Any, Any, CreatedUser]],
) -> None:
    admin = await create_account(email="admin@example.com", roles=["admin"])
    app.state.secret_store = FakeSecretStore()
    app.state.llm_gateway = FakeGateway(planner_content=_plan_json("TA0043", "reconnaissance"))
    await _login(api_client, admin)
    engagement = await _create_engagement(api_client)
    engagement_id = engagement["id"]
    await _prepare_prereqs(api_client, engagement_id)
    await _create_profile(api_client)
    objective = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/objectives",
        headers=ORIGIN,
        json={"title": "Unique run", "target_stage": "reconnaissance"},
    )
    objective_id = objective.json()["id"]

    async with database.sessionmaker() as session:
        run_one = (
            await session.execute(
                text(
                    "INSERT INTO agent_runs (engagement_id, objective_id, status) "
                    "VALUES (:eid, :oid, 'queued') RETURNING id"
                ),
                {"eid": engagement_id, "oid": objective_id},
            )
        ).scalar_one()
        await session.commit()
        with pytest.raises(IntegrityError):
            await session.execute(
                text(
                    "INSERT INTO agent_runs (engagement_id, objective_id, status) "
                    "VALUES (:eid, :oid, 'running')"
                ),
                {"eid": engagement_id, "oid": objective_id},
            )
        await session.rollback()

    # Simulate an ARQ retry arriving for a run left running by a timed-out job.
    from sekira.agent.runtime import execute_agent_run

    async with database.sessionmaker() as session:
        await session.execute(
            text("UPDATE agent_runs SET status = 'running' WHERE id = :rid"),
            {"rid": run_one},
        )
        await session.commit()
    await execute_agent_run(
        app.state.db,
        run_id=run_one,
        gateway=app.state.llm_gateway,
        secret_store=app.state.secret_store,
        settings=app.state.settings,
        job_try=2,
    )
    async with database.sessionmaker() as session:
        status = (
            await session.execute(
                text("SELECT status FROM agent_runs WHERE id = :rid"), {"rid": run_one}
            )
        ).scalar_one()
        objective_status = (
            await session.execute(
                text("SELECT status FROM objectives WHERE id = :oid"), {"oid": objective_id}
            )
        ).scalar_one()
        finish_audits = (
            await session.execute(
                text(
                    "SELECT count(*) FROM audit_logs WHERE action = 'run.finish' "
                    "AND subject_id = :rid"
                ),
                {"rid": str(run_one)},
            )
        ).scalar_one()
    assert status == "failed"
    assert objective_status == "not_achieved"
    assert finish_audits == 1


@pytest.mark.asyncio
async def test_phase1_followup_validation_edges(
    api_client: httpx.AsyncClient,
    app: Any,
    create_account: Callable[..., Coroutine[Any, Any, CreatedUser]],
) -> None:
    admin = await create_account(email="admin@example.com", roles=["admin"])
    app.state.secret_store = FakeSecretStore()
    await _login(api_client, admin)

    # Mixed naive/aware datetimes are normalized to UTC instead of raising 500.
    mixed = await api_client.post(
        "/api/v1/engagements",
        headers=ORIGIN,
        json={
            "name": "Mixed timezone",
            "starts_at": "2026-01-01T00:00:00",
            "ends_at": "2027-01-01T00:00:00Z",
        },
    )
    assert mixed.status_code == 201, mixed.text
    assert mixed.json()["starts_at"].endswith(("Z", "+00:00"))
    reversed_mixed = await api_client.post(
        "/api/v1/engagements",
        headers=ORIGIN,
        json={
            "name": "Reversed mixed",
            "starts_at": "2027-01-01T00:00:00Z",
            "ends_at": "2026-01-01T00:00:00",
        },
    )
    assert reversed_mixed.status_code == 422

    engagement = await _create_engagement(api_client, name="Patch semantics")
    engagement_id = engagement["id"]
    company = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/companies",
        headers=ORIGIN,
        json={"name": "Edge Co"},
    )
    assert company.status_code == 201
    company_id = company.json()["id"]
    target = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/targets",
        headers=ORIGIN,
        json={"company_id": company_id, "kind": "host", "value": "edge.lab.test"},
    )
    assert target.status_code == 201
    target_id = target.json()["id"]
    # Updating kind and value together must still validate the pair.
    invalid_pair = await api_client.patch(
        f"/api/v1/engagements/{engagement_id}/targets/{target_id}",
        headers=ORIGIN,
        json={"kind": "ip", "value": "not-an-ip"},
    )
    assert invalid_pair.status_code == 422, invalid_pair.text
    valid_pair = await api_client.patch(
        f"/api/v1/engagements/{engagement_id}/targets/{target_id}",
        headers=ORIGIN,
        json={"kind": "ip", "value": "192.0.2.10"},
    )
    assert valid_pair.status_code == 200, valid_pair.text

    # URL target assets reject malformed IPv6 and invalid ports with 422.
    for bad_url in (
        "http://[::1/v1",
        "http://example.com:99999/v1",
        "http://example.com:abc/v1",
    ):
        response = await api_client.post(
            f"/api/v1/engagements/{engagement_id}/targets",
            headers=ORIGIN,
            json={"company_id": company_id, "kind": "url", "value": bad_url},
        )
        assert response.status_code == 422, (bad_url, response.text)
    valid_url = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/targets",
        headers=ORIGIN,
        json={
            "company_id": company_id,
            "kind": "url",
            "value": "https://app.lab.test:8443/path",
        },
    )
    assert valid_url.status_code == 201, valid_url.text

    # Malformed provider URLs return 422, not 500.
    for malformed in (
        "http://example.com:99999/v1",
        "http://[::1/v1",
        "http://example.com:abc/v1",
    ):
        response = await api_client.post(
            "/api/v1/llm-profiles",
            headers=ORIGIN,
            json={
                "name": f"bad-{len(malformed)}",
                "model": "openai/gpt-4.1",
                "base_url": malformed,
            },
        )
        assert response.status_code == 422, (malformed, response.text)


@pytest.mark.asyncio
async def test_phase1_followup_lifecycle_gates_and_terminal_states(
    api_client: httpx.AsyncClient,
    app: Any,
    database: Database,
    create_account: Callable[..., Coroutine[Any, Any, CreatedUser]],
) -> None:
    admin = await create_account(email="admin@example.com", roles=["admin"])
    app.state.secret_store = FakeSecretStore()
    app.state.llm_gateway = FakeGateway(planner_content=_plan_json("TA0043", "reconnaissance"))
    await _login(api_client, admin)

    # Execution requires explicit period and RoE even when other prerequisites exist.
    no_roe = await api_client.post(
        "/api/v1/engagements",
        headers=ORIGIN,
        json={
            "name": "No RoE",
            "status": "active",
            "starts_at": "2026-12-01T00:00:00Z",
            "ends_at": "2027-01-01T00:00:00Z",
        },
    )
    assert no_roe.status_code == 201
    no_roe_id = no_roe.json()["id"]
    await _prepare_prereqs(api_client, no_roe_id)
    await _create_profile(api_client)
    no_roe_obj = await api_client.post(
        f"/api/v1/engagements/{no_roe_id}/objectives",
        headers=ORIGIN,
        json={"title": "No RoE", "target_stage": "reconnaissance"},
    )
    assert no_roe_obj.status_code == 201
    assert (
        await api_client.post(
            f"/api/v1/objectives/{no_roe_obj.json()['id']}/execute", headers=ORIGIN
        )
    ).status_code == 409

    no_period = await api_client.post(
        "/api/v1/engagements",
        headers=ORIGIN,
        json={
            "name": "No period",
            "status": "active",
            "roe_artifact_id": str(UUID(int=98)),
        },
    )
    assert no_period.status_code == 201
    no_period_id = no_period.json()["id"]
    await _prepare_prereqs(api_client, no_period_id)
    no_period_obj = await api_client.post(
        f"/api/v1/engagements/{no_period_id}/objectives",
        headers=ORIGIN,
        json={"title": "No period", "target_stage": "reconnaissance"},
    )
    assert no_period_obj.status_code == 201
    assert (
        await api_client.post(
            f"/api/v1/objectives/{no_period_obj.json()['id']}/execute", headers=ORIGIN
        )
    ).status_code == 409

    # Terminal objective creation, deletion, and PATCH-to-cancelled are blocked.
    engagement = await _create_engagement(api_client, name="Terminal checks")
    engagement_id = engagement["id"]
    await _prepare_prereqs(api_client, engagement_id)
    terminal_create = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/objectives",
        headers=ORIGIN,
        json={"title": "Already done", "target_stage": "reconnaissance", "status": "achieved"},
    )
    assert terminal_create.status_code == 422
    objective = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/objectives",
        headers=ORIGIN,
        json={"title": "Cancel via patch", "target_stage": "reconnaissance"},
    )
    objective_id = objective.json()["id"]
    async with database.sessionmaker() as session:
        await session.execute(
            text(
                "INSERT INTO agent_runs (engagement_id, objective_id, status) "
                "VALUES (:eid, :oid, 'queued')"
            ),
            {"eid": engagement_id, "oid": objective_id},
        )
        await session.commit()
    patch_cancel = await api_client.patch(
        f"/api/v1/objectives/{objective_id}", headers=ORIGIN, json={"status": "cancelled"}
    )
    assert patch_cancel.status_code == 409
    async with database.sessionmaker() as session:
        still_queued = (
            await session.execute(
                text("SELECT status FROM agent_runs WHERE objective_id = :oid"),
                {"oid": objective_id},
            )
        ).scalar_one()
    assert still_queued == "queued"

    achieved = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/objectives",
        headers=ORIGIN,
        json={"title": "Achieve then delete", "target_stage": "reconnaissance"},
    )
    achieved_id = achieved.json()["id"]
    executed = await api_client.post(f"/api/v1/objectives/{achieved_id}/execute", headers=ORIGIN)
    assert executed.status_code == 200, executed.text
    assert executed.json()["status"] == "completed"
    assert (await api_client.delete(f"/api/v1/objectives/{achieved_id}")).status_code == 409

    # Closed engagements reject scope/data mutations, not only objective creation.
    closed = await _create_engagement(api_client, name="Closed scope")
    closed_id = closed["id"]
    company = await api_client.post(
        f"/api/v1/engagements/{closed_id}/companies",
        headers=ORIGIN,
        json={"name": "Before close"},
    )
    assert company.status_code == 201
    company_id = company.json()["id"]
    assert (
        await api_client.patch(
            f"/api/v1/engagements/{closed_id}", headers=ORIGIN, json={"status": "closed"}
        )
    ).status_code == 200
    assert (
        await api_client.post(
            f"/api/v1/engagements/{closed_id}/companies",
            headers=ORIGIN,
            json={"name": "After close"},
        )
    ).status_code == 409
    assert (
        await api_client.post(
            f"/api/v1/engagements/{closed_id}/scope-rules",
            headers=ORIGIN,
            json={"action": "allow", "target_pattern": "dummy.lab.test"},
        )
    ).status_code == 409
    assert (
        await api_client.patch(
            f"/api/v1/engagements/{closed_id}/companies/{company_id}",
            headers=ORIGIN,
            json={"notes": "changed"},
        )
    ).status_code == 409
    assert (
        await api_client.delete(f"/api/v1/engagements/{closed_id}/companies/{company_id}")
    ).status_code == 409


@pytest.mark.asyncio
async def test_phase1_nul_llm_output_does_not_wedge_run(
    api_client: httpx.AsyncClient,
    app: Any,
    database: Database,
    create_account: Callable[..., Coroutine[Any, Any, CreatedUser]],
) -> None:
    admin = await create_account(email="admin@example.com", roles=["admin"])
    app.state.secret_store = FakeSecretStore()
    planner = json.dumps(
        {
            "summary": "plan\u0000summary",
            "steps": [
                {
                    "stage": "reconnaissance",
                    "tactic": "TA0043",
                    "action": "inspect\u0000scope",
                    "risk_level": "low",
                }
            ],
        }
    )
    executor = json.dumps({"tool": None, "final": "done\u0000cleanly"})
    app.state.llm_gateway = FakeGateway(planner_content=planner, executor_contents=[executor])
    await _login(api_client, admin)
    engagement = await _create_engagement(api_client)
    engagement_id = engagement["id"]
    await _prepare_prereqs(api_client, engagement_id)
    await _create_profile(api_client)
    objective = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/objectives",
        headers=ORIGIN,
        json={"title": "NUL output", "target_stage": "reconnaissance"},
    )
    objective_id = objective.json()["id"]
    executed = await api_client.post(f"/api/v1/objectives/{objective_id}/execute", headers=ORIGIN)
    assert executed.status_code == 200, executed.text
    run = executed.json()
    assert run["status"] == "completed"
    assert "\u0000" not in json.dumps(run)
    async with database.sessionmaker() as session:
        contents = list(
            (
                await session.execute(
                    text("SELECT content FROM agent_messages WHERE run_id = :rid"),
                    {"rid": run["id"]},
                )
            ).scalars()
        )
        messages = list(
            (
                await session.execute(
                    text("SELECT message FROM logs WHERE run_id = :rid"),
                    {"rid": run["id"]},
                )
            ).scalars()
        )
    assert contents and all("\x00" not in value for value in contents)
    assert messages and all("\x00" not in value for value in messages)


@pytest.mark.asyncio
async def test_phase1_cancel_interrupts_inflight_llm_call(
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
    await _prepare_prereqs(api_client, engagement_id)
    await _create_profile(api_client, model="ollama/qwen3:14b")
    objective = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/objectives",
        headers=ORIGIN,
        json={"title": "Cancel inflight", "target_stage": "reconnaissance"},
    )
    objective_id = objective.json()["id"]

    started = asyncio.Event()
    cancelled = asyncio.Event()

    class SlowGateway(FakeGateway):
        async def complete(self, request: Any) -> LLMResponse:
            started.set()
            try:
                await asyncio.sleep(30)
            except asyncio.CancelledError:
                cancelled.set()
                raise
            raise AssertionError("slow gateway should have been cancelled")

    app.state.llm_gateway = SlowGateway(planner_content="{}")
    execute_task = asyncio.create_task(
        api_client.post(f"/api/v1/objectives/{objective_id}/execute", headers=ORIGIN)
    )
    await asyncio.wait_for(started.wait(), timeout=5)
    run_id: UUID | None = None
    for _ in range(40):
        async with database.sessionmaker() as session:
            run_id = (
                await session.execute(
                    text(
                        "SELECT id FROM agent_runs WHERE objective_id = :oid AND status = 'running'"
                    ),
                    {"oid": objective_id},
                )
            ).scalar_one_or_none()
        if run_id is not None:
            break
        await asyncio.sleep(0.05)
    assert run_id is not None
    cancelled_response = await api_client.post(f"/api/v1/runs/{run_id}/cancel", headers=ORIGIN)
    assert cancelled_response.status_code == 200
    execute_response = await asyncio.wait_for(execute_task, timeout=5)
    assert execute_response.status_code == 200
    assert await asyncio.wait_for(cancelled.wait(), timeout=2)
    async with database.sessionmaker() as session:
        final_status = (
            await session.execute(
                text("SELECT status FROM agent_runs WHERE id = :rid"), {"rid": run_id}
            )
        ).scalar_one()
    assert final_status == "cancelled"
