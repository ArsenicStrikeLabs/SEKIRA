"""ADR-0008 regression tests: LAG lifecycle, HTN-lite, AST-lite, and analytics."""

from __future__ import annotations

import json
import uuid
from collections.abc import Callable, Coroutine
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pyotp
import pytest
from sekira_core.catalog import load_attack_catalog
from sekira_core.killchain import KillChainStage
from sqlalchemy import select

from sekira.agent.prompts import build_executor_system_prompt
from sekira.agent.runtime import _compact_observation
from sekira.agent.tools import TOOLS, tool_catalog_summary
from sekira.config import Settings
from sekira.db import Database
from sekira.llm import LLMResponse
from sekira.main import create_app
from sekira.models import AgentDecision, AgentRun, GraphNode, ObjectiveTask
from sekira.users import CreatedUser

ORIGIN = {"origin": "http://testserver"}
_LOGIN_OFFSETS: dict[uuid.UUID, int] = {}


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


async def _create_ready_engagement(
    client: httpx.AsyncClient, *, name: str = "ADR-0008 Engagement"
) -> dict[str, Any]:
    created = await client.post(
        "/api/v1/engagements",
        headers=ORIGIN,
        json={
            "name": name,
            "client_name": "ADR Lab",
            "status": "active",
            "starts_at": "2026-12-01T00:00:00Z",
            "ends_at": "2027-12-31T00:00:00Z",
            "roe_artifact_id": str(uuid.UUID(int=77)),
        },
    )
    assert created.status_code == 201, created.text
    engagement_id = created.json()["id"]
    company = await client.post(
        f"/api/v1/engagements/{engagement_id}/companies",
        headers=ORIGIN,
        json={"name": "ADR Company"},
    )
    assert company.status_code == 201, company.text
    company_id = company.json()["id"]
    target = await client.post(
        f"/api/v1/engagements/{engagement_id}/targets",
        headers=ORIGIN,
        json={
            "company_id": company_id,
            "kind": "host",
            "value": "dummy.lab.test",
            "status": "discovered",
            "discovered_at": "2026-12-20T00:00:00Z",
        },
    )
    assert target.status_code == 201, target.text
    rule = await client.post(
        f"/api/v1/engagements/{engagement_id}/scope-rules",
        headers=ORIGIN,
        json={"action": "allow", "target_pattern": "dummy.lab.test"},
    )
    assert rule.status_code == 201, rule.text
    return {
        "engagement_id": engagement_id,
        "company_id": company_id,
        "target_id": target.json()["id"],
    }


class _CandidateGateway:
    def __init__(self, *, planner_content: str, executor_contents: list[str]) -> None:
        self.planner_content = planner_content
        self.executor_contents = list(executor_contents)
        self.requests: list[Any] = []

    async def complete(self, request: Any) -> LLMResponse:
        self.requests.append(request)
        if request.role == "planner":
            content = self.planner_content
        elif request.role == "executor":
            content = (
                self.executor_contents.pop(0)
                if self.executor_contents
                else json.dumps({"thought": "done", "tool": None, "final": "done"})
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
async def test_ast_lite_bon_reward_decision_trace_and_htn_replan(
    database: Database,
    settings: Settings,
    create_account: Callable[..., Coroutine[Any, Any, CreatedUser]],
) -> None:
    custom_settings = settings.model_copy(
        update={
            "agent_ast_bon_candidates": 3,
            "agent_htn_enabled": True,
            "agent_htn_max_replans": 1,
            "agent_invalid_response_retries": 0,
        }
    )
    application = create_app(custom_settings)
    admin = await create_account(email="adr0008-bon-admin@example.com", roles=["admin"])
    async with application.router.lifespan_context(application):
        transport = httpx.ASGITransport(app=application)
        async with httpx.AsyncClient(
            transport=transport,
            base_url="http://testserver",
            headers=ORIGIN,
            timeout=120,
        ) as client:
            await _login(client, admin)
            created = await _create_ready_engagement(client, name="BoN Engagement")
            engagement_id = created["engagement_id"]
            profile = await client.post(
                "/api/v1/llm-profiles",
                headers=ORIGIN,
                json={
                    "name": "adr0008-bon-profile",
                    "model": "openai/gpt-4.1-mini",
                    "roles": ["planner", "executor"],
                    "is_default": True,
                },
            )
            assert profile.status_code == 201, profile.text
            objective = await client.post(
                f"/api/v1/engagements/{engagement_id}/objectives",
                headers=ORIGIN,
                json={
                    "title": "ADR BoN objective",
                    "target_stage": "reconnaissance",
                    "risk_level": "low",
                    "status": "active",
                },
            )
            assert objective.status_code == 201, objective.text
            objective_id = objective.json()["id"]
            plan = json.dumps(
                {
                    "summary": "recon baseline",
                    "steps": [
                        {
                            "stage": "reconnaissance",
                            "tactic": "TA0043",
                            "action": "enumerate scope and services",
                            "risk_level": "low",
                        }
                    ],
                }
            )
            duplicate_scope = json.dumps(
                {
                    "thought": "repeat scope",
                    "tool": "engagement.get_scope",
                    "arguments": {},
                    "final": None,
                }
            )
            service_node = json.dumps(
                {
                    "thought": "record discovered service",
                    "tool": "graph.upsert_node",
                    "arguments": {
                        "kind": "service",
                        "label": "web",
                        "properties": {"key": "svc:80", "port": 80, "host": "dummy.lab.test"},
                        "lifecycle_status": "discovered",
                    },
                    "final": None,
                }
            )
            final_decision = json.dumps(
                {"thought": "done", "tool": None, "final": "recon complete"}
            )
            executor_contents = [
                # Iteration 1: candidate 0 is invalid JSON; candidate 1 should win
                # deterministically over the lower-scoring shell action.
                "not json",
                json.dumps(
                    {
                        "thought": "read scope",
                        "tool": "engagement.get_scope",
                        "arguments": {},
                        "final": None,
                    }
                ),
                json.dumps(
                    {
                        "thought": "run shell",
                        "tool": "shell.exec",
                        "arguments": {"command": "echo candidate"},
                        "final": None,
                    }
                ),
                # Iteration 2: duplicate scope is penalized; service node wins and
                # triggers a bounded HTN replan because the LAG changed.
                duplicate_scope,
                service_node,
                final_decision,
                # Iteration 3: all candidates finish; tie breaks to index 0.
                final_decision,
                final_decision,
                final_decision,
            ]
            gateway = _CandidateGateway(planner_content=plan, executor_contents=executor_contents)
            application.state.llm_gateway = gateway
            executed = await client.post(
                f"/api/v1/objectives/{objective_id}/execute", headers=ORIGIN
            )
            assert executed.status_code == 200, executed.text
            run = executed.json()
            assert run["status"] == "completed", run
            assert run["usage"]["llm_calls"] == 10  # planner + 3 iterations * 3 candidates
            assert run["usage"]["tool_calls"] == 2
            tool_calls = await client.get(f"/api/v1/runs/{run['id']}/tool-calls")
            assert tool_calls.status_code == 200
            assert [row["tool_name"] for row in tool_calls.json()] == [
                "engagement.get_scope",
                "graph.upsert_node",
            ]
            decisions = await client.get(f"/api/v1/runs/{run['id']}/decisions")
            assert decisions.status_code == 200
            rows = decisions.json()
            assert len(rows) == 3
            assert rows[0]["chosen_tool"] == "engagement.get_scope"
            assert rows[0]["chosen_index"] == 1
            assert len(rows[0]["candidates"]) == 3
            assert rows[0]["candidates"][0].get("parse_error")
            assert rows[1]["chosen_tool"] == "graph.upsert_node"
            assert rows[1]["reward"] > 0
            assert rows[1]["reward_breakdown"]["structured_progress"] > 0
            assert rows[1]["task_id"] is not None
            assert rows[2]["chosen_tool"] is None
            assert rows[2]["outcome"] == "final"
            assert rows[0]["parent_decision_id"] is None
            assert rows[1]["parent_decision_id"] == rows[0]["id"]
            assert rows[2]["parent_decision_id"] == rows[1]["id"]

            tasks = await client.get(f"/api/v1/objectives/{objective_id}/tasks")
            assert tasks.status_code == 200, tasks.text
            task_rows = tasks.json()
            assert task_rows
            assert {row["plan_version"] for row in task_rows} == {2}
            assert {row["task_key"] for row in task_rows} >= {
                "objective_root",
                "recon_scope",
                "recon_fingerprint",
            }

    async with database.sessionmaker() as session:
        graph_nodes = list(
            (
                await session.execute(
                    select(GraphNode).where(
                        GraphNode.engagement_id == uuid.UUID(engagement_id),
                        GraphNode.kind == "service",
                    )
                )
            ).scalars()
        )
        assert graph_nodes
        assert graph_nodes[0].lifecycle_status == "discovered"
        target_node = (
            await session.execute(
                select(GraphNode).where(
                    GraphNode.engagement_id == uuid.UUID(engagement_id),
                    GraphNode.kind == "target",
                )
            )
        ).scalar_one()
        assert target_node.lifecycle_status == "discovered"
        task_versions = list(
            (
                await session.execute(
                    select(ObjectiveTask.plan_version).where(
                        ObjectiveTask.objective_id == uuid.UUID(objective_id)
                    )
                )
            ).scalars()
        )
        assert max(task_versions) == 2


@pytest.mark.asyncio
async def test_lag_queries_and_analytics_read_models(
    api_client: httpx.AsyncClient,
    database: Database,
    create_account: Callable[..., Coroutine[Any, Any, CreatedUser]],
) -> None:
    admin = await create_account(email="adr0008-lag-admin@example.com", roles=["admin"])
    await _login(api_client, admin)
    created = await _create_ready_engagement(api_client, name="LAG Analytics")
    engagement_id = created["engagement_id"]
    target_id = created["target_id"]
    discovery_technique = _technique_for("TA0007")
    collection_technique = _technique_for("TA0009")

    graph = await api_client.get(f"/api/v1/engagements/{engagement_id}/graph")
    assert graph.status_code == 200
    target_nodes = [node for node in graph.json()["nodes"] if node["kind"] == "target"]
    assert len(target_nodes) == 1
    assert target_nodes[0]["lifecycle_status"] == "discovered"

    objective = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/objectives",
        headers=ORIGIN,
        json={
            "title": "LAG objective",
            "target_stage": "execution",
            "risk_level": "medium",
            "status": "active",
        },
    )
    assert objective.status_code == 201, objective.text
    objective_id = objective.json()["id"]
    graph = await api_client.get(f"/api/v1/engagements/{engagement_id}/graph?kind=objective")
    objective_node_id = graph.json()["nodes"][0]["id"]
    assert graph.json()["nodes"][0]["lifecycle_status"] == "targeted"

    entry = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/graph/nodes",
        headers=ORIGIN,
        json={
            "kind": "entry_point",
            "label": "Entry",
            "properties": {"key": "ep", "target": "dummy.lab.test"},
            "lifecycle_status": "targeted",
        },
    )
    assert entry.status_code == 201, entry.text
    host = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/graph/nodes",
        headers=ORIGIN,
        json={
            "kind": "host",
            "label": "Host",
            "properties": {"key": "host", "host": "dummy.lab.test"},
            "lifecycle_status": "targeted",
        },
    )
    assert host.status_code == 201, host.text
    service = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/graph/nodes",
        headers=ORIGIN,
        json={
            "kind": "service",
            "label": "Service",
            "properties": {"key": "svc", "port": 80, "host": "dummy.lab.test"},
            "lifecycle_status": "targeted",
        },
    )
    assert service.status_code == 201, service.text
    entry_id = entry.json()["id"]
    host_id = host.json()["id"]
    service_id = service.json()["id"]
    for src, dst, kind, status in (
        (entry_id, host_id, "reaches", "verified"),
        (host_id, service_id, "runs_service", "verified"),
        (service_id, objective_node_id, "leads_to", "verified"),
        (entry_id, objective_node_id, "related_to", "stale"),
    ):
        edge = await api_client.post(
            f"/api/v1/engagements/{engagement_id}/graph/edges",
            headers=ORIGIN,
            json={
                "src_node_id": src,
                "dst_node_id": dst,
                "kind": kind,
                "status": status,
            },
        )
        assert edge.status_code == 201, edge.text

    frontier = await api_client.get(f"/api/v1/engagements/{engagement_id}/graph/frontier")
    assert frontier.status_code == 200
    assert frontier.json()["nodes"]
    neighbors = await api_client.get(
        f"/api/v1/engagements/{engagement_id}/graph/nodes/{entry_id}/neighbors?depth=2"
    )
    assert neighbors.status_code == 200
    assert len(neighbors.json()["nodes"]) >= 3
    subgraph = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/graph/subgraph",
        headers=ORIGIN,
        json={"node_ids": [entry_id, host_id], "depth": 2, "limit": 2},
    )
    assert subgraph.status_code == 200, subgraph.text
    assert len(subgraph.json()["nodes"]) <= 2
    assert len(subgraph.json()["edges"]) <= 2

    finding = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/findings",
        headers=ORIGIN,
        json={
            "title": "Confirmed LAG finding",
            "severity": "high",
            "status": "confirmed",
            "killchain_stage": "discovery",
            "attack_technique": discovery_technique,
            "objective_id": objective_id,
            "target_asset_id": target_id,
            "evidence": [{"note": "verified banner evidence"}],
        },
    )
    assert finding.status_code == 201, finding.text
    graph = await api_client.get(f"/api/v1/engagements/{engagement_id}/graph")
    finding_node = next(
        node
        for node in graph.json()["nodes"]
        if node["kind"] == "vulnerability"
        and node["properties"].get("finding_id") == finding.json()["id"]
    )
    assert finding_node["lifecycle_status"] == "targeted"
    supports_edge = next(
        edge
        for edge in graph.json()["edges"]
        if edge["kind"] == "supports_objective" and edge["src_node_id"] == finding_node["id"]
    )
    assert supports_edge["status"] == "verified"

    transition_one = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/killchain/transition",
        headers=ORIGIN,
        json={
            "objective_id": objective_id,
            "to_stage": "discovery",
            "attack_technique": discovery_technique,
            "reason": "validated discovery",
        },
    )
    assert transition_one.status_code == 201, transition_one.text
    transition_two = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/killchain/transition",
        headers=ORIGIN,
        json={
            "objective_id": objective_id,
            "to_stage": "collection",
            "attack_technique": collection_technique,
            "reason": "collected evidence",
        },
    )
    assert transition_two.status_code == 201, transition_two.text

    async with database.sessionmaker() as session:
        run = AgentRun(
            id=uuid.uuid4(),
            engagement_id=uuid.UUID(engagement_id),
            objective_id=uuid.UUID(objective_id),
            status="completed",
        )
        session.add(run)
        await session.flush()
        now = datetime.now(UTC)
        session.add_all(
            [
                AgentDecision(
                    id=uuid.uuid4(),
                    engagement_id=uuid.UUID(engagement_id),
                    run_id=run.id,
                    objective_id=uuid.UUID(objective_id),
                    iteration=0,
                    chosen_tool="shell.exec",
                    chosen_arguments={},
                    candidates=[],
                    scores={},
                    stage=KillChainStage.DISCOVERY,
                    tactic="TA0007",
                    technique=discovery_technique,
                    outcome="success",
                    reward=1.0,
                    reward_breakdown={},
                    created_at=now,
                ),
                AgentDecision(
                    id=uuid.uuid4(),
                    engagement_id=uuid.UUID(engagement_id),
                    run_id=run.id,
                    objective_id=uuid.UUID(objective_id),
                    iteration=1,
                    chosen_tool="shell.exec",
                    chosen_arguments={},
                    candidates=[],
                    scores={},
                    stage=KillChainStage.DISCOVERY,
                    tactic="TA0007",
                    technique=discovery_technique,
                    outcome="error",
                    reward=-0.2,
                    reward_breakdown={"repeat_penalty": -0.3},
                    created_at=now + timedelta(seconds=1),
                ),
            ]
        )
        await session.commit()

    paths = await api_client.get(f"/api/v1/engagements/{engagement_id}/attack-paths")
    assert paths.status_code == 200, paths.text
    path_body = paths.json()
    assert path_body["stats"]["nodes"] >= 4
    assert path_body["stats"]["paths"] >= 1
    assert all(edge["status"] != "stale" for edge in path_body["edges"])

    heatmap = await api_client.get(f"/api/v1/engagements/{engagement_id}/attack-heatmap")
    assert heatmap.status_code == 200, heatmap.text
    heatmap_body = heatmap.json()
    assert heatmap_body["totals"]["techniques"] > 0
    tactic_rows = {tactic["tactic"]: tactic for tactic in heatmap_body["tactics"]}
    discovery_rows = {item["technique"]: item for item in tactic_rows["TA0007"]["techniques"]}
    assert discovery_rows[discovery_technique]["tested"] is True
    assert discovery_rows[discovery_technique]["outcomes"]["success"] >= 1

    flow = await api_client.get(f"/api/v1/engagements/{engagement_id}/killchain/flow")
    assert flow.status_code == 200, flow.text
    flow_body = flow.json()
    assert len(flow_body["nodes"]) == 14
    link_map = {(link["source"], link["target"]): link for link in flow_body["links"]}
    assert link_map[("execution", "discovery")]["count"] == 1
    assert link_map[("discovery", "collection")]["count"] == 1
    assert link_map[("execution", "discovery")]["probability"] == 1.0
    assert flow_body["decision_outcomes"]

    metrics = await api_client.get(f"/api/v1/engagements/{engagement_id}/agent-metrics")
    assert metrics.status_code == 200, metrics.text
    metrics_body = metrics.json()
    assert metrics_body["total_decisions"] == 2
    assert metrics_body["dead_end_count"] == 1
    assert metrics_body["dead_end_rate"] == 0.5
    assert metrics_body["fallback_count"] == 1
    assert metrics_body["fallback_rate"] == 0.5
    assert metrics_body["total_reward"] == pytest.approx(0.8)
    assert metrics_body["detection_signal_available"] is False
    assert metrics_body["stealth_evasion_score"] is None
    assert metrics_body["time_to_compromise_seconds"] is not None
    assert metrics_body["time_to_pivot_seconds"] is not None
    tsr = {row["technique"]: row for row in metrics_body["technique_success_rate"]}
    # Two successes (decision + killchain event) and one failed decision.
    assert tsr[discovery_technique]["success_rate"] == pytest.approx(2 / 3, abs=1e-4)
    assert any(row["tactic"] == "TA0007" for row in metrics_body["tactic_coverage"])


@pytest.mark.asyncio
async def test_concrete_finding_normalization_and_report_reproduction(
    api_client: httpx.AsyncClient,
    create_account: Callable[..., Coroutine[Any, Any, CreatedUser]],
) -> None:
    admin = await create_account(email="adr0008-report-admin@example.com", roles=["admin"])
    await _login(api_client, admin)
    created = await _create_ready_engagement(api_client, name="Concrete Report")
    engagement_id = created["engagement_id"]
    objective = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/objectives",
        headers=ORIGIN,
        json={
            "title": "Concrete impact objective",
            "target_stage": "impact",
            "risk_level": "high",
            "status": "active",
        },
    )
    assert objective.status_code == 201, objective.text
    objective_id = objective.json()["id"]
    initial_access_technique = _technique_for("TA0001")
    finding = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/findings",
        headers=ORIGIN,
        json={
            "title": "Concrete exploit reproduction",
            "severity": "critical",
            "status": "confirmed",
            # Deliberately inconsistent stage: the technique taxonomy must win
            # so the concrete finding is not discarded.
            "killchain_stage": "execution",
            "attack_technique": initial_access_technique,
            "objective_id": objective_id,
            "target_asset_id": created["target_id"],
            "description": "Validated the exposed service with a concrete request.",
            "impact": "Authorized target execution was validated.",
            "reproduction_steps": (
                "1. curl -sS -i https://target.example/\n"
                "2. curl -sS -X POST https://target.example/action -d 'probe=1'\n"
                "3. Observe marker CONCRETE-REPRO-MARKER in the response."
            ),
            "evidence": [
                {
                    "note": "response marker CONCRETE-REPRO-MARKER",
                    "artifact_id": None,
                    "command_log_id": 42,
                }
            ],
        },
    )
    assert finding.status_code == 201, finding.text
    finding_body = finding.json()
    assert finding_body["killchain_stage"] == "initial_access"
    assert finding_body["attack_tactic"] == "TA0001"
    assert finding_body["attack_technique"] == initial_access_technique
    assert "CONCRETE-REPRO-MARKER" in finding_body["reproduction_steps"]

    report = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/reports",
        headers=ORIGIN,
        json={"title": "Concrete Reproduction Report", "format": "markdown"},
    )
    assert report.status_code == 201, report.text
    downloaded = await api_client.get(f"/api/v1/reports/{report.json()['id']}/download")
    assert downloaded.status_code == 200, downloaded.text
    report_text = downloaded.text
    assert "Reproduction steps:" in report_text
    assert "CONCRETE-REPRO-MARKER" in report_text
    assert "command_log_id" in report_text


def test_compact_tool_catalog_and_html_observation_are_token_aware() -> None:
    prompt = build_executor_system_prompt()
    assert "arguments_schema" not in prompt
    assert len(prompt) < 16_000
    catalog = tool_catalog_summary()
    assert len(catalog) == len(TOOLS)
    for item in catalog:
        assert isinstance(item["arguments"], dict)
        assert all(isinstance(value, str) for value in item["arguments"].values())

    html_body = (
        "<html><head><style>.x{color:red}</style></head><body>"
        + "<div>intro filler</div>" * 200
        + "<table><tr><td>Damn Vulnerable Web Application</td>"
        + "<td>http://dummy.lab.test:4280</td>"
        + "<td>SQLi</td></tr></table></body></html>"
    )
    compact = _compact_observation(
        "shell.exec",
        "success",
        {"exit_code": 0, "stdout": html_body, "stderr": "", "untrusted": True},
        4_000,
    )
    assert "dummy.lab.test" in compact
    assert "4280" in compact
    assert "Damn Vulnerable Web Application" in compact
    assert "<html" not in compact
    assert "color:red" not in compact
    assert len(compact) <= 4_000


@pytest.mark.asyncio
async def test_executor_repair_retry_recovers_invalid_response(
    database: Database,
    settings: Settings,
    create_account: Callable[..., Coroutine[Any, Any, CreatedUser]],
) -> None:
    custom_settings = settings.model_copy(
        update={
            "agent_ast_bon_candidates": 1,
            "agent_invalid_response_retries": 1,
            "agent_htn_enabled": True,
        }
    )
    application = create_app(custom_settings)
    admin = await create_account(email="adr0008-repair-admin@example.com", roles=["admin"])
    async with application.router.lifespan_context(application):
        transport = httpx.ASGITransport(app=application)
        async with httpx.AsyncClient(
            transport=transport,
            base_url="http://testserver",
            headers=ORIGIN,
            timeout=120,
        ) as client:
            await _login(client, admin)
            created = await _create_ready_engagement(client, name="Repair Engagement")
            engagement_id = created["engagement_id"]
            profile = await client.post(
                "/api/v1/llm-profiles",
                headers=ORIGIN,
                json={
                    "name": "adr0008-repair-profile",
                    "model": "openai/gpt-4.1-mini",
                    "roles": ["planner", "executor"],
                    "is_default": True,
                },
            )
            assert profile.status_code == 201, profile.text
            objective = await client.post(
                f"/api/v1/engagements/{engagement_id}/objectives",
                headers=ORIGIN,
                json={
                    "title": "Repair objective",
                    "target_stage": "reconnaissance",
                    "risk_level": "low",
                },
            )
            assert objective.status_code == 201, objective.text
            plan = json.dumps(
                {
                    "summary": "repair check",
                    "steps": [
                        {
                            "stage": "reconnaissance",
                            "tactic": "TA0043",
                            "action": "finish",
                            "risk_level": "low",
                        }
                    ],
                }
            )
            gateway = _CandidateGateway(
                planner_content=plan,
                executor_contents=[
                    "",
                    json.dumps({"thought": "done", "tool": None, "final": "fixed"}),
                ],
            )
            application.state.llm_gateway = gateway
            executed = await client.post(
                f"/api/v1/objectives/{objective.json()['id']}/execute", headers=ORIGIN
            )
            assert executed.status_code == 200, executed.text
            run = executed.json()
            assert run["status"] == "completed", run
            assert run["usage"]["llm_calls"] == 3
            executor_requests = [
                request for request in gateway.requests if request.role == "executor"
            ]
            assert len(executor_requests) == 2
            assert executor_requests[1].max_tokens == 8_192
            assert executor_requests[1].enable_thinking is False
            decisions = await client.get(f"/api/v1/runs/{run['id']}/decisions")
            assert decisions.status_code == 200
            assert len(decisions.json()) == 1
            assert decisions.json()[0]["outcome"] == "final"


@pytest.mark.asyncio
async def test_objective_draft_to_active_syncs_lag(
    api_client: httpx.AsyncClient,
    database: Database,
    settings: Settings,
    create_account: Callable[..., Coroutine[Any, Any, CreatedUser]],
) -> None:
    admin = await create_account(email="adr0008-objective-sync@example.com", roles=["admin"])
    await _login(api_client, admin)
    created = await _create_ready_engagement(api_client, name="Objective Sync")
    engagement_id = created["engagement_id"]
    objective_response = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/objectives",
        headers=ORIGIN,
        json={
            "title": "Draft sync objective",
            "target_stage": "reconnaissance",
            "risk_level": "low",
        },
    )
    assert objective_response.status_code == 201, objective_response.text
    assert objective_response.json()["status"] == "draft"
    objective_id = uuid.UUID(objective_response.json()["id"])

    from sekira.models import Objective
    from sekira.objectives import create_run_for_objective

    async with database.sessionmaker() as session:
        objective = await session.get(Objective, objective_id)
        assert objective is not None
        run = await create_run_for_objective(session, objective=objective, settings=settings)
        assert run.objective_id == objective_id
        await session.commit()

    graph = await api_client.get(f"/api/v1/engagements/{engagement_id}/graph?kind=objective")
    assert graph.status_code == 200
    node = next(item for item in graph.json()["nodes"] if item["kind"] == "objective")
    assert node["properties"]["objective_id"] == str(objective_id)
    assert node["properties"]["status"] == "active"
