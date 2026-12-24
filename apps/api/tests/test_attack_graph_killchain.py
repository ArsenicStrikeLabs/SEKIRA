"""Integration tests: attack graph, attack paths, and kill-chain events."""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import Callable, Coroutine
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID

import httpx
import pyotp
import pytest
from sekira_core.catalog import load_attack_catalog
from sekira_core.domain import KillchainEventStatus
from sekira_core.killchain import KillChainStage
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError

from sekira.agent.prompts import Plan, validate_plan
from sekira.agent.tools import TOOLS, ToolContext, validate_tool_arguments
from sekira.approvals import decide_approval, load_approval
from sekira.config import get_settings
from sekira.db import Database
from sekira.errors import AppError
from sekira.graph import upsert_edge, upsert_node
from sekira.killchain import record_killchain_event
from sekira.models import (
    AgentRun,
    Approval,
    AuditLog,
    Event,
    GraphEdge,
    GraphNode,
    KillchainEvent,
    Objective,
)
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
            "name": f"Graph Lab {uuid.uuid4().hex[:6]}",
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


@pytest.mark.asyncio
async def test_graph_paths_snapshots_and_rbac(
    api_client: httpx.AsyncClient,
    database: Database,
    create_account: Callable[..., Coroutine[Any, Any, CreatedUser]],
) -> None:
    admin = await create_account(email="graph-admin@example.com", roles=["admin"])
    viewer = await create_account(email="graph-viewer@example.com", roles=["viewer"])
    await _login(api_client, admin)
    created = await _create_engagement(api_client)
    engagement_id = created["engagement"]["id"]
    recon_technique = _technique_for("TA0043")
    collection_technique = _technique_for("TA0009")

    objective_response = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/objectives",
        headers=ORIGIN,
        json={
            "title": "Prove collection path",
            "target_stage": "collection",
            "attack_technique": collection_technique,
            "company_id": created["company_id"],
        },
    )
    assert objective_response.status_code == 201, objective_response.text
    objective_id = objective_response.json()["id"]

    graph = await api_client.get(f"/api/v1/engagements/{engagement_id}/graph")
    assert graph.status_code == 200, graph.text
    objective_node = next(node for node in graph.json()["nodes"] if node["kind"] == "objective")
    assert objective_node["properties"]["objective_id"] == objective_id

    entry = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/graph/nodes",
        headers=ORIGIN,
        json={
            "kind": "entry_point",
            "label": "Initial foothold",
            "properties": {
                "key": "entry:lab",
                "target": "dummy.lab.test",
                "killchain_stage": "reconnaissance",
                "attack_technique": recon_technique,
            },
        },
    )
    assert entry.status_code == 201, entry.text
    entry_id = entry.json()["id"]
    host = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/graph/nodes",
        headers=ORIGIN,
        json={
            "kind": "host",
            "label": "dummy.lab.test",
            "properties": {
                "key": "host:lab",
                "host": "dummy.lab.test",
                "killchain_stage": "discovery",
                "attack_technique": _technique_for("TA0007"),
            },
        },
    )
    assert host.status_code == 201, host.text
    host_id = host.json()["id"]

    first_edge = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/graph/edges",
        headers=ORIGIN,
        json={"src_node_id": entry_id, "dst_node_id": host_id, "kind": "reaches"},
    )
    assert first_edge.status_code == 201, first_edge.text
    second_edge = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/graph/edges",
        headers=ORIGIN,
        json={
            "src_node_id": host_id,
            "dst_node_id": objective_node["id"],
            "kind": "supports_objective",
        },
    )
    assert second_edge.status_code == 201, second_edge.text

    paths = await api_client.get(
        f"/api/v1/engagements/{engagement_id}/graph/paths",
        params={"start": entry_id, "objective": objective_node["id"]},
    )
    assert paths.status_code == 200, paths.text
    path_items = paths.json()["paths"]
    assert len(path_items) == 1
    assert path_items[0]["node_ids"] == [entry_id, host_id, objective_node["id"]]
    assert path_items[0]["depth"] == 2
    assert "reconnaissance" in path_items[0]["stages"]
    assert collection_technique in path_items[0]["techniques"]

    filtered = await api_client.get(
        f"/api/v1/engagements/{engagement_id}/graph", params={"kind": "entry_point"}
    )
    assert filtered.status_code == 200
    assert [node["id"] for node in filtered.json()["nodes"]] == [entry_id]

    snapshot = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/graph/snapshots",
        headers=ORIGIN,
        json={"reason": "before additional node"},
    )
    assert snapshot.status_code == 201, snapshot.text
    snapshot_id = snapshot.json()["id"]
    assert snapshot.json()["stats"]["nodes"] >= 3

    credential = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/graph/nodes",
        headers=ORIGIN,
        json={
            "kind": "credential",
            "label": "simulated credential",
            "properties": {"key": "credential:lab", "type": "password"},
        },
    )
    assert credential.status_code == 201, credential.text

    diff = await api_client.get(
        f"/api/v1/engagements/{engagement_id}/graph/snapshots/{snapshot_id}/diff"
    )
    assert diff.status_code == 200, diff.text
    assert [item["id"] for item in diff.json()["nodes"]["added"]] == [credential.json()["id"]]
    snapshots = await api_client.get(f"/api/v1/engagements/{engagement_id}/graph/snapshots")
    assert snapshots.status_code == 200
    assert snapshots.json()[0]["id"] == snapshot_id

    async with database.sessionmaker() as session:
        event_types = set(
            (
                await session.execute(
                    select(Event.type).where(Event.engagement_id == UUID(engagement_id))
                )
            ).scalars()
        )
        node_count = len(list((await session.execute(select(GraphNode))).scalars()))
        edge_count = len(list((await session.execute(select(GraphEdge))).scalars()))
    assert "graph.updated" in event_types
    assert node_count >= 4
    assert edge_count >= 2

    member = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/members",
        headers=ORIGIN,
        json={"email": viewer.user.email, "role": "viewer"},
    )
    assert member.status_code == 201, member.text
    await _logout(api_client)
    await _login(api_client, viewer)
    read = await api_client.get(f"/api/v1/engagements/{engagement_id}/graph")
    assert read.status_code == 200
    denied = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/graph/nodes",
        headers=ORIGIN,
        json={"kind": "host", "properties": {"key": "viewer:host"}},
    )
    assert denied.status_code == 403


@pytest.mark.asyncio
async def test_killchain_events_critical_approval_and_attack_matrix(
    api_client: httpx.AsyncClient,
    database: Database,
    create_account: Callable[..., Coroutine[Any, Any, CreatedUser]],
) -> None:
    admin = await create_account(email="killchain-admin@example.com", roles=["admin"])
    await _login(api_client, admin)
    created = await _create_engagement(api_client)
    engagement_id = created["engagement"]["id"]
    collection_technique = _technique_for("TA0009")
    impact_technique = _technique_for("TA0040")

    objective_response = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/objectives",
        headers=ORIGIN,
        json={
            "title": "Prove impact simulation",
            "target_stage": "collection",
            "attack_technique": collection_technique,
            "risk_level": "critical",
        },
    )
    assert objective_response.status_code == 201, objective_response.text
    objective_id = UUID(objective_response.json()["id"])

    async with database.sessionmaker() as session:
        objective = await session.get(Objective, objective_id)
        assert objective is not None
        run = AgentRun(
            id=uuid.uuid4(),
            engagement_id=UUID(engagement_id),
            objective_id=objective_id,
            status="queued",
        )
        session.add(run)
        await session.flush()
        context = ToolContext(
            engagement_id=UUID(engagement_id),
            run_id=run.id,
            objective=objective,
            settings=get_settings(),
        )

        async def call(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
            tool = TOOLS[name]
            validated = validate_tool_arguments(tool, arguments)
            return await tool.handler(session, context, validated)

        mapped = await call(
            "attack.map_technique",
            {"stage": "collection", "attack_technique": collection_technique},
        )
        assert mapped["tactic"] == "TA0009"

        objective_node = (
            await session.execute(
                select(GraphNode).where(
                    GraphNode.engagement_id == UUID(engagement_id),
                    GraphNode.kind == "objective",
                )
            )
        ).scalar_one()
        entry_one = await call(
            "graph.upsert_node",
            {
                "kind": "entry_point",
                "label": "Tool entry",
                "properties": {"key": "tool:entry", "target": "dummy.lab.test"},
            },
        )
        entry_two = await call(
            "graph.upsert_node",
            {
                "kind": "entry_point",
                "label": "Tool entry updated",
                "properties": {"key": "tool:entry", "target": "dummy.lab.test"},
            },
        )
        assert entry_one["node_id"] == entry_two["node_id"]
        host_node = await call(
            "graph.upsert_node",
            {
                "kind": "host",
                "label": "Tool host",
                "properties": {
                    "key": "tool:host",
                    "host": "dummy.lab.test",
                    "killchain_stage": "discovery",
                    "attack_technique": _technique_for("TA0007"),
                },
            },
        )
        await call(
            "graph.upsert_edge",
            {
                "src_node_id": entry_one["node_id"],
                "dst_node_id": host_node["node_id"],
                "kind": "reaches",
            },
        )
        await call(
            "graph.upsert_edge",
            {
                "src_node_id": host_node["node_id"],
                "dst_node_id": str(objective_node.id),
                "kind": "supports_objective",
            },
        )
        tool_paths = await call(
            "graph.find_paths",
            {
                "start_node_id": entry_one["node_id"],
                "objective_node_id": str(objective_node.id),
            },
        )
        assert tool_paths["count"] == 1
        assert tool_paths["paths"][0]["node_ids"] == [
            entry_one["node_id"],
            host_node["node_id"],
            str(objective_node.id),
        ]

        first = await call(
            "killchain.transition",
            {"to_stage": "discovery", "attack_technique": _technique_for("TA0007")},
        )
        assert first["to_stage"] == "discovery"
        assert first["status"] == "succeeded"

        with pytest.raises(AppError) as blocked:
            await call(
                "killchain.transition",
                {"to_stage": "impact", "attack_technique": impact_technique},
            )
        assert blocked.value.code == "approval_required"
        approval_id = UUID(str(blocked.value.details["approval_id"]))
        approval = await load_approval(session, approval_id, engagement_id=UUID(engagement_id))
        assert approval.status == "pending"
        await decide_approval(
            session,
            approval=approval,
            decision="approved",
            reason="isolated lab impact simulation",
            actor_id=admin.user.id,
        )
        await session.commit()

        objective = await session.get(Objective, objective_id)
        assert objective is not None
        context = ToolContext(
            engagement_id=UUID(engagement_id),
            run_id=run.id,
            objective=objective,
            settings=get_settings(),
        )
        impact = await call(
            "killchain.transition",
            {
                "to_stage": "impact",
                "attack_technique": impact_technique,
                "reason": "approved lab-only impact",
                "approval_id": str(approval_id),
            },
        )
        assert impact["to_stage"] == "impact"
        assert impact["killchain_event_id"]
        await session.commit()
        tool_audits = list(
            (
                await session.execute(
                    select(AuditLog).where(
                        AuditLog.action == "graph.upsert_node",
                        AuditLog.actor_type == "agent",
                        AuditLog.actor_id == str(run.id),
                    )
                )
            ).scalars()
        )
        assert len(tool_audits) >= 3

    events = await api_client.get(f"/api/v1/engagements/{engagement_id}/killchain/events")
    assert events.status_code == 200, events.text
    event_bodies = events.json()
    assert [item["to_stage"] for item in event_bodies] == ["impact", "discovery"]
    assert all(item["status"] == "succeeded" for item in event_bodies)
    assert event_bodies[0]["evidence"]["reason"] == "approved lab-only impact"

    killchain = await api_client.get(f"/api/v1/engagements/{engagement_id}/killchain")
    assert killchain.status_code == 200
    impact_stage = next(item for item in killchain.json()["stages"] if item["stage"] == "impact")
    assert impact_stage["event_count"] == 1
    assert impact_stage["succeeded"] == 1
    assert impact_stage["latest_event_at"] is not None

    matrix = await api_client.get(f"/api/v1/engagements/{engagement_id}/attack-matrix")
    assert matrix.status_code == 200, matrix.text
    impact_tactic = next(item for item in matrix.json()["tactics"] if item["tactic"] == "TA0040")
    technique_row = next(
        item for item in impact_tactic["techniques"] if item["technique"] == impact_technique
    )
    assert technique_row["succeeded"] == 1
    assert technique_row["tested"] == 1
    assert technique_row["not_tested"] is False
    not_tested = next(item for item in impact_tactic["techniques"] if item["not_tested"] is True)
    assert not_tested["tested"] == 0

    async with database.sessionmaker() as session:
        rows = list((await session.execute(select(KillchainEvent))).scalars())
        assert len(rows) == 2
        objective_node = (
            await session.execute(select(GraphNode).where(GraphNode.kind == "objective"))
        ).scalar_one()
        assert objective_node.properties["killchain_stage"] == "impact"
        assert objective_node.properties["attack_technique"] == impact_technique
        consumed = list((await session.execute(select(Approval))).scalars())
        assert consumed[0].status == "consumed"


@pytest.mark.asyncio
async def test_c2_finding_and_shell_graph_integration(
    api_client: httpx.AsyncClient,
    database: Database,
    create_account: Callable[..., Coroutine[Any, Any, CreatedUser]],
) -> None:
    admin = await create_account(email="sync-admin@example.com", roles=["admin"])
    await _login(api_client, admin)
    created = await _create_engagement(api_client)
    engagement_id = created["engagement"]["id"]

    objective = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/objectives",
        headers=ORIGIN,
        json={
            "title": "Confirm lab access",
            "target_stage": "command_and_control",
            "attack_technique": _technique_for("TA0011"),
        },
    )
    assert objective.status_code == 201, objective.text
    objective_id = objective.json()["id"]

    c2 = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/c2-sessions",
        headers=ORIGIN,
        json={
            "target_asset_id": created["target_id"],
            "protocol": "tcp",
            "provider": "sliver",
            "action": "plant",
            "command": ["echo", "c2-session"],
        },
    )
    assert c2.status_code == 201, c2.text
    c2_id = c2.json()["id"]
    shell = await api_client.post(f"/api/v1/c2-sessions/{c2_id}/shell", headers=ORIGIN)
    assert shell.status_code == 201, shell.text
    shell_id = shell.json()["id"]

    finding = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/findings",
        headers=ORIGIN,
        json={
            "title": "Real C2 channel confirmed",
            "severity": "high",
            "killchain_stage": "command_and_control",
            "attack_technique": _technique_for("TA0011"),
            "objective_id": objective_id,
            "evidence": [{"note": "real C2 session container observed"}],
        },
    )
    assert finding.status_code == 201, finding.text
    finding_body = finding.json()
    assert finding_body["node_id"] is not None

    nodes_response = await api_client.get(f"/api/v1/engagements/{engagement_id}/graph")
    assert nodes_response.status_code == 200
    nodes = nodes_response.json()["nodes"]
    kinds = {node["kind"] for node in nodes}
    assert {"objective", "target", "access_session", "vulnerability"} <= kinds
    c2_node = next(node for node in nodes if node["properties"].get("c2_session_id") == c2_id)
    shell_node = next(
        node for node in nodes if node["properties"].get("shell_session_id") == shell_id
    )
    assert c2_node["properties"]["status"] == "shell_open"

    edges = nodes_response.json()["edges"]
    edge_kinds = {(edge["src_node_id"], edge["dst_node_id"], edge["kind"]) for edge in edges}
    assert (c2_node["id"], shell_node["id"], "spawned_shell") in edge_kinds
    assert any(kind == "c2_checkin" for _src, _dst, kind in edge_kinds)
    assert any(kind == "supports_objective" for _src, _dst, kind in edge_kinds)

    async with database.sessionmaker() as session:
        stored = (
            await session.execute(
                select(GraphNode).where(
                    GraphNode.properties["finding_id"].astext == finding_body["id"]
                )
            )
        ).scalar_one()
        assert stored.id == UUID(finding_body["node_id"])


@pytest.mark.asyncio
async def test_audit_objective_patch_scope_and_operator_transition(
    api_client: httpx.AsyncClient,
    app: Any,
    database: Database,
    create_account: Callable[..., Coroutine[Any, Any, CreatedUser]],
) -> None:
    admin = await create_account(email="audit-admin@example.com", roles=["admin"])
    approver = await create_account(email="audit-admin-approver@example.com", roles=["admin"])
    await _login(api_client, admin)
    created = await _create_engagement(api_client)
    engagement_id = created["engagement"]["id"]
    deny = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/scope-rules",
        headers=ORIGIN,
        json={"action": "deny", "target_pattern": "denied.lab.test"},
    )
    assert deny.status_code == 201, deny.text

    objective_response = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/objectives",
        headers=ORIGIN,
        json={
            "title": "Stage transition guard",
            "target_stage": "collection",
            "attack_technique": _technique_for("TA0009"),
        },
    )
    assert objective_response.status_code == 201, objective_response.text
    objective_id = objective_response.json()["id"]
    impact_technique = _technique_for("TA0040")

    blocked = await api_client.patch(
        f"/api/v1/objectives/{objective_id}",
        headers=ORIGIN,
        json={"target_stage": "impact", "attack_technique": impact_technique},
    )
    assert blocked.status_code == 403, blocked.text
    assert blocked.json()["error"]["code"] == "approval_required"
    approval_id = blocked.json()["error"]["details"]["approval_id"]

    events = await api_client.get(f"/api/v1/engagements/{engagement_id}/killchain/events")
    assert events.status_code == 200
    assert events.json() == []
    objective_after_block = await api_client.get(f"/api/v1/objectives/{objective_id}")
    assert objective_after_block.json()["target_stage"] == "collection"
    pending = await api_client.get(f"/api/v1/engagements/{engagement_id}/approvals?status=pending")
    assert any(item["id"] == approval_id for item in pending.json())

    self_decision = await api_client.post(
        f"/api/v1/approvals/{approval_id}/decide",
        headers=ORIGIN,
        json={"decision": "approved", "reason": "self approval"},
    )
    assert self_decision.status_code == 403
    assert self_decision.json()["error"]["code"] == "self_approval_forbidden"

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://testserver",
        headers={"origin": "http://testserver"},
    ) as approver_client:
        await _login(approver_client, approver)
        decided = await approver_client.post(
            f"/api/v1/approvals/{approval_id}/decide",
            headers=ORIGIN,
            json={"decision": "approved", "reason": "lab impact approval"},
        )
    assert decided.status_code == 200, decided.text
    applied = await api_client.patch(
        f"/api/v1/objectives/{objective_id}",
        headers=ORIGIN,
        json={
            "target_stage": "impact",
            "attack_technique": impact_technique,
            "approval_id": approval_id,
        },
    )
    assert applied.status_code == 200, applied.text
    assert applied.json()["target_stage"] == "impact"
    events = await api_client.get(f"/api/v1/engagements/{engagement_id}/killchain/events")
    assert [item["to_stage"] for item in events.json()] == ["impact"]
    approval_after = await api_client.get(f"/api/v1/approvals/{approval_id}")
    assert approval_after.json()["status"] == "consumed"

    # Operator transition surface uses the same service and records events.
    transition = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/killchain/transition",
        headers=ORIGIN,
        json={
            "objective_id": objective_id,
            "to_stage": "discovery",
            "attack_technique": _technique_for("TA0007"),
            "reason": "operator re-plan",
        },
    )
    assert transition.status_code == 201, transition.text
    assert transition.json()["from_stage"] == "impact"
    assert transition.json()["to_stage"] == "discovery"

    # Out-of-scope observations are still stored in the LAG, but tagged so
    # planning/paths can separate them from in-scope nodes.
    for payload in (
        {
            "kind": "host",
            "label": "multi",
            "properties": {
                "key": "multi",
                "target": "dummy.lab.test",
                "host": "denied.lab.test",
            },
        },
        {
            "kind": "host",
            "label": "hostname",
            "properties": {"key": "hostname", "hostname": "denied.lab.test"},
        },
    ):
        response = await api_client.post(
            f"/api/v1/engagements/{engagement_id}/graph/nodes",
            headers=ORIGIN,
            json=payload,
        )
        assert response.status_code == 201, response.text
        assert response.json()["scope_status"] == "out_of_scope"
        assert response.json()["scope_reason"] == "deny_rule"
    missing = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/graph/nodes",
        headers=ORIGIN,
        json={"kind": "host", "label": "missing", "properties": {"key": "missing"}},
    )
    assert missing.status_code == 422, missing.text

    entry = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/graph/nodes",
        headers=ORIGIN,
        json={
            "kind": "entry_point",
            "label": "Allowed entry",
            "properties": {"key": "allowed:entry", "target": "dummy.lab.test"},
        },
    )
    assert entry.status_code == 201, entry.text
    host = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/graph/nodes",
        headers=ORIGIN,
        json={
            "kind": "host",
            "label": "Allowed host",
            "properties": {
                "key": "allowed:host",
                "host": "dummy.lab.test",
                "os": "Ubuntu-22.04",
            },
        },
    )
    assert host.status_code == 201, host.text
    denied_edge = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/graph/edges",
        headers=ORIGIN,
        json={
            "src_node_id": entry.json()["id"],
            "dst_node_id": host.json()["id"],
            "kind": "reaches",
            "properties": {"host": "denied.lab.test"},
        },
    )
    assert denied_edge.status_code == 201, denied_edge.text
    assert denied_edge.json()["scope_status"] == "out_of_scope"
    assert denied_edge.json()["scope_reason"] == "deny_rule"

    # Traversal/read models hide out-of-scope nodes and edges.
    neighbors = await api_client.get(
        f"/api/v1/engagements/{engagement_id}/graph/nodes/{host.json()['id']}/neighbors",
        headers=ORIGIN,
    )
    assert neighbors.status_code == 200, neighbors.text
    assert all(item["scope_status"] != "out_of_scope" for item in neighbors.json()["nodes"])
    assert all(item["scope_status"] != "out_of_scope" for item in neighbors.json()["edges"])
    assert neighbors.json()["edges"] == []
    subgraph = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/graph/subgraph",
        headers=ORIGIN,
        json={"node_ids": [host.json()["id"]], "depth": 1},
    )
    assert subgraph.status_code == 200, subgraph.text
    assert all(item["scope_status"] != "out_of_scope" for item in subgraph.json()["nodes"])
    assert all(item["scope_status"] != "out_of_scope" for item in subgraph.json()["edges"])

    # Explicit null clears freshness fields on update; omitted fields preserve.
    verified = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/graph/nodes",
        headers=ORIGIN,
        json={
            "kind": "host",
            "label": "Allowed host",
            "properties": {
                "key": "allowed:host",
                "host": "dummy.lab.test",
                "os": "Ubuntu-22.04",
            },
            "last_verified_at": "2026-01-01T00:00:00Z",
            "valid_until": "2026-02-01T00:00:00Z",
        },
    )
    assert verified.status_code == 201, verified.text
    assert verified.json()["last_verified_at"] is not None
    preserved = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/graph/nodes",
        headers=ORIGIN,
        json={
            "kind": "host",
            "label": "Allowed host",
            "properties": {
                "key": "allowed:host",
                "host": "dummy.lab.test",
                "os": "Ubuntu-22.04",
            },
        },
    )
    assert preserved.status_code == 201, preserved.text
    assert preserved.json()["last_verified_at"] is not None
    assert preserved.json()["valid_until"] is not None
    cleared = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/graph/nodes",
        headers=ORIGIN,
        json={
            "kind": "host",
            "label": "Allowed host",
            "properties": {
                "key": "allowed:host",
                "host": "dummy.lab.test",
                "os": "Ubuntu-22.04",
            },
            "last_verified_at": None,
            "valid_until": None,
        },
    )
    assert cleared.status_code == 201, cleared.text
    assert cleared.json()["last_verified_at"] is None
    assert cleared.json()["valid_until"] is None

    async with database.sessionmaker() as session:
        node_audit = (
            await session.execute(
                select(AuditLog).where(
                    AuditLog.action == "graph.upsert_node",
                    AuditLog.subject_id == entry.json()["id"],
                )
            )
        ).scalar_one()
        assert node_audit.actor_type == "user"
        assert node_audit.actor_id == str(admin.user.id)
        scope_audits = list(
            (
                await session.execute(
                    select(AuditLog)
                    .where(
                        AuditLog.action == "scope.check",
                        AuditLog.actor_type == "user",
                        AuditLog.actor_id == str(admin.user.id),
                    )
                    .order_by(AuditLog.id.desc())
                    .limit(10)
                )
            ).scalars()
        )
        assert any(
            item.attrs.get("decision") == "allow" and item.attrs.get("target") == "dummy.lab.test"
            for item in scope_audits
        )
        assert any(
            item.attrs.get("decision") == "deny" and item.attrs.get("target") == "denied.lab.test"
            for item in scope_audits
        )


@pytest.mark.asyncio
async def test_audit_paths_snapshots_killchain_validation_and_coverage(
    api_client: httpx.AsyncClient,
    database: Database,
    monkeypatch: pytest.MonkeyPatch,
    create_account: Callable[..., Coroutine[Any, Any, CreatedUser]],
) -> None:
    admin = await create_account(email="path-admin@example.com", roles=["admin"])
    await _login(api_client, admin)
    created = await _create_engagement(api_client)
    engagement_id = created["engagement"]["id"]
    company_id = created["company_id"]
    objective = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/objectives",
        headers=ORIGIN,
        json={
            "title": "Path objective",
            "target_stage": "collection",
            "attack_technique": _technique_for("TA0009"),
            "company_id": company_id,
        },
    )
    assert objective.status_code == 201, objective.text
    graph = await api_client.get(f"/api/v1/engagements/{engagement_id}/graph")
    objective_node = next(node for node in graph.json()["nodes"] if node["kind"] == "objective")
    entry = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/graph/nodes",
        headers=ORIGIN,
        json={
            "kind": "entry_point",
            "label": "Entry",
            "company_id": company_id,
            "properties": {"key": "path:entry", "target": "dummy.lab.test"},
        },
    )
    assert entry.status_code == 201, entry.text
    host = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/graph/nodes",
        headers=ORIGIN,
        json={
            "kind": "host",
            "label": "Host",
            "company_id": company_id,
            "properties": {
                "key": "path:host",
                "host": "dummy.lab.test",
                "killchain_stage": "discovery",
                "attack_technique": _technique_for("TA0007"),
            },
        },
    )
    assert host.status_code == 201, host.text
    entry_id = entry.json()["id"]
    host_id = host.json()["id"]
    edge_one = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/graph/edges",
        headers=ORIGIN,
        json={"src_node_id": entry_id, "dst_node_id": host_id, "kind": "reaches"},
    )
    assert edge_one.status_code == 201, edge_one.text
    edge_two = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/graph/edges",
        headers=ORIGIN,
        json={
            "src_node_id": host_id,
            "dst_node_id": objective_node["id"],
            "kind": "supports_objective",
        },
    )
    assert edge_two.status_code == 201, edge_two.text

    shallow = await api_client.get(
        f"/api/v1/engagements/{engagement_id}/graph/paths",
        params={
            "start": entry_id,
            "objective": objective_node["id"],
            "max_depth": 1,
        },
    )
    assert shallow.status_code == 200
    assert shallow.json()["paths"] == []
    deep = await api_client.get(
        f"/api/v1/engagements/{engagement_id}/graph/paths",
        params={
            "start": entry_id,
            "objective": objective_node["id"],
            "max_depth": 2,
            "company_id": company_id,
        },
    )
    assert deep.status_code == 200, deep.text
    assert len(deep.json()["paths"]) == 1
    assert deep.json()["paths"][0]["depth"] == 2

    # Hard exploration cap prevents dense-graph fan-out from exhausting CPU.
    monkeypatch.setattr("sekira.graph.MAX_PATH_EXPLORATIONS", 1)
    capped = await api_client.get(
        f"/api/v1/engagements/{engagement_id}/graph/paths",
        params={"start": entry_id, "objective": objective_node["id"], "max_depth": 2},
    )
    assert capped.status_code == 200
    assert capped.json()["paths"] == []
    monkeypatch.undo()

    # Snapshot diff catches edge property/confidence and node company changes.
    snapshot = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/graph/snapshots",
        headers=ORIGIN,
        json={"reason": "audit baseline"},
    )
    assert snapshot.status_code == 201, snapshot.text
    second_company = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/companies",
        headers=ORIGIN,
        json={"name": "Second Company"},
    )
    assert second_company.status_code == 201, second_company.text
    moved_host = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/graph/nodes",
        headers=ORIGIN,
        json={
            "kind": "host",
            "label": "Host updated",
            "company_id": second_company.json()["id"],
            "properties": {
                "key": "path:host",
                "host": "dummy.lab.test",
                "killchain_stage": "discovery",
                "attack_technique": _technique_for("TA0007"),
            },
        },
    )
    assert moved_host.status_code == 201, moved_host.text
    changed_edge = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/graph/edges",
        headers=ORIGIN,
        json={
            "src_node_id": entry_id,
            "dst_node_id": host_id,
            "kind": "reaches",
            "confidence": 0.4,
            "properties": {"status": "hypothesis"},
        },
    )
    assert changed_edge.status_code == 201, changed_edge.text
    diff = await api_client.get(
        f"/api/v1/engagements/{engagement_id}/graph/snapshots/{snapshot.json()['id']}/diff"
    )
    assert diff.status_code == 200, diff.text
    assert host_id in diff.json()["nodes"]["changed"]
    assert edge_one.json()["id"] in diff.json()["edges"]["changed"]
    second_snapshot = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/graph/snapshots",
        headers=ORIGIN,
        json={"reason": "after changes"},
    )
    assert second_snapshot.status_code == 201
    diff_between = await api_client.get(
        f"/api/v1/engagements/{engagement_id}/graph/snapshots/{snapshot.json()['id']}/diff",
        params={"against": second_snapshot.json()["id"]},
    )
    assert diff_between.status_code == 200
    assert diff_between.json()["against_snapshot_id"] == second_snapshot.json()["id"]

    discovery_technique = _technique_for("TA0007")
    async with database.sessionmaker() as session:
        with pytest.raises(AppError) as too_large:
            await record_killchain_event(
                session,
                engagement_id=UUID(engagement_id),
                objective=None,
                run_id=None,
                from_stage=KillChainStage.RECONNAISSANCE,
                to_stage=KillChainStage.DISCOVERY,
                tactic="TA0007",
                technique=discovery_technique,
                status="running",
                evidence={"blob": "x" * 50_000},
            )
        assert too_large.value.code == "validation_error"
        await session.rollback()
        with pytest.raises(AppError) as bad_tactic:
            await record_killchain_event(
                session,
                engagement_id=UUID(engagement_id),
                objective=None,
                run_id=None,
                from_stage=KillChainStage.RECONNAISSANCE,
                to_stage=KillChainStage.DISCOVERY,
                tactic="TA9999",
                technique=discovery_technique,
                status="running",
            )
        assert bad_tactic.value.code == "validation_error"
        await session.rollback()
        await record_killchain_event(
            session,
            engagement_id=UUID(engagement_id),
            objective=None,
            run_id=None,
            from_stage=KillChainStage.RECONNAISSANCE,
            to_stage=KillChainStage.DISCOVERY,
            tactic="TA0007",
            technique=discovery_technique,
            status=KillchainEventStatus.RUNNING.value,
            evidence={"note": "running"},
        )
        await session.commit()

    coverage = await api_client.get(f"/api/v1/engagements/{engagement_id}/killchain")
    discovery_stage = next(
        item for item in coverage.json()["stages"] if item["stage"] == "discovery"
    )
    assert discovery_stage["running"] == 1
    running_events = await api_client.get(
        f"/api/v1/engagements/{engagement_id}/killchain/events",
        params={"status": "running"},
    )
    assert len(running_events.json()) == 1
    matrix = await api_client.get(f"/api/v1/engagements/{engagement_id}/attack-matrix")
    discovery_tactic = next(item for item in matrix.json()["tactics"] if item["tactic"] == "TA0007")
    running_tech = next(
        item for item in discovery_tactic["techniques"] if item["technique"] == discovery_technique
    )
    assert running_tech["running"] == 1


@pytest.mark.asyncio
async def test_audit_concurrent_upserts_and_graph_cleanup(
    api_client: httpx.AsyncClient,
    database: Database,
    create_account: Callable[..., Coroutine[Any, Any, CreatedUser]],
) -> None:
    admin = await create_account(email="race-admin@example.com", roles=["admin"])
    await _login(api_client, admin)
    created = await _create_engagement(api_client)
    engagement_id = UUID(created["engagement"]["id"])

    async def concurrent_node() -> uuid.UUID:
        async with database.sessionmaker() as session:
            node = await upsert_node(
                session,
                engagement_id=engagement_id,
                kind="host",
                label="Concurrent host",
                properties={"key": "race:host", "host": "dummy.lab.test"},
                source="tool",
            )
            await session.commit()
            return node.id

    node_ids = await asyncio.gather(concurrent_node(), concurrent_node())
    assert node_ids[0] == node_ids[1]
    async with database.sessionmaker() as session:
        nodes = list(
            (
                await session.execute(
                    select(GraphNode).where(
                        GraphNode.engagement_id == engagement_id,
                        GraphNode.properties["key"].astext == "race:host",
                    )
                )
            ).scalars()
        )
        assert len(nodes) == 1
        other = await upsert_node(
            session,
            engagement_id=engagement_id,
            kind="objective",
            label="Race objective",
            properties={"key": "race:objective", "objective_id": str(uuid.uuid4())},
        )
        await session.commit()
        other_id = other.id

    async def concurrent_edge() -> uuid.UUID:
        async with database.sessionmaker() as session:
            edge = await upsert_edge(
                session,
                engagement_id=engagement_id,
                src_node_id=node_ids[0],
                dst_node_id=other_id,
                kind="leads_to",
                properties={"note": "race"},
            )
            await session.commit()
            return edge.id

    edge_ids = await asyncio.gather(concurrent_edge(), concurrent_edge())
    assert edge_ids[0] == edge_ids[1]

    objective = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/objectives",
        headers=ORIGIN,
        json={
            "title": "Cleanup objective",
            "target_stage": "collection",
            "attack_technique": _technique_for("TA0009"),
        },
    )
    assert objective.status_code == 201
    objective_id = objective.json()["id"]
    finding = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/findings",
        headers=ORIGIN,
        json={
            "title": "Cleanup finding",
            "severity": "medium",
            "killchain_stage": "reconnaissance",
            "attack_technique": _technique_for("TA0043"),
            "objective_id": objective_id,
            "evidence": [{"note": "baseline"}],
        },
    )
    assert finding.status_code == 201, finding.text
    finding_id = finding.json()["id"]
    finding_node_id = finding.json()["node_id"]
    assert finding_node_id is not None

    graph = await api_client.get(f"/api/v1/engagements/{engagement_id}/graph")
    assert any(
        edge["kind"] == "supports_objective" and edge["src_node_id"] == finding_node_id
        for edge in graph.json()["edges"]
    )
    unlinked_objective = await api_client.patch(
        f"/api/v1/findings/{finding_id}",
        headers=ORIGIN,
        json={"objective_id": None},
    )
    assert unlinked_objective.status_code == 200, unlinked_objective.text
    graph_after_unlink = await api_client.get(f"/api/v1/engagements/{engagement_id}/graph")
    assert not any(
        edge["kind"] == "supports_objective" and edge["src_node_id"] == finding_node_id
        for edge in graph_after_unlink.json()["edges"]
    )

    unlinked_node = await api_client.patch(
        f"/api/v1/findings/{finding_id}",
        headers=ORIGIN,
        json={"node_id": None},
    )
    assert unlinked_node.status_code == 200, unlinked_node.text
    assert unlinked_node.json()["node_id"] is None
    fetched = await api_client.get(f"/api/v1/findings/{finding_id}")
    assert fetched.json()["node_id"] is None
    graph_after_node_unlink = await api_client.get(f"/api/v1/engagements/{engagement_id}/graph")
    assert not any(
        node["id"] == finding_node_id for node in graph_after_node_unlink.json()["nodes"]
    )

    second_finding = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/findings",
        headers=ORIGIN,
        json={
            "title": "Delete me",
            "severity": "low",
            "killchain_stage": "reconnaissance",
            "evidence": [{"note": "temp"}],
        },
    )
    assert second_finding.status_code == 201
    second_node_id = second_finding.json()["node_id"]
    deleted_finding = await api_client.delete(
        f"/api/v1/findings/{second_finding.json()['id']}", headers=ORIGIN
    )
    assert deleted_finding.status_code == 204
    graph_after_finding_delete = await api_client.get(f"/api/v1/engagements/{engagement_id}/graph")
    assert not any(
        node["id"] == second_node_id for node in graph_after_finding_delete.json()["nodes"]
    )

    draft = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/objectives",
        headers=ORIGIN,
        json={
            "title": "Draft to delete",
            "target_stage": "discovery",
            "attack_technique": _technique_for("TA0007"),
        },
    )
    assert draft.status_code == 201
    draft_id = draft.json()["id"]
    graph_before_delete = await api_client.get(f"/api/v1/engagements/{engagement_id}/graph")
    draft_node_id = next(
        node["id"]
        for node in graph_before_delete.json()["nodes"]
        if node["properties"].get("objective_id") == draft_id
    )
    deleted_draft = await api_client.delete(f"/api/v1/objectives/{draft_id}", headers=ORIGIN)
    assert deleted_draft.status_code == 204
    graph_after_objective_delete = await api_client.get(
        f"/api/v1/engagements/{engagement_id}/graph"
    )
    assert not any(
        node["id"] == draft_node_id for node in graph_after_objective_delete.json()["nodes"]
    )


@pytest.mark.asyncio
async def test_audit_database_triggers_and_role_grants(
    api_client: httpx.AsyncClient,
    database: Database,
    create_account: Callable[..., Coroutine[Any, Any, CreatedUser]],
) -> None:
    admin = await create_account(email="grants-admin@example.com", roles=["admin"])
    await _login(api_client, admin)
    created = await _create_engagement(api_client)
    engagement_id = created["engagement"]["id"]
    objective = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/objectives",
        headers=ORIGIN,
        json={
            "title": "Grant objective",
            "target_stage": "reconnaissance",
            "attack_technique": _technique_for("TA0043"),
        },
    )
    assert objective.status_code == 201
    snapshot = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/graph/snapshots",
        headers=ORIGIN,
        json={"reason": "grants"},
    )
    assert snapshot.status_code == 201
    graph = await api_client.get(f"/api/v1/engagements/{engagement_id}/graph")
    node_id = graph.json()["nodes"][0]["id"]
    async with database.sessionmaker() as session:
        await record_killchain_event(
            session,
            engagement_id=UUID(engagement_id),
            objective=None,
            run_id=None,
            from_stage=KillChainStage.RECONNAISSANCE,
            to_stage=KillChainStage.RECONNAISSANCE,
            tactic="TA0043",
            technique=_technique_for("TA0043"),
            status="succeeded",
        )
        await session.commit()

    # Owner role cannot mutate append-only snapshots/events due to triggers.
    async with database.sessionmaker() as session:
        with pytest.raises(DBAPIError):
            await session.execute(text("UPDATE graph_snapshots SET reason = 'tamper'"))
        await session.rollback()
        with pytest.raises(DBAPIError):
            await session.execute(text("DELETE FROM killchain_events"))
        await session.rollback()

    # Runtime role: no UPDATE/DELETE on append-only tables, but graph nodes/edges
    # support runtime cleanup (UPDATE/DELETE).
    async with database.sessionmaker() as session:
        await session.execute(text("SET LOCAL ROLE sekira_app"))
        with pytest.raises(DBAPIError):
            await session.execute(text("UPDATE graph_snapshots SET reason = 'tamper'"))
        await session.rollback()
    async with database.sessionmaker() as session:
        await session.execute(text("SET LOCAL ROLE sekira_app"))
        with pytest.raises(DBAPIError):
            await session.execute(text("DELETE FROM killchain_events"))
        await session.rollback()
    async with database.sessionmaker() as session:
        await session.execute(text("SET LOCAL ROLE sekira_app"))
        await session.execute(
            text("UPDATE graph_nodes SET label = 'renamed by app' WHERE id = :id"),
            {"id": UUID(node_id)},
        )
        await session.execute(text("DELETE FROM graph_nodes WHERE id = :id"), {"id": UUID(node_id)})
        await session.commit()
    async with database.sessionmaker() as session:
        remaining = await session.get(GraphNode, UUID(node_id))
        assert remaining is None


def test_planner_normalizes_stage_spelling_variants() -> None:
    plan = Plan.model_validate(
        {
            "summary": "normalize llm stage spelling",
            "steps": [
                {
                    "stage": "Initial Access",
                    "tactic": "ta0001",
                    "action": "obtain access",
                    "risk_level": "low",
                }
            ],
        }
    )
    validate_plan(plan, target_stage="initial_access")
    assert plan.steps[0].stage == "initial_access"
    assert plan.steps[0].tactic == "TA0001"


def test_audit_planner_allows_critical_stage_and_cost_fallback() -> None:
    technique = _technique_for("TA0040")
    plan = Plan.model_validate(
        {
            "summary": "critical plan",
            "steps": [
                {
                    "stage": "impact",
                    "tactic": "TA0040",
                    "technique": technique,
                    "action": "simulate controlled impact",
                    "risk_level": "critical",
                }
            ],
        }
    )
    validated = validate_plan(plan, target_stage="impact")
    assert validated.steps[0].stage == "impact"

    from sekira.llm import _fallback_cost

    assert _fallback_cost(1_000_000, 1_000_000) == pytest.approx(2.0)
