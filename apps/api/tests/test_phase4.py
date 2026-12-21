"""Phase 4 integration tests: attack graph, attack paths, kill-chain events."""

from __future__ import annotations

import uuid
from collections.abc import Callable, Coroutine
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID

import httpx
import pyotp
import pytest
from sekira_core.catalog import load_attack_catalog
from sqlalchemy import select

from sekira.agent.tools import TOOLS, ToolContext, validate_tool_arguments
from sekira.approvals import decide_approval, load_approval
from sekira.config import get_settings
from sekira.db import Database
from sekira.errors import AppError
from sekira.models import (
    AgentRun,
    Approval,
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
            "name": f"Phase4 Lab {uuid.uuid4().hex[:6]}",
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
async def test_phase4_graph_paths_snapshots_and_rbac(
    api_client: httpx.AsyncClient,
    database: Database,
    create_account: Callable[..., Coroutine[Any, Any, CreatedUser]],
) -> None:
    admin = await create_account(email="phase4-graph-admin@example.com", roles=["admin"])
    viewer = await create_account(email="phase4-graph-viewer@example.com", roles=["viewer"])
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
    assert path_items[0]["depth"] == 1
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
async def test_phase4_killchain_events_critical_approval_and_attack_matrix(
    api_client: httpx.AsyncClient,
    database: Database,
    create_account: Callable[..., Coroutine[Any, Any, CreatedUser]],
) -> None:
    admin = await create_account(email="phase4-killchain-admin@example.com", roles=["admin"])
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
                "properties": {"key": "tool:entry"},
            },
        )
        entry_two = await call(
            "graph.upsert_node",
            {
                "kind": "entry_point",
                "label": "Tool entry updated",
                "properties": {"key": "tool:entry"},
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
async def test_phase4_c2_finding_and_shell_graph_integration(
    api_client: httpx.AsyncClient,
    database: Database,
    create_account: Callable[..., Coroutine[Any, Any, CreatedUser]],
) -> None:
    admin = await create_account(email="phase4-sync-admin@example.com", roles=["admin"])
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
        json={"target_asset_id": created["target_id"], "protocol": "tcp"},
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
            "title": "Synthetic C2 channel confirmed",
            "severity": "high",
            "killchain_stage": "command_and_control",
            "attack_technique": _technique_for("TA0011"),
            "objective_id": objective_id,
            "evidence": [{"note": "simulated check-in observed"}],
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
