"""Integration tests: scope guard, shell, MCP, C2, kill switch, and audit."""

from __future__ import annotations

import json
import uuid
from collections.abc import Callable, Coroutine
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID

import httpx
import pyotp
import pytest
import websockets
from sqlalchemy import select, text

from sekira.agent.tools import TOOLS, ToolContext, validate_tool_arguments
from sekira.audit import run_audit_retention_check, verify_audit_chain, write_audit_log
from sekira.config import Settings, get_settings
from sekira.db import Database
from sekira.errors import AppError
from sekira.llm import LLMResponse
from sekira.logs import write_log
from sekira.mcp_servers import call_mcp_tool, get_mcp_server
from sekira.models import (
    AuditLog,
    C2Event,
    C2Session,
    CommandLog,
    Event,
    Log,
    Objective,
    ScopeRule,
)
from sekira.redaction import redact_data, redact_text
from sekira.sandbox import SimulatedSandboxRuntime
from sekira.scope import evaluate_scope, extract_targets_from_arguments
from sekira.users import CreatedUser

ORIGIN = {"origin": "http://testserver"}
_LOGIN_OFFSETS: dict[UUID, int] = {}


def _technique_for(tactic: str) -> str:
    from sekira_core.catalog import load_attack_catalog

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
            "name": f"Execution Lab {uuid.uuid4().hex[:6]}",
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


def _rule(
    *,
    action: str = "allow",
    pattern: str = "dummy.lab.test",
    ports: list[int] | None = None,
    protocols: list[str] | None = None,
) -> ScopeRule:
    return ScopeRule(
        id=uuid.uuid4(),
        engagement_id=uuid.uuid4(),
        action=action,
        target_pattern=pattern,
        ports=ports or [],
        protocols=protocols or [],
    )


def test_scope_guard_default_deny_and_blocked_destinations() -> None:
    settings = get_settings()
    rules = [
        _rule(pattern="dummy.lab.test"),
        _rule(pattern="10.10.0.0/24", ports=[80], protocols=["tcp"]),
        _rule(action="deny", pattern="secret.dummy.lab.test"),
        _rule(action="deny", pattern="169.254.0.0/16"),
        _rule(pattern="169.254.0.0/16"),
    ]
    assert evaluate_scope(rules, "dummy.lab.test", settings=settings).allowed
    assert evaluate_scope(rules, "app.dummy.lab.test", settings=settings).allowed
    assert evaluate_scope(rules, "http://10.10.0.5:80/path", settings=settings).allowed
    denied = evaluate_scope(rules, "http://10.10.0.5:443/", settings=settings)
    assert not denied.allowed and denied.reason == "default_deny"
    assert not evaluate_scope(rules, "secret.dummy.lab.test", settings=settings).allowed
    metadata = evaluate_scope(rules, "169.254.169.254", settings=settings)
    assert not metadata.allowed and metadata.reason == "blocked_network"
    loopback = evaluate_scope(rules, "127.0.0.1", settings=settings)
    assert not loopback.allowed and loopback.reason == "blocked_network"
    control = evaluate_scope(rules, "postgres", settings=settings)
    assert not control.allowed and control.reason == "blocked_control_plane_host"
    assert not evaluate_scope(rules, "evil.example", settings=settings).allowed
    # Deny rules win over broader allow rules.
    assert not evaluate_scope(
        [_rule(pattern="dummy.lab.test"), _rule(action="deny", pattern="dummy.lab.test")],
        "dummy.lab.test",
        settings=settings,
    ).allowed


def test_scope_argument_extraction_ignores_entity_ids_and_metadata() -> None:
    extracted = extract_targets_from_arguments(
        {
            "target_asset_id": "f59b4d26-27c9-4ac7-946b-2ac355b8f05d",
            "source": "shell.exec",
            "evidence": [{"source": "graph.upsert_node", "stdout": "simulated probe"}],
            "target": "target.local",
            "command": "curl http://203.0.113.10/",
        }
    )
    targets = {entry["target"] for entry in extracted}
    assert targets == {"target.local", "http://203.0.113.10/"}
    assert "shell.exec" not in targets
    assert "graph.upsert_node" not in targets
    assert "f59b4d26-27c9-4ac7-946b-2ac355b8f05d" not in targets
    # DNS record types and curl header-value flags are not network targets.
    dns_targets = extract_targets_from_arguments({"command": "dig target.local ANY +short"})
    assert [entry["target"] for entry in dns_targets] == ["target.local"]
    curl_targets = extract_targets_from_arguments(
        {"command": "curl -sS -D - https://target.local:81/"}
    )
    assert [entry["target"] for entry in curl_targets] == ["https://target.local:81/"]
    redis_targets = extract_targets_from_arguments(
        {"command": "redis-cli -h target.local -p 6379 INFO"}
    )
    assert [entry["target"] for entry in redis_targets] == ["target.local"]
    redis_uri_targets = extract_targets_from_arguments(
        {"command": "redis-cli -u redis://evil.example:6379 INFO"}
    )
    assert [entry["target"] for entry in redis_uri_targets] == ["redis://evil.example:6379"]
    redis_uri_long_targets = extract_targets_from_arguments(
        {"command": "redis-cli --uri=redis://evil.example:6379 INFO"}
    )
    assert [entry["target"] for entry in redis_uri_long_targets] == ["redis://evil.example:6379"]
    # XML/SOAP payload URLs inside curl data are not destination targets.
    payload_targets = extract_targets_from_arguments(
        {
            "command": (
                "curl -s https://target.local:7001/ -H 'Content-Type: text/xml' "
                "-d '<soap:Envelope xmlns:soap=\"http://schemas.xmlsoap.org/soap/envelope/\">'"
            )
        }
    )
    assert [entry["target"] for entry in payload_targets] == ["https://target.local:7001/"]


def test_graph_derive_key_covers_required_identity_properties() -> None:
    from sekira.graph import _derive_key

    assert _derive_key("host", {"hostname": "host.lab.test"}, None) == "hostname:host.lab.test"
    assert _derive_key("service", {"port": 8080}, None) == "port:8080"
    assert _derive_key("vulnerability", {"cve": "CVE-2026-0001"}, None) == "cve:CVE-2026-0001"
    assert _derive_key("vulnerability", {"cwe": "CWE-79"}, None) == "cwe:CWE-79"
    assert _derive_key("credential", {"type": "password"}, None) == "type:password"
    assert _derive_key("access_session", {"session_id": "s1"}, None) == "session_id:s1"
    assert _derive_key("action", {"action": "exploit"}, None) == "action:exploit"
    assert _derive_key("entry_point", {"target": "entry.lab.test"}, None) == "target:entry.lab.test"


def test_egress_policy_rendering_and_safe_hashed_filenames(tmp_path: Any) -> None:
    import ipaddress

    from sekira.egress import build_egress_policy, sync_egress_policy

    settings = get_settings().model_copy(update={"wireguard_config_dir": str(tmp_path)})
    engagement_id = uuid.uuid4()
    rules = [
        _rule(pattern="10.10.0.0/24", ports=[443], protocols=["tcp"]),
        _rule(pattern="dummy.lab.test"),
        _rule(action="deny", pattern="10.10.0.5/32"),
        _rule(pattern="169.254.0.0/16"),
        _rule(pattern="10.0.0.0/8"),
    ]
    policy = build_egress_policy(engagement_id, rules, settings)
    allowed_networks = [ipaddress.ip_network(item) for item in policy.allowed_cidrs]
    assert allowed_networks
    assert not any(ipaddress.ip_address("10.10.0.5") in network for network in allowed_networks)
    assert any(ipaddress.ip_address("10.10.0.6") in network for network in allowed_networks)
    assert "dummy.lab.test" in policy.allowed_domains
    assert not any(
        ipaddress.ip_address("169.254.169.254") in network for network in allowed_networks
    )
    assert not any(ipaddress.ip_address("10.89.20.5") in network for network in allowed_networks)
    assert 443 in policy.allowed_ports

    sync_egress_policy(engagement_id, rules, settings)
    files = sorted(item.name for item in tmp_path.iterdir())
    assert len(files) == 2
    assert all(name.startswith("egress-") for name in files)
    assert all(engagement_id.hex not in name for name in files)
    policy_file = next(item for item in tmp_path.iterdir() if item.suffix == ".json")
    payload = json.loads(policy_file.read_text(encoding="utf-8"))
    assert payload["engagement_id"] == str(engagement_id)
    assert payload["allowed_cidrs"] == list(policy.allowed_cidrs)


def test_redaction_and_audit_chain_verification() -> None:
    assert "supersecret" not in redact_text("Authorization: Bearer supersecret-token")
    assert "hunter2" not in redact_text("password=hunter2")
    assert redact_text("https://user:pass123@example.test/x") == (
        "https://user:[REDACTED]@example.test/x"
    )
    redacted = redact_data({"api_key": "sk-1234567890abcdef", "nested": {"token": "abc"}})
    assert redacted == {"api_key": "[REDACTED]", "nested": {"token": "[REDACTED]"}}


@pytest.mark.asyncio
async def test_redaction_persisted_and_audit_verification_endpoint(
    api_client: httpx.AsyncClient,
    database: Database,
    create_account: Callable[..., Coroutine[Any, Any, CreatedUser]],
) -> None:
    admin = await create_account(email="execution-admin@example.com", roles=["admin"])
    auditor = await create_account(email="execution-auditor@example.com", roles=["auditor"])
    viewer = await create_account(email="execution-viewer@example.com", roles=["viewer"])
    await _login(api_client, admin)
    created = await _create_engagement(api_client)
    engagement_id = created["engagement"]["id"]

    async with database.sessionmaker() as session:
        await write_log(
            session,
            engagement_id=UUID(engagement_id),
            source="test",
            level="info",
            message="Authorization: Bearer topsecret-token",
            attrs={"api_key": "sk-1234567890abcdef", "n": 1},
        )
        await write_audit_log(
            session,
            action="test.secret",
            actor_type="system",
            engagement_id=UUID(engagement_id),
            attrs={"password": "hunter2", "note": "token=abc123"},
        )
        await session.commit()
    async with database.sessionmaker() as session:
        log = (await session.execute(select(Log).order_by(Log.id.desc()).limit(1))).scalar_one()
        assert "topsecret" not in log.message
        assert log.attrs["api_key"] == "[REDACTED]"
        assert log.attrs["n"] == 1
        audit = (
            await session.execute(select(AuditLog).where(AuditLog.action == "test.secret"))
        ).scalar_one()
        assert audit.attrs["password"] == "[REDACTED]"
        assert "abc123" not in audit.attrs["note"]
        verification = await verify_audit_chain(session)
        assert verification.valid, verification
        retention = await run_audit_retention_check(session, retention_days=365)
        assert retention["valid"] is True
        assert retention["rows_checked"] >= 1

    verify = await api_client.get(f"/api/v1/engagements/{engagement_id}/audit-logs/verify")
    assert verify.status_code == 200, verify.text
    assert verify.json()["valid"] is True
    logs_response = await api_client.get(f"/api/v1/engagements/{engagement_id}/audit-logs")
    assert logs_response.status_code == 200
    assert logs_response.json()["items"]

    # Auditor can read and verify; viewer cannot.
    await _logout(api_client)
    await _login(api_client, auditor)
    assert (
        await api_client.get(f"/api/v1/engagements/{engagement_id}/audit-logs")
    ).status_code == 200
    assert (
        await api_client.get(f"/api/v1/engagements/{engagement_id}/audit-logs/verify")
    ).status_code == 200
    await _logout(api_client)
    await _login(api_client, viewer)
    assert (
        await api_client.get(f"/api/v1/engagements/{engagement_id}/audit-logs")
    ).status_code == 403

    # Tampering is detected by the hash-chain verifier.
    async with database.sessionmaker() as session:
        await session.execute(text("ALTER TABLE audit_logs DISABLE TRIGGER ALL"))
        await session.execute(
            text(
                "UPDATE audit_logs SET attrs = '{\"tampered\": true}'::jsonb "
                "WHERE action = 'test.secret'"
            )
        )
        await session.commit()
        invalid = await verify_audit_chain(session)
        assert invalid.valid is False
        assert invalid.reason in {"row hash mismatch", "prev_hash link mismatch"}
        await session.execute(text("ALTER TABLE audit_logs ENABLE TRIGGER ALL"))
        await session.commit()


@pytest.mark.asyncio
async def test_shell_sessions_policy_exec_redaction_pty_and_killswitch(
    api_client: httpx.AsyncClient,
    live_server: tuple[str, Any],
    database: Database,
    create_account: Callable[..., Coroutine[Any, Any, CreatedUser]],
) -> None:
    admin = await create_account(email="execution-shell-admin@example.com", roles=["admin"])
    viewer = await create_account(email="execution-shell-viewer@example.com", roles=["viewer"])
    await _login(api_client, admin)
    created = await _create_engagement(api_client)
    engagement_id = created["engagement"]["id"]
    settings = get_settings()

    shell_response = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/shell-sessions",
        headers=ORIGIN,
        json={"mode": "interactive"},
    )
    assert shell_response.status_code == 201, shell_response.text
    shell = shell_response.json()
    session_id = shell["id"]
    assert shell["status"] == "active"
    assert shell["container_id"]

    exec_response = await api_client.post(
        f"/api/v1/shell-sessions/{session_id}/exec",
        headers=ORIGIN,
        json={"command": "echo hello"},
    )
    assert exec_response.status_code == 200, exec_response.text
    assert exec_response.json()["stdout"] == "hello\n"
    assert exec_response.json()["exit_code"] == 0

    nested = await api_client.post(
        f"/api/v1/shell-sessions/{session_id}/exec",
        headers=ORIGIN,
        json={"command": "sh -c 'printf hi'"},
    )
    assert nested.status_code == 200, nested.text
    assert nested.json()["stdout"] == "hi"

    denied_path = await api_client.post(
        f"/api/v1/shell-sessions/{session_id}/exec",
        headers=ORIGIN,
        json={"command": "cat /etc/passwd"},
    )
    assert denied_path.status_code == 403
    assert denied_path.json()["error"]["code"] == "command_denied"

    high_impact = await api_client.post(
        f"/api/v1/shell-sessions/{session_id}/exec",
        headers=ORIGIN,
        json={"command": "rm -rf /workspace"},
    )
    assert high_impact.status_code == 403
    assert high_impact.json()["error"]["code"] == "approval_required"

    out_of_scope = await api_client.post(
        f"/api/v1/shell-sessions/{session_id}/exec",
        headers=ORIGIN,
        json={"command": "curl http://evil.example"},
    )
    assert out_of_scope.status_code == 403
    assert out_of_scope.json()["error"]["code"] == "scope_denied"

    in_scope = await api_client.post(
        f"/api/v1/shell-sessions/{session_id}/exec",
        headers=ORIGIN,
        json={"command": "curl http://dummy.lab.test"},
    )
    assert in_scope.status_code == 200, in_scope.text
    assert "simulated-http-response" in in_scope.json()["stdout"]

    redacted_exec = await api_client.post(
        f"/api/v1/shell-sessions/{session_id}/exec",
        headers=ORIGIN,
        json={"command": "echo password=hunter2"},
    )
    assert redacted_exec.status_code == 200, redacted_exec.text
    assert "hunter2" not in redacted_exec.json()["stdout"]
    assert "[REDACTED]" in redacted_exec.json()["stdout"]

    commands = await api_client.get(f"/api/v1/shell-sessions/{session_id}/commands")
    assert commands.status_code == 200
    assert len(commands.json()) >= 4
    assert all("hunter2" not in item["command"] for item in commands.json())
    async with database.sessionmaker() as session:
        rows = list(
            (
                await session.execute(
                    select(CommandLog).where(CommandLog.shell_session_id == UUID(session_id))
                )
            ).scalars()
        )
        assert rows
        actions = [
            row.action
            for row in (
                await session.execute(
                    select(AuditLog).where(AuditLog.engagement_id == UUID(engagement_id))
                )
            ).scalars()
        ]
        assert "shell.command" in actions
        assert "scope.check" in actions
        scope_rows = list(
            (
                await session.execute(
                    select(AuditLog).where(
                        AuditLog.engagement_id == UUID(engagement_id),
                        AuditLog.action == "scope.check",
                    )
                )
            ).scalars()
        )
        assert any(row.attrs.get("decision") == "deny" for row in scope_rows)

    # PTY WebSocket attaches to the live server and passes commands through policy.
    base_url, app = live_server
    token = api_client.cookies.get(settings.session_cookie_name)
    assert token
    ws_url = base_url.replace("http://", "ws://") + f"/api/v1/sessions/{session_id}/pty"
    async with websockets.connect(
        ws_url, additional_headers={"Cookie": f"{settings.session_cookie_name}={token}"}
    ) as websocket:
        ready = json.loads(await websocket.recv())
        assert ready["type"] == "ready"
        await websocket.recv()  # prompt
        await websocket.send(json.dumps({"type": "input", "data": "echo pty-ok\n"}))
        received: list[dict[str, Any]] = []
        for _ in range(20):
            message = json.loads(await websocket.recv())
            received.append(message)
            if message.get("type") == "output" and "pty-ok" in str(message.get("data", "")):
                break
        assert any("pty-ok" in str(item.get("data", "")) for item in received)
        await websocket.send(json.dumps({"type": "resize", "cols": 80, "rows": 24}))
        # Kill switch closes attached PTYs via the registry. The live server
        # owns this WebSocket app instance, so issue the kill switch through it
        # with the same authenticated session cookie.
        async with httpx.AsyncClient(
            base_url=base_url,
            headers={
                "origin": "http://127.0.0.1:5173",
                "cookie": f"{settings.session_cookie_name}={token}",
            },
        ) as live_client:
            kill = await live_client.post(f"/api/v1/engagements/{engagement_id}/killswitch")
            assert kill.status_code == 200, kill.text
        body = kill.json()
        assert body["scope"] == "engagement"
        assert body["killed_shell_sessions"] >= 1
        closed = False
        for _ in range(20):
            try:
                frame = json.loads(await websocket.recv())
            except websockets.ConnectionClosed:
                closed = True
                break
            if frame.get("type") == "exit":
                closed = True
                break
        assert closed

    # Subsequent execution is rejected until reset, then works again.
    after = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/shell-sessions",
        headers=ORIGIN,
        json={"mode": "interactive"},
    )
    assert after.status_code == 409
    assert after.json()["error"]["code"] == "killswitch_active"
    reset = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/killswitch/reset", headers=ORIGIN
    )
    assert reset.status_code == 200
    assert reset.json()["kill_switched_at"] is None
    async with database.sessionmaker() as session:
        events = list(
            (
                await session.execute(
                    select(Event).where(
                        Event.engagement_id == UUID(engagement_id),
                        Event.type == "system.killswitch",
                    )
                )
            ).scalars()
        )
        assert events
        audit_actions = [
            row.action
            for row in (
                await session.execute(
                    select(AuditLog).where(AuditLog.engagement_id == UUID(engagement_id))
                )
            ).scalars()
        ]
        assert "killswitch.engagement" in audit_actions
        assert "killswitch.reset" in audit_actions

    # Viewer cannot create shell sessions or trigger the kill switch.
    await _logout(api_client)
    await _login(api_client, viewer)
    assert (
        await api_client.post(
            f"/api/v1/engagements/{engagement_id}/shell-sessions",
            headers=ORIGIN,
            json={"mode": "interactive"},
        )
    ).status_code == 403
    assert (
        await api_client.post(f"/api/v1/engagements/{engagement_id}/killswitch", headers=ORIGIN)
    ).status_code == 403


@pytest.mark.asyncio
async def test_mcp_registry_permissions_health_and_tool_call(
    api_client: httpx.AsyncClient,
    database: Database,
    settings: Settings,
    create_account: Callable[..., Coroutine[Any, Any, CreatedUser]],
) -> None:
    admin = await create_account(email="execution-mcp-admin@example.com", roles=["admin"])
    await _login(api_client, admin)
    created = await _create_engagement(api_client)
    engagement_id = created["engagement"]["id"]

    bad_secret = await api_client.post(
        "/api/v1/mcp-servers",
        headers=ORIGIN,
        json={
            "name": "bad",
            "transport": "stdio",
            "config": {"command": ["echo", "hi"], "api_key": "plaintext"},
        },
    )
    assert bad_secret.status_code == 422
    bad_transport = await api_client.post(
        "/api/v1/mcp-servers",
        headers=ORIGIN,
        json={"name": "bad2", "transport": "carrier-pigeon", "config": {}},
    )
    assert bad_transport.status_code == 422
    bad_ref = await api_client.post(
        "/api/v1/mcp-servers",
        headers=ORIGIN,
        json={
            "name": "bad3",
            "transport": "stdio",
            "config": {
                "command": ["echo", "hi"],
                "credentials": {"API_TOKEN": "openbao://kv/sekira/llm/x"},
            },
        },
    )
    assert bad_ref.status_code == 422

    create = await api_client.post(
        "/api/v1/mcp-servers",
        headers=ORIGIN,
        json={
            "name": "lab-mcp",
            "transport": "stdio",
            "config": {"command": ["echo", "mcp"]},
            "image": "sekira-sandbox:local",
            "tool_permissions": [
                {
                    "tool_name": "echo",
                    "permissions": ["read"],
                    "requires_approval": False,
                    "target_allowlist": ["dummy.lab.test"],
                },
                {
                    "tool_name": "run",
                    "permissions": ["execute", "network"],
                    "requires_approval": False,
                    "target_allowlist": ["dummy.lab.test"],
                },
                {
                    "tool_name": "danger",
                    "permissions": ["execute"],
                    "requires_approval": True,
                    "target_allowlist": [],
                },
            ],
        },
    )
    assert create.status_code == 201, create.text
    server = create.json()
    server_id = server["id"]
    assert server["status"] == "registered"
    assert len(server["tool_permissions"]) == 3

    health = await api_client.post(f"/api/v1/mcp-servers/{server_id}/health", headers=ORIGIN)
    assert health.status_code == 200, health.text
    assert health.json()["ok"] is True
    assert health.json()["status"] == "healthy"
    tools = await api_client.get(f"/api/v1/mcp-servers/{server_id}/tools")
    assert tools.status_code == 200
    assert any(item.get("name") == "echo" for item in tools.json())

    runtime = SimulatedSandboxRuntime(settings)
    async with database.sessionmaker() as session:
        server_row = await get_mcp_server(session, UUID(server_id))
        allowed = await call_mcp_tool(
            session,
            engagement_id=UUID(engagement_id),
            server=server_row,
            tool_name="echo",
            arguments={"text": "hello"},
            runtime=runtime,
            secret_store=None,
            settings=settings,
            actor_type="user",
            actor_id=admin.user.id,
        )
        await session.commit()
        assert allowed["untrusted"] is True
        assert "echo" in json.dumps(allowed["result"])
        with pytest.raises(AppError) as denied_scope:
            await call_mcp_tool(
                session,
                engagement_id=UUID(engagement_id),
                server=server_row,
                tool_name="run",
                arguments={"target": "evil.example"},
                runtime=runtime,
                secret_store=None,
                settings=settings,
                actor_type="user",
                actor_id=admin.user.id,
            )
        assert denied_scope.value.code == "scope_denied"
        await session.rollback()
        server_row = await get_mcp_server(session, UUID(server_id))
        with pytest.raises(AppError) as denied_permission:
            await call_mcp_tool(
                session,
                engagement_id=UUID(engagement_id),
                server=server_row,
                tool_name="not-listed",
                arguments={},
                runtime=runtime,
                secret_store=None,
                settings=settings,
                actor_type="user",
                actor_id=admin.user.id,
            )
        assert denied_permission.value.code == "mcp_tool_denied"
        await session.rollback()
        server_row = await get_mcp_server(session, UUID(server_id))
        with pytest.raises(AppError) as approval:
            await call_mcp_tool(
                session,
                engagement_id=UUID(engagement_id),
                server=server_row,
                tool_name="danger",
                arguments={},
                runtime=runtime,
                secret_store=None,
                settings=settings,
                actor_type="user",
                actor_id=admin.user.id,
            )
        assert approval.value.code == "approval_required"
        await session.rollback()
        actions = [
            row.action
            for row in (
                await session.execute(
                    select(AuditLog).where(AuditLog.engagement_id == UUID(engagement_id))
                )
            ).scalars()
        ]
        assert "mcp.call_tool" in actions
        health_actions = [
            row.action
            for row in (
                await session.execute(select(AuditLog).where(AuditLog.action == "mcp.health"))
            ).scalars()
        ]
        assert "mcp.health" in health_actions

    delete = await api_client.delete(f"/api/v1/mcp-servers/{server_id}", headers=ORIGIN)
    assert delete.status_code == 204


@pytest.mark.asyncio
async def test_c2_real_lifecycle_shell_and_objective_intake(
    api_client: httpx.AsyncClient,
    database: Database,
    create_account: Callable[..., Coroutine[Any, Any, CreatedUser]],
) -> None:
    admin = await create_account(email="execution-c2-admin@example.com", roles=["admin"])
    await _login(api_client, admin)
    created = await _create_engagement(api_client)
    engagement_id = created["engagement"]["id"]
    target_id = created["target_id"]

    create = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/c2-sessions",
        headers=ORIGIN,
        json={
            "target_asset_id": target_id,
            "protocol": "tcp",
            "provider": "sliver",
            "action": "plant",
            "command": ["echo", "real-c2-listener"],
            "metadata": {"label": "dummy-lab"},
        },
    )
    assert create.status_code == 201, create.text
    c2 = create.json()
    assert c2["status"] == "listening"
    assert c2["last_checkin_at"] is None
    assert c2["metadata"]["mode"] == "real"
    assert c2["metadata"]["provider"] == "sliver"
    assert c2["metadata"]["action"] == "plant"
    assert c2["metadata"]["command"] == "echo real-c2-listener"
    assert "simulated" not in c2["metadata"]
    c2_id = c2["id"]

    events = await api_client.get(f"/api/v1/engagements/{engagement_id}/c2-sessions/{c2_id}/events")
    assert events.status_code == 200
    kinds = [item["kind"] for item in events.json()]
    assert "listener_started" in kinds
    assert "checkin" not in kinds
    checkin = await api_client.post(f"/api/v1/c2-sessions/{c2_id}/checkin", headers=ORIGIN)
    assert checkin.status_code == 200
    assert checkin.json()["status"] == "checked_in"

    spawn = await api_client.post(f"/api/v1/c2-sessions/{c2_id}/shell", headers=ORIGIN)
    assert spawn.status_code == 201, spawn.text
    shell = spawn.json()
    assert shell["c2_session_id"] == c2_id
    assert shell["status"] == "active"
    current = await api_client.get(f"/api/v1/c2-sessions/{c2_id}")
    assert current.json()["status"] == "shell_open"

    objective = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/objectives",
        headers=ORIGIN,
        json={
            "title": "Use C2 session to prove access",
            "target_stage": "command_and_control",
            "c2_session_id": c2_id,
        },
    )
    assert objective.status_code == 201, objective.text
    assert objective.json()["c2_session_id"] == c2_id
    bad_objective = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/objectives",
        headers=ORIGIN,
        json={
            "title": "Bad C2 reference",
            "target_stage": "command_and_control",
            "c2_session_id": str(uuid.uuid4()),
        },
    )
    assert bad_objective.status_code == 404

    stop = await api_client.post(f"/api/v1/c2-sessions/{c2_id}/stop", headers=ORIGIN)
    assert stop.status_code == 200
    assert stop.json()["status"] == "stopped"
    shell_after = await api_client.get(f"/api/v1/shell-sessions/{shell['id']}")
    assert shell_after.json()["status"] == "closed"

    # Connect action + operator persistence route + kill.
    create_connect = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/c2-sessions",
        headers=ORIGIN,
        json={
            "target_asset_id": target_id,
            "protocol": "http",
            "provider": "external",
            "action": "connect",
            "command": ["echo", "real-c2-connect"],
        },
    )
    assert create_connect.status_code == 201
    listening = create_connect.json()
    assert listening["status"] == "checked_in"
    persist = await api_client.post(
        f"/api/v1/c2-sessions/{listening['id']}/persistence",
        headers=ORIGIN,
        json={"method": "cron", "command": ["echo", "real-persistence"]},
    )
    assert persist.status_code == 201, persist.text
    assert persist.json()["exit_code"] == 0
    assert persist.json()["method"] == "cron"
    kill = await api_client.post(
        f"/api/v1/c2-sessions/{listening['id']}/killswitch", headers=ORIGIN
    )
    assert kill.status_code == 200
    assert kill.json()["status"] == "killed"
    async with database.sessionmaker() as session:
        c2_events = list(
            (
                await session.execute(
                    select(C2Event).where(C2Event.c2_session_id == UUID(listening["id"]))
                )
            ).scalars()
        )
        assert any(event.kind == "killed" for event in c2_events)
        session_row = await session.get(C2Session, UUID(c2_id))
        assert session_row is not None and session_row.status == "stopped"

    # Out-of-scope target asset is denied and audited.
    target = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/targets",
        headers=ORIGIN,
        json={
            "company_id": created["company_id"],
            "kind": "host",
            "value": "evil.example",
        },
    )
    assert target.status_code == 201
    denied = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/c2-sessions",
        headers=ORIGIN,
        json={
            "target_asset_id": target.json()["id"],
            "protocol": "tcp",
            "command": ["echo", "denied"],
        },
    )
    assert denied.status_code == 403
    assert denied.json()["error"]["code"] == "scope_denied"
    async with database.sessionmaker() as session:
        scope_rows = list(
            (
                await session.execute(
                    select(AuditLog).where(
                        AuditLog.engagement_id == UUID(engagement_id),
                        AuditLog.action == "scope.check",
                    )
                )
            ).scalars()
        )
        assert any(
            row.attrs.get("decision") == "deny" and row.attrs.get("target") == "evil.example"
            for row in scope_rows
        )
        assert await verify_audit_chain(session)


@pytest.mark.asyncio
async def test_agent_c2_and_persistence_require_approval_and_operator_ops(
    api_client: httpx.AsyncClient,
    app: Any,
    database: Database,
    create_account: Callable[..., Coroutine[Any, Any, CreatedUser]],
) -> None:
    admin = await create_account(email="execution-c2-agent-admin@example.com", roles=["admin"])
    await _login(api_client, admin)
    created = await _create_engagement(api_client)
    engagement_id = created["engagement"]["id"]
    target_id = created["target_id"]
    objective = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/objectives",
        headers=ORIGIN,
        json={
            "title": "Approval-gated C2/persistence boundary",
            "target_stage": "command_and_control",
            "status": "active",
        },
    )
    assert objective.status_code == 201, objective.text
    objective_id = objective.json()["id"]
    assert "c2.open_shell" not in TOOLS
    assert {"c2.deploy", "persistence.plant"} <= set(TOOLS)

    deploy_args = {
        "target_asset_id": target_id,
        "provider": "sliver",
        "action": "plant",
        "protocol": "tcp",
        "command": ["echo", "agent-real-c2"],
    }
    async with database.sessionmaker() as session:
        objective_row = await session.get(Objective, UUID(objective_id))
        assert objective_row is not None
        ctx = ToolContext(
            engagement_id=UUID(engagement_id),
            run_id=uuid.uuid4(),
            objective=objective_row,
            settings=get_settings(),
            sandbox_runtime=app.state.sandbox_runtime,
        )
        with pytest.raises(AppError) as pending:
            await TOOLS["c2.deploy"].handler(
                session, ctx, validate_tool_arguments(TOOLS["c2.deploy"], deploy_args)
            )
        assert pending.value.code == "approval_required"
        approval_id = pending.value.details["approval_id"]
        await session.commit()

    # Agent cannot bypass approval; operator explicitly approves then agent retries.
    decided = await api_client.post(
        f"/api/v1/approvals/{approval_id}/decide",
        headers=ORIGIN,
        json={"decision": "approved"},
    )
    assert decided.status_code == 200, decided.text
    async with database.sessionmaker() as session:
        objective_row = await session.get(Objective, UUID(objective_id))
        assert objective_row is not None
        ctx = ToolContext(
            engagement_id=UUID(engagement_id),
            run_id=uuid.uuid4(),
            objective=objective_row,
            settings=get_settings(),
            sandbox_runtime=app.state.sandbox_runtime,
        )
        deployed = await TOOLS["c2.deploy"].handler(
            session,
            ctx,
            validate_tool_arguments(
                TOOLS["c2.deploy"], {**deploy_args, "approval_id": approval_id}
            ),
        )
        await session.commit()
    assert deployed["operator_manual_only"] is False
    assert deployed["agent_followup_allowed"] is True
    c2_id = deployed["c2_session_id"]

    # Operator spawns the terminal; agent is blocked from operating that C2 shell.
    shell_response = await api_client.post(f"/api/v1/c2-sessions/{c2_id}/shell", headers=ORIGIN)
    assert shell_response.status_code == 201, shell_response.text
    shell_id = shell_response.json()["id"]
    async with database.sessionmaker() as session:
        objective_row = await session.get(Objective, UUID(objective_id))
        assert objective_row is not None
        ctx = ToolContext(
            engagement_id=UUID(engagement_id),
            run_id=uuid.uuid4(),
            objective=objective_row,
            settings=get_settings(),
            sandbox_runtime=app.state.sandbox_runtime,
        )
        with pytest.raises(AppError) as blocked:
            await TOOLS["shell.exec"].handler(
                session,
                ctx,
                validate_tool_arguments(
                    TOOLS["shell.exec"],
                    {"command": "echo should-not-run", "session_id": shell_id},
                ),
            )
        assert blocked.value.code == "operator_required"
        await session.rollback()

    operator_exec = await api_client.post(
        f"/api/v1/shell-sessions/{shell_id}/exec",
        headers=ORIGIN,
        json={"command": "echo operator-only"},
    )
    assert operator_exec.status_code == 200, operator_exec.text
    assert "operator-only" in operator_exec.json()["stdout"]

    persistence_args = {
        "c2_session_id": c2_id,
        "method": "cron",
        "command": ["echo", "agent-real-persistence"],
    }
    async with database.sessionmaker() as session:
        objective_row = await session.get(Objective, UUID(objective_id))
        assert objective_row is not None
        ctx = ToolContext(
            engagement_id=UUID(engagement_id),
            run_id=uuid.uuid4(),
            objective=objective_row,
            settings=get_settings(),
            sandbox_runtime=app.state.sandbox_runtime,
        )
        with pytest.raises(AppError) as persist_pending:
            await TOOLS["persistence.plant"].handler(
                session,
                ctx,
                validate_tool_arguments(TOOLS["persistence.plant"], persistence_args),
            )
        assert persist_pending.value.code == "approval_required"
        persist_approval = persist_pending.value.details["approval_id"]
        await session.commit()
    await api_client.post(
        f"/api/v1/approvals/{persist_approval}/decide",
        headers=ORIGIN,
        json={"decision": "approved"},
    )
    async with database.sessionmaker() as session:
        objective_row = await session.get(Objective, UUID(objective_id))
        assert objective_row is not None
        ctx = ToolContext(
            engagement_id=UUID(engagement_id),
            run_id=uuid.uuid4(),
            objective=objective_row,
            settings=get_settings(),
            sandbox_runtime=app.state.sandbox_runtime,
        )
        persisted = await TOOLS["persistence.plant"].handler(
            session,
            ctx,
            validate_tool_arguments(
                TOOLS["persistence.plant"],
                {**persistence_args, "approval_id": persist_approval},
            ),
        )
        await session.commit()
    assert persisted["exit_code"] == 0
    assert persisted["operator_manual_only"] is False
    assert persisted["agent_followup_allowed"] is True
    events = await api_client.get(f"/api/v1/engagements/{engagement_id}/c2-sessions/{c2_id}/events")
    assert events.status_code == 200
    assert any(item["kind"] == "persistence_installed" for item in events.json())

    exec_args = {
        "c2_session_id": c2_id,
        "command": ["echo", "agent-c2-exec"],
    }
    async with database.sessionmaker() as session:
        objective_row = await session.get(Objective, UUID(objective_id))
        assert objective_row is not None
        ctx = ToolContext(
            engagement_id=UUID(engagement_id),
            run_id=uuid.uuid4(),
            objective=objective_row,
            settings=get_settings(),
            sandbox_runtime=app.state.sandbox_runtime,
        )
        with pytest.raises(AppError) as exec_pending:
            await TOOLS["c2.exec"].handler(
                session,
                ctx,
                validate_tool_arguments(TOOLS["c2.exec"], exec_args),
            )
        assert exec_pending.value.code == "approval_required"
        exec_approval = exec_pending.value.details["approval_id"]
        await session.commit()
    await api_client.post(
        f"/api/v1/approvals/{exec_approval}/decide",
        headers=ORIGIN,
        json={"decision": "approved"},
    )
    async with database.sessionmaker() as session:
        objective_row = await session.get(Objective, UUID(objective_id))
        assert objective_row is not None
        ctx = ToolContext(
            engagement_id=UUID(engagement_id),
            run_id=uuid.uuid4(),
            objective=objective_row,
            settings=get_settings(),
            sandbox_runtime=app.state.sandbox_runtime,
        )
        executed_c2 = await TOOLS["c2.exec"].handler(
            session,
            ctx,
            validate_tool_arguments(TOOLS["c2.exec"], {**exec_args, "approval_id": exec_approval}),
        )
        await session.commit()
    assert executed_c2["exit_code"] == 0
    assert "agent-c2-exec" in executed_c2["stdout"]
    events = await api_client.get(f"/api/v1/engagements/{engagement_id}/c2-sessions/{c2_id}/events")
    assert events.status_code == 200
    assert any(item["kind"] == "command_executed" for item in events.json())


class _FakeSecretStore:
    def __init__(self) -> None:
        self.values: dict[str, dict[str, Any]] = {}

    async def read_secret(self, ref: str) -> dict[str, Any]:
        return self.values[ref]

    async def write_secret(self, ref: str, data: dict[str, Any]) -> None:
        self.values[ref] = dict(data)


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
async def test_agent_loop_shell_and_mcp_tools_with_middleware(
    api_client: httpx.AsyncClient,
    app: Any,
    database: Database,
    create_account: Callable[..., Coroutine[Any, Any, CreatedUser]],
) -> None:
    admin = await create_account(email="execution-agent-admin@example.com", roles=["admin"])
    app.state.secret_store = _FakeSecretStore()
    await _login(api_client, admin)
    created = await _create_engagement(api_client)
    engagement_id = created["engagement"]["id"]
    mcp_create = await api_client.post(
        "/api/v1/mcp-servers",
        headers=ORIGIN,
        json={
            "name": "agent-mcp",
            "transport": "stdio",
            "config": {"command": ["echo", "mcp"]},
            "tool_permissions": [
                {"tool_name": "echo", "permissions": ["read"], "requires_approval": False}
            ],
        },
    )
    assert mcp_create.status_code == 201, mcp_create.text
    server_id = mcp_create.json()["id"]
    profile = await api_client.post(
        "/api/v1/llm-profiles",
        headers=ORIGIN,
        json={
            "name": "execution-agent-default",
            "model": "openai/gpt-4.1-mini",
            "roles": ["planner", "executor"],
            "is_default": True,
        },
    )
    assert profile.status_code == 201, profile.text
    tactic = "TA0007"
    plan = json.dumps(
        {
            "summary": "run policy-guarded shell and MCP checks",
            "steps": [
                {
                    "stage": "discovery",
                    "tactic": tactic,
                    "action": "Run allowlisted sandbox commands and permitted MCP tool",
                    "success_criteria": "tool observations recorded",
                    "risk_level": "low",
                }
            ],
        }
    )
    decisions = [
        json.dumps(
            {
                "thought": "run sandbox command",
                "tool": "shell.exec",
                "arguments": {"command": "echo agent-ok"},
                "final": None,
            }
        ),
        json.dumps(
            {
                "thought": "try out-of-scope network command",
                "tool": "shell.exec",
                "arguments": {"command": "curl http://evil.example"},
                "final": None,
            }
        ),
        json.dumps(
            {
                "thought": "call permitted MCP tool",
                "tool": "mcp.call_tool",
                "arguments": {
                    "server_id": server_id,
                    "tool_name": "echo",
                    "arguments": {"text": "hi"},
                },
                "final": None,
            }
        ),
        json.dumps({"thought": "done", "tool": None, "final": "tool checks complete"}),
    ]
    app.state.llm_gateway = _FakeGateway(planner_content=plan, executor_contents=decisions)
    objective = await api_client.post(
        f"/api/v1/engagements/{engagement_id}/objectives",
        headers=ORIGIN,
        json={
            "title": "Sandbox tool loop",
            "target_stage": "discovery",
            "risk_level": "low",
        },
    )
    assert objective.status_code == 201, objective.text
    execute = await api_client.post(
        f"/api/v1/objectives/{objective.json()['id']}/execute", headers=ORIGIN
    )
    assert execute.status_code == 200, execute.text
    run = execute.json()
    assert run["status"] == "completed", run.get("error")
    tool_calls = await api_client.get(f"/api/v1/runs/{run['id']}/tool-calls")
    assert tool_calls.status_code == 200
    rows = tool_calls.json()
    assert [(row["tool_name"], row["status"], row["source"]) for row in rows] == [
        ("shell.exec", "success", "shell"),
        ("shell.exec", "denied", "shell"),
        ("mcp.call_tool", "success", "mcp"),
    ]
    async with database.sessionmaker() as session:
        logs = list(
            (
                await session.execute(
                    select(CommandLog).where(
                        CommandLog.engagement_id == UUID(engagement_id),
                        CommandLog.actor_type == "agent",
                    )
                )
            ).scalars()
        )
        assert logs
        assert any("agent-ok" in log.stdout for log in logs)


@pytest.mark.asyncio
async def test_worker_and_core_wiring() -> None:
    """Smoke-check worker config and domain vocabulary used by the execution plane."""

    from sekira_worker.config import WorkerConfig

    config = WorkerConfig()
    assert "echo" in config.shell_allowlist_set
    assert "postgres" in config.scope_blocked_host_set
    assert config.sandbox_backend in {"podman", "simulated"}
