"""MCP server registry, per-tool permissions, health checks, and tool calls.

MCP servers run in isolated sandbox containers. Credentials are never stored
in PostgreSQL: config may only reference OpenBao paths under
``kv/sekira/mcp/...`` which are resolved and injected into the container
environment at call time. Tool output is treated as untrusted data and is
redacted before it is persisted or returned to the agent.
"""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlparse

from sekira_core.domain import (
    MCP_PERMISSION_VALUES,
    MCP_TRANSPORT_VALUES,
)
from sqlalchemy import delete, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from sekira.approvals import consume_approval, create_approval, load_approval
from sekira.audit import write_audit_log
from sekira.auth import AuthContext
from sekira.config import Settings
from sekira.errors import AppError
from sekira.events.service import publish_event
from sekira.logs import write_log
from sekira.models import Engagement, McpServer, McpToolPermission
from sekira.redaction import (
    contains_plaintext_secret,
    is_sensitive_key,
    redact_data,
    redact_text,
)
from sekira.sandbox import SandboxError, SandboxRuntime
from sekira.scope import (
    ALWAYS_BLOCKED_NETWORKS,
    blocked_host_set,
    enforce_target_scope,
    evaluate_scope,
    extract_targets_from_arguments,
    parse_ip_address,
    parse_ip_network,
    resolve_host_ips,
)
from sekira.secrets import SecretStore, SecretStoreError, parse_mcp_secret_ref
from sekira.validation import (
    ensure_json_safe,
    ensure_no_nul,
    validate_target_pattern,
)

MAX_NAME_LENGTH = 128
MAX_IMAGE_LENGTH = 512
MAX_TOOL_NAME_LENGTH = 128
MAX_TOOL_PERMISSIONS = 100
MAX_TARGET_ALLOWLIST = 50
_CREDENTIAL_CONTAINER_KEYS = frozenset({"credentials", "credential_refs", "secret_refs"})
_CREDENTIAL_HEADER_KEYS = frozenset({"credential_headers", "secret_headers"})
# Minimal HTTP client executed inside the sandbox for streamable HTTP MCP so
# requests never originate from the API control-plane network.
_MCP_HTTP_CLIENT_SCRIPT = """
import json
import sys
import urllib.error
import urllib.request


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


config = json.load(sys.stdin)
request = urllib.request.Request(
    config["url"],
    data=json.dumps(config["payload"]).encode("utf-8"),
    headers=config.get("headers", {}),
    method="POST",
)
opener = urllib.request.build_opener(NoRedirect)
try:
    with opener.open(request, timeout=config.get("timeout", 10.0)) as response:
        body = response.read().decode("utf-8", "replace")
        print(json.dumps({
            "status": response.status,
            "content_type": response.headers.get("Content-Type", ""),
            "body": body,
        }))
except urllib.error.HTTPError as exc:
    body = exc.read().decode("utf-8", "replace")
    content_type = exc.headers.get("Content-Type", "") if exc.headers else ""
    print(json.dumps({
        "status": exc.code,
        "content_type": content_type,
        "body": body,
    }))
except Exception as exc:
    print(str(exc), file=sys.stderr)
    raise SystemExit(2)
""".strip()


def _parse_mcp_http_response(
    body: Any, content_type: Any = "", *, request_id: int | None = None
) -> dict[str, Any]:
    """Parse a JSON or MCP streamable-HTTP SSE response body."""

    if not isinstance(body, str):
        raise ValueError("response body is not text")
    media_type = str(content_type or "").lower()
    stripped = body.lstrip()
    if (
        "text/event-stream" in media_type
        or stripped.startswith("event:")
        or stripped.startswith("data:")
        or stripped.startswith("id:")
    ):
        messages: list[dict[str, Any]] = []
        data_lines: list[str] = []

        def flush_event() -> None:
            if not data_lines:
                return
            payload = "\n".join(data_lines).strip()
            data_lines.clear()
            if not payload or payload == "[DONE]":
                return
            try:
                parsed = json.loads(payload)
            except ValueError:
                return
            if isinstance(parsed, dict):
                messages.append(parsed)

        for line in body.splitlines():
            if not line.strip():
                flush_event()
                continue
            if line.startswith(":"):
                continue
            if line.startswith("data:"):
                data_lines.append(line[5:].lstrip())
            elif line.startswith("event:") or line.startswith("id:") or line.startswith("retry:"):
                continue
        flush_event()
        if not messages:
            raise ValueError("SSE response did not contain a JSON-RPC message")
        if request_id is not None:
            for message in messages:
                if message.get("id") == request_id:
                    return message
        for message in messages:
            if "result" in message or "error" in message:
                return message
        return messages[-1]
    parsed = json.loads(body)
    if not isinstance(parsed, dict):
        raise ValueError("response JSON is not an object")
    return parsed


def _clean_text(value: str, field: str, *, max_length: int) -> str:
    normalized = ensure_no_nul(value, field).strip()
    if not normalized:
        raise AppError("validation_error", f"{field} must not be empty", status_code=422)
    if len(normalized) > max_length:
        raise AppError(
            "validation_error",
            f"{field} must be at most {max_length} characters",
            status_code=422,
        )
    return normalized


def _validate_secret_refs(value: Any, field: str) -> dict[str, str]:
    if not isinstance(value, dict):
        raise AppError("validation_error", f"{field} must be an object of refs", status_code=422)
    refs: dict[str, str] = {}
    for key, ref in value.items():
        if not isinstance(key, str) or not key.strip() or len(key) > 128:
            raise AppError("validation_error", f"{field} keys must be names", status_code=422)
        if not isinstance(ref, str):
            raise AppError(
                "validation_error", f"{field} values must be secret refs", status_code=422
            )
        try:
            parsed = parse_mcp_secret_ref(ref)
        except ValueError as exc:
            raise AppError(
                "validation_error",
                f"{field}.{key} must reference kv/sekira/mcp/...",
                status_code=422,
            ) from exc
        refs[key] = parsed.canonical
    return refs


def validate_mcp_config(config: dict[str, Any]) -> dict[str, Any]:
    """Validate non-secret MCP config and reject plaintext credentials."""

    if not isinstance(config, dict):
        raise AppError("validation_error", "config must be an object", status_code=422)
    ensure_json_safe(config, "config")
    try:
        json.dumps(config, allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise AppError("validation_error", "config must be finite JSON", status_code=422) from exc

    def walk(value: Any, path: str) -> None:
        if isinstance(value, dict):
            for key, item in value.items():
                if not isinstance(key, str):
                    raise AppError(
                        "validation_error", "config keys must be strings", status_code=422
                    )
                lower = key.lower()
                if lower in _CREDENTIAL_CONTAINER_KEYS:
                    _validate_secret_refs(item, f"{path}.{key}" if path else key)
                    continue
                if lower in _CREDENTIAL_HEADER_KEYS:
                    _validate_secret_refs(item, f"{path}.{key}" if path else key)
                    continue
                if lower.endswith("_ref") and isinstance(item, str):
                    try:
                        parse_mcp_secret_ref(item)
                    except ValueError as exc:
                        raise AppError(
                            "validation_error",
                            f"{key} must reference kv/sekira/mcp/...",
                            status_code=422,
                        ) from exc
                    continue
                if is_sensitive_key(key):
                    raise AppError(
                        "validation_error",
                        f"config.{key} must not contain plaintext secrets; use an OpenBao ref",
                        status_code=422,
                    )
                walk(item, f"{path}.{key}" if path else key)
        elif isinstance(value, list):
            for index, item in enumerate(value):
                walk(item, f"{path}[{index}]")
        elif isinstance(value, str) and contains_plaintext_secret(value):
            # Catch inline tokens, Basic credentials, key/value secrets, and
            # credential-bearing URLs even under otherwise benign keys.
            raise AppError(
                "validation_error",
                "config must not contain plaintext credentials",
                status_code=422,
            )

    walk(config, "config")
    return config


def _validate_image(image: str | None) -> str | None:
    if image is None:
        return None
    normalized = _clean_text(image, "image", max_length=MAX_IMAGE_LENGTH)
    if any(character.isspace() for character in normalized):
        raise AppError("validation_error", "image must not contain whitespace", status_code=422)
    return normalized


def _mcp_blocked_networks(settings: Settings) -> list[Any]:
    networks: list[Any] = list(ALWAYS_BLOCKED_NETWORKS)
    for value in settings.scope_blocked_network_set:
        network = parse_ip_network(value)
        if network is not None:
            networks.append(network)
    return networks


def _mcp_ip_is_blocked(ip: Any, settings: Settings) -> bool:
    return any(
        ip.version == network.version and ip in network
        for network in _mcp_blocked_networks(settings)
    )


def _parse_mcp_http_url(url: str, settings: Settings) -> tuple[str, Any]:
    """Validate URL syntax/blocked literal targets and return (host, ip|None)."""

    raw = ensure_no_nul(url.strip(), "config.url")
    if any(character.isspace() for character in raw):
        raise AppError("validation_error", "config.url is invalid", status_code=422)
    try:
        parsed = urlparse(raw)
        host = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise AppError("validation_error", "config.url is invalid", status_code=422) from exc
    if parsed.scheme not in {"http", "https"} or not host:
        raise AppError("validation_error", "config.url must be an http(s) URL", status_code=422)
    if port is not None and not 1 <= port <= 65535:
        raise AppError("validation_error", "config.url port is invalid", status_code=422)
    lowered = host.rstrip(".").lower()
    if (
        lowered in blocked_host_set(settings)
        or lowered == "localhost"
        or lowered.endswith(".localhost")
    ):
        raise AppError("validation_error", "config.url targets a blocked host", status_code=422)
    ip = parse_ip_address(lowered)
    if ip is not None and _mcp_ip_is_blocked(ip, settings):
        raise AppError("validation_error", "config.url targets a blocked address", status_code=422)
    return lowered, ip


def validate_mcp_transport_config(
    transport: str, config: dict[str, Any], settings: Settings
) -> None:
    """Validate transport-specific configuration."""

    if transport == "stdio":
        command = config.get("command")
        if (
            not isinstance(command, list)
            or not command
            or len(command) > 64
            or not all(isinstance(part, str) and part.strip() for part in command)
            or any(len(part) > 4096 or "\x00" in part for part in command)
        ):
            raise AppError(
                "validation_error",
                "stdio config requires a non-empty command list",
                status_code=422,
            )
        return
    if transport == "streamable_http":
        url = config.get("url")
        if not isinstance(url, str) or not url.strip():
            raise AppError(
                "validation_error",
                "streamable_http config requires a url",
                status_code=422,
            )
        _parse_mcp_http_url(url, settings)


async def _validate_mcp_transport_config_async(
    transport: str, config: dict[str, Any], settings: Settings
) -> None:
    """Validate transport config including DNS resolution for HTTP targets."""

    validate_mcp_transport_config(transport, config, settings)
    if transport != "streamable_http":
        return
    url = config.get("url")
    if not isinstance(url, str):
        return
    host, ip = _parse_mcp_http_url(url, settings)
    if ip is not None:
        return
    for value in await resolve_host_ips(host):
        resolved = parse_ip_address(value)
        if resolved is not None and _mcp_ip_is_blocked(resolved, settings):
            raise AppError(
                "validation_error", "config.url targets a blocked address", status_code=422
            )


def validate_tool_permissions(
    permissions: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Validate per-tool permission entries and normalize patterns."""

    if len(permissions) > MAX_TOOL_PERMISSIONS:
        raise AppError(
            "validation_error",
            f"at most {MAX_TOOL_PERMISSIONS} tool permissions are allowed",
            status_code=422,
        )
    seen: set[str] = set()
    normalized: list[dict[str, Any]] = []
    for entry in permissions:
        tool_name = _clean_text(
            str(entry.get("tool_name", "")), "tool_name", max_length=MAX_TOOL_NAME_LENGTH
        )
        if tool_name in seen:
            raise AppError(
                "validation_error", "duplicate tool_name in permissions", status_code=422
            )
        seen.add(tool_name)
        raw_permissions = entry.get("permissions", [])
        if not isinstance(raw_permissions, list) or not all(
            isinstance(item, str) for item in raw_permissions
        ):
            raise AppError(
                "validation_error", "permissions must be a list of strings", status_code=422
            )
        cleaned_permissions: list[str] = []
        for item in raw_permissions:
            if item not in MCP_PERMISSION_VALUES:
                raise AppError(
                    "validation_error",
                    f"unknown MCP permission: {item!r}",
                    status_code=422,
                )
            if item not in cleaned_permissions:
                cleaned_permissions.append(item)
        allowlist = entry.get("target_allowlist", [])
        if not isinstance(allowlist, list) or len(allowlist) > MAX_TARGET_ALLOWLIST:
            raise AppError(
                "validation_error",
                "target_allowlist must be a bounded list",
                status_code=422,
            )
        normalized_allowlist = [validate_target_pattern(str(item)) for item in allowlist]
        normalized.append(
            {
                "tool_name": tool_name,
                "permissions": cleaned_permissions,
                "requires_approval": bool(entry.get("requires_approval", False)),
                "target_allowlist": normalized_allowlist,
            }
        )
    return normalized


async def list_mcp_servers(
    db: AsyncSession,
    *,
    engagement_ids: frozenset[uuid.UUID] | None = None,
    include_global: bool = True,
) -> list[McpServer]:
    query = select(McpServer).order_by(McpServer.created_at.asc())
    if engagement_ids is not None:
        if include_global:
            query = query.where(
                McpServer.engagement_id.is_(None) | McpServer.engagement_id.in_(engagement_ids)
            )
        else:
            query = query.where(McpServer.engagement_id.in_(engagement_ids))
    result = await db.execute(query)
    return list(result.scalars())


async def get_mcp_server(db: AsyncSession, server_id: uuid.UUID) -> McpServer:
    server = (
        await db.execute(select(McpServer).where(McpServer.id == server_id))
    ).scalar_one_or_none()
    if server is None:
        raise AppError("not_found", "MCP server not found", status_code=404)
    return server


async def get_tool_permissions(db: AsyncSession, server_id: uuid.UUID) -> list[McpToolPermission]:
    result = await db.execute(
        select(McpToolPermission)
        .where(McpToolPermission.mcp_server_id == server_id)
        .order_by(McpToolPermission.tool_name.asc())
    )
    return list(result.scalars())


async def _replace_permissions(
    db: AsyncSession, server: McpServer, permissions: list[dict[str, Any]]
) -> None:
    await db.execute(delete(McpToolPermission).where(McpToolPermission.mcp_server_id == server.id))
    for entry in permissions:
        db.add(
            McpToolPermission(
                mcp_server_id=server.id,
                tool_name=entry["tool_name"],
                permissions=entry["permissions"],
                requires_approval=entry["requires_approval"],
                target_allowlist=entry["target_allowlist"],
            )
        )


async def create_mcp_server(
    db: AsyncSession,
    *,
    context: AuthContext,
    settings: Settings,
    name: str,
    transport: str,
    config: dict[str, Any],
    image: str | None = None,
    engagement_id: uuid.UUID | None = None,
    tool_permissions: list[dict[str, Any]] | None = None,
) -> McpServer:
    """Register an MCP server after validating transport, image, and secrets."""

    normalized_name = _clean_text(name, "name", max_length=MAX_NAME_LENGTH)
    if transport not in MCP_TRANSPORT_VALUES:
        raise AppError("validation_error", f"invalid transport: {transport!r}", status_code=422)
    normalized_config = validate_mcp_config(config)
    validate_mcp_transport_config(transport, normalized_config, settings)
    await _validate_mcp_transport_config_async(transport, normalized_config, settings)
    normalized_image = _validate_image(image)
    normalized_permissions = validate_tool_permissions(tool_permissions or [])
    if engagement_id is not None:
        engagement = await db.get(Engagement, engagement_id)
        if engagement is None:
            raise AppError("not_found", "engagement not found", status_code=404)
    now = datetime.now(UTC)
    server = McpServer(
        id=uuid.uuid4(),
        engagement_id=engagement_id,
        name=normalized_name,
        transport=transport,
        config=normalized_config,
        image=normalized_image,
        status="registered",
        created_by=context.user.id,
        created_at=now,
        updated_at=now,
    )
    db.add(server)
    try:
        await db.flush()
    except IntegrityError as exc:
        raise AppError(
            "conflict", "an MCP server with this name already exists in scope", status_code=409
        ) from exc
    await _replace_permissions(db, server, normalized_permissions)
    await db.flush()
    await write_log(
        db,
        engagement_id=engagement_id,
        source="mcp",
        level="info",
        message="MCP server registered",
        attrs={"mcp_server_id": str(server.id), "name": server.name, "transport": transport},
    )
    return server


async def update_mcp_server(
    db: AsyncSession,
    *,
    server: McpServer,
    settings: Settings,
    name: str | None = None,
    transport: str | None = None,
    config: dict[str, Any] | None = None,
    image: str | None = None,
    image_provided: bool = False,
    tool_permissions: list[dict[str, Any]] | None = None,
) -> McpServer:
    """Update an MCP server registry entry."""

    if name is not None:
        server.name = _clean_text(name, "name", max_length=MAX_NAME_LENGTH)
    if transport is not None:
        if transport not in MCP_TRANSPORT_VALUES:
            raise AppError("validation_error", f"invalid transport: {transport!r}", status_code=422)
        server.transport = transport
    if config is not None:
        server.config = validate_mcp_config(config)
    validate_mcp_transport_config(server.transport, server.config or {}, settings)
    await _validate_mcp_transport_config_async(server.transport, server.config or {}, settings)
    if image_provided:
        server.image = _validate_image(image)
    if tool_permissions is not None:
        normalized = validate_tool_permissions(tool_permissions)
        await _replace_permissions(db, server, normalized)
    server.status = "registered"
    server.updated_at = datetime.now(UTC)
    try:
        await db.flush()
    except IntegrityError as exc:
        raise AppError(
            "conflict", "an MCP server with this name already exists in scope", status_code=409
        ) from exc
    return server


async def delete_mcp_server(db: AsyncSession, server: McpServer) -> None:
    await db.delete(server)
    await db.flush()


def _parse_rpc_response(stdout: str) -> dict[str, Any]:
    """Parse a JSON-RPC response from stdio output, preferring the last line."""

    for line in reversed([item for item in stdout.splitlines() if item.strip()]):
        try:
            parsed = json.loads(line)
        except ValueError:
            continue
        if isinstance(parsed, dict):
            return parsed
    raise AppError(
        "mcp_protocol_error", "MCP server returned invalid JSON-RPC output", status_code=502
    )


def _credential_refs(config: dict[str, Any], keys: tuple[str, ...]) -> dict[str, str]:
    """Return the first populated credential ref map for the given config keys."""

    for key in keys:
        value = config.get(key)
        if isinstance(value, dict) and value:
            return {str(ref_key): str(ref) for ref_key, ref in value.items()}
    return {}


async def _resolve_credentials(
    refs: dict[str, str], secret_store: SecretStore | None
) -> dict[str, str]:
    if not refs:
        return {}
    if secret_store is None:
        raise AppError("service_unavailable", "secret store is not initialized", status_code=503)
    resolved: dict[str, str] = {}
    for key, ref in refs.items():
        try:
            data = await secret_store.read_secret(ref)
        except SecretStoreError as exc:
            raise AppError(
                "secret_unavailable",
                "MCP credential could not be resolved from OpenBao",
                status_code=503,
                details={"credential": key},
            ) from exc
        value = data.get("value", data.get("token", data.get("api_key")))
        if not isinstance(value, str) or not value:
            raise AppError(
                "secret_unavailable",
                "MCP credential payload is invalid",
                status_code=503,
                details={"credential": key},
            )
        resolved[key] = value
    return resolved


async def _mcp_rpc(
    *,
    server: McpServer,
    method: str,
    params: dict[str, Any],
    runtime: SandboxRuntime,
    secret_store: SecretStore | None,
    settings: Settings,
    request_id: int = 1,
) -> dict[str, Any]:
    """Send one JSON-RPC request to a stdio or streamable HTTP MCP server."""

    request_payload = {
        "jsonrpc": "2.0",
        "id": request_id,
        "method": method,
        "params": params,
    }
    config = server.config or {}
    response: dict[str, Any]
    if server.transport == "stdio":
        # All accepted credential-ref container names resolve the same way;
        # operators may use either ``credential_refs`` or the legacy keys.
        refs = _credential_refs(config, ("credentials", "credential_refs", "secret_refs"))
        env = await _resolve_credentials(refs, secret_store)
        command = config.get("command")
        if not isinstance(command, list) or not command:
            raise AppError("mcp_config_error", "MCP stdio command is missing", status_code=422)
        try:
            exec_result = await runtime.run_ephemeral(
                engagement_id=server.engagement_id or uuid.UUID(int=0),
                image=server.image,
                command=[str(part) for part in command],
                stdin=json.dumps(request_payload) + "\n",
                timeout_seconds=settings.mcp_health_timeout_seconds,
                env=env,
            )
        except SandboxError as exc:
            raise AppError(
                "mcp_unavailable",
                "MCP server container could not run",
                status_code=503,
                details={"reason": str(exc)[:300]},
            ) from exc
        if exec_result.exit_code != 0:
            raise AppError(
                "mcp_protocol_error",
                "MCP server exited with an error",
                status_code=502,
                details={"exit_code": exec_result.exit_code},
            )
        response = _parse_rpc_response(exec_result.stdout)
    else:
        await _validate_mcp_transport_config_async("streamable_http", config, settings)
        url = str(config.get("url", ""))
        header_refs = _credential_refs(config, ("credential_headers", "secret_headers"))
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        }
        if isinstance(config.get("headers"), dict):
            headers.update({str(key): str(value) for key, value in config["headers"].items()})
        resolved_headers = await _resolve_credentials(header_refs, secret_store)
        headers.update(resolved_headers)
        http_input = json.dumps(
            {
                "__sekira_http_post": True,
                "url": url,
                "headers": headers,
                "payload": request_payload,
                "timeout": settings.mcp_health_timeout_seconds,
            }
        )
        try:
            exec_result = await runtime.run_ephemeral(
                engagement_id=server.engagement_id or uuid.UUID(int=0),
                image=server.image,
                command=["python3", "-c", _MCP_HTTP_CLIENT_SCRIPT],
                stdin=http_input,
                timeout_seconds=settings.mcp_health_timeout_seconds,
            )
        except SandboxError as exc:
            raise AppError(
                "mcp_unavailable",
                "MCP HTTP server could not run in the sandbox",
                status_code=503,
                details={"reason": str(exc)[:300]},
            ) from exc
        if exec_result.exit_code != 0:
            raise AppError(
                "mcp_unavailable",
                "MCP HTTP server is unreachable",
                status_code=503,
                details={"reason": redact_text(exec_result.stderr)[:300]},
            )
        try:
            envelope = json.loads(exec_result.stdout.strip())
            status_code = int(envelope["status"])
            body = envelope["body"]
            content_type = envelope.get("content_type", "")
        except (ValueError, KeyError, TypeError) as exc:
            raise AppError(
                "mcp_protocol_error", "MCP HTTP response envelope is invalid", status_code=502
            ) from exc
        # Redirects are never followed inside the sandbox: a redirect target
        # would need a fresh blocked-network/DNS validation.
        if status_code < 200 or status_code >= 300:
            raise AppError(
                "mcp_protocol_error",
                f"MCP HTTP server returned HTTP {status_code}",
                status_code=502,
            )
        try:
            parsed_response = _parse_mcp_http_response(body, content_type, request_id=request_id)
        except (ValueError, TypeError) as exc:
            raise AppError(
                "mcp_protocol_error",
                "MCP HTTP response is not valid JSON or SSE JSON-RPC",
                status_code=502,
            ) from exc
        response = parsed_response
    if "error" in response:
        error = response["error"]
        message = error.get("message") if isinstance(error, dict) else str(error)
        raise AppError(
            "mcp_tool_error",
            f"MCP server error: {redact_text(str(message))[:300]}",
            status_code=502,
        )
    rpc_result = response.get("result")
    if not isinstance(rpc_result, dict):
        raise AppError(
            "mcp_protocol_error", "MCP server response is missing a result object", status_code=502
        )
    return rpc_result


async def check_mcp_server_health(
    db: AsyncSession,
    *,
    server: McpServer,
    runtime: SandboxRuntime,
    secret_store: SecretStore | None,
    settings: Settings,
    actor_type: str,
    actor_id: uuid.UUID | str | None,
) -> dict[str, Any]:
    """Probe an MCP server and persist its health state."""

    now = datetime.now(UTC)
    server.last_health_at = now
    server.updated_at = now
    error_text: str | None = None
    try:
        result = await _mcp_rpc(
            server=server,
            method="initialize",
            params={
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "sekira", "version": "0.1.0"},
            },
            runtime=runtime,
            secret_store=secret_store,
            settings=settings,
        )
        server.status = "healthy"
        raw_info = result.get("serverInfo")
        info: dict[str, Any] = raw_info if isinstance(raw_info, dict) else {}
        message = f"MCP server healthy: {info.get('name', server.name)}"
    except AppError as exc:
        server.status = "unhealthy"
        error_text = exc.message
        message = f"MCP server unhealthy: {exc.message}"
    await write_log(
        db,
        engagement_id=server.engagement_id,
        source="mcp",
        level="info" if server.status == "healthy" else "warning",
        message=message,
        attrs={"mcp_server_id": str(server.id), "status": server.status},
    )
    await write_audit_log(
        db,
        action="mcp.health",
        actor_type=actor_type,
        actor_id=actor_id,
        engagement_id=server.engagement_id,
        subject_type="mcp_server",
        subject_id=str(server.id),
        attrs={"status": server.status, "error": error_text},
    )
    return {
        "ok": server.status == "healthy",
        "status": server.status,
        "server_id": server.id,
        "checked_at": now,
        "error": error_text,
    }


async def list_mcp_tools(
    *,
    server: McpServer,
    runtime: SandboxRuntime,
    secret_store: SecretStore | None,
    settings: Settings,
) -> list[dict[str, Any]]:
    """Return the tools advertised by an MCP server (untrusted metadata)."""

    result = await _mcp_rpc(
        server=server,
        method="tools/list",
        params={},
        runtime=runtime,
        secret_store=secret_store,
        settings=settings,
    )
    tools = result.get("tools")
    if not isinstance(tools, list):
        return []
    return [redact_data(item) for item in tools if isinstance(item, dict)][:100]


def _check_target_allowlist(target: str, patterns: list[str], settings: Settings) -> bool:
    if not patterns:
        return True
    synthetic_rules = [
        # Synthetic in-memory rule objects are enough for evaluate_scope; they
        # are never persisted.
        _SyntheticRule(
            id=uuid.uuid4(), action="allow", target_pattern=pattern, ports=[], protocols=[]
        )
        for pattern in patterns
    ]
    return evaluate_scope(synthetic_rules, target, settings=settings).allowed  # type: ignore[arg-type]


class _SyntheticRule:
    """Duck-typed ScopeRule for target allowlist evaluation."""

    def __init__(
        self,
        *,
        id: uuid.UUID,
        action: str,
        target_pattern: str,
        ports: list[int],
        protocols: list[str],
    ) -> None:
        self.id = id
        self.action = action
        self.target_pattern = target_pattern
        self.ports = ports
        self.protocols = protocols


def mcp_approval_scope(
    *, server: McpServer, tool_name: str, arguments: dict[str, Any]
) -> dict[str, Any]:
    """Return the approval scope for one permission-gated MCP tool call."""

    return {
        "subject_type": "mcp_tool",
        "subject_id": f"{server.id}:{tool_name}"[:128],
        "action": "mcp.call_tool",
        "target": str(server.id),
        "arguments": {"tool_name": tool_name, "arguments": arguments or {}},
    }


async def _deny_mcp_call(
    db: AsyncSession,
    *,
    server: McpServer,
    engagement_id: uuid.UUID,
    tool_name: str,
    reason: str,
    code: str,
    actor_type: str,
    actor_id: uuid.UUID | str | None,
    extra_details: dict[str, Any] | None = None,
) -> None:
    await write_audit_log(
        db,
        action="mcp.call_tool",
        actor_type=actor_type,
        actor_id=actor_id,
        engagement_id=engagement_id,
        subject_type="mcp_server",
        subject_id=str(server.id),
        attrs={
            "decision": "deny",
            "reason": reason,
            "tool_name": tool_name,
        },
    )
    await db.commit()
    details: dict[str, Any] = {
        "server_id": str(server.id),
        "tool_name": tool_name,
        "reason": reason,
    }
    if extra_details:
        details.update(extra_details)
    raise AppError(
        code,
        f"MCP tool call denied: {reason}",
        status_code=403,
        details=details,
    )


async def call_mcp_tool(
    db: AsyncSession,
    *,
    engagement_id: uuid.UUID,
    server: McpServer,
    tool_name: str,
    arguments: dict[str, Any],
    runtime: SandboxRuntime,
    secret_store: SecretStore | None,
    settings: Settings,
    actor_type: str = "agent",
    actor_id: uuid.UUID | str | None = None,
    approval_id: uuid.UUID | None = None,
) -> dict[str, Any]:
    """Permission- and scope-checked MCP tool invocation.

    Tools marked ``requires_approval`` are denied with ``approval_required``
    unless the caller supplies an approved, unexpired, single-use approval
    matching the server, tool name, and arguments; it is consumed on use.
    """

    engagement = await db.get(Engagement, engagement_id)
    if engagement is None:
        raise AppError("not_found", "engagement not found", status_code=404)
    if engagement.kill_switched_at is not None:
        raise AppError("killswitch_active", "engagement kill switch is active", status_code=409)
    if server.engagement_id is not None and server.engagement_id != engagement_id:
        raise AppError("not_found", "MCP server not found", status_code=404)
    if server.status == "stopped":
        raise AppError("conflict", "MCP server is stopped", status_code=409)
    if not isinstance(arguments, dict):
        raise AppError("validation_error", "tool arguments must be an object", status_code=422)
    ensure_json_safe(arguments, "arguments")
    permission = (
        await db.execute(
            select(McpToolPermission).where(
                McpToolPermission.mcp_server_id == server.id,
                McpToolPermission.tool_name == tool_name,
            )
        )
    ).scalar_one_or_none()
    if permission is None:
        await _deny_mcp_call(
            db,
            server=server,
            engagement_id=engagement_id,
            tool_name=tool_name,
            reason="tool_not_permitted",
            code="mcp_tool_denied",
            actor_type=actor_type,
            actor_id=actor_id,
        )
    assert permission is not None
    granted = set(permission.permissions or [])
    if not granted.intersection({"read", "execute"}):
        await _deny_mcp_call(
            db,
            server=server,
            engagement_id=engagement_id,
            tool_name=tool_name,
            reason="missing_permission",
            code="mcp_tool_denied",
            actor_type=actor_type,
            actor_id=actor_id,
        )
    if permission.requires_approval:
        if approval_id is None:
            scope = mcp_approval_scope(server=server, tool_name=tool_name, arguments=arguments)
            approval = await create_approval(
                db,
                engagement_id=engagement_id,
                subject_type=scope["subject_type"],
                subject_id=scope["subject_id"],
                action=scope["action"],
                target=scope["target"],
                arguments=scope["arguments"],
                rationale=f"MCP tool {tool_name!r} requires operator approval",
                risk_level="high",
                ttl_seconds=settings.approval_ttl_seconds,
                requested_by_actor=(
                    f"run:{actor_id}"
                    if actor_type == "agent" and actor_id is not None
                    else f"actor:{actor_id}"
                    if actor_id is not None
                    else actor_type
                ),
            )
            await _deny_mcp_call(
                db,
                server=server,
                engagement_id=engagement_id,
                tool_name=tool_name,
                reason="approval_required",
                code="approval_required",
                actor_type=actor_type,
                actor_id=actor_id,
                extra_details={
                    "approval_id": str(approval.id),
                    "approval_status": approval.status,
                    "expires_at": approval.expires_at.isoformat(),
                },
            )
        assert approval_id is not None
        scope = mcp_approval_scope(server=server, tool_name=tool_name, arguments=arguments)
        approval = await load_approval(db, approval_id, engagement_id=engagement_id)
        await consume_approval(
            db,
            approval=approval,
            subject_type=scope["subject_type"],
            subject_id=scope["subject_id"],
            action=scope["action"],
            target=scope["target"],
            arguments=scope["arguments"],
        )
    targets = extract_targets_from_arguments(arguments)
    if targets and "network" not in granted:
        await _deny_mcp_call(
            db,
            server=server,
            engagement_id=engagement_id,
            tool_name=tool_name,
            reason="missing_network_permission",
            code="mcp_tool_denied",
            actor_type=actor_type,
            actor_id=actor_id,
        )
    for entry in targets:
        target = entry["target"]
        if not _check_target_allowlist(target, list(permission.target_allowlist or []), settings):
            await _deny_mcp_call(
                db,
                server=server,
                engagement_id=engagement_id,
                tool_name=tool_name,
                reason="target_allowlist_denied",
                code="scope_denied",
                actor_type=actor_type,
                actor_id=actor_id,
            )
        await enforce_target_scope(
            db,
            engagement_id=engagement_id,
            target=target,
            tool="mcp.call_tool",
            port=entry.get("port"),
            protocol=entry.get("protocol"),
            settings=settings,
            actor_type=actor_type,
            actor_id=actor_id,
            extra={"mcp_server_id": str(server.id), "tool_name": tool_name},
        )
    try:
        result = await _mcp_rpc(
            server=server,
            method="tools/call",
            params={"name": tool_name, "arguments": arguments},
            runtime=runtime,
            secret_store=secret_store,
            settings=settings,
        )
    except AppError as exc:
        await write_audit_log(
            db,
            action="mcp.call_tool",
            actor_type=actor_type,
            actor_id=actor_id,
            engagement_id=engagement_id,
            subject_type="mcp_server",
            subject_id=str(server.id),
            attrs={
                "decision": "error",
                "reason": exc.code,
                "tool_name": tool_name,
            },
        )
        await db.commit()
        raise
    # MCP output is untrusted: redact before returning to the agent/runtime.
    safe_result = redact_data(result)
    await write_audit_log(
        db,
        action="mcp.call_tool",
        actor_type=actor_type,
        actor_id=actor_id,
        engagement_id=engagement_id,
        subject_type="mcp_server",
        subject_id=str(server.id),
        attrs={
            "decision": "allow",
            "tool_name": tool_name,
            "targets": [entry["target"] for entry in targets],
        },
    )
    await write_log(
        db,
        engagement_id=engagement_id,
        source="mcp",
        level="info",
        message="MCP tool call completed",
        attrs={
            "mcp_server_id": str(server.id),
            "tool_name": tool_name,
            "untrusted": True,
        },
    )
    await publish_event(
        db,
        "stats.updated",
        {"mcp_server_id": str(server.id), "tool_name": tool_name},
        engagement_id=engagement_id,
    )
    return {
        "server_id": str(server.id),
        "tool_name": tool_name,
        "untrusted": True,
        "result": safe_result,
    }


__all__ = [
    "call_mcp_tool",
    "check_mcp_server_health",
    "create_mcp_server",
    "delete_mcp_server",
    "get_mcp_server",
    "get_tool_permissions",
    "list_mcp_servers",
    "list_mcp_tools",
    "update_mcp_server",
    "validate_mcp_config",
    "validate_mcp_transport_config",
    "validate_tool_permissions",
]
