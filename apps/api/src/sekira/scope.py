"""Runtime scope guard shared by shell, MCP, C2, and traffic tool middleware.

The guard is default-deny: a target must match an ``allow`` rule and must not
match any ``deny`` rule. Metadata/link-local/loopback addresses and the
control-plane network/hostnames are blocked even if a broad allow rule would
otherwise match. Every decision is written to the audit log.
"""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import socket
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from sekira.audit import write_audit_log
from sekira.config import Settings
from sekira.errors import AppError
from sekira.models import ScopeRule
from sekira.validation import ensure_no_nul

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

# These networks are never valid targets regardless of configuration. Tests
# and operators can still allow private lab ranges (for example 10.10.0.0/24).
ALWAYS_BLOCKED_NETWORKS: tuple[IPNetwork, ...] = (
    ipaddress.ip_network("169.254.0.0/16"),  # link-local / cloud metadata
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
)
_RESERVED_UNRESOLVABLE_SUFFIXES = (".test", ".invalid", ".example", ".localhost")
_DEFAULT_BLOCKED_CONTROL_NETWORKS = ("10.89.20.0/24",)
_DEFAULT_BLOCKED_HOSTS = frozenset(
    {
        "api",
        "worker",
        "postgres",
        "redis",
        "openbao",
        "objectstore",
        "caddy",
        "otel-collector",
        "metadata",
        "metadata.google.internal",
        "localhost",
        "localhost.localdomain",
    }
)
_NETWORK_TOOL_TARGETS: dict[str, str] = {
    "curl": "url",
    "wget": "url",
    "ping": "host",
    "dig": "host",
    "nslookup": "host",
    "host": "host",
    "whois": "host",
    "nmap": "host",
    "nc": "host",
    "netcat": "host",
    "ssh": "host",
    "telnet": "host",
}


@dataclass(frozen=True, slots=True)
class ScopeDecision:
    """Auditable result of one scope evaluation."""

    allowed: bool
    reason: str
    target: str
    matched_rule_id: UUID | None = None
    matched_action: str | None = None
    port: int | None = None
    protocol: str | None = None
    resolved_ips: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class ParsedTarget:
    """Normalized target extracted from a URL, host:port, IP, or hostname."""

    raw: str
    host: str | None
    ip: IPAddress | None
    port: int | None
    protocol: str | None


def _parse_ip(value: str) -> IPAddress | None:
    with contextlib.suppress(ValueError):
        return ipaddress.ip_address(value)
    return None


def _parse_network(value: str) -> IPNetwork | None:
    with contextlib.suppress(ValueError):
        return ipaddress.ip_network(value, strict=False)
    return None


def parse_target(
    target: str,
    *,
    port: int | None = None,
    protocol: str | None = None,
) -> ParsedTarget:
    """Normalize a target string and optionally override port/protocol."""

    raw = ensure_no_nul(target, "target").strip()
    if not raw or any(character.isspace() for character in raw):
        return ParsedTarget(raw=raw, host=None, ip=None, port=port, protocol=protocol)
    parsed_port = port
    parsed_protocol = protocol.lower() if protocol else None
    # URLs: parse hostname, explicit/default port, and map scheme to transport.
    if "://" in raw:
        try:
            parsed = urlparse(raw)
            host = parsed.hostname
            url_port = parsed.port
        except ValueError:
            return ParsedTarget(
                raw=raw, host=None, ip=None, port=parsed_port, protocol=parsed_protocol
            )
        if parsed.scheme.lower() in {"http", "https"}:
            parsed_protocol = parsed_protocol or "tcp"
            if parsed_port is None:
                parsed_port = url_port or (443 if parsed.scheme.lower() == "https" else 80)
        if not host:
            return ParsedTarget(
                raw=raw, host=None, ip=None, port=parsed_port, protocol=parsed_protocol
            )
        ip = _parse_ip(host)
        return ParsedTarget(
            raw=raw,
            host=None if ip is not None else host.rstrip(".").lower(),
            ip=ip,
            port=parsed_port,
            protocol=parsed_protocol,
        )
    # Bare IPv6 literals can contain colons, so parse them before host:port.
    ip = _parse_ip(raw)
    if ip is not None:
        return ParsedTarget(raw=raw, host=None, ip=ip, port=parsed_port, protocol=parsed_protocol)
    if raw.startswith("[") and "]" in raw:
        host_part, _, rest = raw[1:].partition("]")
        if rest.startswith(":"):
            with contextlib.suppress(ValueError):
                parsed_port = parsed_port if parsed_port is not None else int(rest[1:])
        ip = _parse_ip(host_part)
        if ip is not None:
            return ParsedTarget(
                raw=raw, host=None, ip=ip, port=parsed_port, protocol=parsed_protocol
            )
        return ParsedTarget(
            raw=raw,
            host=host_part.rstrip(".").lower(),
            ip=None,
            port=parsed_port,
            protocol=parsed_protocol,
        )
    host_part = raw
    if ":" in raw:
        candidate_host, _, candidate_port = raw.rpartition(":")
        if candidate_host and candidate_port.isdigit():
            host_part = candidate_host
            if parsed_port is None:
                parsed_port = int(candidate_port)
    ip = _parse_ip(host_part)
    return ParsedTarget(
        raw=raw,
        host=None if ip is not None else host_part.rstrip(".").lower(),
        ip=ip,
        port=parsed_port,
        protocol=parsed_protocol,
    )


def _blocked_networks(settings: Settings | None) -> tuple[IPNetwork, ...]:
    networks: list[Any] = list(ALWAYS_BLOCKED_NETWORKS)
    raw_extra = (
        settings.scope_blocked_network_set
        if settings is not None
        else _DEFAULT_BLOCKED_CONTROL_NETWORKS
    )
    for value in raw_extra:
        network = _parse_network(value)
        if network is not None:
            networks.append(network)
    return tuple(networks)


def _blocked_hosts(settings: Settings | None) -> frozenset[str]:
    if settings is None:
        return _DEFAULT_BLOCKED_HOSTS
    return _DEFAULT_BLOCKED_HOSTS | settings.scope_blocked_host_set


def _ip_is_blocked(
    ip: IPAddress,
    networks: tuple[IPNetwork, ...],
) -> bool:
    return any(ip.version == network.version and ip in network for network in networks)


def _rule_matches_target(
    rule: ScopeRule,
    parsed: ParsedTarget,
    *,
    resolved_ips: tuple[IPAddress, ...],
) -> bool:
    """Return whether one scope rule matches a normalized target."""

    # Ports: empty means any port; a restricted rule requires a known port.
    if rule.ports and (parsed.port is None or parsed.port not in rule.ports):
        return False
    # Protocols: empty or ``any`` means any protocol.
    protocols = {item.lower() for item in (rule.protocols or [])}
    if (
        protocols
        and "any" not in protocols
        and (parsed.protocol is None or parsed.protocol not in protocols)
    ):
        return False

    pattern = rule.target_pattern.strip()
    network = _parse_network(pattern)
    pattern_ip = _parse_ip(pattern)
    if network is not None:
        if parsed.ip is not None and parsed.ip.version == network.version and parsed.ip in network:
            return True
        return any(ip.version == network.version and ip in network for ip in resolved_ips)
    if pattern_ip is not None:
        if parsed.ip is not None and parsed.ip == pattern_ip:
            return True
        return any(ip == pattern_ip for ip in resolved_ips)
    if parsed.host is None:
        return False
    normalized_pattern = pattern.rstrip(".").lower()
    return parsed.host == normalized_pattern or parsed.host.endswith(f".{normalized_pattern}")


async def resolve_host_ips(host: str, *, timeout_seconds: float = 1.0) -> tuple[str, ...]:
    """Resolve a hostname to unique IP strings, bounded by a short timeout."""

    if host.endswith(_RESERVED_UNRESOLVABLE_SUFFIXES) or host == "localhost":
        return ()
    try:
        infos = await asyncio.wait_for(
            asyncio.to_thread(socket.getaddrinfo, host, None, proto=socket.IPPROTO_TCP),
            timeout=timeout_seconds,
        )
    except (OSError, TimeoutError, UnicodeError):
        return ()
    ips: list[str] = []
    for info in infos:
        try:
            value = str(ipaddress.ip_address(info[4][0]))
        except ValueError:
            continue
        if value not in ips:
            ips.append(value)
    return tuple(ips)


def evaluate_scope(
    rules: list[ScopeRule] | tuple[ScopeRule, ...],
    target: str,
    *,
    port: int | None = None,
    protocol: str | None = None,
    resolved_ips: tuple[str, ...] = (),
    settings: Settings | None = None,
) -> ScopeDecision:
    """Evaluate one target against the engagement's allow/deny rules."""

    parsed = parse_target(target, port=port, protocol=protocol)
    if not parsed.raw or (parsed.host is None and parsed.ip is None):
        return ScopeDecision(
            allowed=False,
            reason="invalid_target",
            target=parsed.raw,
            port=parsed.port,
            protocol=parsed.protocol,
            resolved_ips=resolved_ips,
        )
    normalized_resolved: list[IPAddress] = []
    for value in resolved_ips:
        ip = _parse_ip(value)
        if ip is not None:
            normalized_resolved.append(ip)
    networks = _blocked_networks(settings)
    blocked_hosts = _blocked_hosts(settings)
    # Control-plane and metadata hostnames are always rejected before matching.
    if parsed.host is not None and parsed.host in blocked_hosts:
        return ScopeDecision(
            allowed=False,
            reason="blocked_control_plane_host",
            target=parsed.raw,
            port=parsed.port,
            protocol=parsed.protocol,
            resolved_ips=resolved_ips,
        )
    candidate_ips: list[IPAddress] = []
    if parsed.ip is not None:
        candidate_ips.append(parsed.ip)
    candidate_ips.extend(normalized_resolved)
    if any(_ip_is_blocked(ip, networks) for ip in candidate_ips):
        return ScopeDecision(
            allowed=False,
            reason="blocked_network",
            target=parsed.raw,
            port=parsed.port,
            protocol=parsed.protocol,
            resolved_ips=resolved_ips,
        )
    matching = [
        rule
        for rule in rules
        if _rule_matches_target(rule, parsed, resolved_ips=tuple(normalized_resolved))
    ]
    # Deny rules always win, even when an allow rule also matches.
    for rule in matching:
        if rule.action == "deny":
            return ScopeDecision(
                allowed=False,
                reason="deny_rule",
                target=parsed.raw,
                matched_rule_id=rule.id,
                matched_action="deny",
                port=parsed.port,
                protocol=parsed.protocol,
                resolved_ips=resolved_ips,
            )
    for rule in matching:
        if rule.action == "allow":
            return ScopeDecision(
                allowed=True,
                reason="allow_rule",
                target=parsed.raw,
                matched_rule_id=rule.id,
                matched_action="allow",
                port=parsed.port,
                protocol=parsed.protocol,
                resolved_ips=resolved_ips,
            )
    return ScopeDecision(
        allowed=False,
        reason="default_deny",
        target=parsed.raw,
        port=parsed.port,
        protocol=parsed.protocol,
        resolved_ips=resolved_ips,
    )


async def load_scope_rules(db: AsyncSession, engagement_id: UUID) -> list[ScopeRule]:
    """Load all allow/deny rules for one engagement."""

    result = await db.execute(
        select(ScopeRule)
        .where(ScopeRule.engagement_id == engagement_id)
        .order_by(ScopeRule.created_at.asc())
    )
    return list(result.scalars())


async def check_target_scope(
    db: AsyncSession,
    *,
    engagement_id: UUID,
    target: str,
    port: int | None = None,
    protocol: str | None = None,
    settings: Settings | None = None,
) -> ScopeDecision:
    """Resolve hostnames when needed and evaluate scope without auditing."""

    parsed = parse_target(target, port=port, protocol=protocol)
    resolved: tuple[str, ...] = ()
    if parsed.host is not None:
        resolved = await resolve_host_ips(parsed.host)
    rules = await load_scope_rules(db, engagement_id)
    return evaluate_scope(
        rules,
        target,
        port=port,
        protocol=protocol,
        resolved_ips=resolved,
        settings=settings,
    )


async def audit_scope_decision(
    db: AsyncSession,
    *,
    decision: ScopeDecision,
    engagement_id: UUID,
    tool: str,
    actor_type: str = "system",
    actor_id: UUID | str | None = None,
    extra: dict[str, Any] | None = None,
) -> None:
    """Write a guard decision (allow or deny) to the audit chain."""

    attrs: dict[str, Any] = {
        "decision": "allow" if decision.allowed else "deny",
        "reason": decision.reason,
        "target": decision.target,
        "tool": tool,
        "matched_rule_id": str(decision.matched_rule_id) if decision.matched_rule_id else None,
        "port": decision.port,
        "protocol": decision.protocol,
        "resolved_ips": list(decision.resolved_ips),
    }
    if extra:
        attrs.update(extra)
    await write_audit_log(
        db,
        action="scope.check",
        actor_type=actor_type,
        actor_id=actor_id,
        engagement_id=engagement_id,
        subject_type="scope_target",
        subject_id=decision.target[:128],
        attrs=attrs,
    )


async def enforce_target_scope(
    db: AsyncSession,
    *,
    engagement_id: UUID,
    target: str,
    tool: str,
    port: int | None = None,
    protocol: str | None = None,
    settings: Settings | None = None,
    actor_type: str = "system",
    actor_id: UUID | str | None = None,
    extra: dict[str, Any] | None = None,
) -> ScopeDecision:
    """Check scope, audit the decision, and raise ``scope_denied`` on failure.

    On denial the transaction is committed first so the denial audit row is
    durable even though the route/service aborts with an AppError.
    """

    decision = await check_target_scope(
        db,
        engagement_id=engagement_id,
        target=target,
        port=port,
        protocol=protocol,
        settings=settings,
    )
    await audit_scope_decision(
        db,
        decision=decision,
        engagement_id=engagement_id,
        tool=tool,
        actor_type=actor_type,
        actor_id=actor_id,
        extra=extra,
    )
    if not decision.allowed:
        await db.commit()
        raise AppError(
            {
                "blocked_network": "blocked_target",
                "blocked_control_plane_host": "blocked_target",
                "invalid_target": "validation_error",
            }.get(decision.reason, "scope_denied"),
            f"target out of scope ({decision.reason})",
            status_code=403 if decision.reason not in {"invalid_target"} else 422,
            details={
                "target": decision.target,
                "reason": decision.reason,
                "matched_rule_id": str(decision.matched_rule_id)
                if decision.matched_rule_id
                else None,
            },
        )
    return decision


def extract_targets_from_arguments(arguments: dict[str, Any]) -> list[dict[str, Any]]:
    """Extract target-like argument values for tool middleware verification.

    Returns dictionaries with ``target`` and optional ``port``/``protocol`` so
    nested JSON arguments from LLM/MCP calls are checked regardless of shape.
    """

    found: list[dict[str, Any]] = []
    target_keys = {
        "target",
        "host",
        "hostname",
        "ip",
        "address",
        "destination",
        "url",
        "uri",
        "endpoint",
    }

    def visit(value: Any, key_hint: str | None = None) -> None:
        if isinstance(value, str):
            if key_hint in target_keys and value.strip():
                found.append({"target": value.strip()})
            return
        if isinstance(value, dict):
            port = value.get("port") if isinstance(value.get("port"), int) else None
            protocol = value.get("protocol") if isinstance(value.get("protocol"), str) else None
            for key, item in value.items():
                if not isinstance(key, str):
                    continue
                lower = key.lower()
                if lower in target_keys and isinstance(item, str) and item.strip():
                    entry: dict[str, Any] = {"target": item.strip()}
                    if port is not None:
                        entry["port"] = port
                    if protocol is not None:
                        entry["protocol"] = protocol
                    found.append(entry)
                    continue
                if lower == "args":
                    visit(item, None)
                elif isinstance(item, dict | list):
                    visit(item, lower)
                elif isinstance(item, str) and key_hint in target_keys:
                    found.append({"target": item.strip()})
        elif isinstance(value, list):
            for item in value:
                visit(item, key_hint)

    visit(arguments)
    # Deduplicate identical target/port/protocol combinations while preserving order.
    unique: list[dict[str, Any]] = []
    seen: set[tuple[str, int | None, str | None]] = set()
    for entry in found:
        marker = (entry["target"], entry.get("port"), entry.get("protocol"))
        if marker not in seen:
            seen.add(marker)
            unique.append(entry)
    return unique


def extract_network_target_from_command(command: list[str]) -> str | None:
    """Return a target for known network utilities in a shell command."""

    if not command:
        return None
    executable = command[0].rsplit("/", 1)[-1].lower()
    kind = _NETWORK_TOOL_TARGETS.get(executable)
    if kind is None:
        return None
    candidates = command[1:]
    if kind == "host":
        # Skip flags and pure numeric operands (ports) conservatively so
        # ``nc host 80`` and ``nmap -p 80 host`` both extract the host.
        operands = [
            token for token in candidates if not token.startswith("-") and not token.isdigit()
        ]
        return operands[-1] if operands else None
    for token in candidates:
        if token.startswith("-"):
            continue
        if "://" in token:
            return token
        return f"http://{token}"
    return None


__all__ = [
    "ALWAYS_BLOCKED_NETWORKS",
    "ScopeDecision",
    "audit_scope_decision",
    "check_target_scope",
    "enforce_target_scope",
    "evaluate_scope",
    "extract_network_target_from_command",
    "extract_targets_from_arguments",
    "load_scope_rules",
    "parse_target",
    "resolve_host_ips",
]
