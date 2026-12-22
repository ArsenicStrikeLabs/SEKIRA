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
import re
import shlex
import socket
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from sekira.audit_log import write_audit_log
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
    # IPv4-mapped IPv6 space is never allowed as raw IPv6; IPv4 allow rules
    # are represented as IPv4 CIDRs after normalization.
    ipaddress.ip_network("::ffff:0:0/96"),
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
    "redis-cli": "host",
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


def _normalize_ip(ip: IPAddress) -> IPAddress:
    """Normalize IPv4-mapped IPv6 addresses to their IPv4 form.

    ``::ffff:127.0.0.1`` and ``127.0.0.1`` refer to the same destination, so
    blocking decisions must use one canonical representation.
    """

    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def parse_ip_address(value: str) -> IPAddress | None:
    """Parse an IP literal, including IPv4 shorthand/decimal/hex forms.

    Python's ``ipaddress`` rejects POSIX numeric forms such as ``127.1`` and
    ``2130706433`` that HTTP clients still resolve to IPv4 addresses. We use
    ``inet_aton`` only for numeric-looking tokens so hostnames are never
    resolved here; DNS resolution stays explicit and bounded elsewhere.
    """

    raw = value.strip()
    if raw.startswith("[") and raw.endswith("]"):
        raw = raw[1:-1]
    if not raw:
        return None
    try:
        return _normalize_ip(ipaddress.ip_address(raw))
    except ValueError:
        pass
    if any(character not in "0123456789abcdefABCDEFxX." for character in raw):
        return None
    try:
        packed = socket.inet_aton(raw)
    except OSError:
        return None
    try:
        return ipaddress.IPv4Address(socket.inet_ntoa(packed))
    except ValueError:
        return None


def _parse_ip(value: str) -> IPAddress | None:
    return parse_ip_address(value)


def _normalize_network(network: IPNetwork) -> IPNetwork:
    """Normalize IPv4-mapped IPv6 CIDRs to their equivalent IPv4 network."""

    if (
        isinstance(network, ipaddress.IPv6Network)
        and network.prefixlen >= 96
        and network.network_address.ipv4_mapped is not None
    ):
        mapped = network.network_address.ipv4_mapped
        return ipaddress.ip_network((mapped, network.prefixlen - 96), strict=False)
    return network


def parse_ip_network(value: str, *, strict: bool = False) -> IPNetwork | None:
    """Parse an IP network/CIDR and normalize IPv4-mapped IPv6 forms."""

    try:
        return _normalize_network(ipaddress.ip_network(value, strict=strict))
    except ValueError:
        return None


def _parse_network(value: str) -> IPNetwork | None:
    return parse_ip_network(value)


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


def blocked_host_set(settings: Settings | None = None) -> frozenset[str]:
    """Return control-plane hostnames that are always blocked."""

    if settings is None:
        return _DEFAULT_BLOCKED_HOSTS
    return _DEFAULT_BLOCKED_HOSTS | settings.scope_blocked_host_set


def _blocked_hosts(settings: Settings | None) -> frozenset[str]:
    return blocked_host_set(settings)


def _ip_is_blocked(
    ip: IPAddress,
    networks: tuple[IPNetwork, ...],
) -> bool:
    normalized = _normalize_ip(ip)
    return any(
        normalized.version == network.version and normalized in network for network in networks
    )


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
        parsed = parse_ip_address(str(info[4][0]))
        if parsed is None:
            continue
        value = str(parsed)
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


_TARGET_KEY_TOKENS = frozenset(
    {
        "target",
        "targets",
        "host",
        "hosts",
        "hostname",
        "hostnames",
        "ip",
        "ips",
        "address",
        "addresses",
        "addr",
        "addrs",
        "destination",
        "destinations",
        "dest",
        "dests",
        "url",
        "urls",
        "uri",
        "uris",
        "endpoint",
        "endpoints",
    }
)
_COMMAND_KEY_TOKENS = frozenset({"command", "commands", "cmd"})
# URLs embedded under arbitrary keys/args strings still identify a network
# destination; restrict schemes to avoid treating non-network scheme refs as
# targets while covering common tool protocols.
_URL_IN_TEXT_PATTERN = re.compile(
    r"(?i)\b(?:https?|wss?|ftp|ssh|sftp|tcp|udp|ldaps?|smb)://[^\s\"'<>]+"
)
# Options whose following argument is not a positional URL. Keeping this list
# explicit prevents values such as ``--data @/etc/passwd`` from being parsed
# as network targets while still recognizing ``--url <value>``.
_CURL_OPTIONS_WITH_VALUE = frozenset(
    {
        "-A",
        "-b",
        "-c",
        "-d",
        "-D",
        "-e",
        "-F",
        "-H",
        "-K",
        "-m",
        "-o",
        "-T",
        "-u",
        "-w",
        "-x",
        "-X",
        "--cacert",
        "--cert",
        "--config",
        "--connect-timeout",
        "--connect-to",
        "--cookie",
        "--cookie-jar",
        "--data",
        "--data-ascii",
        "--data-binary",
        "--data-raw",
        "--data-urlencode",
        "--dump-header",
        "--form",
        "--header",
        "--interface",
        "--json",
        "--key",
        "--max-time",
        "--output",
        "--output-dir",
        "--pass",
        "--preproxy",
        "--proxy",
        "--proxy1.0",
        "--referer",
        "--request",
        "--resolve",
        "--retry",
        "--retry-delay",
        "--retry-max-time",
        "--socks4",
        "--socks4a",
        "--socks5",
        "--socks5-hostname",
        "--upload-file",
        "--user",
        "--user-agent",
        "--write-out",
    }
)
_WGET_OPTIONS_WITH_VALUE = frozenset(
    {
        "-A",
        "-O",
        "-P",
        "-T",
        "-U",
        "-e",
        "-i",
        "--body-data",
        "--body-file",
        "--config",
        "--directory-prefix",
        "--execute",
        "--header",
        "--input-file",
        "--load-cookies",
        "--method",
        "--output-document",
        "--post-data",
        "--post-file",
        "--save-cookies",
        "--user-agent",
    }
)


def _key_tokens(key: str) -> tuple[str, ...]:
    """Split a JSON key into lowercase words across snake/camel case."""

    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", key.strip())
    return tuple(token for token in re.split(r"[^a-zA-Z0-9]+", spaced.lower()) if token)


def _is_target_key(key: str) -> bool:
    return any(token in _TARGET_KEY_TOKENS for token in _key_tokens(key))


def _is_command_key(key: str) -> bool:
    return any(token in _COMMAND_KEY_TOKENS for token in _key_tokens(key))


def _extract_command_targets(value: Any) -> list[str]:
    """Extract network targets from a command string or argv list."""

    if isinstance(value, str):
        try:
            tokens = shlex.split(value)
        except ValueError:
            tokens = value.split()
    elif isinstance(value, list) and all(isinstance(item, str) for item in value):
        tokens = list(value)
    else:
        return []
    return extract_network_targets_from_command(tokens)


def _extract_urls_from_text(value: str) -> list[str]:
    """Return URL-like substrings from arbitrary argument text."""

    return [match.group(0).rstrip(".,;)]}") for match in _URL_IN_TEXT_PATTERN.finditer(value)]


_HOSTNAME_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
# Bare values ending in common file extensions (e.g. ``report.json``) are
# usually filenames, not hostnames, unless they carry an explicit URL scheme.
_BARE_FILE_SUFFIXES = frozenset(
    {
        "bin",
        "cfg",
        "conf",
        "csv",
        "db",
        "dll",
        "doc",
        "docx",
        "env",
        "exe",
        "gif",
        "gz",
        "html",
        "ini",
        "jpeg",
        "jpg",
        "js",
        "json",
        "key",
        "lock",
        "log",
        "md",
        "pdf",
        "pem",
        "png",
        "ppt",
        "pptx",
        "py",
        "sh",
        "so",
        "sql",
        "tar",
        "toml",
        "ts",
        "txt",
        "xml",
        "yaml",
        "yml",
        "zip",
    }
)
_BENIGN_PLACEHOLDER_DOMAINS = frozenset({"example.com", "example.net", "example.org"})


def _strict_bare_ip(value: str) -> bool:
    """Return whether a bare value is a strict IPv4/IPv6 literal.

    POSIX shorthand forms such as ``1.2.3`` are rejected here so version-like
    strings are not misclassified as hosts; URL/scope parsing still normalizes
    those forms when they appear in an explicit URL or target field.
    """

    raw = value.strip()
    if raw.startswith("[") and raw.endswith("]"):
        raw = raw[1:-1]
    if not raw:
        return False
    try:
        ipaddress.ip_address(raw)
    except ValueError:
        return False
    return True


def _looks_like_bare_target(value: str, *, allow_single_label: bool = False) -> bool:
    """Return whether a bare string is a likely network destination.

    The heuristic rejects whitespace, file-like suffixes, non-strict numeric
    version strings, and benign documentation placeholder domains, while still
    detecting IP literals, dotted hostnames, and single-label service names
    when the argument context allows them (e.g. ``args`` or hyphenated names).
    """

    raw = value.strip()
    if not raw or any(character.isspace() for character in raw) or "://" in raw:
        return False
    if _strict_bare_ip(raw):
        return True
    parsed = parse_target(raw)
    host = parsed.host
    if host is None:
        return False
    lowered = host.rstrip(".").lower()
    if lowered in _DEFAULT_BLOCKED_HOSTS:
        return True
    if lowered in _BENIGN_PLACEHOLDER_DOMAINS or any(
        lowered.endswith(f".{domain}") for domain in _BENIGN_PLACEHOLDER_DOMAINS
    ):
        return False
    if "." not in lowered:
        if _HOSTNAME_LABEL.fullmatch(lowered) is None:
            return False
        # Single-label service names such as ``internal-svc`` are candidate
        # targets; ordinary words/IDs are only treated as targets in explicit
        # ``args``/target contexts. UUIDs are identifiers, not hostnames.
        if allow_single_label:
            return True
        if "-" not in lowered:
            return False
        return (
            re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", lowered)
            is None
        )
    labels = lowered.split(".")
    if not all(_HOSTNAME_LABEL.fullmatch(label) for label in labels):
        return False
    # Reject dotted numeric non-IP values like ``1.2.3`` (versions) while
    # continuing to accept strict four-octet IPv4 literals above.
    if all(label.isdigit() for label in labels):
        return False
    return labels[-1] not in _BARE_FILE_SUFFIXES


def extract_targets_from_arguments(arguments: dict[str, Any]) -> list[dict[str, Any]]:
    """Extract target-like argument values for tool middleware verification.

    Returns dictionaries with ``target`` and optional ``port``/``protocol`` so
    nested JSON arguments from LLM/MCP calls are checked regardless of shape.
    Keys are matched by word tokens so variants such as ``endpoint_url``,
    ``urls``, and ``dest`` cannot bypass scope/permission checks, and shell-like
    ``command`` values are parsed for network utility targets.
    """

    found: list[dict[str, Any]] = []

    def add(target: str, *, port: int | None = None, protocol: str | None = None) -> None:
        normalized = target.strip()
        if not normalized:
            return
        # UUIDs are entity references (e.g. target_asset_id) and leading-slash
        # values are URL paths, not network destinations; the handler resolves
        # and scope-checks the actual asset/target value.
        if normalized.startswith("/") or re.fullmatch(
            r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}",
            normalized,
        ):
            return
        entry: dict[str, Any] = {"target": normalized}
        if port is not None:
            entry["port"] = port
        if protocol is not None:
            entry["protocol"] = protocol
        found.append(entry)

    def visit(value: Any, key_hint: str | None = None) -> None:
        if isinstance(value, str):
            if key_hint is not None and _is_target_key(key_hint):
                add(value)
            elif key_hint is not None and _is_command_key(key_hint):
                for target in _extract_command_targets(value):
                    add(target)
            # Any URL-shaped argument value is a network target regardless of
            # the surrounding key name or nesting shape. Command strings are
            # parsed by network-tool argument awareness instead, so request
            # bodies (e.g. XML namespaces in curl -d) are not misclassified.
            if not (key_hint is not None and _is_command_key(key_hint)):
                for url in _extract_urls_from_text(value):
                    add(url)
            # Bare hosts are only treated as targets in explicit target,
            # command, or ``args`` contexts. Arbitrary metadata strings such as
            # ``"source": "shell.exec"`` must not be mistaken for hostnames.
            allow_single = key_hint is not None and (
                _is_target_key(key_hint) or key_hint.lower() == "args"
            )
            if (
                key_hint is not None
                and (
                    _is_target_key(key_hint)
                    or _is_command_key(key_hint)
                    or key_hint.lower() == "args"
                )
                and _looks_like_bare_target(value, allow_single_label=allow_single)
            ):
                add(value)
            return
        if isinstance(value, dict):
            port = value.get("port") if isinstance(value.get("port"), int) else None
            protocol = value.get("protocol") if isinstance(value.get("protocol"), str) else None
            for key, item in value.items():
                if not isinstance(key, str):
                    continue
                if _is_command_key(key) and isinstance(item, str | list):
                    # Command parsing handles URL targets itself; scanning the raw
                    # command text would misclassify URLs inside request bodies.
                    for target in _extract_command_targets(item):
                        add(target, port=port, protocol=protocol)
                    continue
                if _is_target_key(key):
                    if isinstance(item, str):
                        add(item, port=port, protocol=protocol)
                        for url in _extract_urls_from_text(item):
                            add(url, port=port, protocol=protocol)
                        if _looks_like_bare_target(item, allow_single_label=True):
                            add(item, port=port, protocol=protocol)
                        continue
                    if isinstance(item, dict | list):
                        visit(item, key)
                        continue
                if key.lower() == "args":
                    # ``args`` may itself be a command/argv list or URL string.
                    for target in _extract_command_targets(item):
                        add(target, port=port, protocol=protocol)
                    if isinstance(item, str):
                        for url in _extract_urls_from_text(item):
                            add(url, port=port, protocol=protocol)
                        if _looks_like_bare_target(item, allow_single_label=True):
                            add(item, port=port, protocol=protocol)
                    elif isinstance(item, dict | list):
                        visit(item, "args")
                elif isinstance(item, dict | list):
                    visit(item, key)
                elif isinstance(item, str):
                    # Non-target metadata values only yield URLs, never bare
                    # dotted words (e.g. evidence.source="shell.exec").
                    for url in _extract_urls_from_text(item):
                        add(url, port=port, protocol=protocol)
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


def _normalize_url_target(token: str) -> str | None:
    raw = token.strip()
    if not raw:
        return None
    return raw if "://" in raw else f"http://{raw}"


def _split_curl_colons(value: str) -> list[str]:
    """Split curl host:port:addr specs while respecting bracketed IPv6."""

    fields: list[str] = []
    current: list[str] = []
    bracketed = False
    for character in value:
        if character == "[":
            bracketed = True
            current.append(character)
        elif character == "]":
            bracketed = False
            current.append(character)
        elif character == ":" and not bracketed:
            fields.append("".join(current))
            current = []
        else:
            current.append(character)
    fields.append("".join(current))
    return fields


def _extract_curl_routing_targets(option: str, value: str) -> list[str]:
    """Return proxy/socks/DNS-override/connect-to destinations in curl flags."""

    if option in {
        "-x",
        "--proxy",
        "--proxy1.0",
        "--preproxy",
        "--socks4",
        "--socks4a",
        "--socks5",
        "--socks5-hostname",
    }:
        normalized = _normalize_url_target(value)
        return [normalized] if normalized else []
    if option == "--resolve":
        spec = value.lstrip("+")
        fields = _split_curl_colons(spec)
        if len(fields) < 3:
            return []
        address = ":".join(fields[2:]).strip()
        if address.startswith("[") and address.endswith("]"):
            address = address[1:-1]
        # curl allows comma-separated addresses in one --resolve entry.
        return [item.strip() for item in address.split(",") if item.strip()]
    if option == "--connect-to":
        fields = _split_curl_colons(value)
        if len(fields) < 4:
            return []
        target_host = fields[2].strip()
        if target_host.startswith("[") and target_host.endswith("]"):
            target_host = target_host[1:-1]
        if target_host:
            return [target_host]
        # Empty HOST2 means "same host, different port"; use HOST1 so a
        # port-only override is still scope-checked against the destination.
        fallback = fields[0].strip()
        if fallback.startswith("[") and fallback.endswith("]"):
            fallback = fallback[1:-1]
        return [fallback] if fallback else []
    return []


def _extract_wget_execute_targets(value: str) -> list[str]:
    """Return proxy destinations from wget ``-e``/``--execute`` assignments."""

    targets: list[str] = []
    for statement in value.split(";"):
        if "=" not in statement:
            continue
        key, raw_value = statement.split("=", 1)
        key = key.strip().lower()
        if key in {"http_proxy", "https_proxy", "ftp_proxy", "proxy"}:
            normalized = _normalize_url_target(raw_value)
            if normalized:
                targets.append(normalized)
    return targets


def extract_network_targets_from_command(command: list[str]) -> list[str]:
    """Return all targets for known network utilities in a shell command."""

    if not command:
        return []
    executable = command[0].rsplit("/", 1)[-1].lower()
    kind = _NETWORK_TOOL_TARGETS.get(executable)
    if kind is None:
        return []
    candidates = command[1:]
    if executable == "redis-cli":
        # Redis CLI host is an option value (``-h host``), while the final
        # operand is a Redis subcommand (e.g. INFO/GET), not a destination.
        redis_targets: list[str] = []
        index = 0
        while index < len(candidates):
            token = candidates[index]
            if token in {"-h", "--host", "-u", "--uri"} and index + 1 < len(candidates):
                redis_targets.append(candidates[index + 1])
                index += 2
                continue
            if token.startswith(("--host=", "--uri=")):
                redis_targets.append(token.split("=", 1)[1])
            elif (token.startswith("-h") and len(token) > 2) or (
                token.startswith("-u") and len(token) > 2
            ):
                redis_targets.append(token[2:])
            index += 1
        return list(dict.fromkeys(item for item in redis_targets if item))
    if executable in {"dig", "nslookup", "host"}:
        # DNS query tools take a hostname operand plus record types/options
        # (A, ANY, +short, @server). Only host/IP-like operands are targets.
        record_types = {
            "A",
            "AAAA",
            "ANY",
            "AXFR",
            "CAA",
            "CNAME",
            "DNSKEY",
            "DS",
            "HINFO",
            "IXFR",
            "MX",
            "NAPTR",
            "NS",
            "PTR",
            "SOA",
            "SRV",
            "TXT",
        }
        dns_targets = []
        for token in candidates:
            if token.startswith(("-", "+")) or token.upper() in record_types:
                continue
            if token.startswith("@"):
                token = token[1:]
            if token and not token.isdigit():
                dns_targets.append(token)
        return list(dict.fromkeys(dns_targets))
    if kind == "host":
        # Skip flags and pure numeric operands (ports) conservatively so
        # ``nc host 80`` and ``nmap -p 80 host`` both extract the host.
        operands = [
            token for token in candidates if not token.startswith("-") and not token.isdigit()
        ]
        return [operands[-1]] if operands else []
    options_with_value = (
        _CURL_OPTIONS_WITH_VALUE if executable == "curl" else _WGET_OPTIONS_WITH_VALUE
    )
    targets: list[str] = []
    index = 0
    while index < len(candidates):
        token = candidates[index]
        if token == "--url":
            if index + 1 < len(candidates):
                normalized = _normalize_url_target(candidates[index + 1])
                if normalized is not None:
                    targets.append(normalized)
                index += 2
                continue
            index += 1
            continue
        if token.startswith("--url="):
            normalized = _normalize_url_target(token.split("=", 1)[1])
            if normalized is not None:
                targets.append(normalized)
            index += 1
            continue
        if token.startswith("-") and token != "-":
            option = token
            inline_value: str | None = None
            if (
                executable == "curl"
                and token not in options_with_value
                and token.startswith("-x")
                and not token.startswith("--")
                and len(token) > 2
            ):
                option = "-x"
                inline_value = token[2:]
            elif (
                executable == "wget"
                and token not in options_with_value
                and token.startswith("-e")
                and not token.startswith("--")
                and len(token) > 2
            ):
                option = "-e"
                inline_value = token[2:]
            elif "=" in token and token.startswith("--"):
                option, inline_value = token.split("=", 1)
            consume_next = token in options_with_value and inline_value is None
            option_value = inline_value
            if consume_next and index + 1 < len(candidates):
                option_value = candidates[index + 1]
            if option_value is not None:
                if executable == "curl":
                    targets.extend(_extract_curl_routing_targets(option, option_value))
                elif executable == "wget" and option in {"-e", "--execute"}:
                    targets.extend(_extract_wget_execute_targets(option_value))
            index += 2 if consume_next else 1
            continue
        normalized = _normalize_url_target(token)
        if normalized is not None:
            targets.append(normalized)
        index += 1
    return list(dict.fromkeys(targets))


def extract_network_target_from_command(command: list[str]) -> str | None:
    """Return the first network target for known utilities in a shell command."""

    targets = extract_network_targets_from_command(command)
    return targets[0] if targets else None


__all__ = [
    "ALWAYS_BLOCKED_NETWORKS",
    "ScopeDecision",
    "audit_scope_decision",
    "blocked_host_set",
    "check_target_scope",
    "enforce_target_scope",
    "evaluate_scope",
    "extract_network_target_from_command",
    "extract_network_targets_from_command",
    "extract_targets_from_arguments",
    "load_scope_rules",
    "parse_ip_address",
    "parse_ip_network",
    "parse_target",
    "resolve_host_ips",
]
