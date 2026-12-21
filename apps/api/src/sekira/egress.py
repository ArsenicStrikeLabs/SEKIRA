"""WireGuard egress policy rendering for sandbox network isolation.

The sandbox network is internal-only. A WireGuard gateway enforces destination
and DNS allowlists derived from the engagement's scope rules; metadata and
control-plane destinations are always excluded. Peer configuration files are
only written when ``SEKIRA_WIREGUARD_CONFIG_DIR`` is configured.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from sekira.config import Settings
from sekira.models import ScopeRule
from sekira.scope import (
    ALWAYS_BLOCKED_NETWORKS,
    IPNetwork,
    blocked_host_set,
    parse_ip_network,
)

CONTROL_PLANE_NETWORKS = ("10.89.20.0/24",)


@dataclass(frozen=True, slots=True)
class EgressTarget:
    """One destination (CIDR or domain) with its own allowed port set.

    An empty ``ports`` tuple means any port for that destination. Keeping the
    port scope per destination prevents ports from one allow rule leaking to
    another destination.
    """

    destination: str
    ports: tuple[int, ...]

    def to_dict(self) -> dict[str, Any]:
        return {"destination": self.destination, "ports": list(self.ports)}


@dataclass(frozen=True, slots=True)
class EgressPolicy:
    """Sanitized per-engagement egress allowlist for the gateway."""

    engagement_id: str
    allowed_cidrs: tuple[str, ...]
    allowed_domains: tuple[str, ...]
    allowed_ports: tuple[int, ...]
    dns: str
    allowed_targets: tuple[EgressTarget, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "engagement_id": self.engagement_id,
            "allowed_cidrs": list(self.allowed_cidrs),
            "allowed_domains": list(self.allowed_domains),
            # Aggregate ports remain for legacy consumers; gateway enforcement
            # should use the per-destination entries in ``allowed_targets``.
            "allowed_ports": list(self.allowed_ports),
            "allowed_targets": [target.to_dict() for target in self.allowed_targets],
            "dns": self.dns,
        }


def _blocked_networks(settings: Settings | None) -> list[IPNetwork]:
    networks: list[Any] = list(ALWAYS_BLOCKED_NETWORKS)
    for value in CONTROL_PLANE_NETWORKS:
        network = parse_ip_network(value)
        if network is not None:
            networks.append(network)
    if settings is not None:
        for value in settings.scope_blocked_network_set:
            network = parse_ip_network(value)
            if network is not None:
                networks.append(network)
    return networks


def _subtract_networks(network: IPNetwork, exclusions: list[IPNetwork]) -> list[IPNetwork]:
    """Return ``network`` with every overlapping exclusion removed."""

    remaining: list[IPNetwork] = [network]
    for excluded in exclusions:
        if excluded.version != network.version:
            continue
        next_remaining: list[IPNetwork] = []
        for candidate in remaining:
            if candidate.subnet_of(excluded):  # type: ignore[arg-type]
                continue
            if excluded.subnet_of(candidate):  # type: ignore[arg-type]
                next_remaining.extend(candidate.address_exclude(excluded))  # type: ignore[arg-type]
            elif not candidate.overlaps(excluded):
                next_remaining.append(candidate)
        remaining = next_remaining
    return remaining


def _normalize_domain(value: str) -> str:
    return value.strip().rstrip(".").lower()


def _domain_conflicts(allow: str, deny: str) -> bool:
    """Return whether a deny hostname must remove an allow hostname."""

    return allow == deny or allow.endswith(f".{deny}") or deny.endswith(f".{allow}")


def _domain_is_blocked(host: str, blocked_hosts: frozenset[str]) -> bool:
    return not host or host in blocked_hosts or host == "localhost" or host.endswith(".localhost")


def build_egress_policy(
    engagement_id: uuid.UUID, rules: list[ScopeRule], settings: Settings
) -> EgressPolicy:
    """Derive an allowlist from allow rules, excluding denied and blocked ranges."""

    blocked = _blocked_networks(settings)
    blocked_hosts = blocked_host_set(settings)
    deny_networks: list[IPNetwork] = []
    deny_hosts: set[str] = set()
    for rule in rules:
        if rule.action != "deny":
            continue
        deny_network = parse_ip_network(rule.target_pattern)
        if deny_network is not None:
            deny_networks.append(deny_network)
        else:
            # A deny hostname does not parse as a network; keep host denies
            # separate so they can subtract matching allow domains.
            deny_hosts.add(_normalize_domain(rule.target_pattern))

    cidrs: list[str] = []
    domains: list[str] = []
    ports: set[int] = set()
    targets: list[EgressTarget] = []
    for rule in rules:
        if rule.action != "allow":
            continue
        pattern = rule.target_pattern.strip()
        rule_ports = tuple(sorted({int(port) for port in (rule.ports or [])}))
        network = parse_ip_network(pattern)
        if network is None:
            host = _normalize_domain(pattern)
            if _domain_is_blocked(host, blocked_hosts):
                continue
            if any(_domain_conflicts(host, deny) for deny in deny_hosts):
                # Conservative removal: a broader allow domain would otherwise
                # re-permit a denied hostname (or a denied child host).
                continue
            domains.append(host)
            ports.update(rule_ports)
            targets.append(EgressTarget(destination=host, ports=rule_ports))
            continue
        # Subtract deny rules and always-blocked metadata/control-plane ranges
        # so a broad allow rule cannot punch through them.
        allowed_networks = _subtract_networks(network, deny_networks + blocked)
        for item in allowed_networks:
            destination = str(item)
            cidrs.append(destination)
            targets.append(EgressTarget(destination=destination, ports=rule_ports))
        ports.update(rule_ports)
    return EgressPolicy(
        engagement_id=str(engagement_id),
        allowed_cidrs=tuple(dict.fromkeys(cidrs)),
        allowed_domains=tuple(dict.fromkeys(domains)),
        allowed_ports=tuple(sorted(ports)),
        dns=settings.wireguard_dns,
        allowed_targets=tuple(targets),
    )


def render_wireguard_peer_config(
    policy: EgressPolicy,
    *,
    settings: Settings,
    private_key: str = "<provisioned-by-openbao>",
) -> str:
    """Render a deterministic WireGuard peer config for the gateway."""

    allowed_ips = ", ".join(policy.allowed_cidrs) if policy.allowed_cidrs else "0.0.0.0/32"
    return (
        "[Interface]\n"
        f"PrivateKey = {private_key}\n"
        "Address = 10.89.30.0/32\n"
        f"DNS = {policy.dns}\n\n"
        "[Peer]\n"
        f"PublicKey = {settings.wireguard_gateway_public_key or '<gateway-public-key>'}\n"
        f"Endpoint = {settings.wireguard_gateway_endpoint}\n"
        f"AllowedIPs = {allowed_ips}\n"
        "PersistentKeepalive = 25\n"
    )


def _egress_file_stem(engagement_id: uuid.UUID) -> str:
    """Return a filesystem-safe deterministic stem for an engagement policy.

    The caller-provided UUID is canonicalized and hashed so no user-controlled
    string can become a path component (prevents path traversal/injection).
    """

    canonical = uuid.UUID(str(engagement_id))
    return hashlib.sha256(canonical.bytes).hexdigest()


def sync_egress_policy(
    engagement_id: uuid.UUID, rules: list[ScopeRule], settings: Settings
) -> EgressPolicy:
    """Build and optionally persist the engagement egress policy.

    When ``SEKIRA_WIREGUARD_CONFIG_DIR`` is set, the gateway-readable JSON
    policy and peer config are written under hashed filenames
    (``egress-<sha256>.json`` / ``.conf``). The private key itself is
    provisioned by the deployment/OpenBao flow, never stored in PostgreSQL.
    """

    policy = build_egress_policy(engagement_id, rules, settings)
    if settings.wireguard_config_dir:
        directory = Path(settings.wireguard_config_dir).resolve()
        directory.mkdir(parents=True, exist_ok=True)
        stem = _egress_file_stem(engagement_id)
        policy_path = directory / f"egress-{stem}.json"
        config_path = directory / f"egress-{stem}.conf"
        # Defense in depth: hashed filenames are always direct children.
        if policy_path.parent != directory or config_path.parent != directory:
            raise ValueError("egress policy path escaped the configured directory")
        policy_path.write_text(
            json.dumps(policy.to_dict(), sort_keys=True, indent=2), encoding="utf-8"
        )
        config_path.write_text(
            render_wireguard_peer_config(policy, settings=settings), encoding="utf-8"
        )
    return policy


__all__ = [
    "EgressPolicy",
    "EgressTarget",
    "build_egress_policy",
    "render_wireguard_peer_config",
    "sync_egress_policy",
]
