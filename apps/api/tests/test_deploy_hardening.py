"""Static regression tests for deployment/container hardening."""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
COMPOSE = (ROOT / "deploy" / "compose" / "compose.yaml").read_text()
CADDY = (ROOT / "deploy" / "caddy" / "Caddyfile").read_text()
ENTRYPOINT = (ROOT / "deploy" / "containers" / "api-entrypoint.sh").read_text()
OPENBAO_HCL = (ROOT / "deploy" / "openbao" / "openbao.hcl").read_text()
OPENBAO_ENTRYPOINT = (ROOT / "deploy" / "openbao" / "entrypoint.sh").read_text()
ENV_EXAMPLE = (ROOT / ".env.example").read_text()


def _service_blocks() -> dict[str, str]:
    services_section = COMPOSE.split("\nservices:\n", 1)[1].split("\nnetworks:\n", 1)[0]
    matches = list(re.finditer(r"^  ([a-z0-9-]+):\s*$", services_section, re.MULTILINE))
    blocks: dict[str, str] = {}
    for index, match in enumerate(matches):
        start = match.end()
        end = matches[index + 1].start() if index + 1 < len(matches) else len(services_section)
        blocks[match.group(1)] = services_section[start:end]
    return blocks


def test_every_service_has_runtime_hardening() -> None:
    blocks = _service_blocks()
    assert set(blocks) == {
        "caddy",
        "web",
        "api",
        "worker",
        "postgres",
        "redis",
        "objectstore",
        "openbao",
        "sandbox-image",
        "sandbox-runner",
        "otel-collector",
        "prometheus",
        "grafana",
        "loki",
    }
    for name, block in blocks.items():
        assert "read_only: true" in block, name
        assert "cap_drop:\n      - ALL" in block, name
        assert "no-new-privileges:true" in block, name
        assert "pids_limit:" in block, name
        assert "mem_limit:" in block, name
        assert "cpus:" in block, name
        assert 'user: "' in block, name


def test_only_caddy_publishes_host_ports_and_networks_are_segmented() -> None:
    blocks = _service_blocks()
    for name, block in blocks.items():
        if name != "caddy":
            assert "\n    ports:\n" not in block, name
    web = blocks["web"]
    api = blocks["api"]
    caddy = blocks["caddy"]
    assert "networks:\n      - edge" in web
    assert "- control" not in web
    assert "networks:\n      - control" in api
    assert "- edge" not in api
    assert "edge:" in caddy and "control:" in caddy


def test_api_entrypoint_does_not_trust_all_proxies() -> None:
    assert '--forwarded-allow-ips="*"' not in ENTRYPOINT
    assert "SEKIRA_FORWARDED_ALLOW_IPS" in ENTRYPOINT
    assert "127.0.0.1" in ENTRYPOINT
    assert "python -m sekira.role_bootstrap" in ENTRYPOINT
    assert "unset SEKIRA_MIGRATION_DATABASE_URL SEKIRA_APP_DATABASE_PASSWORD" in ENTRYPOINT


def test_openbao_and_object_store_are_not_dev_legacy_packages() -> None:
    assert "bitnamilegacy" not in COMPOSE
    assert "chrislusf/seaweedfs@sha256:" in COMPOSE
    objectstore_entrypoint = (ROOT / "deploy" / "objectstore" / "entrypoint.sh").read_text()
    assert "-s3.config" in objectstore_entrypoint
    assert "-admin.ui=false" in objectstore_entrypoint
    assert "--aws-sigv4" in COMPOSE
    assert "BAO_DEV_ROOT_TOKEN" not in COMPOSE
    assert "OPENBAO_DEV_ROOT_TOKEN" not in ENV_EXAMPLE
    assert "change-me" in ENV_EXAMPLE  # dev placeholders are rejected in production
    assert "SEKIRA_TOTP_ENCRYPTION_KEY" in ENV_EXAMPLE
    assert "POSTGRES_APP_PASSWORD" in ENV_EXAMPLE
    assert 'storage "raft"' in OPENBAO_HCL
    assert "operator init" in OPENBAO_ENTRYPOINT
    assert "operator unseal" in OPENBAO_ENTRYPOINT
    assert "bao server -dev" not in OPENBAO_ENTRYPOINT


def test_caddy_headers_body_limit_and_server_side_route_gate() -> None:
    assert "Content-Security-Policy" in CADDY
    assert "request_body" in CADDY
    assert "max_size 1MB" in CADDY
    assert "forward_auth api:8000" in CADDY
    assert "uri /api/v1/me" in CADDY
    assert "redir * /login 302" in CADDY
    assert "copy_headers X-Sekira-Authenticated" in CADDY
    assert "not host localhost" in CADDY
    assert "Strict-Transport-Security" in CADDY
    assert "flush_interval -1" in CADDY


def test_sandbox_execution_is_disabled_by_default() -> None:
    assert 'SEKIRA_SANDBOX_EXEC_ENABLED: "0"' in COMPOSE
    assert (
        'SEKIRA_SANDBOX_EXEC_ENABLED", "1"'
        not in (ROOT / "apps" / "sandbox-runner" / "runner.py").read_text()
    )


def test_sandbox_image_socket_apparmor_and_wireguard_mounts() -> None:
    blocks = _service_blocks()
    api = blocks["api"]
    worker = blocks["worker"]
    for block in (api, worker):
        assert "CONTAINER_HOST: unix:///run/podman/podman.sock" in block
        assert "podman.sock}:/run/podman/podman.sock" in block
        assert "apparmor-profile:/etc/sekira/apparmor-profile:ro,Z" in block
        assert "wireguard_config:/var/lib/sekira/wireguard" in block
        assert "SEKIRA_WIREGUARD_CONFIG_DIR" in block
    assert "sekira-sandbox:local" in blocks["sandbox-image"]
    assert (ROOT / "deploy" / "containers" / "sandbox.Containerfile").exists()
    for name in ("api", "worker"):
        containerfile = (ROOT / "deploy" / "containers" / f"{name}.Containerfile").read_text()
        assert "PODMAN_RELEASE=v5." in containerfile
        assert "runsc" in containerfile
        assert "HOME=/tmp" in containerfile
        assert "--create-home" in containerfile
        assert "SEKIRA_SANDBOX_SECCOMP_PROFILE" in blocks[name]
    sandbox_containerfile = (ROOT / "deploy" / "containers" / "sandbox.Containerfile").read_text()
    for package in ("iproute2", "wget", "nmap"):
        assert package in sandbox_containerfile
    assert (ROOT / "deploy" / "sandbox" / "install-host-profiles.sh").exists()
    assert "wireguard_config:" in COMPOSE.split("\nvolumes:\n", 1)[1]


def test_postgres_runtime_role_bootstrap() -> None:
    script = (ROOT / "deploy" / "postgres" / "init-app-role.sh").read_text()
    assert "CREATE ROLE sekira_app LOGIN" in script
    assert "POSTGRES_APP_PASSWORD" in script
    assert (
        "SECURITY DEFINER"
        in (
            ROOT / "apps" / "api" / "migrations" / "versions" / "0002_runtime_audit_constraints.py"
        ).read_text()
    )


def test_compose_forwards_every_documented_sekira_env() -> None:
    env_keys = set(re.findall(r"^(SEKIRA_[A-Z0-9_]+)=", ENV_EXAMPLE, re.MULTILINE))
    compose_keys = set(re.findall(r"\$\{(SEKIRA_[A-Z0-9_]+)", COMPOSE))
    assert env_keys <= compose_keys
