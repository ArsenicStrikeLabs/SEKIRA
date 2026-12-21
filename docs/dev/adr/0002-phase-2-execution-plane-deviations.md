# ADR 0002: Phase 2 execution-plane implementation notes

> **Status:** Accepted · **Audience:** Developer · **Phase:** 2 · **Last verified:** 2026-12-21

- **Status:** Accepted
- **Date:** 2026-12-20
- **Revised:** 2026-12-21
- **Scope:** Phase 2 — Sandbox, Shell, MCP & C2

## Context

The fixed stack in [`docs/dev/architecture/tech-stack.md`](../architecture/tech-stack.md)
requires rootless Podman 5 with gVisor `runsc`, seccomp/AppArmor, WireGuard,
xterm.js 5.x, and the MCP Python SDK 1.x. During Phase 2 a few integration
details needed an explicit decision so the execution plane stays fail-closed,
testable without nested containers, and auditable.

## Decision

### Production sandbox still uses Podman + gVisor

`PodmanSandboxRuntime` in `sekira.sandbox` is the production backend and the
default in `Settings`. It creates ephemeral containers with `--runtime runsc`,
`--read-only`, `--cap-drop=ALL`, `no-new-privileges`, non-root UID, PID/memory/
CPU limits, the internal-only `sandbox` network, the repo seccomp profile, and
the `sekira-sandbox` AppArmor profile. It is fail-closed: if the Podman CLI or
runtime is unavailable, API/worker startup still succeeds but session
creation and tool execution return `sandbox_unavailable`. No host-process
fallback exists.

`SimulatedSandboxRuntime` is a deterministic, non-executing backend used only
by tests and local UI development (`SEKIRA_SANDBOX_BACKEND=simulated`).
`Settings` and `WorkerConfig` reject it in production.

The api/worker images ship the pinned Podman 5 remote CLI (`HOME=/tmp`), the
pinned `runsc` binary, and a real user home directory, while compose mounts the
host rootless Podman socket and both isolation profiles. The host daemon reads
seccomp/AppArmor/runsc paths on the host filesystem, so
`deploy/sandbox/install-host-profiles.sh` installs/verifies the host profiles,
`runsc`, and `containers.conf` registration and fails when AppArmor tooling is
unavailable. The sandbox image is built from
`deploy/containers/sandbox.Containerfile` and includes the allowlisted network
utilities.

### MCP JSON-RPC transport instead of the Python SDK host transports

MCP servers run in separate sandbox containers on the sandbox network. The
Python SDK's stdio transport manages host subprocesses, which conflicts with
running every stdio exchange inside an ephemeral `podman run --runtime runsc`
container. Phase 2 therefore implements a small internal JSON-RPC 2.0 client
(`sekira.mcp_servers`) for `initialize`, `tools/list`, and `tools/call` over
sandboxed stdio (`run_ephemeral`) and sandboxed streamable HTTP (a minimal
`urllib` client executed inside `run_ephemeral`, with no direct API-process
`httpx` transport and no automatic redirects). URL validation rejects blocked
hosts/IP literals/DNS results, and all other MCP requirements remain: registry,
transports, per-tool permissions, OpenBao credential injection (including
`credential_refs`), target allowlists with key-variant/embedded-URL/bare-host
extraction, untrusted output handling, admin-gated health/tools, kill-switch
enforcement, and auditing.

### PTY WebSocket is a line-oriented policy-guarded bridge

`/api/v1/sessions/{id}/pty` is a WebSocket used by xterm.js 5.x. To guarantee
that every operator input line passes the same allowlist/path/scope/rate
policy as `shell.exec` (and cannot bypass it with a persistent shell), the API
validates each submitted line and runs it through the same ephemeral sandbox
executor. Attach/detach, resize frames, prompts, and input validation are
supported; interactive shell state beyond the persistent engagement workspace
and an API-tracked `cwd` is intentionally not retained.

### WireGuard gateway is operator-provisioned

`sekira.egress` derives per-engagement allowlists from scope rules (excluding
deny rules, blocked/control-plane hostnames, blocked and IPv4-mapped ranges,
and binding ports per destination via `allowed_targets`) and renders WireGuard
peer configuration when `SEKIRA_WIREGUARD_CONFIG_DIR` is configured. Templates
live in `deploy/sandbox/wireguard/`. The gateway itself is an
operator-provisioned host-side component on the internal sandbox network; the
compose stack adds only the one-shot `sandbox-image` build helper and mounts a
shared `wireguard_config` volume, keeping the default stack fail-closed without
host networking privileges.

## Consequences

- Phase 2 behavior is testable in CI without privileged Podman/runsc while the
  production path remains strictly isolated and fail-closed.
- The fixed stack documents and roadmap mark Phase 2 implemented and link this
  ADR and the Phase 2 implementation record for the deviations above.
- Compose adds the one-shot `sandbox-image` service (no new long-running
  service component) to build `sekira-sandbox:local`. Rollback to Phase 1 is a
  code and migration downgrade through `0006_phase2_audit_chain_anchor` and
  `0005_phase2_sandbox_shell_mcp_c2` (dropping `audit_chain_state` and the
  Phase 2 tables) plus removing the Phase 2 SPA routes and compose
  `sandbox-image` helper.
