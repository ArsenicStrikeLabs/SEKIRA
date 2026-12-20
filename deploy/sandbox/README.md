# Phase 2 Sandbox Profiles

This directory holds the host-side isolation assets used by the Phase 2
execution plane:

- `seccomp.json` — syscall allowlist mounted at
  `/etc/sekira/seccomp.json` and passed to every `shell_sessions` and
  ephemeral MCP container with `--security-opt seccomp=...`.
- `apparmor-profile` — `sekira-sandbox` AppArmor profile loaded on the host
  and applied with `--security-opt apparmor=sekira-sandbox`.
- `wireguard/wg0.conf.example` — gateway template for per-engagement egress.
  `sekira.egress.sync_egress_policy` writes `egress-<sha256>.json` and
  `egress-<sha256>.conf` into `SEKIRA_WIREGUARD_CONFIG_DIR` when configured
  (hashed filenames prevent path injection).

## Runtime requirements

The API and worker use `PodmanSandboxRuntime` (`SEKIRA_SANDBOX_BACKEND=podman`,
the production default) with:

- rootless Podman 5 (`SEKIRA_SANDBOX_PODMAN_BINARY`) using the gVisor `runsc`
  OCI runtime (`SEKIRA_SANDBOX_RUNTIME`);
- `--read-only`, `--cap-drop=ALL`, `no-new-privileges`, a non-root UID, PID/
  memory/CPU limits, a fixed-size workspace mount, and the internal-only
  `sandbox` network;
- the seccomp and AppArmor profiles above.

In production both the API container (interactive PTYs, C2) and the worker
(inline/agent runs) need the rootless Podman CLI/socket and the host `runsc`
runtime registered in `containers.conf`. The compose stack stays fail-closed:
without that runtime configured, session creation returns
`sandbox_unavailable` instead of falling back to host execution.

`SEKIRA_SANDBOX_BACKEND=simulated` is a deterministic non-executing backend
for tests and local UI development. Production settings reject it.
