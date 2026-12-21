# Phase 2 Sandbox Profiles

This directory holds the host-side isolation assets used by the Phase 2
execution plane:

- `seccomp.json` — syscall allowlist passed to every `shell_sessions` and
  ephemeral MCP container with `--security-opt seccomp=...`. Because the host
  rootless Podman daemon resolves this path on the host, install it to the host
  path (`SEKIRA_SANDBOX_SECCOMP_PROFILE`, default `/etc/sekira/seccomp.json`)
  with `sudo ./deploy/sandbox/install-host-profiles.sh`; the same file is also
  mounted read-only at `/etc/sekira/seccomp.json` in api/worker for image/tests.
- `apparmor-profile` — `sekira-sandbox` AppArmor profile loaded on the host by
  `install-host-profiles.sh` (`apparmor_parser -r deploy/sandbox/apparmor-profile`),
  mounted read-only at `/etc/sekira/apparmor-profile` in api/worker, and
  applied with `--security-opt apparmor=sekira-sandbox`.
- `install-host-profiles.sh` — installs seccomp to
  `SEKIRA_SANDBOX_SECCOMP_PROFILE` (default `/etc/sekira/seccomp.json`),
  requires Python >= 3.11 (`tomllib`) and `apparmor_parser` (exits non-zero if
  either is unavailable), loads AppArmor, installs/verifies the pinned host
  `runsc` binary (`SEKIRA_HOST_BIN_DIR`, default `/usr/local/bin`), and merges
  the `runsc` runtime entry into the host `containers.conf`
  (`SEKIRA_HOST_CONTAINERS_CONF`, default `/etc/containers/containers.conf`).
- `wireguard/wg0.conf.example` — gateway template for per-engagement egress.
  `sekira.egress.sync_egress_policy` writes `egress-<sha256>.json` and
  `egress-<sha256>.conf` into `SEKIRA_WIREGUARD_CONFIG_DIR` when configured
  (hashed filenames prevent path injection). The compose stack defaults that
  directory to the shared `wireguard_config` volume for api/worker; the
  operator-provisioned gateway mounts the same volume read-only.

## Runtime requirements

The API and worker use `PodmanSandboxRuntime` (`SEKIRA_SANDBOX_BACKEND=podman`,
the production default) with:

- rootless Podman 5 (`SEKIRA_SANDBOX_PODMAN_BINARY`) using the gVisor `runsc`
  OCI runtime (`SEKIRA_SANDBOX_RUNTIME`);
- `--read-only`, `--cap-drop=ALL`, `no-new-privileges`, a non-root UID, PID/
  memory/CPU limits, a fixed-size workspace mount, and the internal-only
  `sandbox` network;
- the seccomp and AppArmor profiles above.

The compose stack builds the sandbox image `sekira-sandbox:local` from
`deploy/containers/sandbox.Containerfile` (Python plus allowlisted `curl`,
`wget`, `ip`, `ping`, `dig`/`nslookup`, `nc`, and `nmap` utilities), installs
the pinned Podman 5 remote CLI and `runsc` binary in the api/worker images
(with writable `HOME=/tmp`), mounts the host rootless Podman socket at
`/run/podman/podman.sock` (`CONTAINER_HOST`, `SEKIRA_PODMAN_SOCKET`,
`SEKIRA_PODMAN_GID`), and mounts both isolation profiles in the containers.
Host-side Podman needs the profiles, `runsc`, and `containers.conf` runtime
registration installed via `install-host-profiles.sh` (the script fails rather
than warning when AppArmor tooling is missing). In production both
the API container (interactive PTYs, C2) and the worker (inline/agent runs)
need the host rootless Podman service plus the `runsc` runtime registered in
the host `containers.conf`. The compose stack stays fail-closed: without that
runtime configured, session creation returns `sandbox_unavailable` instead of
falling back to host execution.

`SEKIRA_SANDBOX_BACKEND=simulated` is a deterministic non-executing backend
for tests and local UI development. Production settings and the worker config
both reject it.
