# Quick Start (Podman)

> **Status:** Current · **Audience:** Client · **Phase:** 0–5 · **Last verified:** 2026-12-21

Requirements: rootless Podman 5 with `podman-compose`. Phase 2 sandbox
execution additionally requires a host rootless Podman service/socket and the
gVisor `runsc` runtime registered on the host, plus the profiles in
[`deploy/sandbox/`](../../deploy/sandbox/README.md). Phase 3 evidence artifacts
use the compose S3-compatible object store; set `MINIO_ROOT_USER`,
`MINIO_ROOT_PASSWORD`, and `MINIO_DEFAULT_BUCKETS` (the API/worker object-store
settings default to the same identity and bucket). The compose stack builds
`sekira-sandbox:local`, mounts the socket/profiles/WireGuard config volume, and
defaults `SEKIRA_PODMAN_SOCKET` to `/run/user/1000/podman/podman.sock` (adjust
`SEKIRA_PODMAN_SOCKET`/`SEKIRA_PODMAN_GID` for your host user). Install and verify the
host-side seccomp/AppArmor profiles, `runsc`, and `containers.conf` runtime
registration with `sudo ./deploy/sandbox/install-host-profiles.sh` (requires
Python >= 3.11 and `apparmor_parser`); otherwise execution fails closed with
`sandbox_unavailable`.

## 1. Configure

```bash
cp .env.example deploy/compose/.env
# Edit every "change-me" value, especially secrets and passwords.
```

## 2. Start the stack

```bash
podman-compose -p sekira --env-file deploy/compose/.env \
  -f deploy/compose/compose.yaml up -d --build
```

## 3. Create the first admin

```bash
podman exec -it sekira-api-1 sekira create-user \
  --email admin@example.com --role admin
```

The `create-user` command prints the TOTP secret and provisioning URI once.

## 4. Open the SPA

Open `https://localhost` and accept Caddy's local CA certificate for local
development. Reports are available from each engagement workspace.

## 5. Operations

Grafana, Prometheus, and Loki run only on the internal `control` network. Use
`deploy/backup/backup.sh` for backups and `deploy/backup/restore.sh <dir>` for
restores; see [`../../deploy/README.md`](../../deploy/README.md).

## Next steps

- Deployment, production settings, secret rotation, OpenBao, and operations:
  [`../../deploy/README.md`](../../deploy/README.md)
- Local development from source: [`../../CONTRIBUTING.md`](../../CONTRIBUTING.md)
- Full documentation index: [`../README.md`](../README.md)
