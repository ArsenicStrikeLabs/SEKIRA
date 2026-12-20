# Quick Start (Podman)

> **Status:** Current · **Audience:** Client · **Phase:** 0–2 · **Last verified:** 2026-12-20

Requirements: rootless Podman 5 with `podman-compose`. Phase 2 sandbox
execution additionally requires a host rootless Podman socket/CLI and the gVisor
`runsc` runtime available to the API/worker, plus the profiles in
[`deploy/sandbox/`](../../deploy/sandbox/README.md); otherwise execution fails
closed with `sandbox_unavailable`.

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
development.

## Next steps

- Deployment, production settings, secret rotation, OpenBao, and operations:
  [`../../deploy/README.md`](../../deploy/README.md)
- Local development from source: [`../../CONTRIBUTING.md`](../../CONTRIBUTING.md)
- Full documentation index: [`../README.md`](../README.md)
