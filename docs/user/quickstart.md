# Quick Start (Podman)

> **Status:** Current · **Audience:** Client · **Phase:** 0–1 · **Last verified:** 2026-12-20

Requirements: rootless Podman 5 with `podman-compose`.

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
