# SEKIRA

**Synthetic Entity for Kill-chain Reasoning & Attack** — a self-hosted,
model-agnostic control plane for **authorized** adversary simulation.

> **Authorized use only.** Use SEKIRA only for authorized engagements with
> explicit permission and a signed Rules of Engagement. Real persistence, real
> data exfiltration, and real impact are prohibited by design.

## Status

**Phase 0 — Foundations**, **Phase 1 — Engagement, Objective & LLM**,
**Phase 2 — Sandbox, Shell, MCP & C2**, **Phase 3 — Chat, Skill, Playbook &
Traffic**, and **Phase 4 — Graph, Kill Chain & ATT&CK** are implemented. Phase
5 is planned and not available yet. High-impact actions and critical kill-chain
transitions require a matching single-use operator approval and remain blocked
otherwise.

## Quick start

Requirements: rootless Podman 5 with `podman-compose`.

```bash
cp .env.example deploy/compose/.env
# Edit every "change-me" value, especially secrets and passwords.

podman-compose -p sekira --env-file deploy/compose/.env \
  -f deploy/compose/compose.yaml up -d --build

podman exec -it sekira-api-1 sekira create-user \
  --email admin@example.com --role admin
```

Open `https://localhost` and accept Caddy's local CA certificate. The
`create-user` command prints the TOTP secret and provisioning URI once.

## Documentation

Complete index: [`docs/README.md`](docs/README.md).

| For users | For developers & operators |
| --- | --- |
| [Overview](docs/user/overview.md) | [Contributing](CONTRIBUTING.md) |
| [Features available today](docs/user/features.md) | [Deployment & operations](deploy/README.md) |
| [Quick start](docs/user/quickstart.md) | [Architecture](docs/dev/architecture/overview.md) |
| [Authorized use](docs/user/authorized-use.md) | [API & SSE](docs/dev/architecture/api-and-sse.md) |
| | [Data model](docs/dev/architecture/data-model.md) |
| | [Security architecture](docs/dev/architecture/security.md) |
| | [Roadmap](docs/dev/architecture/roadmap.md) |
| | [Changelog](CHANGELOG.md) |

Report vulnerabilities privately via [`SECURITY.md`](SECURITY.md).

## License

SEKIRA is licensed under the **GNU Affero General Public License v3.0
(AGPL-3.0)**. See [`LICENSE`](LICENSE).
