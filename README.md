# SEKIRA

**Synthetic Entity for Kill-chain Reasoning & Attack** — a self-hosted,
model-agnostic framework for **authorized** adversary simulation. Give it an
objective as the final kill-chain step, and it plans backward to prerequisites,
then executes forward within an engagement scope with ATT&CK-mapped actions.

> **Authorized use only.** SEKIRA is for authorized adversary simulation and
> lab/red-team engagements with explicit permission and a signed Rules of
> Engagement. It is **not** malware, a public attack service, or a tool for
> unauthorized access. Default policy is deny outside an engagement scope; real
> persistence, real data exfiltration, and real impact are prohibited by design.

## What SEKIRA is — and is not

SEKIRA is a self-hosted control plane for planning and running scoped
adversary-simulation exercises. It combines engagement/scope management,
kill-chain and MITRE ATT&CK mapping, LLM profiles with fallbacks, an auditable
planner–executor loop, and live logs/statistics.

It is **not**:

- malware or an exploit framework;
- a tool for testing systems you do not own or have written permission to test;
- an autonomous system that may act outside the engagement scope or approval
  policy.

## Status

**Phase 0 — Foundations** and **Phase 1 — Engagement, Objective & LLM** are
implemented. Phases 2–5 (execution/sandbox tools, chat/playbooks/findings,
attack graph, reports) are planned. See the
[roadmap](docs/internal/roadmap.md) and
[implementation records](docs/implementation/).

Phase 1 tools are read-only; high-impact execution remains blocked pending
approval and sandbox work in later phases.

## Available now

- **Engagement & scope management:** companies, target assets, allow/deny scope
  rules, membership management, period/RoE gates, and audit logging.
- **Objectives & kill-chain mapping:** stage/tactic/technique validation against
  the bundled ATT&CK catalog, success criteria, constraints, risk levels, and
  terminal-state tracking.
- **LLM profiles & fallbacks:** LiteLLM `<provider>/<model>` profiles, ordered
  fallbacks, write-only API keys in OpenBao, role bindings, and connection
  tests.
- **Planner–executor loop:** validated backward plans, read-only tools, budget
  guardrails, cancellation, stale-run recovery, and persisted run transcripts.
- **Statistics, logs, audit & SSE:** LLM/run statistics, company coverage,
  append-only logs, hash-chained audit records, and live event streams.
- **SPA:** login/TOTP, engagement workspace, live logs, and LLM settings.

## Screenshot

![SEKIRA engagement workspace](docs/assets/sekira-engagements.png)

*Phase 1 SPA — engagement workspace (shown with local mock data).*

## Quick start (Podman)

Requirements: rootless Podman 5 with `podman-compose`.

```bash
cp .env.example deploy/compose/.env
# Edit every "change-me" value, especially secrets and passwords.

podman-compose -p sekira --env-file deploy/compose/.env \
  -f deploy/compose/compose.yaml up -d --build

podman exec -it sekira-api-1 sekira create-user \
  --email admin@example.com --role admin
```

Open `https://localhost` and accept Caddy's local CA certificate for local
development. The `create-user` command prints the TOTP secret and provisioning
URI once.

See [`deploy/README.md`](deploy/README.md) for production settings, secret
rotation, OpenBao, and operations. For local development from source, see
[`CONTRIBUTING.md`](CONTRIBUTING.md).

## Typical workflow

1. Create an engagement with a period and RoE artifact reference.
2. Add a company, target assets, and allow/deny scope rules.
3. Configure an LLM profile (and optional fallbacks) in Settings.
4. Define an objective with a target kill-chain stage and risk level.
5. Execute the objective and follow the run, logs, and statistics in the SPA
   or over SSE.

## Security model

- **Authorized scope only:** default deny; targets must match an allow rule and
  not a deny rule. Phase 1 execution tools are read-only.
- **RBAC:** global `admin`/`operator` roles are required to write, combined with
  engagement membership; `viewer`/`auditor` accounts are read-only.
- **Secrets:** LLM API keys are write-only and stored in OpenBao KV v2;
  PostgreSQL stores only secret references.
- **Audit:** security-relevant mutations, runs, and tool calls are recorded in
  an append-only hash-chained audit log.
- **Isolation:** the sandbox boundary is internal-only and execution is disabled
  by default; see
  [`docs/internal/sandbox-and-security.md`](docs/internal/sandbox-and-security.md).

Please report vulnerabilities privately as described in
[`SECURITY.md`](SECURITY.md).

## Documentation

| Topic | Link |
| --- | --- |
| Deployment & operations | [`deploy/README.md`](deploy/README.md) |
| Architecture overview | [`docs/internal/README.md`](docs/internal/README.md) |
| Kill chain & objective model | [`docs/internal/kill-chain.md`](docs/internal/kill-chain.md) |
| Data model & schema | [`docs/internal/postgresql-data-model.md`](docs/internal/postgresql-data-model.md) |
| SPA, SSE & REST contract | [`docs/internal/sse-spa-and-api.md`](docs/internal/sse-spa-and-api.md) |
| Security & sandbox model | [`docs/internal/sandbox-and-security.md`](docs/internal/sandbox-and-security.md) |
| Roadmap | [`docs/internal/roadmap.md`](docs/internal/roadmap.md) |
| Phase 0 implementation record | [`docs/implementation/phase-0-foundations.md`](docs/implementation/phase-0-foundations.md) |
| Phase 1 implementation record | [`docs/implementation/phase-1-engagement-objective-llm.md`](docs/implementation/phase-1-engagement-objective-llm.md) |
| Changelog | [`CHANGELOG.md`](CHANGELOG.md) |

## Contributing

Development setup, repository layout, tests, and quality gates are documented
in [`CONTRIBUTING.md`](CONTRIBUTING.md).

## License

SEKIRA is licensed under the **GNU Affero General Public License v3.0
(AGPL-3.0)**. See [`LICENSE`](LICENSE).
