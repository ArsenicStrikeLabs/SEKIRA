# Implementation Roadmap

> **Status:** Current · **Audience:** Developer · **Phase:** 0–5 · **Last verified:** 2026-12-21

The order is arranged so the security, data, and kill-chain foundations are
completed before risky automated execution. The stack follows
[tech-stack.md](tech-stack.md) without alternatives.

Phase 0 through Phase 5 are **implemented**. Post-v1 work remains future scope
and is not part of the current contract.

## Phase 0 — Foundations (1–2 weeks) — implemented

Implementation and audit evidence:
[../implementation/phase-0-foundations.md](../implementation/phase-0-foundations.md).

- Repo structure: `apps/web` (React 19 + Vite 7), `apps/api` (FastAPI),
  `apps/worker` (ARQ), `packages/`, `deploy/compose`.
- PostgreSQL 16 + Alembic, Redis 7, S3-compatible object store (SeaweedFS mini
  in compose; see [ADR 0001](../adr/0001-phase-0-stack-deviations.md)), OpenBao
  (raft-backed).
- Local auth with Argon2id + TOTP, session cookie, RBAC.
- Podman 5 + podman-compose + Caddy 2: `web`, `api`, `worker`, `postgres`,
  `redis`, `objectstore`, `openbao`, `sandbox-runner`, `otel-collector`.
- API v1 contract, basic SSE hub (`events`, heartbeat, replay), SPA shell, login
  page, and empty dashboard.
- `attack_techniques` catalog and kill-chain stage enum.

## Phase 1 — Engagement, Objective & LLM (2–3 weeks) — implemented

Implementation and audit evidence:
[../implementation/phase-1-engagement-objective-llm.md](../implementation/phase-1-engagement-objective-llm.md).

- CRUD for engagements, companies, target assets, and allow/deny scope rules.
- LLM profile `<provider>/<model>` with LiteLLM, fallback, test connection, and
  `llm_calls` recording.
- Objective CRUD with `target_stage`, ATT&CK tactic/technique, success criteria,
  and risk level.
- Minimal planner–executor agent loop with read-only tools.
- LLM statistics and live logs over SSE.

## Phase 2 — Sandbox, Shell, MCP & C2 (2–3 weeks) — implemented

Implementation and audit evidence:
[../implementation/phase-2-sandbox-shell-mcp-c2.md](../implementation/phase-2-sandbox-shell-mcp-c2.md).

- Shell exec in gVisor containers + PTY WebSocket + xterm.js.
- Scope guard in tool middleware + WireGuard egress.
- Full audit-log verification/retention and secret redaction (Phase 0 already
  provides the append-only hash-chained audit table and event writers).
- MCP registry, sandbox MCP servers, per-tool permissions.
- C2 listener and implant simulator on the sandbox network, `c2_sessions`,
  `c2_events`, and shell spawning.
- Kill switch for sessions, C2 sessions, and engagements.
- Compose adds the one-shot `sandbox-image` builder for
  `sekira-sandbox:local`, host Podman socket/profile/WireGuard volume mounts,
  and `deploy/sandbox/install-host-profiles.sh` for host-side runtime setup.

## Phase 3 — Chat, Skill, Playbook & Traffic (2–3 weeks) — implemented

Implementation and audit evidence:
[../implementation/phase-3-chat-skill-playbook-traffic.md](../implementation/phase-3-chat-skill-playbook-traffic.md).
Deviations: [ADR 0003](../adr/0003-phase-3-chat-skill-playbook-deviations.md).

- Agent chat: persisted engagement threads/messages with redaction and
  `agent.chat.message` SSE; human-in-the-loop approvals with single-use,
  fingerprinted decisions integrated with shell/MCP `approval_required` paths.
- Skill loader + immutable versioning with checksum and stage/ATT&CK metadata.
- YAML playbook engine with DAG validation, input templates, success criteria,
  approval gates, step statuses, and kill-chain transition tool.
- Finding CRUD with evidence validation + S3-compatible object-store evidence
  artifacts (SHA-256 verification, audited downloads, production rejects the
  memory test backend).
- Append-only monthly-partitioned traffic records with redaction, viewer, and
  `traffic.record` SSE. Traffic capture adapters (mitmproxy/tcpdump) are
  deployment-side per ADR 0003; the authenticated ingestion API/tool, redaction,
  retention maintenance, and SPA viewer are implemented.

## Phase 4 — Graph, Kill Chain & ATT&CK (2 weeks) — implemented

Implementation and audit evidence:
[../implementation/phase-4-graph-killchain-attack.md](../implementation/phase-4-graph-killchain-attack.md).
Deviations: [ADR 0004](../adr/0004-phase-4-graph-killchain-deviations.md).

- Relational node/edge graph with stage/technique metadata, confidence,
  provenance, evidence links, idempotent upserts, and `graph.updated` SSE.
- Bounded cycle-free attack-path traversal with scope/company filtering,
  confidence/weight scoring, depth/path/exploration limits, graph snapshots,
  and snapshot diffs.
- React Flow 12 + dagre viewer with kind/source/confidence/stage/technique
  filters, path highlighting, node detail, and snapshot diffs.
- Adaptive kill-chain board with persisted `killchain_events`, critical-stage
  approval gating, event history, and a catalog-wide ATT&CK coverage matrix.
- Objective-driven backward planning and forward execution remain the existing
  planner–executor flow; objectives, findings, C2 sessions, and shells now
  populate graph nodes/edges automatically and agent tools can extend the graph.

## Phase 5 — Report & Hardening (2 weeks) — implemented

Implementation and audit evidence:
[../implementation/phase-5-report-hardening.md](../implementation/phase-5-report-hardening.md).
Deviations: [ADR 0005](../adr/0005-phase-5-report-hardening-deviations.md).

- Markdown, WeasyPrint PDF (70.x), and JSON reports built from one redacted
  context, stored as SHA-256 verified artifacts with `reports` metadata,
  audited generation/download, and `report.ready` SSE. Report SPA page includes
  a Recharts 3 format summary.
- Audit archive export as hash-verified JSONL object-store artifacts, with
  fail-closed chain verification and admin/auditor RBAC.
- gVisor isolation/escape regression tests, scope guard deny-wins/blocked-range
  tests, prompt/plan output validation, budget-guard unit tests, and existing
  API/shell rate-limit coverage.
- OpenTelemetry SDK tracing (API/worker), authenticated Prometheus `/metrics`,
  and a collector/Prometheus/Grafana/Loki compose pipeline with provisioned
  data sources and a SEKIRA overview dashboard.
- Backup/restore scripts for PostgreSQL, the object store, and OpenBao, with
  checksum verification, service quiescing, and deployment validation.
- The security checklist in [security.md](security.md) is satisfied.

## Post-v1

- Worker capacity and table partition improvements.
- Detection engineering: export ATT&CK coverage to SIEM formats.
- Operator collaboration on the graph and kill-chain board.
- Stack re-evaluation through an ADR. Component changes are not made without a
  new ADR.