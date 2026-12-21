# SEKIRA Documentation Index

> **Status:** Current · **Audience:** All · **Phase:** 0–5 · **Last verified:** 2026-12-21

This directory contains all project documentation. Documents are split by
**audience** (client-facing vs developer/operator) and by **status** (what is
true in the code today vs what is planned).

## Audiences

| Audience | Location | Purpose |
| --- | --- | --- |
| Client / visitor (marketing & user-facing) | [`user/`](user/) and root [`README.md`](../README.md) | Product overview, available features, quick start, authorized-use policy |
| Developer / operator | [`dev/`](dev/) | Architecture, design specs, implementation records, ADRs, roadmap |
| Contributor / deployer | [`CONTRIBUTING.md`](../CONTRIBUTING.md), [`deploy/README.md`](../deploy/README.md), [`SECURITY.md`](../SECURITY.md) | Setup, testing, deployment, security policy |

Rules for the separation:

- `docs/user/` and the root `README.md` are the only client/marketing-facing
  documents. They must describe **only implemented capabilities**; planned
  features are explicitly marked as planned.
- `docs/dev/` is for developers and operators. It may contain planned designs,
  but every document must carry a status header.
- When a client-facing page needs technical detail, link to the canonical dev
  document instead of duplicating it.

## Status legend

Every document under `docs/` starts with a metadata line:

```markdown
> **Status:** Current · **Audience:** Developer · **Phase:** 0–1 · **Last verified:** 2026-12-20
```

| Status | Meaning |
| --- | --- |
| `Current` | Matches the code in the repository today; safe to treat as a contract |
| `Planned` | Target design for a future phase; not implemented yet |
| `Historical` | Dated implementation/audit snapshot; not a live contract |
| `Fixed decision` | Binding technology/architecture decision; components may arrive in later phases |
| `Accepted` | Approved Architecture Decision Record (ADR) |

Phase labels refer to [`dev/architecture/roadmap.md`](dev/architecture/roadmap.md):
Phase 0 (Foundations), Phase 1 (Engagement, Objective & LLM), Phase 2
(Sandbox, Shell, MCP & C2), Phase 3 (Chat, Skill, Playbook & Traffic), Phase 4
(Graph, Kill Chain & ATT&CK), and Phase 5 (Report & Hardening) are implemented.

## Document map

### Client / user-facing

| Document | Contents |
| --- | --- |
| [`user/overview.md`](user/overview.md) | What SEKIRA is, current status, authorized-use warning |
| [`user/features.md`](user/features.md) | Features available today and what is not yet available |
| [`user/quickstart.md`](user/quickstart.md) | Podman quick start and first admin bootstrap |
| [`user/authorized-use.md`](user/authorized-use.md) | Authorized-use policy and safety boundaries |

### Developer / operator

| Document | Status | Contents |
| --- | --- | --- |
| [`dev/architecture/overview.md`](dev/architecture/overview.md) | Current | Architecture overview and current service topology |
| [`dev/architecture/tech-stack.md`](dev/architecture/tech-stack.md) | Fixed decision | Binding v1 stack and current implementation status |
| [`dev/architecture/data-model.md`](dev/architecture/data-model.md) | Current + Planned | PostgreSQL schema, relations, retention, key queries |
| [`dev/architecture/api-and-sse.md`](dev/architecture/api-and-sse.md) | Current + Planned | Implemented API/SSE contract and planned future endpoints |
| [`dev/architecture/security.md`](dev/architecture/security.md) | Current + Planned | Security architecture, implemented controls, planned hardening |
| [`dev/architecture/kill-chain.md`](dev/architecture/kill-chain.md) | Current + Planned | Kill-chain stages, ATT&CK mapping, objective-driven model |
| [`dev/architecture/roadmap.md`](dev/architecture/roadmap.md) | Current | Phase plan and implementation status |
| [`dev/design/features-and-modules.md`](dev/design/features-and-modules.md) | Current | Target v1 functional design (Phase 0–5 current; post-v1 remains future) |
| [`dev/design/attack-graph.md`](dev/design/attack-graph.md) | Current | Implemented Attack Graph & Attack Path model (Phase 4) |
| [`dev/implementation/phase-0-foundations.md`](dev/implementation/phase-0-foundations.md) | Historical | Phase 0 implementation and audit record |
| [`dev/implementation/phase-1-engagement-objective-llm.md`](dev/implementation/phase-1-engagement-objective-llm.md) | Historical | Phase 1 implementation and audit record |
| [`dev/implementation/phase-2-sandbox-shell-mcp-c2.md`](dev/implementation/phase-2-sandbox-shell-mcp-c2.md) | Historical | Phase 2 implementation and audit record |
| [`dev/implementation/phase-3-chat-skill-playbook-traffic.md`](dev/implementation/phase-3-chat-skill-playbook-traffic.md) | Historical | Phase 3 implementation and audit record |
| [`dev/implementation/phase-4-graph-killchain-attack.md`](dev/implementation/phase-4-graph-killchain-attack.md) | Historical | Phase 4 implementation and audit record |
| [`dev/implementation/phase-5-report-hardening.md`](dev/implementation/phase-5-report-hardening.md) | Historical | Phase 5 implementation, hardening, and verification record |
| [`dev/adr/0001-phase-0-stack-deviations.md`](dev/adr/0001-phase-0-stack-deviations.md) | Accepted | Object-store and backend dependency updates |
| [`dev/adr/0002-phase-2-execution-plane-deviations.md`](dev/adr/0002-phase-2-execution-plane-deviations.md) | Accepted | Phase 2 sandbox/MCP/PTY/WireGuard implementation notes |
| [`dev/adr/0003-phase-3-chat-skill-playbook-deviations.md`](dev/adr/0003-phase-3-chat-skill-playbook-deviations.md) | Accepted | Phase 3 traffic capture, artifact store, approval, chat, and playbook implementation notes |
| [`dev/adr/0004-phase-4-graph-killchain-deviations.md`](dev/adr/0004-phase-4-graph-killchain-deviations.md) | Accepted | Phase 4 graph snapshot payloads, automatic graph sync, and critical transition approvals |
| [`dev/adr/0005-phase-5-report-hardening-deviations.md`](dev/adr/0005-phase-5-report-hardening-deviations.md) | Accepted | Phase 5 synchronous reports, redacted shared context, metrics authentication, and volume backups |

## Canonical sources (single source of truth)

Update the canonical file only; other documents should summarize and link.

| Topic | Canonical source |
| --- | --- |
| Client product overview | [`user/overview.md`](user/overview.md) and [`README.md`](../README.md) |
| Client quick start | [`user/quickstart.md`](user/quickstart.md) |
| Authorized-use policy (client) | [`user/authorized-use.md`](user/authorized-use.md) |
| Security policy & vulnerability disclosure | [`SECURITY.md`](../SECURITY.md) |
| Development setup & contribution rules | [`CONTRIBUTING.md`](../CONTRIBUTING.md) |
| Deployment & operations | [`deploy/README.md`](../deploy/README.md) |
| Fixed technology stack | [`dev/architecture/tech-stack.md`](dev/architecture/tech-stack.md) |
| Current architecture & services | [`dev/architecture/overview.md`](dev/architecture/overview.md) |
| Current database schema | [`dev/architecture/data-model.md`](dev/architecture/data-model.md) |
| Current API & SSE contract | [`dev/architecture/api-and-sse.md`](dev/architecture/api-and-sse.md) |
| Security architecture | [`dev/architecture/security.md`](dev/architecture/security.md) |
| Kill-chain & objective model | [`dev/architecture/kill-chain.md`](dev/architecture/kill-chain.md) |
| Roadmap / phase status | [`dev/architecture/roadmap.md`](dev/architecture/roadmap.md) |
| Future feature design | [`dev/design/features-and-modules.md`](dev/design/features-and-modules.md) |
| Architecture decisions | [`dev/adr/`](dev/adr/) |
| Historical implementation evidence | [`dev/implementation/`](dev/implementation/) |

## Naming conventions

- Documentation files use lowercase `kebab-case` with `.md`.
- ADRs use `NNNN-kebab-title.md` (4-digit sequence, e.g.
  `0001-phase-0-stack-deviations.md`).
- Implementation records use `phase-N-<slug>.md` (e.g.
  `phase-0-foundations.md`).
- Client-facing pages live under `docs/user/`; developer/operator pages under
  `docs/dev/`.
- Python migration files are modules, so they use underscores:
  `NNNN_phase<phase>_<slug>.py` (e.g. `0003_phase1_engagement_llm.py`).
  Do not rename existing migrations after release; add a new migration with
  the next sequence number instead.
- Every doc must include the metadata line and every relative link must
  resolve. Run `make docs-check` after editing documentation.

## Updating documentation

- Implemented behavior changes: update the relevant `Current` document and
  `CHANGELOG.md` in the same pull request.
- Planned design changes: update `dev/design/` (status `Planned`) and the
  roadmap, not the client pages.
- New architectural decisions: add a numbered ADR under `dev/adr/`.
- Phase completion: add a dated `Historical` record under `dev/implementation/`
  and update the roadmap status.
- Client/marketing content: update only `docs/user/` and root `README.md`;
  never promise planned features as available.
