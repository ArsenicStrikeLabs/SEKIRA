# SEKIRA Overview

> **Status:** Current · **Audience:** Client · **Phase:** 0–3 · **Last verified:** 2026-12-21

SEKIRA (**Synthetic Entity for Kill-chain Reasoning & Attack**) is a self-hosted,
model-agnostic control plane for **authorized** adversary simulation. You give it
an objective as the final kill-chain step; it plans backward to prerequisites,
then executes forward within an engagement scope with ATT&CK-mapped actions.

> **Authorized use only.** SEKIRA is for authorized adversary simulation and
> lab/red-team engagements with explicit permission and a signed Rules of
> Engagement. It is **not** malware, a public attack service, or a tool for
> unauthorized access. Real persistence, real data exfiltration, and real impact
> are prohibited by design.

## Current status

**Phase 0 — Foundations**, **Phase 1 — Engagement, Objective & LLM**,
**Phase 2 — Sandbox, Shell, MCP & C2**, and **Phase 3 — Chat, Skill, Playbook
& Traffic** are implemented. Phases 4–5 (attack graph, reports) are **planned
and not available yet**. See [`features.md`](features.md) for what is
available today and [`../dev/architecture/roadmap.md`](../dev/architecture/roadmap.md)
for the full roadmap.

Phase 3 adds persisted agent chat threads, human-in-the-loop approvals,
immutable skills, validated YAML playbooks with approval gates, findings with
evidence validation, S3-compatible evidence artifacts, and redacted append-only
traffic records with a viewer and live SSE. High-impact actions require a
matching single-use operator approval and remain blocked otherwise.

## What SEKIRA is — and is not

SEKIRA combines engagement/scope management, kill-chain and MITRE ATT&CK
mapping, LLM profiles with fallbacks, an auditable planner–executor loop,
sandboxed shell/MCP/C2 execution, and live logs/statistics.

It is **not**:

- malware or an exploit framework;
- a tool for testing systems you do not own or have written permission to test;
- an autonomous system that may act outside the engagement scope or approval
  policy.

## Next steps

- [`features.md`](features.md) — capabilities available today
- [`quickstart.md`](quickstart.md) — run SEKIRA with rootless Podman
- [`authorized-use.md`](authorized-use.md) — authorization and safety boundaries
- [`../README.md`](../README.md) — complete documentation index
