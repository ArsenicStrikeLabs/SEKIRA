# SEKIRA Overview

> **Status:** Current · **Audience:** Client · **Phase:** 0–1 · **Last verified:** 2026-12-20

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

**Phase 0 — Foundations** and **Phase 1 — Engagement, Objective & LLM** are
implemented. Phases 2–5 (sandbox execution/shell/MCP/C2, chat/skills/playbooks/
traffic, attack graph, reports) are **planned and not available yet**. See
[`features.md`](features.md) for what is available today and
[`../dev/architecture/roadmap.md`](../dev/architecture/roadmap.md) for the full
roadmap.

Phase 1 execution tools are read-only. High-impact execution remains blocked
pending approval and sandbox work in later phases.

## What SEKIRA is — and is not

SEKIRA combines engagement/scope management, kill-chain and MITRE ATT&CK
mapping, LLM profiles with fallbacks, an auditable planner–executor loop, and
live logs/statistics.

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
