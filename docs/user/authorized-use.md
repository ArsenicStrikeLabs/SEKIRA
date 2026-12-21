# Authorized Use & Safety Boundaries

> **Status:** Current · **Audience:** Client · **Phase:** 0–3 · **Last verified:** 2026-12-21

SEKIRA is intended **only** for authorized adversary simulation and lab/red-team
engagements with explicit permission and a signed Rules of Engagement (RoE).

## Allowed use

- Authorized red-team and adversary-simulation engagements with explicit scope.
- Controlled lab exercises using dummy data and isolated targets.
- Security validation where the operator has written authorization for every
  target in scope.

## Prohibited use

- Accessing, testing, or attacking systems without written authorization.
- Real persistence, real data exfiltration, or real impact on production
  systems.
- Using SEKIRA as malware, a public attack service, or an exploit framework.
- Acting outside the engagement allow/deny scope rules.

## Current safety boundaries (Phase 0–3)

- **Default deny:** execution targets must match an allow rule and not match a
  deny rule; metadata/link-local/loopback and control-plane targets are always
  blocked, and guard decisions are audited.
- **Policy-guarded execution:** Phase 2 shell/MCP/C2 tools run only inside the
  isolated sandbox network with command allowlists, path restrictions, timeouts,
  output caps, rate limits, and scope verification. High-impact commands,
  approval-gated MCP tools, and approval-requiring playbook steps remain
  fail-closed until an operator grants a matching single-use approval; replayed
  or mismatched approvals are rejected.
- **Lab-only simulator:** the C2 listener/implant simulator uses synthetic dummy
  data on the sandbox network and never connects to public networks or plants
  implants on production systems.
- **Kill switch:** operators/admins can stop a shell session, C2 session, or
  entire engagement; the engagement latch blocks subsequent execution until
  reset.
- **RBAC + membership:** global `admin`/`operator` roles are required to write,
  combined with engagement membership; `viewer`/`auditor` accounts are
  read-only.
- **Secrets:** LLM API keys and MCP credentials are stored in OpenBao KV v2
  (reference-only in PostgreSQL) and redacted from logs, audit rows, command
  output, tool results, chat messages, traffic headers/previews, and finding
  evidence.
- **Audit:** security-relevant mutations, runs, tool calls, shell commands,
  scope decisions, MCP/C2 actions, and kill switches are recorded in an
  append-only hash-chained audit log with verification endpoints.
- **Sandbox runtime:** production uses rootless Podman + gVisor `runsc` with
  seccomp/AppArmor and the internal-only sandbox network, failing closed if the
  runtime is unavailable. The sandbox-runner placeholder remains internal-only
  with execution disabled by default.

## Reporting a vulnerability

Please do **not** open a public issue for suspected vulnerabilities. Report
them privately as described in [`../../SECURITY.md`](../../SECURITY.md).

For the full developer/operator security architecture, see
[`../dev/architecture/security.md`](../dev/architecture/security.md).
