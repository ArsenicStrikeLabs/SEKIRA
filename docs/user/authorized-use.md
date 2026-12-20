# Authorized Use & Safety Boundaries

> **Status:** Current · **Audience:** Client · **Phase:** 0–1 · **Last verified:** 2026-12-20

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

## Current safety boundaries (Phase 1)

- **Default deny:** targets must match an allow rule and not match a deny rule.
- **Read-only execution tools:** Phase 1 tools only read control-plane data and
  cannot modify scope or execute commands.
- **RBAC + membership:** global `admin`/`operator` roles are required to write,
  combined with engagement membership; `viewer`/`auditor` accounts are
  read-only.
- **Secrets:** LLM API keys are write-only and stored in OpenBao KV v2;
  PostgreSQL stores only secret references.
- **Audit:** security-relevant mutations, runs, and tool calls are recorded in
  an append-only hash-chained audit log.
- **Sandbox placeholder:** the sandbox-runner is internal-only and execution is
  disabled by default; the full gVisor/Podman/WireGuard plane is planned for
  Phase 2.

## Reporting a vulnerability

Please do **not** open a public issue for suspected vulnerabilities. Report
them privately as described in [`../../SECURITY.md`](../../SECURITY.md).

For the full developer/operator security architecture, see
[`../dev/architecture/security.md`](../dev/architecture/security.md).
