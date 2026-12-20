# Security Policy

SEKIRA is an authorized adversary-simulation framework. Security reports and
responsible disclosure are welcome.

## Reporting a vulnerability

Please do **not** open a public issue for suspected vulnerabilities. Report them
privately through GitHub's **Security → Report a vulnerability** flow for this
repository (GitHub Security Advisory). Include:

- a concise description and impact;
- affected version/commit and configuration;
- reproduction steps or a proof of concept using synthetic/lab data only;
- any suggested mitigation.

Do not include real credentials, customer data, or engagement secrets. We will
acknowledge the report, investigate, and coordinate disclosure and a fix.

## Supported versions

This repository is pre-1.0 and tracks security fixes on the latest main branch.
There are no long-term support branches yet; deploy from a pinned commit or
release and monitor `CHANGELOG.md` for security-relevant fixes.

## Security model summary

- **Authorized scope only:** default deny outside engagement allow/deny scope
  rules. Do not use SEKIRA on systems without explicit written authorization.
- **Phase boundaries:** Phase 2 execution tools are policy- and scope-guarded
  inside isolated sandbox containers; real persistence, real data exfiltration,
  and real impact are prohibited by design. High-impact commands/tools and
  approval-requiring stages require the Phase 3 approval workflow and are
  rejected with `approval_required` until then.
- **RBAC and membership:** global `admin`/`operator` roles are required for
  writes, combined with engagement membership (`owner`/`member`); `viewer` and
  `auditor` accounts remain read-only. Kill switches require operator or
  admin; audit read/verification requires admin or auditor. Member management
  requires owner/admin and protects the last owner.
- **Secrets:** LLM API keys are write-only in the API and stored in OpenBao KV
  v2 under `openbao://kv/sekira/llm/...`; MCP credentials use only
  `openbao://kv/sekira/mcp/...` refs. PostgreSQL stores only references.
  `base_url` rejects loopback/private/link-local/metadata targets by default
  (`SEKIRA_LLM_ALLOW_PRIVATE_BASE_URLS=true` is required for local/private
  providers; metadata endpoints remain blocked). Automatic redaction scrubs
  secrets before logs, audit rows, command logs, tool results, and MCP output.
- **Scope guard:** execution targets are verified default-deny against
  engagement allow/deny rules (deny wins), DNS resolution, ports/protocols, and
  an always-blocked metadata/link-local/loopback/control-plane list; decisions
  are audited. WireGuard egress policy files exclude denied and blocked ranges.
- **Audit and integrity:** security-relevant mutations, runs, tool calls,
  shell commands, scope decisions, MCP/C2 actions, and kill switches are written
  to append-only, hash-chained audit logs with verification endpoints for
  admin/auditor; terminal objectives are immutable.
- **Isolation:** production shell/MCP containers run rootless via Podman 5 with
  gVisor `runsc`, read-only root, dropped capabilities, `no-new-privileges`,
  non-root UID, resource limits, seccomp/AppArmor profiles, and the
  internal-only sandbox network; the runtime fails closed when unavailable.
  The `sandbox-runner` placeholder remains on the internal-only network with
  execution disabled by default.
- **Production deployment:** production mode rejects placeholder secrets,
  insecure cookies, and missing trusted origins. Use TLS, strong unique secrets,
  and private network boundaries; see [`deploy/README.md`](deploy/README.md).

## Secure deployment notes

- The API and worker never expose PostgreSQL, Redis, the object store, or
  OpenBao ports; only Caddy publishes host ports.
- All API routes except login and liveness probes require an authenticated
  session. Unsafe requests require an allowlisted `Origin`; the `Host` header is
  never trusted for CSRF decisions.
- Login attempts are throttled per account/IP before Argon2 verification, and
  TOTP codes are single-use.
- Compose services run read-only, non-root, with dropped capabilities and
  resource limits; `web` and `api` are on separate networks so Caddy is the only
  API entrypoint.
- See [`docs/dev/architecture/security.md`](docs/dev/architecture/security.md),
  [`docs/dev/adr/0001-phase-0-stack-deviations.md`](docs/dev/adr/0001-phase-0-stack-deviations.md),
  and [`docs/dev/adr/0002-phase-2-execution-plane-deviations.md`](docs/dev/adr/0002-phase-2-execution-plane-deviations.md)
  for the full boundaries and tracked implementation/deviations.
- See [`docs/README.md`](docs/README.md) for the documentation index and
  [`docs/user/authorized-use.md`](docs/user/authorized-use.md) for the
  client-facing authorized-use policy.
