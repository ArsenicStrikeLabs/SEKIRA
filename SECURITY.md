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
- **Phase boundaries:** Phase 1 execution tools are read-only; real persistence,
  real data exfiltration, and real impact are prohibited by design. High-impact
  stages require approval support that is not enabled in Phase 1.
- **RBAC and membership:** global `admin`/`operator` roles are required for
  writes, combined with engagement membership (`owner`/`member`); `viewer` and
  `auditor` accounts remain read-only. Member management requires owner/admin
  and protects the last owner.
- **Secrets:** LLM API keys are write-only in the API and stored in OpenBao KV
  v2 under `openbao://kv/sekira/llm/...`; PostgreSQL stores only references.
  `base_url` rejects loopback/private/link-local/metadata targets by default
  (`SEKIRA_LLM_ALLOW_PRIVATE_BASE_URLS=true` is required for local/private
  providers; metadata endpoints remain blocked).
- **Audit and integrity:** security-relevant mutations, runs, and tool calls are
  written to append-only, hash-chained audit logs; terminal objectives are
  immutable.
- **Isolation:** the sandbox-runner sits on an internal-only network with no
  control-plane credentials, read-only root filesystem, dropped capabilities,
  and execution disabled by default.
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
- See [`docs/dev/architecture/security.md`](docs/dev/architecture/security.md)
  and [`docs/dev/adr/0001-phase-0-stack-deviations.md`](docs/dev/adr/0001-phase-0-stack-deviations.md)
  for the full boundaries and tracked dependency deviations.
- See [`docs/README.md`](docs/README.md) for the documentation index and
  [`docs/user/authorized-use.md`](docs/user/authorized-use.md) for the
  client-facing authorized-use policy.
