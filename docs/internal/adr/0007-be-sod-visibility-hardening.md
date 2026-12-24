# ADR-0007: Backend Separation-of-Duties, Self-Service Auth, and Visibility Hardening

- Status: Accepted
- Date: 2026-12-24
- Context: Backend RBAC/CRUD/self-action audit for collaborative adversary
  teams. Global roles (`admin`, `operator`, `auditor`, `viewer`) and
  engagement membership roles (`owner`, `member`, `viewer`) overlapped in ways
  that allowed self-approval, stale execution gates, ambiguous global config
  visibility, and cross-engagement invalidation identifiers. Scope is backend
  only; the frontend is intentionally untouched.

## Decision

1. **Self-service credentials and sessions:** add `PATCH /me/password`,
   `POST /me/totp/rotate`, `GET /me/sessions`, and
   `DELETE /me/sessions/{session_id}`. Password changes and TOTP rotation
   require current-credential verification, revoke all other sessions, and
   return a fresh TOTP secret/URI. Admin recovery is provided by
   `POST /users/{id}/totp-reset` and `DELETE /users/{id}/sessions`. All
   actions are audit-logged without exposing secrets.
2. **Approval separation of duties:** normalize requester identity into
   `Approval.requested_by`/`requested_by_actor` when approvals are created
   (including shell approvals). `decide_approval` rejects self-decisions with
   `403 self_approval_forbidden`; approval decisions are limited to engagement
   owners or global admins via `EngagementAccess.can_decide_approval`.
3. **Per-action execution gates:** shell execution (REST, PTY, C2 shell), C2
   check-in, persistence installation, and PTY connection authentication
   revalidate `engagement_for_activity` and
   `ensure_engagement_ready_for_execution` (status, authorized period, RoE,
   owner, company/target/allow-list scope, and kill switch).
4. **Effective engagement permissions:** `EngagementOut` exposes
   `effective_role` (`admin` for global admins, otherwise membership role) and
   `can_write` derived from `EngagementAccess`. `can_write` requires admin
   bypass or global `{admin, operator}` plus membership `{owner, member}`;
   global `auditor`/`viewer` remain read-only regardless of membership rows.
5. **Visibility and write boundaries:**
   - Global LLM profiles are admin-only for list/get, matching global MCP
     server configuration; engagement-scoped profiles stay member-visible.
   - `/health/ready` requires admin or auditor.
   - `/audit-logs/archive` requires admin; auditors retain audit log
     list/verify access but cannot create archive artifacts.
   - Report generation explicitly requires an operator/admin role plus
     engagement write access; auditors and viewers remain read-only.
6. **`resource.changed` ACL and anonymization:** mutations under
   `/engagements/{id}/...` publish `resource.changed` with `engagement_id` so
   SSE ACL limits delivery to that engagement's members and admins
   (`StreamScope.all_engagements` for admins). Global mutations remain visible
   to all authenticated sessions for invalidation but omit `resource_id` to
   avoid leaking identifiers of resources the recipient cannot access.

## Consequences

- Positive: self-approval and self-decision are impossible through both the
  HTTP and service layers; authorization combines global and membership roles
  predictably; long-lived sessions cannot bypass engagement lifecycle gates;
  global administrative configuration is not exposed to read-only roles;
  cross-engagement resource UUIDs are not broadcast globally.
- Negative: clients and tests that relied on a single admin approving their
  own high-impact action must use a separate approver; non-admin roles no
  longer list/read global LLM profiles; auditors can no longer archive audit
  logs; viewers/operators receive `403` from `/health/ready`; global
  `resource.changed` payloads carry `resource_id: null`.
- Out of scope: frontend permission checks and UI flows; this ADR documents
  backend enforcement only.
