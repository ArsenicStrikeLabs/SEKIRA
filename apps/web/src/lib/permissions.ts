/**
 * Frontend RBAC helpers.
 *
 * Global roles come from `GET /api/v1/me`. Engagement membership is resolved
 * later from the selected engagement (`can_write`, `effective_role`), so these
 * helpers intentionally describe only the global capability floor.
 */
export const ROLES = ["admin", "operator", "viewer", "auditor"] as const;

export type Role = (typeof ROLES)[number];

const ROLE_SET: ReadonlySet<string> = new Set(ROLES);

export function knownRoles(roles: readonly string[]): Role[] {
  return roles.filter((role): role is Role => ROLE_SET.has(role));
}

export function hasAnyRole(
  roles: readonly string[],
  allowed: readonly Role[] | undefined,
): boolean {
  if (!allowed || allowed.length === 0) {
    return true;
  }
  const present = new Set(knownRoles(roles));
  return allowed.some((role) => present.has(role));
}

export interface Capabilities {
  isAdmin: boolean;
  isOperator: boolean;
  isViewer: boolean;
  isAuditor: boolean;
  /** Global write/operator capability; engagement `can_write` narrows this. */
  canWrite: boolean;
  /** Operational actions such as shell, C2, approvals, and kill switch. */
  canOperate: boolean;
  /** Admin or engagement owner can decide approvals. */
  canApprove: boolean;
  canReadAudit: boolean;
  canAdmin: boolean;
  canManageLibrary: boolean;
}

export function capabilitiesFor(roles: readonly string[]): Capabilities {
  const present = new Set(knownRoles(roles));
  const isAdmin = present.has("admin");
  const isOperator = present.has("operator");
  return {
    isAdmin,
    isOperator,
    isViewer: present.has("viewer"),
    isAuditor: present.has("auditor"),
    canWrite: isAdmin || isOperator,
    canOperate: isAdmin || isOperator,
    canApprove: isAdmin || isOperator,
    canReadAudit: isAdmin || present.has("auditor"),
    canAdmin: isAdmin,
    canManageLibrary: isAdmin || isOperator,
  };
}
