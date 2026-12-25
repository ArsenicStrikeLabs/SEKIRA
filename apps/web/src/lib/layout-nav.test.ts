import { describe, expect, it } from "vitest";

import { visibleNavSections, visibleQuickActions } from "@/lib/layout-nav";
import { capabilitiesFor } from "@/lib/permissions";

function itemIds(roles: string[]): string[] {
  return visibleNavSections(roles).flatMap((section) =>
    section.groups.flatMap((group) => group.items.map((item) => item.id)),
  );
}

describe("role-based navigation visibility", () => {
  it("gives admins every workspace, library, and administration section", () => {
    const ids = itemIds(["admin"]);
    expect(ids).toContain("dashboard");
    expect(ids).toContain("audit");
    expect(ids).toContain("users");
    expect(ids).toContain("llm-profiles");
    expect(visibleQuickActions(["admin"])).toHaveLength(9);
    expect(visibleQuickActions(["admin"]).map((action) => action.id)).toContain("kill-switch");
  });

  it("keeps operators out of administration and audit surfaces", () => {
    const ids = itemIds(["operator"]);
    expect(ids).toContain("objectives");
    expect(ids).toContain("shell");
    expect(ids).not.toContain("audit");
    expect(ids).not.toContain("users");
    expect(ids).not.toContain("llm-profiles");
    expect(visibleQuickActions(["operator"])).toHaveLength(9);
    expect(visibleQuickActions(["operator"]).map((action) => action.id)).toContain("kill-switch");
  });

  it("shows viewers read-only navigation without operational actions", () => {
    const ids = itemIds(["viewer"]);
    expect(ids).toContain("findings");
    expect(ids).not.toContain("audit");
    expect(ids).not.toContain("users");
    expect(visibleQuickActions(["viewer"])).toHaveLength(0);
    expect(capabilitiesFor(["viewer"]).canWrite).toBe(false);
  });

  it("shows auditors audit navigation but no writes or administration", () => {
    const ids = itemIds(["auditor"]);
    expect(ids).toContain("audit");
    expect(ids).not.toContain("users");
    expect(visibleQuickActions(["auditor"])).toHaveLength(0);
    expect(capabilitiesFor(["auditor"]).canReadAudit).toBe(true);
    expect(capabilitiesFor(["auditor"]).canWrite).toBe(false);
  });
});
