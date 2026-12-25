import { describe, expect, it } from "vitest";

import { type Engagement } from "@/lib/api";
import { buildSearchResults } from "@/lib/search-index";

const engagements: Engagement[] = [
  {
    id: "11111111-1111-4111-8111-111111111111",
    name: "Acme Red Team",
    client_name: "Acme Corp",
    status: "active",
    kill_switched_at: null,
    membership_role: "owner",
    effective_role: "owner",
    can_write: true,
  },
  {
    id: "22222222-2222-4222-8222-222222222222",
    name: "Globex Assessment",
    client_name: null,
    status: "paused",
    kill_switched_at: null,
    membership_role: "member",
    effective_role: "member",
    can_write: true,
  },
];

describe("buildSearchResults", () => {
  it("returns role-filtered pages and engagements with empty query", () => {
    const adminResults = buildSearchResults(["admin"], engagements, "");
    expect(adminResults.some((result) => result.kind === "page" && result.itemId === "users")).toBe(
      true,
    );
    expect(adminResults.some((result) => result.kind === "engagement")).toBe(true);

    const viewerResults = buildSearchResults(["viewer"], engagements, "");
    expect(viewerResults.some((result) => result.kind === "page" && result.itemId === "users")).toBe(
      false,
    );
    expect(viewerResults.some((result) => result.kind === "page" && result.itemId === "audit")).toBe(
      false,
    );
  });

  it("ranks prefix page matches ahead of context-only matches", () => {
    const results = buildSearchResults(["admin"], engagements, "find");
    const pages = results.filter((result) => result.kind === "page");
    expect(pages[0]?.label).toBe("Findings");
  });

  it("matches engagements by name, client, and status", () => {
    expect(buildSearchResults(["admin"], engagements, "acme")[0]).toMatchObject({
      kind: "engagement",
      label: "Acme Red Team",
    });
    expect(buildSearchResults(["admin"], engagements, "paused")[0]).toMatchObject({
      kind: "engagement",
      label: "Globex Assessment",
    });
  });

  it("returns an empty list when nothing matches", () => {
    expect(buildSearchResults(["admin"], engagements, "zzz-no-match")).toEqual([]);
  });

  it("keeps admin-only pages searchable for auditors only where allowed", () => {
    const auditorIds = buildSearchResults(["auditor"], [], "").flatMap((result) =>
      result.kind === "page" ? [result.itemId] : [],
    );
    expect(auditorIds).toContain("audit");
    expect(auditorIds).not.toContain("users");
  });
});
