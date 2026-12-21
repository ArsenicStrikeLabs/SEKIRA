import { afterEach, describe, expect, it, vi } from "vitest";

import {
  createReport,
  listReports,
  reportDownloadPath,
} from "@/lib/api";

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

describe("Phase 5 report API helpers", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("lists reports with a bounded limit", async () => {
    const fetchMock = vi.fn().mockResolvedValue(jsonResponse([]));
    vi.stubGlobal("fetch", fetchMock);

    await listReports("e1", 20);

    expect((fetchMock.mock.calls[0] as [string])[0]).toBe(
      "/api/v1/engagements/e1/reports?limit=20",
    );
  });

  it("creates a report and exposes its audited download path", async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValue(jsonResponse({ id: "r1", format: "markdown" }, 201));
    vi.stubGlobal("fetch", fetchMock);

    await createReport("e1", {
      title: "Final report",
      format: "markdown",
      objective_id: "o1",
    });

    const [path, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(path).toBe("/api/v1/engagements/e1/reports");
    expect(init.method).toBe("POST");
    expect(JSON.parse(String(init.body))).toEqual({
      title: "Final report",
      format: "markdown",
      objective_id: "o1",
    });
    expect(reportDownloadPath("r1")).toBe("/api/v1/reports/r1/download");
  });
});