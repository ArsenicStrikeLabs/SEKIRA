import { afterEach, describe, expect, it, vi } from "vitest";

import {
  artifactDownloadPath,
  createPlaybook,
  decideApproval,
  listApprovals,
  listTraffic,
  postThreadMessage,
  runPlaybook,
  uploadArtifact,
} from "@/lib/api";

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

describe("Workflow API helpers", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("posts chat messages to the thread endpoint", async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValue(jsonResponse({ id: 1, thread_id: "t1", role: "user", content: "hi" }, 201));
    vi.stubGlobal("fetch", fetchMock);

    await postThreadMessage("t1", { role: "user", content: "hi" });

    const [path, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(path).toBe("/api/v1/threads/t1/messages");
    expect(init.method).toBe("POST");
    expect(JSON.parse(String(init.body))).toEqual({ role: "user", content: "hi" });
  });

  it("filters approvals by status", async () => {
    const fetchMock = vi.fn().mockResolvedValue(jsonResponse([]));
    vi.stubGlobal("fetch", fetchMock);

    await listApprovals("e1", "pending");

    expect((fetchMock.mock.calls[0] as [string])[0]).toBe(
      "/api/v1/engagements/e1/approvals?status=pending",
    );
  });

  it("sends approval decisions", async () => {
    const fetchMock = vi.fn().mockResolvedValue(jsonResponse({ id: "a1", status: "approved" }));
    vi.stubGlobal("fetch", fetchMock);

    await decideApproval("a1", { decision: "approved", reason: "authorized" });

    const [path, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(path).toBe("/api/v1/approvals/a1/decide");
    expect(JSON.parse(String(init.body))).toEqual({
      decision: "approved",
      reason: "authorized",
    });
  });

  it("creates and runs playbooks", async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(jsonResponse({ id: "p1", slug: "recon", version: 1 }, 201))
      .mockResolvedValueOnce(jsonResponse({ id: "r1", status: "succeeded" }, 201));
    vi.stubGlobal("fetch", fetchMock);

    await createPlaybook({ yaml: "id: recon\nsteps: []", replace: true });
    await runPlaybook("e1", "recon", { inputs: { target: "dummy.lab.test" } });

    expect((fetchMock.mock.calls[0] as [string])[0]).toBe("/api/v1/playbooks");
    const [runPath, runInit] = fetchMock.mock.calls[1] as [string, RequestInit];
    expect(runPath).toBe("/api/v1/engagements/e1/playbooks/recon/run");
    expect(JSON.parse(String(runInit.body))).toEqual({
      inputs: { target: "dummy.lab.test" },
    });
  });

  it("builds traffic filter query strings and artifact paths", async () => {
    const fetchMock = vi.fn().mockResolvedValue(jsonResponse([]));
    vi.stubGlobal("fetch", fetchMock);

    await listTraffic("e1", { host: "dummy.lab.test", method: "POST", kind: "" });

    expect((fetchMock.mock.calls[0] as [string])[0]).toBe(
      "/api/v1/engagements/e1/traffic?host=dummy.lab.test&method=POST",
    );
    expect(artifactDownloadPath("a1")).toBe("/api/v1/artifacts/a1/download");
  });

  it("uploads base64 artifacts", async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValue(jsonResponse({ id: "a1", filename: "evidence.txt" }, 201));
    vi.stubGlobal("fetch", fetchMock);

    await uploadArtifact("e1", {
      filename: "evidence.txt",
      content_type: "text/plain",
      content_base64: "aGVsbG8=",
    });

    const [path, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(path).toBe("/api/v1/engagements/e1/artifacts");
    expect(JSON.parse(String(init.body))).toEqual({
      filename: "evidence.txt",
      content_type: "text/plain",
      content_base64: "aGVsbG8=",
    });
  });
});
