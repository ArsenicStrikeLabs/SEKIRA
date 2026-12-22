import { afterEach, describe, expect, it, vi } from "vitest";

import {
  getAttackMatrix,
  getGraph,
  getGraphPaths,
  getGraphSnapshotDiff,
  getKillchainCoverage,
  listGraphSnapshots,
  listKillchainEvents,
  transitionKillchain,
} from "@/lib/api";

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

describe("Attack graph and kill-chain API helpers", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("builds graph filter query strings", async () => {
    const fetchMock = vi.fn().mockResolvedValue(
      jsonResponse({
        nodes: [],
        edges: [],
        stats: { nodes: 0, edges: 0 },
        total_nodes: 0,
        truncated: false,
      }),
    );
    vi.stubGlobal("fetch", fetchMock);

    await getGraph("e1", {
      kind: "host",
      source: "agent",
      min_confidence: 0.5,
      stage: "discovery",
      technique: "T1046",
      company_id: "c1",
    });

    expect((fetchMock.mock.calls[0] as [string])[0]).toBe(
      "/api/v1/engagements/e1/graph?kind=host&source=agent&min_confidence=0.5&stage=discovery&technique=T1046&company_id=c1",
    );
  });

  it("builds attack-path and snapshot-diff queries", async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(
        jsonResponse({
          paths: [],
          max_depth: 10,
          start_node_id: null,
          objective_node_id: null,
          company_id: null,
        }),
      )
      .mockResolvedValueOnce(
        jsonResponse({ snapshot_id: "s1", against_snapshot_id: "s2", nodes: {}, edges: {}, stats: {} }),
      );
    vi.stubGlobal("fetch", fetchMock);

    await getGraphPaths("e1", { start: "n1", objective: "n2", company_id: "c1", max_depth: 4 });
    await getGraphSnapshotDiff("e1", "s1", "s2");

    expect((fetchMock.mock.calls[0] as [string])[0]).toBe(
      "/api/v1/engagements/e1/graph/paths?start=n1&objective=n2&company_id=c1&max_depth=4",
    );
    expect((fetchMock.mock.calls[1] as [string])[0]).toBe(
      "/api/v1/engagements/e1/graph/snapshots/s1/diff?against=s2",
    );
  });

  it("limits snapshot listing", async () => {
    const fetchMock = vi.fn().mockResolvedValue(jsonResponse([]));
    vi.stubGlobal("fetch", fetchMock);

    await listGraphSnapshots("e1", 20);

    expect((fetchMock.mock.calls[0] as [string])[0]).toBe(
      "/api/v1/engagements/e1/graph/snapshots?limit=20",
    );
  });

  it("records operator kill-chain transitions", async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValue(jsonResponse({ id: "k1", to_stage: "discovery" }, 201));
    vi.stubGlobal("fetch", fetchMock);

    await transitionKillchain("e1", {
      objective_id: "o1",
      to_stage: "discovery",
      attack_technique: "T1046",
      reason: "operator re-plan",
      approval_id: "a1",
    });

    const [path, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(path).toBe("/api/v1/engagements/e1/killchain/transition");
    expect(init.method).toBe("POST");
    expect(JSON.parse(String(init.body))).toEqual({
      objective_id: "o1",
      to_stage: "discovery",
      attack_technique: "T1046",
      reason: "operator re-plan",
      approval_id: "a1",
    });
  });

  it("loads kill-chain coverage, events, and ATT&CK matrix", async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(jsonResponse({ stages: [] }))
      .mockResolvedValueOnce(jsonResponse([]))
      .mockResolvedValueOnce(jsonResponse({ tactics: [], totals: {} }));
    vi.stubGlobal("fetch", fetchMock);

    await getKillchainCoverage("e1");
    await listKillchainEvents("e1", { objective_id: "o1", status: "running", limit: 10 });
    await getAttackMatrix("e1");

    expect((fetchMock.mock.calls[0] as [string])[0]).toBe(
      "/api/v1/engagements/e1/killchain",
    );
    expect((fetchMock.mock.calls[1] as [string])[0]).toBe(
      "/api/v1/engagements/e1/killchain/events?objective_id=o1&status=running&limit=10",
    );
    expect((fetchMock.mock.calls[2] as [string])[0]).toBe(
      "/api/v1/engagements/e1/attack-matrix",
    );
  });
});
