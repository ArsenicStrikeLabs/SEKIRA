import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import type { ReactNode } from "react";
import { describe, expect, it, vi } from "vitest";

import { GraphPage } from "@/pages/graph-page";
import { KillchainPage } from "@/pages/killchain-page";

vi.mock("@xyflow/react", () => ({
  ReactFlow: ({ nodes }: { nodes: unknown[] }) => (
    <div data-testid="react-flow">{nodes.length} nodes</div>
  ),
  Background: () => null,
  Controls: () => null,
  MiniMap: () => null,
}));

vi.mock("@/components/app-shell", () => ({
  AppShell: ({ children }: { children: ReactNode }) => <div>{children}</div>,
}));

vi.mock("@tanstack/react-router", () => ({
  Link: ({ children }: { children: ReactNode }) => <span>{children}</span>,
  useNavigate: () => vi.fn(),
  useParams: () => ({ engagementId: "e1" }),
}));

const streamMock = vi.hoisted(() => vi.fn((_url: string) => "live"));

vi.mock("@/lib/use-event-stream", () => ({
  useEventStream: streamMock,
}));

const fixtures = vi.hoisted(() => {
const graphNode = {
  id: "n-entry",
  engagement_id: "e1",
  company_id: "c1",
  kind: "entry_point",
  label: "Entry",
  properties: { key: "entry", target: "dummy.lab.test" },
  confidence: 1,
  source: "manual",
  evidence_artifact_id: null,
  first_seen: "2026-12-21T00:00:00Z",
  last_seen: "2026-12-21T00:00:00Z",
};

const objectiveNode = {
  ...graphNode,
  id: "n-objective",
  kind: "objective",
  label: "Objective",
  properties: { key: "objective:1", objective_id: "o1" },
};

const edge = {
  id: "edge-1",
  engagement_id: "e1",
  src_node_id: "n-entry",
  dst_node_id: "n-objective",
  kind: "supports_objective",
  properties: {},
  confidence: 0.8,
  source: "manual",
  evidence_artifact_id: null,
  first_seen: "2026-12-21T00:00:00Z",
  last_seen: "2026-12-21T00:00:00Z",
};

const snapshot = {
  id: "s1",
  engagement_id: "e1",
  reason: "baseline",
  stats: { nodes: 2, edges: 1 },
  created_by: "u1",
  created_at: "2026-12-21T00:00:00Z",
};
  return { graphNode, objectiveNode, edge, snapshot };
});

vi.mock("@/lib/api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/api")>();
  return {
    ...actual,
    getEngagement: vi.fn().mockResolvedValue({
      id: "e1",
      name: "Audit Engagement",
      membership_role: "owner",
    }),
    getGraph: vi.fn().mockResolvedValue({
      nodes: [fixtures.graphNode, fixtures.objectiveNode],
      edges: [fixtures.edge],
      stats: { nodes: 2, edges: 1 },
      total_nodes: 700,
      truncated: true,
    }),
    getGraphPaths: vi.fn().mockResolvedValue({
      paths: [
        {
          start_node_id: "n-entry",
          objective_node_id: "n-objective",
          node_ids: ["n-entry", "n-objective"],
          edge_ids: ["edge-1"],
          depth: 1,
          confidence: 0.8,
          score: 0.8,
          stages: ["reconnaissance", "collection"],
          techniques: ["T1595"],
          hypothesis: false,
        },
      ],
      max_depth: 10,
      start_node_id: null,
      objective_node_id: null,
      company_id: null,
    }),
    listGraphSnapshots: vi.fn().mockResolvedValue([fixtures.snapshot]),
    createGraphSnapshot: vi.fn().mockResolvedValue(fixtures.snapshot),
    getGraphSnapshotDiff: vi.fn().mockResolvedValue({
      snapshot_id: "s1",
      against_snapshot_id: null,
      nodes: { added: [], removed: [], changed: [] },
      edges: { added: [], removed: [], changed: ["edge-1"] },
      stats: {
        nodes: { base: 2, target: 2 },
        edges: { base: 1, target: 1 },
      },
    }),
    getKillchainCoverage: vi.fn().mockResolvedValue({
      stages: [
        {
          order: 1,
          stage: "reconnaissance",
          tactic: "TA0043",
          tactic_name: "Reconnaissance",
          requires_critical_approval: false,
          objective_count: 1,
          event_count: 1,
          succeeded: 1,
          failed: 0,
          planned: 0,
          running: 0,
          blocked: 0,
          skipped: 0,
          latest_event_at: "2026-12-21T00:00:00Z",
        },
        {
          order: 2,
          stage: "discovery",
          tactic: "TA0007",
          tactic_name: "Discovery",
          requires_critical_approval: false,
          objective_count: 0,
          event_count: 1,
          succeeded: 0,
          failed: 0,
          planned: 0,
          running: 1,
          blocked: 0,
          skipped: 0,
          latest_event_at: "2026-12-21T00:00:00Z",
        },
      ],
    }),
    listKillchainEvents: vi.fn().mockResolvedValue([
      {
        id: "k1",
        engagement_id: "e1",
        run_id: null,
        objective_id: "o1",
        stage: "discovery",
        from_stage: "reconnaissance",
        to_stage: "discovery",
        tactic: "TA0007",
        technique: "T1046",
        status: "running",
        evidence: { reason: "operator re-plan" },
        created_at: "2026-12-21T00:00:00Z",
      },
    ]),
    getAttackMatrix: vi.fn().mockResolvedValue({
      tactics: [
        {
          order: 1,
          stage: "reconnaissance",
          tactic: "TA0043",
          tactic_name: "Reconnaissance",
          requires_critical_approval: false,
          technique_count: 2,
          tested_count: 1,
          succeeded: 1,
          failed: 0,
          objective_count: 1,
          techniques: [
            {
              tactic: "TA0043",
              technique: "T1595",
              name: "Active Scanning",
              parent: null,
              url: "https://attack.mitre.org/techniques/T1595",
              objective_count: 1,
              finding_count: 0,
              planned: 0,
              running: 0,
              succeeded: 1,
              failed: 0,
              blocked: 0,
              skipped: 0,
              tested: 1,
              not_tested: false,
            },
            {
              tactic: "TA0043",
              technique: "T1592",
              name: "Gather Victim Host Information",
              parent: null,
              url: "https://attack.mitre.org/techniques/T1592",
              objective_count: 0,
              finding_count: 0,
              planned: 0,
              running: 0,
              succeeded: 0,
              failed: 0,
              blocked: 0,
              skipped: 0,
              tested: 0,
              not_tested: true,
            },
          ],
        },
      ],
      totals: { techniques: 2, tested: 1, succeeded: 1, failed: 0 },
    }),
    listObjectives: vi.fn().mockResolvedValue([
      {
        id: "o1",
        engagement_id: "e1",
        company_id: null,
        finding_id: null,
        c2_session_id: null,
        title: "Prove collection",
        description: null,
        target_stage: "collection",
        attack_tactic: "TA0009",
        attack_technique: null,
        success_criteria: [],
        constraints: [],
        risk_level: "medium",
        status: "draft",
        created_by: null,
        created_at: "2026-12-21T00:00:00Z",
        updated_at: "2026-12-21T00:00:00Z",
      },
    ]),
    transitionKillchain: vi
      .fn()
      .mockResolvedValue({
        from_stage: "reconnaissance",
        to_stage: "discovery",
      }),
  };
});

function wrapperFor(queryClient: QueryClient) {
  return function Wrapper({ children }: { children: ReactNode }) {
    return (
      <QueryClientProvider client={queryClient}>{children}</QueryClientProvider>
    );
  };
}

function authenticatedClient(roles = ["admin"]): QueryClient {
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  queryClient.setQueryData(["me"], {
    id: "u1",
    email: "operator@example.com",
    roles,
    is_active: true,
    created_at: "2026-12-21T00:00:00Z",
  });
  return queryClient;
}

describe("Attack graph and kill-chain pages", () => {
  it("renders graph truncation, finds paths, and shows edge diffs", async () => {
    const { getGraphPaths, getGraphSnapshotDiff, listGraphSnapshots } =
      await import("@/lib/api");
    render(<GraphPage />, { wrapper: wrapperFor(authenticatedClient()) });
    expect(
      await screen.findByRole("heading", { name: "Attack Graph" }),
    ).toBeInTheDocument();
    expect(
      await screen.findByText(/Showing the first 2 of 700 nodes/),
    ).toBeInTheDocument();
    expect(screen.getByTestId("react-flow")).toHaveTextContent("2 nodes");
    await waitFor(() => expect(listGraphSnapshots).toHaveBeenCalledWith("e1"));

    fireEvent.click(screen.getByRole("button", { name: "Find paths" }));
    await waitFor(() => expect(getGraphPaths).toHaveBeenCalled());
    expect(
      await screen.findByText(/reconnaissance → collection/),
    ).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Diff" }));
    await waitFor(() =>
      expect(getGraphSnapshotDiff).toHaveBeenCalledWith("e1", "s1", undefined),
    );
    expect(
      await screen.findByText(/changed edges: edge-1/),
    ).toBeInTheDocument();
  });

  it("hides snapshot capture for read-only viewers", async () => {
    const { getEngagement } = await import("@/lib/api");
    vi.mocked(getEngagement).mockResolvedValueOnce({
      id: "e1",
      name: "Audit Engagement",
      membership_role: "viewer",
    } as never);
    render(<GraphPage />, {
      wrapper: wrapperFor(authenticatedClient(["viewer"])),
    });
    expect(
      await screen.findByRole("heading", { name: "Attack Graph" }),
    ).toBeInTheDocument();
    expect(screen.queryByLabelText("Snapshot reason")).not.toBeInTheDocument();
  });

  it("renders kill-chain board, matrix, and operator transition form", async () => {
    const { transitionKillchain } = await import("@/lib/api");
    streamMock.mockClear();
    render(<KillchainPage />, { wrapper: wrapperFor(authenticatedClient()) });
    expect(String(streamMock.mock.calls[0]?.[0])).toContain("finding.updated");
    expect(String(streamMock.mock.calls[0]?.[0])).toContain("graph.updated");
    expect(
      await screen.findByRole("heading", {
        name: "Adaptive Kill Chain & ATT&CK Coverage",
      }),
    ).toBeInTheDocument();
    expect(await screen.findByText("run 1")).toBeInTheDocument();
    expect(await screen.findByText("Active Scanning")).toBeInTheDocument();
    expect(screen.getByText("not tested")).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText("Transition objective"), {
      target: { value: "o1" },
    });
    fireEvent.change(screen.getByLabelText("Transition stage"), {
      target: { value: "discovery" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Transition" }));
    await waitFor(() =>
      expect(transitionKillchain).toHaveBeenCalledWith("e1", {
        objective_id: "o1",
        to_stage: "discovery",
      }),
    );
  });
});
