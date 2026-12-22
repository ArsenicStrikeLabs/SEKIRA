import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import type { ReactNode } from "react";
import { describe, expect, it, vi } from "vitest";

import { SkillsPage } from "@/pages/skills-page";
import { TrafficPage } from "@/pages/traffic-page";

vi.mock("@/components/app-shell", () => ({
  AppShell: ({ children }: { children: ReactNode }) => <div>{children}</div>,
}));

vi.mock("@tanstack/react-router", () => ({
  Link: ({ children }: { children: ReactNode }) => <span>{children}</span>,
  useNavigate: () => vi.fn(),
  useParams: () => ({ engagementId: "e1" }),
}));

vi.mock("@/lib/use-event-stream", () => ({
  useEventStream: () => "live",
}));

vi.mock("@/lib/api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/api")>();
  return {
    ...actual,
    getEngagement: vi.fn().mockResolvedValue({
      id: "e1",
      name: "Audit Engagement",
      membership_role: "owner",
    }),
    listSkills: vi.fn().mockResolvedValue([
      {
        id: "s1",
        slug: "first-skill",
        name: "First Skill",
        description: null,
        risk_level: "low",
        tags: [],
        created_by: null,
        created_at: "2026-12-21T00:00:00Z",
        updated_at: "2026-12-21T00:00:00Z",
        latest_version: null,
      },
    ]),
    listSkillVersions: vi.fn().mockResolvedValue([
      {
        id: "v1",
        skill_id: "s1",
        version: "1.0.0",
        manifest: {},
        content: "# v1",
        checksum: "a".repeat(64),
        created_at: "2026-12-21T00:00:00Z",
      },
    ]),
    listTraffic: vi.fn().mockResolvedValue([
      {
        id: 7,
        engagement_id: "e1",
        run_id: "run-12345678",
        tool_call_id: null,
        c2_session_id: null,
        finding_id: "finding-12345678",
        kind: "http",
        method: "GET",
        host: "dummy.lab.test",
        path: "/login?token=[REDACTED]",
        status_code: 401,
        request_size: 10,
        response_size: 20,
        duration_ms: 5,
        started_at: "2026-12-21T00:00:00Z",
        request_headers: { "X-Test": "yes" },
        response_headers: { "Set-Cookie": "[REDACTED]" },
        req_artifact_id: "artifact-req",
        resp_artifact_id: null,
        pcap_artifact_id: null,
        metadata: {
          request_preview: "username=admin",
          response_preview: "invalid credentials",
        },
      },
    ]),
    getTrafficRecord: vi.fn().mockResolvedValue({
      id: 7,
      engagement_id: "e1",
      run_id: "run-12345678",
      tool_call_id: null,
      c2_session_id: null,
      finding_id: "finding-12345678",
      kind: "http",
      method: "GET",
      host: "dummy.lab.test",
      path: "/login?token=[REDACTED]",
      status_code: 401,
      request_size: 10,
      response_size: 20,
      duration_ms: 5,
      started_at: "2026-12-21T00:00:00Z",
      request_headers: { "X-Test": "yes" },
      response_headers: { "Set-Cookie": "[REDACTED]" },
      req_artifact_id: "artifact-req",
      resp_artifact_id: null,
      pcap_artifact_id: null,
      metadata: {
        request_preview: "username=admin",
        response_preview: "invalid credentials",
      },
    }),
    listArtifacts: vi.fn().mockResolvedValue([]),
  };
});

function wrapperFor(queryClient: QueryClient) {
  return function Wrapper({ children }: { children: ReactNode }) {
    return <QueryClientProvider client={queryClient}>{children}</QueryClientProvider>;
  };
}

function authenticatedClient(): QueryClient {
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  queryClient.setQueryData(["me"], {
    id: "u1",
    email: "operator@example.com",
    roles: ["admin"],
    is_active: true,
    created_at: "2026-12-21T00:00:00Z",
  });
  return queryClient;
}

describe("Workflow pages", () => {
  it("autoloads versions for the first skill", async () => {
    const { listSkillVersions } = await import("@/lib/api");
    render(<SkillsPage />, { wrapper: wrapperFor(authenticatedClient()) });
    await waitFor(() => expect(listSkillVersions).toHaveBeenCalledWith("s1"));
    expect((await screen.findAllByText("First Skill")).length).toBeGreaterThan(0);
  });

  it("shows traffic correlations, headers, and previews in the detail panel", async () => {
    const { getTrafficRecord } = await import("@/lib/api");
    render(<TrafficPage />, { wrapper: wrapperFor(authenticatedClient()) });
    fireEvent.click(await screen.findByRole("button", { name: /details/i }));
    await waitFor(() => expect(getTrafficRecord).toHaveBeenCalledWith(7));
    expect(await screen.findByText(/Request headers/i)).toBeInTheDocument();
    expect(screen.getByText(/run-12345678/i)).toBeInTheDocument();
    expect(screen.getAllByText(/username=admin/i).length).toBeGreaterThan(0);
    expect(screen.getAllByText(/invalid credentials/i).length).toBeGreaterThan(0);
  });
});
