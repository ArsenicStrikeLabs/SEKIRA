import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import type { ReactNode } from "react";
import { describe, expect, it, vi } from "vitest";

import { ReportsPage } from "@/pages/reports-page";

vi.mock("recharts", () => ({
  Bar: () => null,
  BarChart: ({ children }: { children: ReactNode }) => <div>{children}</div>,
  CartesianGrid: () => null,
  Tooltip: () => null,
  XAxis: () => null,
  YAxis: () => null,
}));

vi.mock("@/components/app-shell", () => ({
  AppShell: ({ children }: { children: ReactNode }) => <div>{children}</div>,
}));

vi.mock("@tanstack/react-router", () => ({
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
    listReports: vi.fn().mockResolvedValue([
      {
        id: "r1",
        engagement_id: "e1",
        objective_id: null,
        title: "Final report",
        format: "markdown",
        status: "ready",
        artifact_id: "a1",
        template_version: "1",
        generated_by: "u1",
        created_at: "2026-12-21T00:00:00Z",
      },
    ]),
    createReport: vi.fn().mockResolvedValue({
      id: "r2",
      engagement_id: "e1",
      objective_id: null,
      title: "Quarterly report",
      format: "pdf",
      status: "ready",
      artifact_id: "a2",
      template_version: "1",
      generated_by: "u1",
      created_at: "2026-12-21T00:00:00Z",
    }),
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

describe("Phase 5 reports page", () => {
  it("renders stored reports with an audited download link", async () => {
    render(<ReportsPage />, { wrapper: wrapperFor(authenticatedClient()) });

    expect(await screen.findByText("Final report")).toBeInTheDocument();
    const download = screen.getByRole("link", { name: /download/i });
    expect(download).toHaveAttribute("href", "/api/v1/reports/r1/download");
  });

  it("generates a selected report format", async () => {
    const { createReport } = await import("@/lib/api");
    render(<ReportsPage />, { wrapper: wrapperFor(authenticatedClient()) });
    await waitFor(() =>
      expect(screen.getByRole("button", { name: /generate/i })).toBeEnabled(),
    );

    fireEvent.change(screen.getByLabelText("Title"), {
      target: { value: "Quarterly report" },
    });
    fireEvent.change(screen.getByLabelText("Format"), {
      target: { value: "pdf" },
    });
    fireEvent.click(screen.getByRole("button", { name: /generate/i }));

    await waitFor(() =>
      expect(createReport).toHaveBeenCalledWith("e1", {
        title: "Quarterly report",
        format: "pdf",
      }),
    );
  });
});