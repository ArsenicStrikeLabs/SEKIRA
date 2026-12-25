import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

const routerMock = vi.hoisted(() => ({
  navigate: vi.fn(),
  invalidate: vi.fn(),
}));

vi.mock("@tanstack/react-router", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@tanstack/react-router")>();
  return {
    ...actual,
    useRouter: () => routerMock,
  };
});

import { ErrorPage } from "@/router";

describe("ErrorPage", () => {
  beforeEach(() => {
    routerMock.navigate.mockReset().mockResolvedValue(undefined);
    routerMock.invalidate.mockReset().mockResolvedValue(undefined);
  });

  it("resets the error boundary, queries, and router on Try again", async () => {
    const reset = vi.fn();
    const queryClient = new QueryClient();
    const resetQueries = vi.spyOn(queryClient, "resetQueries");

    render(
      <QueryClientProvider client={queryClient}>
        <ErrorPage error={new Error("boom")} reset={reset} />
      </QueryClientProvider>,
    );

    expect(screen.getByText("Something went wrong")).toBeInTheDocument();
    expect(screen.getByText("boom")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Try again" }));

    expect(reset).toHaveBeenCalledTimes(1);
    expect(resetQueries).toHaveBeenCalledTimes(1);
    expect(routerMock.navigate).toHaveBeenCalledWith({ to: "/" });
    await waitFor(() => expect(routerMock.invalidate).toHaveBeenCalledTimes(1));
  });
});
