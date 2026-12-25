import { render, screen } from "@testing-library/react";
import { act } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { LiveStatus } from "@/components/layout/live-status";
import { LiveStreamProvider } from "@/components/layout/live-stream";
import { FakeEventSource } from "@/test/fake-event-source";

describe("LiveStatus", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    FakeEventSource.instances = [];
    window.localStorage.clear();
  });

  it("shows connecting, live, and reconnecting states from the SSE stream", () => {
    vi.stubGlobal("EventSource", FakeEventSource);
    render(
      <LiveStreamProvider userId="test-user">
        <LiveStatus />
      </LiveStreamProvider>,
    );
    expect(screen.getByRole("status")).toHaveAttribute("data-live-status", "connecting");
    expect(FakeEventSource.instances[0]?.url).toBe("/api/v1/me/stream");

    const source = FakeEventSource.instances[0];
    act(() => {
      source?.open();
    });
    expect(screen.getByRole("status")).toHaveAttribute("data-live-status", "live");
    expect(screen.getByText("Live")).toBeInTheDocument();

    act(() => {
      source?.fail();
    });
    expect(screen.getByRole("status")).toHaveAttribute("data-live-status", "reconnecting");
  });
});
