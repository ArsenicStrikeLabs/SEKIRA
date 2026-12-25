import { fireEvent, render, screen } from "@testing-library/react";
import { act } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { LiveStreamProvider } from "@/components/layout/live-stream";
import { NotificationBell } from "@/components/layout/notification-bell";
import { FakeEventSource } from "@/test/fake-event-source";

function renderBell(onSelectEngagement = vi.fn(), onSelectNavItem = vi.fn()) {
  render(
    <LiveStreamProvider userId="test-user">
      <NotificationBell
        onSelectEngagement={onSelectEngagement}
        onSelectNavItem={onSelectNavItem}
      />
    </LiveStreamProvider>,
  );
  return { onSelectEngagement, onSelectNavItem };
}

describe("NotificationBell", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    FakeEventSource.instances = [];
    window.localStorage.clear();
  });

  it("shows an empty state and receives realtime notifications", () => {
    vi.stubGlobal("EventSource", FakeEventSource);
    renderBell();

    fireEvent.click(screen.getByRole("button", { name: "Notifications" }));
    expect(screen.getByText(/You're all caught up/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Notifications" }));

    const source = FakeEventSource.instances[0];
    act(() => {
      source?.emit(
        "approval.requested",
        {
          v: 1,
          type: "approval.requested",
          ts: "2026-12-25T10:00:00.000Z",
          engagement_id: "11111111-1111-4111-8111-111111111111",
          data: { approval_id: "a1", risk_level: "high" },
        },
        "42",
      );
    });

    expect(screen.getByRole("button", { name: "Notifications (1 unread)" })).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Notifications (1 unread)" }));
    expect(screen.getByText("Approval requested")).toBeInTheDocument();
    expect(screen.getByText(/risk high/)).toBeInTheDocument();
  });

  it("marks notifications read, clears them, and navigates on item click", () => {
    vi.stubGlobal("EventSource", FakeEventSource);
    const onSelectEngagement = vi.fn();
    const onSelectNavItem = vi.fn();
    renderBell(onSelectEngagement, onSelectNavItem);

    const source = FakeEventSource.instances[0];
    act(() => {
      source?.emit(
        "approval.decided",
        {
          v: 1,
          type: "approval.decided",
          ts: "2026-12-25T10:01:00.000Z",
          engagement_id: "11111111-1111-4111-8111-111111111111",
          data: { approval_id: "a1", status: "approved" },
        },
        "43",
      );
    });

    fireEvent.click(screen.getByRole("button", { name: "Notifications (1 unread)" }));
    fireEvent.click(screen.getByRole("button", { name: /Approval approved/ }));
    expect(onSelectEngagement).toHaveBeenCalledWith("11111111-1111-4111-8111-111111111111");
    expect(onSelectNavItem).toHaveBeenCalledWith("approvals");

    fireEvent.click(screen.getByRole("button", { name: "Notifications" }));
    expect(screen.getByText("Approval approved")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Clear" }));
    expect(screen.getByText(/You're all caught up/)).toBeInTheDocument();
  });
});
