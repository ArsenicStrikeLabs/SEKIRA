import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

import { KillSwitchDialog } from "@/components/layout/kill-switch-dialog";
import { type Engagement } from "@/lib/api";

const engagement: Engagement = {
  id: "11111111-1111-4111-8111-111111111111",
  name: "Acme Red Team",
  client_name: "Acme Corp",
  status: "active",
  kill_switched_at: null,
  membership_role: "owner",
  effective_role: "owner",
  can_write: true,
};

describe("KillSwitchDialog", () => {
  it("requires acknowledgement before confirming", () => {
    const onConfirm = vi.fn();
    const onCancel = vi.fn();
    render(
      <KillSwitchDialog
        open
        engagement={engagement}
        pending={false}
        error={null}
        onCancel={onCancel}
        onConfirm={onConfirm}
      />,
    );

    const confirm = screen.getByRole("button", { name: "Activate Kill Switch" });
    expect(confirm).toBeDisabled();
    fireEvent.click(screen.getByRole("checkbox"));
    expect(confirm).toBeEnabled();
    fireEvent.click(confirm);
    expect(onConfirm).toHaveBeenCalledTimes(1);
    expect(onCancel).not.toHaveBeenCalled();
  });

  it("cancels via button and Escape", () => {
    const onCancel = vi.fn();
    render(
      <KillSwitchDialog
        open
        engagement={engagement}
        pending={false}
        error={null}
        onCancel={onCancel}
        onConfirm={vi.fn()}
      />,
    );
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(onCancel).toHaveBeenCalledTimes(1);
    fireEvent.keyDown(document, { key: "Escape" });
    expect(onCancel).toHaveBeenCalledTimes(2);
  });

  it("blocks activation when no engagement is selected", () => {
    render(
      <KillSwitchDialog
        open
        engagement={null}
        pending={false}
        error={null}
        onCancel={vi.fn()}
        onConfirm={vi.fn()}
      />,
    );
    expect(screen.getByText(/No engagement is selected/)).toBeInTheDocument();
    expect(screen.queryByRole("checkbox")).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Activate Kill Switch" })).toBeDisabled();
  });
});
