import { fireEvent, render, screen } from "@testing-library/react";
import { HeartHandshake } from "lucide-react";
import { describe, expect, it, vi } from "vitest";

import { ConfirmDialog } from "@/components/layout/confirm-dialog";
import { DonateButton } from "@/components/layout/donate-button";

describe("ConfirmDialog", () => {
  it("supports confirm, cancel, and Escape", () => {
    const onConfirm = vi.fn();
    const onCancel = vi.fn();
    render(
      <ConfirmDialog
        open
        icon={HeartHandshake}
        eyebrow="External link"
        title="Continue to Ko-fi?"
        description="Open external donation page."
        confirmLabel="Continue to Ko-fi"
        onCancel={onCancel}
        onConfirm={onConfirm}
      />,
    );
    expect(screen.getByRole("dialog")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Continue to Ko-fi" }));
    expect(onConfirm).toHaveBeenCalledTimes(1);
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(onCancel).toHaveBeenCalledTimes(1);
    fireEvent.keyDown(document, { key: "Escape" });
    expect(onCancel).toHaveBeenCalledTimes(2);
  });
});

describe("DonateButton", () => {
  it("requires confirmation before opening Ko-fi", () => {
    const open = vi.spyOn(window, "open").mockImplementation(() => null);
    render(<DonateButton />);

    const link = screen.getByRole("link", { name: /Donate on Ko-fi/ });
    expect(link).toHaveAttribute("href", "https://ko-fi.com/arsenicstrike");
    fireEvent.click(link);

    expect(open).not.toHaveBeenCalled();
    expect(screen.getByRole("dialog")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Continue to Ko-fi" }));
    expect(open).toHaveBeenCalledWith(
      "https://ko-fi.com/arsenicstrike",
      "_blank",
      "noopener,noreferrer",
    );
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    open.mockRestore();
  });
});
