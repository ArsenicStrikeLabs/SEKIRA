import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

import { AccountSecurityDialog } from "@/components/layout/account-security-dialog";
import { type User } from "@/lib/api";

const user: User = {
  id: "11111111-1111-4111-8111-111111111111",
  email: "admin@example.com",
  nickname: "Administrator",
  roles: ["admin"],
  is_active: true,
  created_at: "2026-12-25T04:04:41.507296Z",
};

function renderDialog(onClose = vi.fn()) {
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false }, mutations: { retry: false } },
  });
  render(
    <QueryClientProvider client={queryClient}>
      <AccountSecurityDialog open user={user} onClose={onClose} />
    </QueryClientProvider>,
  );
  return { onClose };
}

describe("AccountSecurityDialog", () => {
  it("shows profile information and tabs", () => {
    renderDialog();
    expect(screen.getByRole("heading", { name: "Account security" })).toBeInTheDocument();
    expect(screen.getAllByText("Administrator").length).toBeGreaterThan(0);
    expect(screen.getAllByText("admin@example.com").length).toBeGreaterThan(0);
    expect(screen.getByRole("tab", { name: "Profile" })).toHaveAttribute(
      "aria-selected",
      "true",
    );
    expect(screen.getByRole("tab", { name: "Password" })).toBeInTheDocument();
    expect(screen.getByRole("tab", { name: "Two-factor" })).toBeInTheDocument();
    expect(screen.getByRole("tab", { name: "Sessions" })).toBeInTheDocument();
  });

  it("validates password form before sending a request", () => {
    renderDialog();
    fireEvent.click(screen.getByRole("tab", { name: "Password" }));
    fireEvent.click(screen.getByRole("button", { name: "Update password" }));
    expect(screen.getByRole("alert")).toHaveTextContent("All password fields are required.");

    fireEvent.change(screen.getByLabelText("Current password"), {
      target: { value: "Sekira-Admin-2026!" },
    });
    fireEvent.change(screen.getByLabelText("New password"), { target: { value: "short" } });
    fireEvent.change(screen.getByLabelText("Confirm new password"), { target: { value: "short" } });
    fireEvent.click(screen.getByRole("button", { name: "Update password" }));
    expect(screen.getByRole("alert")).toHaveTextContent("at least 12 characters");
  });

  it("closes via close button, Escape, and backdrop", () => {
    const { onClose } = renderDialog();
    fireEvent.click(screen.getByRole("button", { name: "Close account security dialog" }));
    expect(onClose).toHaveBeenCalledTimes(1);
    fireEvent.keyDown(document, { key: "Escape" });
    expect(onClose).toHaveBeenCalledTimes(2);
    const dialog = screen.getByRole("dialog");
    fireEvent.mouseDown(dialog.parentElement as HTMLElement);
    expect(onClose).toHaveBeenCalledTimes(3);
  });

  it("shows the TOTP rotation warning", () => {
    renderDialog();
    fireEvent.click(screen.getByRole("tab", { name: "Two-factor" }));
    expect(screen.getByText(/current authenticator entry will stop working/i)).toBeInTheDocument();
    expect(screen.getByLabelText("Current authenticator code")).toBeInTheDocument();
  });
});
