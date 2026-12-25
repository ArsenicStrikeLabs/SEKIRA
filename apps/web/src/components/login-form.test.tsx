import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

import { LoginForm } from "@/components/login-form";

describe("LoginForm", () => {
  it("submits normalized credentials", async () => {
    const onSubmit = vi.fn().mockResolvedValue(undefined);
    render(<LoginForm onSubmit={onSubmit} />);

    fireEvent.change(screen.getByLabelText("Email"), {
      target: { value: " operator@example.com " },
    });
    fireEvent.change(screen.getByLabelText("Password"), {
      target: { value: "correct-horse-battery" },
    });
    fireEvent.change(screen.getByLabelText("Authenticator code"), {
      target: { value: "123 456" },
    });
    fireEvent.click(screen.getByRole("button", { name: /sign in/i }));

    await waitFor(() => expect(onSubmit).toHaveBeenCalledTimes(1));
    expect(onSubmit).toHaveBeenCalledWith({
      email: "operator@example.com",
      password: "correct-horse-battery",
      totpCode: "123456",
    });
  });

  it("rejects malformed TOTP without calling the API", () => {
    const onSubmit = vi.fn().mockResolvedValue(undefined);
    render(<LoginForm onSubmit={onSubmit} />);

    fireEvent.change(screen.getByLabelText("Email"), {
      target: { value: "operator@example.com" },
    });
    fireEvent.change(screen.getByLabelText("Password"), {
      target: { value: "correct-horse-battery" },
    });
    fireEvent.change(screen.getByLabelText("Authenticator code"), {
      target: { value: "12" },
    });
    fireEvent.click(screen.getByRole("button", { name: /sign in/i }));

    expect(screen.getByRole("alert")).toHaveTextContent("TOTP code must be 6 digits.");
    expect(onSubmit).not.toHaveBeenCalled();
  });

  it("renders server errors and pending state", () => {
    render(
      <LoginForm
        onSubmit={vi.fn().mockResolvedValue(undefined)}
        error="invalid email, password, or TOTP code"
        pending
      />,
    );
    expect(screen.getByRole("alert")).toHaveTextContent("invalid email");
    expect(screen.getByRole("button", { name: /authenticating/i })).toBeDisabled();
  });

  it("walks Enter focus through missing fields before submitting", async () => {
    const onSubmit = vi.fn().mockResolvedValue(undefined);
    render(<LoginForm onSubmit={onSubmit} />);

    const email = screen.getByLabelText("Email");
    const password = screen.getByLabelText("Password");
    const totp = screen.getByLabelText("Authenticator code");

    fireEvent.keyDown(window, { key: "Enter" });
    expect(email).toHaveFocus();
    expect(onSubmit).not.toHaveBeenCalled();

    fireEvent.change(email, { target: { value: "operator@example.com" } });
    fireEvent.keyDown(window, { key: "Enter" });
    expect(password).toHaveFocus();
    expect(onSubmit).not.toHaveBeenCalled();

    fireEvent.change(password, { target: { value: "correct-horse-battery" } });
    fireEvent.keyDown(window, { key: "Enter" });
    expect(totp).toHaveFocus();
    expect(onSubmit).not.toHaveBeenCalled();

    fireEvent.change(totp, { target: { value: "123456" } });
    fireEvent.keyDown(window, { key: "Enter" });
    await waitFor(() => expect(onSubmit).toHaveBeenCalledTimes(1));
    expect(onSubmit).toHaveBeenCalledWith({
      email: "operator@example.com",
      password: "correct-horse-battery",
      totpCode: "123456",
    });
  });
});