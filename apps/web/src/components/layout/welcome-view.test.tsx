import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { WelcomeView } from "@/components/layout/welcome-view";
import { type User } from "@/lib/api";

const user: User = {
  id: "11111111-1111-4111-8111-111111111111",
  email: "admin@example.com",
  nickname: "Administrator",
  roles: ["admin"],
  is_active: true,
  created_at: "2026-12-25T04:04:41.507296Z",
};

describe("WelcomeView", () => {
  it("shows a welcome message and Ko-fi donate link", () => {
    render(<WelcomeView user={user} />);
    expect(screen.getByText(/Welcome to SEKIRA/)).toBeInTheDocument();
    expect(screen.getByText("Administrator")).toBeInTheDocument();

    const donate = screen.getByRole("link", { name: /Donate on Ko-fi/ });
    expect(donate).toHaveAttribute("href", "https://ko-fi.com/arsenicstrike");
    expect(donate).toHaveAttribute("target", "_blank");
    expect(donate).toHaveTextContent("@arsenicstrike");
  });
});
