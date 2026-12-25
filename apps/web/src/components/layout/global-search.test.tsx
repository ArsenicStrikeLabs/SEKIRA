import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

import { GlobalSearch } from "@/components/layout/global-search";

describe("GlobalSearch", () => {
  it("filters and selects a page with the keyboard", () => {
    const onSelectNavItem = vi.fn();
    const onSelectEngagement = vi.fn();
    render(
      <GlobalSearch
        roles={["admin"]}
        engagements={[]}
        activeItemId="dashboard"
        onSelectNavItem={onSelectNavItem}
        onSelectEngagement={onSelectEngagement}
      />,
    );

    const input = screen.getByRole("combobox", { name: "Global search" });
    fireEvent.focus(input);
    expect(screen.getByRole("listbox", { name: "Search results" })).toBeInTheDocument();

    fireEvent.change(input, { target: { value: "find" } });
    expect(screen.getByRole("option", { name: /Findings/ })).toBeInTheDocument();
    fireEvent.keyDown(input, { key: "Enter" });

    expect(onSelectNavItem).toHaveBeenCalledWith("findings");
    expect(onSelectEngagement).not.toHaveBeenCalled();
  });

  it("supports changing selection with arrow keys and Escape to close", () => {
    const onSelectNavItem = vi.fn();
    render(
      <GlobalSearch
        roles={["admin"]}
        engagements={[]}
        activeItemId="dashboard"
        onSelectNavItem={onSelectNavItem}
        onSelectEngagement={vi.fn()}
      />,
    );
    const input = screen.getByRole("combobox", { name: "Global search" });
    fireEvent.focus(input);
    fireEvent.change(input, { target: { value: "a" } });
    fireEvent.keyDown(input, { key: "ArrowDown" });
    fireEvent.keyDown(input, { key: "Escape" });
    expect(screen.queryByRole("listbox", { name: "Search results" })).not.toBeInTheDocument();
    expect(onSelectNavItem).not.toHaveBeenCalled();
  });

  it("shows an empty state when no result matches", () => {
    render(
      <GlobalSearch
        roles={["viewer"]}
        engagements={[]}
        activeItemId="dashboard"
        onSelectNavItem={vi.fn()}
        onSelectEngagement={vi.fn()}
      />,
    );
    const input = screen.getByRole("combobox", { name: "Global search" });
    fireEvent.focus(input);
    fireEvent.change(input, { target: { value: "zzz" } });
    expect(screen.getByText(/No results for/)).toBeInTheDocument();
  });
});
