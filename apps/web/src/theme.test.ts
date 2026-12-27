import { afterEach, describe, expect, it } from "vitest";

import { applyTheme, COLOR_HIERARCHY, theme } from "@/theme";

const FAMILIES = [
  "danger",
  "warning",
  "caution",
  "success",
  "info",
  "special",
  "light",
  "red",
] as const;

describe("theme config", () => {
  afterEach(() => {
    applyTheme(document.documentElement);
  });

  it("uses a single fixed Red accent theme", () => {
    expect(theme.id).toBe("red");
    expect(theme.name).toBe("Red");
    expect(theme.colors.red).toEqual(COLOR_HIERARCHY.red);
    expect(theme.colors).not.toHaveProperty("orange");
  });

  it("defines the L1/L2/L3 hierarchy for every indicator family", () => {
    for (const family of FAMILIES) {
      const hierarchy = COLOR_HIERARCHY[family];
      expect(hierarchy.l1).toMatch(/^rgb\(/);
      expect(hierarchy.l2).toMatch(/^rgba\(/);
      expect(hierarchy.l3).toMatch(/^rgba\(/);
      expect(theme.colors[family]).toEqual(hierarchy);
    }
  });

  it("applies hierarchy tokens to the document root without legacy aliases", () => {
    applyTheme();
    const root = document.documentElement;
    expect(root.dataset.theme).toBe("red");
    for (const family of FAMILIES) {
      expect(root.style.getPropertyValue(`--${family}-l1`)).toBe(COLOR_HIERARCHY[family].l1);
      expect(root.style.getPropertyValue(`--${family}-l2`)).toBe(COLOR_HIERARCHY[family].l2);
      expect(root.style.getPropertyValue(`--${family}-l3`)).toBe(COLOR_HIERARCHY[family].l3);
    }
    expect(root.style.getPropertyValue("--primary")).toBe(COLOR_HIERARCHY.red.l1);
    for (const legacy of [
      "--red",
      "--red-text",
      "--red-border",
      "--red-dim",
      "--green",
      "--amber",
      "--blue",
      "--status-ok-bg",
      "--status-warn-bg",
      "--status-crit-bg",
    ]) {
      expect(root.style.getPropertyValue(legacy)).toBe("");
    }
  });
});
