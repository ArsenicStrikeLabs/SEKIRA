/**
 * Centralized SEKIRA Console theme configuration.
 *
 * The console has a single Red accent theme. Indicator, severity, and status
 * colors follow a three-level hierarchy:
 *
 * - L1: primary indicator, icon, text, solid badge.
 * - L2: border, hover, secondary indicator.
 * - L3: background, subtle badge, highlight.
 *
 * `applyTheme` writes these tokens to CSS custom properties before React mounts.
 * Components consume the explicit hierarchy variables directly.
 */

/** Three-level color hierarchy used by indicators, severities, and statuses. */
export interface ColorHierarchy {
  l1: string;
  l2: string;
  l3: string;
}

/** Neutral dark-console surfaces and text colors. */
export const NEUTRAL_COLORS = {
  bg: "#0b0c0f",
  panel: "#111318",
  panel2: "#15171d",
  panel3: "#1a1c22",
  panelHover: "#1c1e25",
  line: "#23262e",
  lineStrong: "#2a2d35",
  text: "#e8e9ec",
  sub: "#8b8f99",
  faint: "#565b66",
  white: "#ffffff",
} as const;

/** Single source of truth for indicator and accent colors. */
export const COLOR_HIERARCHY = {
  danger: {
    l1: "rgb(179, 25, 38)",
    l2: "rgba(179, 25, 38, 0.4)",
    l3: "rgba(179, 25, 38, 0.1)",
  },
  warning: {
    l1: "rgb(179, 89, 25)",
    l2: "rgba(179, 89, 25, 0.4)",
    l3: "rgba(179, 89, 25, 0.1)",
  },
  caution: {
    l1: "rgb(179, 140, 25)",
    l2: "rgba(179, 140, 25, 0.4)",
    l3: "rgba(179, 140, 25, 0.1)",
  },
  success: {
    l1: "rgb(25, 179, 89)",
    l2: "rgba(25, 179, 89, 0.4)",
    l3: "rgba(25, 179, 89, 0.1)",
  },
  info: {
    l1: "rgb(25, 115, 179)",
    l2: "rgba(25, 115, 179, 0.4)",
    l3: "rgba(25, 115, 179, 0.1)",
  },
  special: {
    l1: "rgb(159, 32, 223)",
    l2: "rgba(159, 32, 223, 0.4)",
    l3: "rgba(159, 32, 223, 0.1)",
  },
  light: {
    l1: "rgb(125, 125, 125)",
    l2: "rgba(125, 125, 125, 0.4)",
    l3: "rgba(125, 125, 125, 0.1)",
  },
  red: {
    l1: "rgb(195, 34, 34)",
    l2: "rgba(195, 34, 34, 0.4)",
    l3: "rgba(195, 34, 34, 0.1)",
  },
} as const satisfies Record<string, ColorHierarchy>;

/** Single fixed theme descriptor (Red accent). */
export const theme = {
  id: "red",
  name: "Red",
  colors: {
    ...NEUTRAL_COLORS,
    ...COLOR_HIERARCHY,
  },
} as const;

/** Build the flat CSS custom-property map written to the document root. */
function themeVariables(): Record<string, string> {
  const { colors } = theme;
  const variables: Record<string, string> = {
    // Neutral design tokens
    "--bg": colors.bg,
    "--panel": colors.panel,
    "--panel2": colors.panel2,
    "--panel3": colors.panel3,
    "--panel-hover": colors.panelHover,
    "--line": colors.line,
    "--line-strong": colors.lineStrong,
    "--text": colors.text,
    "--sub": colors.sub,
    "--faint": colors.faint,
    "--white": colors.white,
    // Indicator hierarchy tokens (L1/L2/L3)
    "--danger-l1": colors.danger.l1,
    "--danger-l2": colors.danger.l2,
    "--danger-l3": colors.danger.l3,
    "--warning-l1": colors.warning.l1,
    "--warning-l2": colors.warning.l2,
    "--warning-l3": colors.warning.l3,
    "--caution-l1": colors.caution.l1,
    "--caution-l2": colors.caution.l2,
    "--caution-l3": colors.caution.l3,
    "--success-l1": colors.success.l1,
    "--success-l2": colors.success.l2,
    "--success-l3": colors.success.l3,
    "--info-l1": colors.info.l1,
    "--info-l2": colors.info.l2,
    "--info-l3": colors.info.l3,
    "--special-l1": colors.special.l1,
    "--special-l2": colors.special.l2,
    "--special-l3": colors.special.l3,
    "--light-l1": colors.light.l1,
    "--light-l2": colors.light.l2,
    "--light-l3": colors.light.l3,
    // Theme accent
    "--red-l1": colors.red.l1,
    "--red-l2": colors.red.l2,
    "--red-l3": colors.red.l3,
    // Tailwind semantic tokens consumed by shared primitives
    "--background": colors.bg,
    "--foreground": colors.text,
    "--card": colors.panel,
    "--card-foreground": colors.text,
    "--primary": colors.red.l1,
    "--primary-foreground": colors.white,
    "--secondary": colors.panel2,
    "--secondary-foreground": colors.text,
    "--muted": colors.panel2,
    "--muted-foreground": colors.sub,
    "--accent": colors.panel3,
    "--accent-foreground": colors.text,
    "--destructive": colors.danger.l1,
    "--border": colors.line,
    "--input": colors.line,
    "--ring": colors.red.l1,
    "--radius": "0.625rem",
  };
  return variables;
}

/** Apply the fixed Red theme tokens to the document root before React renders. */
export function applyTheme(root: HTMLElement = document.documentElement): void {
  for (const [name, value] of Object.entries(themeVariables())) {
    root.style.setProperty(name, value);
  }
  root.dataset.theme = theme.id;
  root.classList.add("dark");
}
