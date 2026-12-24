/**
 * Centralized SEKIRA Console theme.
 *
 * Every colour used by the UI is defined here once. `applyTheme` writes the
 * tokens to CSS custom properties before the React tree mounts, so `index.css`
 * only maps semantic names to variables and never owns hard-coded palette
 * values.
 */
export const theme = {
  colors: {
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
    red: "#d22d2d",
    redAccent: "#bd2828",
    redText: "#d22d2d",
    redDim: "#2a0909",
    redBorder: "#691616",
    green: "#2dd248",
    amber: "#d29b2d",
    blue: "#2d9bd2",
    white: "#ffffff",
  },
  status: {
    ok: { fg: "#2dd248", bg: "#092a0e" },
    warn: { fg: "#d29b2d", bg: "#2a1f09" },
    crit: { fg: "#d22d2d", bg: "#2a0909" },
    idle: { fg: "#8b8f99", bg: "#1c1e25" },
  },
} as const;

/** Apply the central palette to the document root before React renders. */
export function applyTheme(root: HTMLElement = document.documentElement): void {
  const variables: Record<string, string> = {
    // Design tokens
    "--bg": theme.colors.bg,
    "--panel": theme.colors.panel,
    "--panel2": theme.colors.panel2,
    "--panel3": theme.colors.panel3,
    "--panel-hover": theme.colors.panelHover,
    "--line": theme.colors.line,
    "--line-strong": theme.colors.lineStrong,
    "--text": theme.colors.text,
    "--sub": theme.colors.sub,
    "--faint": theme.colors.faint,
    "--red": theme.colors.red,
    "--red-accent": theme.colors.redAccent,
    "--red-text": theme.colors.redText,
    "--red-dim": theme.colors.redDim,
    "--red-border": theme.colors.redBorder,
    "--green": theme.colors.green,
    "--amber": theme.colors.amber,
    "--blue": theme.colors.blue,
    "--status-ok-fg": theme.status.ok.fg,
    "--status-ok-bg": theme.status.ok.bg,
    "--status-warn-fg": theme.status.warn.fg,
    "--status-warn-bg": theme.status.warn.bg,
    "--status-crit-fg": theme.status.crit.fg,
    "--status-crit-bg": theme.status.crit.bg,
    "--status-idle-fg": theme.status.idle.fg,
    "--status-idle-bg": theme.status.idle.bg,
    // Tailwind semantic tokens consumed by existing components
    "--background": theme.colors.bg,
    "--foreground": theme.colors.text,
    "--card": theme.colors.panel,
    "--card-foreground": theme.colors.text,
    "--primary": theme.colors.red,
    "--primary-foreground": theme.colors.white,
    "--secondary": theme.colors.panel2,
    "--secondary-foreground": theme.colors.text,
    "--muted": theme.colors.panel2,
    "--muted-foreground": theme.colors.sub,
    "--accent": theme.colors.panel3,
    "--accent-foreground": theme.colors.text,
    "--destructive": theme.colors.red,
    "--border": theme.colors.line,
    "--input": theme.colors.line,
    "--ring": theme.colors.red,
    "--radius": "0.625rem",
  };
  for (const [name, value] of Object.entries(variables)) {
    root.style.setProperty(name, value);
  }
  root.classList.add("dark");
}
