import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Link, useRouter } from "@tanstack/react-router";
import {
  BookOpen,
  FileText,
  FolderKanban,
  Globe,
  LayoutDashboard,
  LogOut,
  Menu,
  Network,
  RadioTower,
  ScrollText,
  Settings,
  ShieldAlert,
  SquareTerminal,
  Waypoints,
  Wrench,
  X,
  type LucideIcon,
} from "lucide-react";
import type { ReactNode } from "react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { errorMessage, logout, type User } from "@/lib/api";
import { meQueryKey } from "@/lib/queries";
import { useEventStream, type StreamStatus } from "@/lib/use-event-stream";
import { cn } from "@/lib/utils";
import { useUiStore } from "@/store/ui";

interface NavItem {
  label: string;
  icon: LucideIcon;
  to?: "/" | "/engagements" | "/settings/llm" | "/settings/mcp" | "/skills" | "/playbooks";
  phase: string;
}

const NAV_ITEMS: NavItem[] = [
  { label: "Overview", icon: LayoutDashboard, to: "/", phase: "Phase 0" },
  { label: "Engagements", icon: FolderKanban, to: "/engagements", phase: "Phase 1" },
  { label: "Kill Chain", icon: Waypoints, to: "/engagements", phase: "Phase 4" },
  { label: "Attack Graph", icon: Network, to: "/engagements", phase: "Phase 4" },
  { label: "Chat & Runs", icon: SquareTerminal, to: "/engagements", phase: "Phase 3" },
  { label: "Sessions & C2", icon: RadioTower, to: "/engagements", phase: "Phase 2" },
  { label: "Traffic", icon: Globe, to: "/engagements", phase: "Phase 3" },
  { label: "Logs & Audit", icon: ScrollText, phase: "Phase 2" },
  { label: "Reports", icon: FileText, to: "/engagements", phase: "Phase 5" },
  { label: "Skills", icon: Wrench, to: "/skills", phase: "Phase 3" },
  { label: "Playbooks", icon: BookOpen, to: "/playbooks", phase: "Phase 3" },
  { label: "LLM Settings", icon: Settings, to: "/settings/llm", phase: "Phase 1" },
  { label: "MCP Registry", icon: RadioTower, to: "/settings/mcp", phase: "Phase 2" },
];

const STREAM_LABEL: Record<StreamStatus, string> = {
  connecting: "Connecting",
  live: "Live",
  reconnecting: "Reconnecting",
  unauthorized: "Signed out",
};

function SidebarContent({ user }: { user: User }) {
  const setMobileNavOpen = useUiStore((state) => state.setMobileNavOpen);
  return (
    <div className="flex h-full flex-col">
      <div className="flex h-16 items-center gap-3 border-b border-border px-5">
        <div className="flex size-9 items-center justify-center rounded-lg border border-primary/40 bg-primary/10">
          <ShieldAlert className="size-4 text-primary" aria-hidden="true" />
        </div>
        <div>
          <p className="text-sm font-semibold tracking-[0.2em]">SEKIRA</p>
          <p className="text-[11px] text-muted-foreground">Control plane</p>
        </div>
      </div>

      <nav className="flex-1 space-y-1 overflow-y-auto p-3" aria-label="Primary">
        {NAV_ITEMS.map((item) => {
          const Icon = item.icon;
          if (item.to) {
            return (
              <Link
                key={item.label}
                to={item.to}
                onClick={() => setMobileNavOpen(false)}
                className="flex items-center justify-between rounded-lg bg-accent px-3 py-2 text-sm font-medium text-accent-foreground"
                activeProps={{ className: "bg-accent" }}
              >
                <span className="flex items-center gap-2.5">
                  <Icon className="size-4" aria-hidden="true" />
                  {item.label}
                </span>
                <span className="text-[10px] uppercase tracking-wide text-muted-foreground">
                  {item.phase}
                </span>
              </Link>
            );
          }
          return (
            <div
              key={item.label}
              className="flex cursor-not-allowed items-center justify-between rounded-lg px-3 py-2 text-sm text-muted-foreground/70"
              title={`Available in ${item.phase}`}
              aria-disabled="true"
            >
              <span className="flex items-center gap-2.5">
                <Icon className="size-4" aria-hidden="true" />
                {item.label}
              </span>
              <span className="text-[10px] uppercase tracking-wide">{item.phase}</span>
            </div>
          );
        })}
      </nav>

      <div className="border-t border-border p-4">
        <div className="flex items-center gap-3">
          <div className="flex size-9 shrink-0 items-center justify-center rounded-full bg-secondary text-xs font-semibold uppercase">
            {user.email.slice(0, 2)}
          </div>
          <div className="min-w-0 flex-1">
            <p className="truncate text-sm font-medium">{user.email}</p>
            <div className="mt-1 flex flex-wrap gap-1">
              {user.roles.map((role) => (
                <Badge key={role} variant="secondary" className="px-1.5 py-0 text-[10px]">
                  {role}
                </Badge>
              ))}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}

export function AppShell({ user, children }: { user: User; children: ReactNode }) {
  const router = useRouter();
  const queryClient = useQueryClient();
  const mobileNavOpen = useUiStore((state) => state.mobileNavOpen);
  const toggleMobileNav = useUiStore((state) => state.toggleMobileNav);
  const setMobileNavOpen = useUiStore((state) => state.setMobileNavOpen);
  const streamStatus = useEventStream("/api/v1/me/stream", {
    onUnauthorized: async () => {
      await router.navigate({ to: "/login", replace: true });
    },
  });

  const logoutMutation = useMutation({
    mutationFn: logout,
    onSuccess: async () => {
      queryClient.removeQueries({ queryKey: meQueryKey });
      await router.navigate({ to: "/login", replace: true });
    },
  });

  return (
    <div className="flex min-h-screen bg-background">
      <aside className="hidden w-64 shrink-0 border-r border-border bg-card/60 lg:block">
        <div className="sticky top-0 h-screen">
          <SidebarContent user={user} />
        </div>
      </aside>

      {mobileNavOpen ? (
        <div className="fixed inset-0 z-40 lg:hidden">
          <button
            type="button"
            aria-label="Close navigation"
            className="absolute inset-0 bg-black/60"
            onClick={() => setMobileNavOpen(false)}
          />
          <aside className="relative z-50 h-full w-72 border-r border-border bg-card shadow-xl">
            <button
              type="button"
              aria-label="Close navigation"
              className="absolute right-3 top-4 rounded-md p-1 text-muted-foreground hover:bg-accent"
              onClick={() => setMobileNavOpen(false)}
            >
              <X className="size-4" aria-hidden="true" />
            </button>
            <SidebarContent user={user} />
          </aside>
        </div>
      ) : null}

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-30 flex h-16 items-center justify-between gap-4 border-b border-border bg-background/85 px-4 backdrop-blur sm:px-6">
          <div className="flex items-center gap-3">
            <Button
              variant="ghost"
              size="icon"
              className="lg:hidden"
              aria-label="Open navigation"
              onClick={toggleMobileNav}
            >
              <Menu className="size-5" aria-hidden="true" />
            </Button>
            <div>
              <p className="text-sm font-medium">Authorized simulation workspace</p>
              <p className="hidden text-xs text-muted-foreground sm:block">
                Phase 5 · reports, observability &amp; hardening
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2 sm:gap-3">
            <Badge
              variant={streamStatus === "live" ? "success" : "warning"}
              title="SSE notification stream status"
            >
              <span
                className={cn(
                  "mr-1.5 size-1.5 rounded-full",
                  streamStatus === "live"
                    ? "bg-emerald-400"
                    : "bg-amber-400",
                )}
                aria-hidden="true"
              />
              {STREAM_LABEL[streamStatus]}
            </Badge>
            <Button
              variant="outline"
              size="sm"
              onClick={() => logoutMutation.mutate()}
              disabled={logoutMutation.isPending}
              title={logoutMutation.error ? errorMessage(logoutMutation.error) : undefined}
            >
              <LogOut className="size-4" aria-hidden="true" />
              <span className="hidden sm:inline">Sign out</span>
            </Button>
          </div>
        </header>

        <main className="flex-1 p-4 sm:p-6 lg:p-8">{children}</main>
      </div>
    </div>
  );
}