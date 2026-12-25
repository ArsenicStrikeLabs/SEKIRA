import { useMutation, useQueryClient } from "@tanstack/react-query";
import {
  Activity,
  ClipboardCheck,
  Gauge,
  PanelRight,
  Play,
  Terminal,
  Zap,
  type LucideIcon,
} from "lucide-react";
import { useState, type ReactNode } from "react";

import { KillSwitchDialog } from "@/components/layout/kill-switch-dialog";
import { activateKillSwitch, type Engagement, errorMessage } from "@/lib/api";
import { visibleQuickActions } from "@/lib/layout-nav";
import { type Capabilities } from "@/lib/permissions";
import { engagementsQueryKey } from "@/lib/queries";
import { cn } from "@/lib/utils";

interface RightSidebarProps {
  roles: readonly string[];
  capabilities: Capabilities;
  selectedEngagement: Engagement | null;
}

interface RailPanelProps {
  title: string;
  icon: LucideIcon;
  badge?: string | undefined;
  children: ReactNode;
}

function RailPanel({ title, icon: Icon, badge, children }: RailPanelProps) {
  return (
    <section className="overflow-hidden rounded-[8px] border border-[var(--line)] bg-[var(--panel)]">
      <header className="flex items-center justify-between gap-2 border-b border-[var(--line)] px-2.5 py-2">
        <div className="flex min-w-0 items-center gap-1.5">
          <Icon className="size-3.5 shrink-0 text-[var(--red-text)]" aria-hidden="true" />
          <h2 className="truncate text-[11.5px] font-semibold text-[var(--text)]">{title}</h2>
        </div>
        {badge ? (
          <span className="mono rounded-[4px] border border-[var(--line)] bg-[var(--panel2)] px-1.5 py-0.5 text-[9px] uppercase tracking-[0.1em] text-[var(--faint)]">
            {badge}
          </span>
        ) : null}
      </header>
      <div className="px-2.5 py-2">{children}</div>
    </section>
  );
}

function PlaceholderLine({ children }: { children: ReactNode }) {
  return <p className="text-[11px] leading-relaxed text-[var(--faint)]">{children}</p>;
}

export function RightSidebar({ roles, capabilities, selectedEngagement }: RightSidebarProps) {
  const queryClient = useQueryClient();
  const [killSwitchOpen, setKillSwitchOpen] = useState(false);
  const quickActions = visibleQuickActions(roles);
  const engagementWritable =
    capabilities.isAdmin || !selectedEngagement || selectedEngagement.can_write;

  const killSwitchMutation = useMutation({
    mutationFn: (engagementId: string) => activateKillSwitch(engagementId),
    onSuccess: async () => {
      setKillSwitchOpen(false);
      await queryClient.invalidateQueries({ queryKey: engagementsQueryKey });
    },
  });

  function handleQuickAction(actionId: string) {
    if (actionId === "kill-switch") {
      killSwitchMutation.reset();
      setKillSwitchOpen(true);
    }
  }

  function closeKillSwitchDialog() {
    if (killSwitchMutation.isPending) {
      return;
    }
    setKillSwitchOpen(false);
    killSwitchMutation.reset();
  }

  function confirmKillSwitch() {
    if (!selectedEngagement) {
      return;
    }
    killSwitchMutation.mutate(selectedEngagement.id);
  }

  return (
    <>
      <aside
        aria-label="Operational sidebar"
        className="flex w-[278px] shrink-0 flex-col border-l border-[var(--line)] bg-[var(--panel)]"
      >
      <div className="flex h-9 shrink-0 items-center border-b border-[var(--line)] px-3">
        <p className="mono text-[9.5px] font-semibold uppercase tracking-[0.2em] text-[var(--faint)]">
          Operations
        </p>
      </div>

      <div className="flex-1 space-y-2 overflow-y-auto p-2">
        <RailPanel title="Engagement status" icon={Gauge}>
          {selectedEngagement ? (
            <div className="space-y-1.5">
              <p className="truncate text-[12px] font-medium text-[var(--text)]">
                {selectedEngagement.name}
              </p>
              <div className="flex items-center justify-between gap-2 text-[10.5px]">
                <span className="text-[var(--faint)]">Status</span>
                <span className="rounded-[4px] border border-[var(--line)] bg-[var(--panel2)] px-1.5 py-0.5 text-[var(--sub)]">
                  {selectedEngagement.status}
                </span>
              </div>
              <div className="flex items-center justify-between gap-2 text-[10.5px]">
                <span className="text-[var(--faint)]">Effective role</span>
                <span className="text-[var(--sub)]">
                  {selectedEngagement.effective_role ?? "—"}
                </span>
              </div>
              {selectedEngagement.kill_switched_at ? (
                <p className="rounded-[5px] border border-[var(--red-border)] bg-[var(--red-dim)] px-2 py-1 text-[10.5px] text-[var(--red-text)]">
                  Kill switch active
                </p>
              ) : null}
            </div>
          ) : (
            <PlaceholderLine>Select an engagement in the topbar to activate operations.</PlaceholderLine>
          )}
        </RailPanel>

        {quickActions.length > 0 ? (
          <RailPanel title="Quick actions" icon={Zap} badge={engagementWritable ? "ready" : "locked"}>
            <div className="grid grid-cols-1 gap-1">
              {quickActions.map((action) => {
                const Icon = action.icon;
                const danger = action.tone === "danger";
                return (
                  <button
                    key={action.id}
                    type="button"
                    disabled={!engagementWritable && action.tone !== "danger"}
                    title={
                      danger
                        ? "Activate the engagement kill switch"
                        : engagementWritable
                          ? "Action surface ready for the content phase"
                          : "Engagement membership is read-only"
                    }
                    onClick={() => handleQuickAction(action.id)}
                    className={cn(
                      "flex w-full items-center gap-2 rounded-[6px] border px-2 py-1.5 text-left text-[11.5px] transition-colors disabled:cursor-not-allowed disabled:opacity-45",
                      danger
                        ? "border-[var(--red-border)] bg-[var(--red-dim)] font-semibold text-[var(--red-text)] hover:brightness-110"
                        : "border-transparent text-[var(--sub)] hover:border-[var(--line)] hover:bg-[var(--panel2)] hover:text-[var(--text)]",
                    )}
                  >
                    <Icon
                      className={cn(
                        "size-3.5 shrink-0",
                        danger ? "text-[var(--red-text)]" : "text-[var(--faint)]",
                      )}
                      aria-hidden="true"
                    />
                    <span className="truncate">{action.label}</span>
                  </button>
                );
              })}
            </div>
          </RailPanel>
        ) : null}

        <RailPanel
          title="Pending approvals"
          icon={ClipboardCheck}
          badge={capabilities.canApprove ? "review" : undefined}
        >
          <PlaceholderLine>Approval requests will appear here in realtime.</PlaceholderLine>
        </RailPanel>

        <RailPanel title="Active runs" icon={Play}>
          <PlaceholderLine>Running agent tasks will appear here.</PlaceholderLine>
        </RailPanel>

        <RailPanel title="Active sessions" icon={Terminal}>
          <PlaceholderLine>Shell and C2 sessions will appear here.</PlaceholderLine>
        </RailPanel>

        <RailPanel title="Live activity" icon={Activity}>
          <PlaceholderLine>Engagement stream events will appear here.</PlaceholderLine>
        </RailPanel>

        <RailPanel title="Inspector" icon={PanelRight}>
          <PlaceholderLine>Select an item in the center pane to inspect it.</PlaceholderLine>
        </RailPanel>
        </div>
      </aside>
      <KillSwitchDialog
        open={killSwitchOpen}
        engagement={selectedEngagement}
        pending={killSwitchMutation.isPending}
        error={killSwitchMutation.error ? errorMessage(killSwitchMutation.error) : null}
        onCancel={closeKillSwitchDialog}
        onConfirm={confirmKillSwitch}
      />
    </>
  );
}
