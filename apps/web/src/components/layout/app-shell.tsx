import { useQuery } from "@tanstack/react-query";
import { useEffect, useState } from "react";

import { LeftSidebar } from "@/components/layout/left-sidebar";
import { LiveStreamProvider } from "@/components/layout/live-stream";
import { LoginWelcomeDialog } from "@/components/layout/login-welcome-dialog";
import { RightSidebar } from "@/components/layout/right-sidebar";
import { Topbar } from "@/components/layout/topbar";
import { WelcomeView } from "@/components/layout/welcome-view";
import { findNavItem } from "@/lib/layout-nav";
import { capabilitiesFor, type Capabilities } from "@/lib/permissions";
import { engagementsQueryOptions, meQueryOptions } from "@/lib/queries";

const EMPTY_CAPABILITIES = capabilitiesFor([]);
const LOGIN_WELCOME_FLAG = "sekira:login-welcome";

export function AppShell() {
  const { data: me } = useQuery(meQueryOptions);
  const { data: engagements = [] } = useQuery(engagementsQueryOptions);
  const [activeItemId, setActiveItemId] = useState("dashboard");
  const [selectedEngagementId, setSelectedEngagementId] = useState("");
  const [leftSidebarOpen, setLeftSidebarOpen] = useState(true);
  const [rightSidebarOpen, setRightSidebarOpen] = useState(true);
  const [welcomeOpen, setWelcomeOpen] = useState(false);

  useEffect(() => {
    try {
      if (window.sessionStorage.getItem(LOGIN_WELCOME_FLAG) === "1") {
        window.sessionStorage.removeItem(LOGIN_WELCOME_FLAG);
        setWelcomeOpen(true);
      }
    } catch {
      // Session storage can be unavailable in restricted browser contexts.
    }
  }, []);

  if (!me) {
    return <div className="h-full bg-[var(--bg)]" />;
  }

  const capabilities: Capabilities = me.roles ? capabilitiesFor(me.roles) : EMPTY_CAPABILITIES;
  const selectedEngagement =
    engagements.find((engagement) => engagement.id === selectedEngagementId) ?? null;
  const activeItem = findNavItem(activeItemId);
  const activeLabel = activeItem?.label ?? "Dashboard";

  return (
    <LiveStreamProvider userId={me.id}>
      <div className="flex h-full min-h-0 flex-col bg-[var(--bg)] text-[var(--text)]">
        <Topbar
          user={me}
          activeLabel={activeLabel}
          activeItemId={activeItemId}
          engagements={engagements}
          selectedEngagement={selectedEngagement}
          onSelectNavItem={setActiveItemId}
          onSelectEngagement={setSelectedEngagementId}
          leftSidebarOpen={leftSidebarOpen}
          rightSidebarOpen={rightSidebarOpen}
          onToggleLeftSidebar={() => setLeftSidebarOpen((open) => !open)}
          onToggleRightSidebar={() => setRightSidebarOpen((open) => !open)}
        />

        <div className="flex min-h-0 flex-1 overflow-hidden">
          {leftSidebarOpen ? (
            <LeftSidebar
              roles={me.roles}
              activeItemId={activeItemId}
              onSelectItem={setActiveItemId}
              selectedEngagement={selectedEngagement}
            />
          ) : null}

          <main
            aria-label="Content area"
            className="relative min-w-0 flex-1 overflow-auto bg-[var(--bg)] p-4"
          >
            {activeItemId === "dashboard" ? (
              <WelcomeView user={me} />
            ) : (
              <div className="flex h-full min-h-[320px] items-center justify-center rounded-[10px] border border-dashed border-[var(--line)] bg-[var(--panel)]/30">
                <div className="text-center">
                  <p className="mono text-[9.5px] uppercase tracking-[0.24em] text-[var(--faint)]">
                    SEKIRA workspace
                  </p>
                  <p className="mt-1.5 text-[15px] font-semibold tracking-tight text-[var(--sub)]">
                    {activeLabel}
                  </p>
                </div>
              </div>
            )}
          </main>

          {rightSidebarOpen ? (
            <RightSidebar
              roles={me.roles}
              capabilities={capabilities}
              selectedEngagement={selectedEngagement}
            />
          ) : null}
        </div>

        <LoginWelcomeDialog
          open={welcomeOpen}
          user={me}
          onClose={() => setWelcomeOpen(false)}
        />
      </div>
    </LiveStreamProvider>
  );
}
