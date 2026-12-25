import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Link, useRouter } from "@tanstack/react-router";
import {
  ChevronDown,
  ChevronRight,
  CircleUser,
  FolderKanban,
  HeartHandshake,
  LogOut,
  PanelLeft,
  PanelRight,
  ShieldAlert,
} from "lucide-react";
import { useEffect, useRef, useState } from "react";

import { AccountSecurityDialog } from "@/components/layout/account-security-dialog";
import { ConfirmDialog } from "@/components/layout/confirm-dialog";
import { KOFI_URL } from "@/components/layout/donate-button";
import { GlobalSearch } from "@/components/layout/global-search";
import { LiveStatus } from "@/components/layout/live-status";
import { NotificationBell } from "@/components/layout/notification-bell";
import { SekiraIcon } from "@/components/sekira-icon";
import { type Engagement, errorMessage, logout, type User } from "@/lib/api";
import { cn } from "@/lib/utils";

interface TopbarProps {
  user: User;
  activeLabel: string;
  activeItemId: string;
  engagements: Engagement[];
  selectedEngagement: Engagement | null;
  onSelectNavItem: (itemId: string) => void;
  onSelectEngagement: (engagementId: string) => void;
  leftSidebarOpen: boolean;
  rightSidebarOpen: boolean;
  onToggleLeftSidebar: () => void;
  onToggleRightSidebar: () => void;
}

export function Topbar({
  user,
  activeLabel,
  activeItemId,
  engagements,
  selectedEngagement,
  onSelectNavItem,
  onSelectEngagement,
  leftSidebarOpen,
  rightSidebarOpen,
  onToggleLeftSidebar,
  onToggleRightSidebar,
}: TopbarProps) {
  const router = useRouter();
  const queryClient = useQueryClient();
  const [accountOpen, setAccountOpen] = useState(false);
  const [securityOpen, setSecurityOpen] = useState(false);
  const [donateConfirmOpen, setDonateConfirmOpen] = useState(false);
  const [signOutConfirmOpen, setSignOutConfirmOpen] = useState(false);
  const accountRef = useRef<HTMLDivElement | null>(null);

  const logoutMutation = useMutation({
    mutationFn: logout,
    onSuccess: async () => {
      setSignOutConfirmOpen(false);
      queryClient.clear();
      await router.navigate({ to: "/login" });
    },
  });

  useEffect(() => {
    if (!accountOpen) {
      return;
    }
    function handlePointerDown(event: MouseEvent) {
      if (accountRef.current && !accountRef.current.contains(event.target as Node)) {
        setAccountOpen(false);
      }
    }
    document.addEventListener("mousedown", handlePointerDown);
    return () => document.removeEventListener("mousedown", handlePointerDown);
  }, [accountOpen]);

  const roleLabel = user.roles.length > 0 ? user.roles.join(" · ") : "no role";
  const displayName = user.nickname.trim() || user.email;
  const contextLabel = selectedEngagement?.name ?? "Workspace";

  return (
    <>
      <header
        aria-label="Application topbar"
      className="grid h-[52px] shrink-0 grid-cols-[minmax(0,1fr)_minmax(0,380px)_minmax(0,1fr)] items-center gap-2.5 border-b border-[var(--line)] bg-[var(--panel)] px-2.5"
    >
      <div className="flex min-w-0 items-center gap-1.5">
        <button
          type="button"
          aria-label={leftSidebarOpen ? "Hide left sidebar" : "Show left sidebar"}
          aria-pressed={leftSidebarOpen}
          onClick={onToggleLeftSidebar}
          className="flex size-8 items-center justify-center rounded-[6px] text-[var(--sub)] transition-colors hover:bg-[var(--panel3)] hover:text-[var(--text)]"
        >
          <PanelLeft className="size-4" aria-hidden="true" />
        </button>

        <Link
          to="/"
          className="flex h-8 items-center gap-2 rounded-[6px] px-1.5 transition-colors hover:bg-[var(--panel2)]"
          aria-label="SEKIRA home"
        >
          <SekiraIcon className="size-6" />
          <span className="hidden text-[12px] font-bold tracking-[0.16em] text-[var(--text)] sm:inline">
            SEKIRA
          </span>
        </Link>

        <span className="mx-1 h-5 w-px bg-[var(--line)]" aria-hidden="true" />

        <label className="relative flex h-8 min-w-[150px] max-w-[200px] items-center gap-1.5 rounded-[6px] border border-[var(--line)] bg-[var(--panel2)] pl-2 pr-6 text-[12px] text-[var(--text)] transition-colors focus-within:border-[var(--red-border)]">
          <FolderKanban className="size-3.5 shrink-0 text-[var(--red-text)]" aria-hidden="true" />
          <span className="sr-only">Engagement</span>
          <select
            aria-label="Active engagement"
            value={selectedEngagement?.id ?? ""}
            onChange={(event) => onSelectEngagement(event.target.value)}
            className="h-full min-w-0 flex-1 appearance-none truncate bg-transparent text-[12px] text-[var(--text)] outline-none"
          >
            <option value="">No engagement selected</option>
            {engagements.map((engagement) => (
              <option key={engagement.id} value={engagement.id}>
                {engagement.name}
              </option>
            ))}
          </select>
          <ChevronDown
            className="pointer-events-none absolute right-2 size-3.5 text-[var(--faint)]"
            aria-hidden="true"
          />
        </label>

        <div className="hidden min-w-0 flex-1 items-center gap-1.5 overflow-hidden pl-1 text-[11px] text-[var(--sub)] xl:flex">
          <span className="max-w-[120px] truncate text-[var(--faint)]">{contextLabel}</span>
          <ChevronRight className="size-3 shrink-0 text-[var(--faint)]" aria-hidden="true" />
          <span className="max-w-[170px] truncate font-medium text-[var(--text)]">
            {activeLabel}
          </span>
        </div>
      </div>

      <GlobalSearch
        roles={user.roles}
        engagements={engagements}
        activeItemId={activeItemId}
        onSelectNavItem={onSelectNavItem}
        onSelectEngagement={onSelectEngagement}
      />

      <div className="flex min-w-0 items-center justify-end gap-1">
        <LiveStatus />
        <NotificationBell
          onSelectEngagement={onSelectEngagement}
          onSelectNavItem={onSelectNavItem}
        />

        <span className="mx-1.5 h-5 w-px bg-[var(--line)]" aria-hidden="true" />

        <div className="relative" ref={accountRef}>
          <button
            type="button"
            aria-label="Account menu"
            aria-haspopup="menu"
            aria-expanded={accountOpen}
            onClick={() => setAccountOpen((current) => !current)}
            className={cn(
              "flex h-8 items-center gap-2 rounded-[6px] px-1.5 text-left transition-colors",
              accountOpen
                ? "bg-[var(--panel3)] text-[var(--text)]"
                : "text-[var(--sub)] hover:bg-[var(--panel3)] hover:text-[var(--text)]",
            )}
          >
            <CircleUser className="size-4 shrink-0" aria-hidden="true" />
            <span className="hidden max-w-[160px] flex-col leading-none md:flex">
              <span className="truncate text-[11.5px] font-medium text-[var(--text)]">
                {displayName}
              </span>
            </span>
            <ChevronDown className="size-3 text-[var(--faint)]" aria-hidden="true" />
          </button>

          {accountOpen ? (
            <div
              role="menu"
              aria-label="Account menu"
              className="absolute right-0 top-[calc(100%+6px)] z-50 w-[250px] overflow-hidden rounded-[9px] border border-[var(--line-strong)] bg-[var(--panel)] shadow-2xl shadow-black/50"
            >
              <div className="border-b border-[var(--line)] px-3 py-2.5">
                <p className="truncate text-[12px] font-semibold text-[var(--text)]">
                  {displayName}
                </p>
                <p className="mt-0.5 truncate text-[11px] text-[var(--sub)]">{user.email}</p>
                <p className="mono mt-1 text-[10px] uppercase tracking-[0.12em] text-[var(--red-text)]">
                  {roleLabel}
                </p>
              </div>
              <div className="p-1">
                <button
                  type="button"
                  role="menuitem"
                  onClick={() => {
                    setAccountOpen(false);
                    setSecurityOpen(true);
                  }}
                  className="flex w-full items-center gap-2 rounded-[6px] px-2 py-1.5 text-left text-[12px] text-[var(--sub)] transition-colors hover:bg-[var(--panel2)] hover:text-[var(--text)]"
                >
                  <ShieldAlert className="size-3.5" aria-hidden="true" />
                  Account security
                </button>
                <button
                  type="button"
                  role="menuitem"
                  onClick={() => {
                    setAccountOpen(false);
                    setDonateConfirmOpen(true);
                  }}
                  className="flex w-full items-center gap-2 rounded-[6px] px-2 py-1.5 text-left text-[12px] text-[var(--sub)] transition-colors hover:bg-[var(--panel2)] hover:text-[var(--text)]"
                >
                  <HeartHandshake className="size-3.5 shrink-0" aria-hidden="true" />
                  <span>Donate on Ko-fi</span>
                  <span className="mono ml-auto rounded-[4px] border border-[var(--red-border)]/70 bg-[var(--red-dim)] px-1 py-0.5 text-[9px] text-[var(--sub)]">
                    @arsenicstrike
                  </span>
                </button>
              </div>
              <div className="border-t border-[var(--line)] p-1">
                <button
                  type="button"
                  role="menuitem"
                  disabled={logoutMutation.isPending}
                  onClick={() => {
                    setAccountOpen(false);
                    logoutMutation.reset();
                    setSignOutConfirmOpen(true);
                  }}
                  className="flex w-full items-center gap-2 rounded-[6px] px-2 py-1.5 text-left text-[12px] text-[var(--red-text)] transition-colors hover:bg-[var(--red-dim)] disabled:cursor-not-allowed disabled:opacity-60"
                >
                  <LogOut className="size-3.5" aria-hidden="true" />
                  {logoutMutation.isPending ? "Signing out…" : "Sign out"}
                </button>
              </div>
            </div>
          ) : null}
        </div>

        <button
          type="button"
          aria-label={rightSidebarOpen ? "Hide right sidebar" : "Show right sidebar"}
          aria-pressed={rightSidebarOpen}
          onClick={onToggleRightSidebar}
          className="flex size-8 items-center justify-center rounded-[6px] text-[var(--sub)] transition-colors hover:bg-[var(--panel3)] hover:text-[var(--text)]"
        >
          <PanelRight className="size-4" aria-hidden="true" />
        </button>
      </div>
      </header>
      <AccountSecurityDialog
        open={securityOpen}
        user={user}
        onClose={() => setSecurityOpen(false)}
      />
      <ConfirmDialog
        open={donateConfirmOpen}
        icon={HeartHandshake}
        confirmIcon={HeartHandshake}
        eyebrow="External link"
        title="Continue to Ko-fi?"
        description={
          <>
            You are about to leave SEKIRA and open{" "}
            <span className="font-medium text-[var(--text)]">ko-fi.com/arsenicstrike</span> in a
            new tab. Donations go to{" "}
            <span className="font-medium text-[var(--text)]">@arsenicstrike</span>.
          </>
        }
        confirmLabel="Continue to Ko-fi"
        onCancel={() => setDonateConfirmOpen(false)}
        onConfirm={() => {
          setDonateConfirmOpen(false);
          window.open(KOFI_URL, "_blank", "noopener,noreferrer");
        }}
      />
      <ConfirmDialog
        open={signOutConfirmOpen}
        icon={LogOut}
        confirmIcon={LogOut}
        eyebrow="Session"
        title="Sign out of SEKIRA?"
        description="You will be signed out of this session and returned to the login page."
        confirmLabel="Sign out"
        pendingLabel="Signing out…"
        pending={logoutMutation.isPending}
        error={logoutMutation.error ? errorMessage(logoutMutation.error) : null}
        onCancel={() => {
          if (!logoutMutation.isPending) {
            setSignOutConfirmOpen(false);
            logoutMutation.reset();
          }
        }}
        onConfirm={() => logoutMutation.mutate()}
      />
    </>
  );
}
