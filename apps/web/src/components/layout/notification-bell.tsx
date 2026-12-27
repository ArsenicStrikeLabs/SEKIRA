import {
  Activity,
  Bell,
  BellRing,
  Check,
  CheckCheck,
  ClipboardCheck,
  FileText,
  Power,
  type LucideIcon,
} from "lucide-react";
import { useEffect, useRef, useState } from "react";

import {
  useLiveStream,
  type AppNotification,
  type NotificationKind,
  type NotificationTone,
} from "@/components/layout/live-stream";
import { cn } from "@/lib/utils";

interface NotificationBellProps {
  onSelectEngagement: (engagementId: string) => void;
  onSelectNavItem: (itemId: string) => void;
}

const KIND_ICON: Record<NotificationKind, LucideIcon> = {
  "approval.requested": ClipboardCheck,
  "approval.decided": CheckCheck,
  "report.ready": FileText,
  "system.killswitch": Power,
  "resource.changed": Activity,
};

const KIND_LABEL: Record<NotificationKind, string> = {
  "approval.requested": "Approval",
  "approval.decided": "Approval",
  "report.ready": "Report",
  "system.killswitch": "System",
  "resource.changed": "Workspace",
};

const TONE_CLASS: Record<NotificationTone, string> = {
  info: "border-[var(--info-l1)]/30 bg-[var(--info-l1)]/10 text-[var(--info-l1)]",
  success: "border-[var(--success-l1)]/30 bg-[var(--success-l3)] text-[var(--success-l1)]",
  warning: "border-[var(--warning-l1)]/40 bg-[var(--warning-l3)] text-[var(--warning-l1)]",
  danger: "border-[var(--red-l2)] bg-[var(--red-l3)] text-[var(--red-l1)]",
};

function relativeTime(timestamp: string): string {
  const date = new Date(timestamp);
  const diffMs = Date.now() - date.getTime();
  if (!Number.isFinite(diffMs)) {
    return "";
  }
  if (diffMs < 45_000) {
    return "just now";
  }
  const minutes = Math.floor(diffMs / 60_000);
  if (minutes < 60) {
    return `${minutes}m ago`;
  }
  const hours = Math.floor(minutes / 60);
  if (hours < 24) {
    return `${hours}h ago`;
  }
  return `${Math.floor(hours / 24)}d ago`;
}

function navigationTarget(kind: NotificationKind): string | null {
  if (kind === "approval.requested" || kind === "approval.decided") {
    return "approvals";
  }
  if (kind === "report.ready") {
    return "reports";
  }
  if (kind === "system.killswitch") {
    return "overview";
  }
  return null;
}

export function NotificationBell({
  onSelectEngagement,
  onSelectNavItem,
}: NotificationBellProps) {
  const { notifications, unreadCount, markRead, markAllRead, clearNotifications } =
    useLiveStream();
  const [open, setOpen] = useState(false);
  const containerRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (!open) {
      return;
    }
    function handlePointerDown(event: MouseEvent) {
      if (containerRef.current && !containerRef.current.contains(event.target as Node)) {
        setOpen(false);
      }
    }
    function handleKeyDown(event: KeyboardEvent) {
      if (event.key === "Escape") {
        setOpen(false);
      }
    }
    document.addEventListener("mousedown", handlePointerDown);
    document.addEventListener("keydown", handleKeyDown);
    return () => {
      document.removeEventListener("mousedown", handlePointerDown);
      document.removeEventListener("keydown", handleKeyDown);
    };
  }, [open]);

  function handleOpenNotification(notification: AppNotification) {
    markRead(notification.id);
    const nav = navigationTarget(notification.kind);
    if (nav && notification.engagementId) {
      onSelectEngagement(notification.engagementId);
      onSelectNavItem(nav);
      setOpen(false);
    }
  }

  const badgeLabel = unreadCount > 9 ? "9+" : String(unreadCount);

  return (
    <div ref={containerRef} className="relative">
      <button
        type="button"
        aria-label={
          unreadCount > 0 ? `Notifications (${unreadCount} unread)` : "Notifications"
        }
        aria-haspopup="true"
        aria-expanded={open}
        onClick={() => setOpen((current) => !current)}
        className={cn(
          "relative flex size-8 items-center justify-center rounded-[6px] transition-colors",
          open
            ? "bg-[var(--panel3)] text-[var(--text)]"
            : "text-[var(--sub)] hover:bg-[var(--panel3)] hover:text-[var(--text)]",
        )}
      >
        {unreadCount > 0 ? (
          <BellRing className="size-4" aria-hidden="true" />
        ) : (
          <Bell className="size-4" aria-hidden="true" />
        )}
        {unreadCount > 0 ? (
          <span className="mono absolute -right-0.5 -top-0.5 flex min-w-[15px] items-center justify-center rounded-full bg-[var(--red-l1)] px-1 text-[9px] font-bold leading-[15px] text-white">
            {badgeLabel}
          </span>
        ) : null}
      </button>

      {open ? (
        <div
          role="dialog"
          aria-label="Notifications"
          className="absolute right-0 top-[calc(100%+7px)] z-50 w-[360px] max-w-[calc(100vw-24px)] overflow-hidden rounded-[10px] border border-[var(--line-strong)] bg-[var(--panel)] shadow-2xl shadow-black/50"
        >
          <div className="flex items-center justify-between gap-2 border-b border-[var(--line)] px-3 py-2.5">
            <div className="flex min-w-0 items-center gap-2">
              <Bell className="size-3.5 text-[var(--red-l1)]" aria-hidden="true" />
              <h2 className="text-[12px] font-semibold text-[var(--text)]">Notifications</h2>
              <span className="mono rounded-[4px] border border-[var(--line)] bg-[var(--panel2)] px-1.5 py-0.5 text-[9px] uppercase tracking-[0.1em] text-[var(--faint)]">
                {unreadCount} unread
              </span>
            </div>
            <div className="flex shrink-0 items-center gap-1">
              {unreadCount > 0 ? (
                <button
                  type="button"
                  onClick={markAllRead}
                  className="flex h-6 items-center gap-1 rounded-[5px] px-1.5 text-[10px] text-[var(--sub)] transition-colors hover:bg-[var(--panel3)] hover:text-[var(--text)]"
                >
                  <Check className="size-3" aria-hidden="true" />
                  Mark all read
                </button>
              ) : null}
              {notifications.length > 0 ? (
                <button
                  type="button"
                  onClick={clearNotifications}
                  className="flex h-6 items-center rounded-[5px] px-1.5 text-[10px] text-[var(--faint)] transition-colors hover:bg-[var(--red-l3)] hover:text-[var(--red-l1)]"
                >
                  Clear
                </button>
              ) : null}
            </div>
          </div>

          <div className="max-h-[min(380px,calc(100vh-150px))] overflow-y-auto p-1.5">
            {notifications.length === 0 ? (
              <div className="px-4 py-8 text-center">
                <div className="mx-auto flex size-9 items-center justify-center rounded-[8px] border border-[var(--line)] bg-[var(--panel2)]">
                  <Bell className="size-4 text-[var(--faint)]" aria-hidden="true" />
                </div>
                <p className="mt-3 text-[12px] font-medium text-[var(--sub)]">
                  You&apos;re all caught up
                </p>
                <p className="mt-1 text-[11px] leading-relaxed text-[var(--faint)]">
                  Approval requests, report updates, and system alerts will appear here in
                  realtime.
                </p>
              </div>
            ) : (
              <div className="space-y-0.5">
                {notifications.map((notification) => {
                  const Icon = KIND_ICON[notification.kind];
                  return (
                    <button
                      key={notification.id}
                      type="button"
                      onClick={() => handleOpenNotification(notification)}
                      className={cn(
                        "flex w-full items-start gap-2.5 rounded-[7px] px-2.5 py-2 text-left transition-colors",
                        notification.read
                          ? "hover:bg-[var(--panel2)]"
                          : "bg-[var(--red-l3)]/35 hover:bg-[var(--red-l3)]/55",
                      )}
                    >
                      <span
                        className={cn(
                          "mt-0.5 flex size-7 shrink-0 items-center justify-center rounded-[6px] border",
                          TONE_CLASS[notification.tone],
                        )}
                      >
                        <Icon className="size-3.5" aria-hidden="true" />
                      </span>
                      <span className="min-w-0 flex-1">
                        <span className="flex items-start justify-between gap-2">
                          <span
                            className={cn(
                              "truncate text-[11.5px]",
                              notification.read
                                ? "font-medium text-[var(--sub)]"
                                : "font-semibold text-[var(--text)]",
                            )}
                          >
                            {notification.title}
                          </span>
                          {!notification.read ? (
                            <span
                              className="mt-1 size-1.5 shrink-0 rounded-full bg-[var(--red-l1)]"
                              aria-label="Unread"
                            />
                          ) : null}
                        </span>
                        <span className="mt-0.5 block text-[11px] leading-relaxed text-[var(--sub)]">
                          {notification.message}
                        </span>
                        <span className="mt-1 flex items-center justify-between gap-2 text-[10px] text-[var(--faint)]">
                          <span className="mono uppercase tracking-[0.08em]">
                            {KIND_LABEL[notification.kind]}
                          </span>
                          <span title={new Date(notification.ts).toLocaleString()}>
                            {relativeTime(notification.ts)}
                          </span>
                        </span>
                      </span>
                    </button>
                  );
                })}
              </div>
            )}
          </div>

          <div className="border-t border-[var(--line)] bg-[var(--panel2)]/50 px-3 py-1.5 text-[10px] text-[var(--faint)]">
            Realtime notifications · stored locally for this account
          </div>
        </div>
      ) : null}
    </div>
  );
}
