import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from "react";

export type LiveStatusState = "connecting" | "live" | "reconnecting" | "offline";

export type NotificationKind =
  | "approval.requested"
  | "approval.decided"
  | "report.ready"
  | "system.killswitch"
  | "resource.changed";

export type NotificationTone = "info" | "success" | "warning" | "danger";

export interface AppNotification {
  id: string;
  kind: NotificationKind;
  title: string;
  message: string;
  ts: string;
  engagementId: string | null;
  tone: NotificationTone;
  data: Record<string, unknown>;
  read: boolean;
}

interface LiveStreamContextValue {
  status: LiveStatusState;
  notifications: AppNotification[];
  unreadCount: number;
  markRead: (id: string) => void;
  markAllRead: () => void;
  clearNotifications: () => void;
}

const NOTIFICATION_EVENT_TYPES: readonly NotificationKind[] = [
  "approval.requested",
  "approval.decided",
  "report.ready",
  "system.killswitch",
  "resource.changed",
];

const MAX_NOTIFICATIONS = 50;

const LiveStreamContext = createContext<LiveStreamContextValue | null>(null);

interface EventEnvelope {
  v?: number;
  type?: string;
  ts?: string;
  engagement_id?: string | null;
  run_id?: string | null;
  data?: Record<string, unknown>;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function storageKey(userId: string): string {
  return `sekira:notifications:${userId}`;
}

function loadNotifications(userId: string): AppNotification[] {
  try {
    if (typeof window === "undefined" || !window.localStorage) {
      return [];
    }
    const raw = window.localStorage.getItem(storageKey(userId));
    if (!raw) {
      return [];
    }
    const parsed: unknown = JSON.parse(raw);
    if (!Array.isArray(parsed)) {
      return [];
    }
    return parsed
      .filter(
        (item): item is AppNotification =>
          isRecord(item) &&
          typeof item.id === "string" &&
          typeof item.kind === "string" &&
          NOTIFICATION_EVENT_TYPES.includes(item.kind as NotificationKind) &&
          typeof item.title === "string" &&
          typeof item.message === "string" &&
          typeof item.ts === "string",
      )
      .map((item) => ({ ...item, read: Boolean(item.read) }))
      .slice(0, MAX_NOTIFICATIONS);
  } catch {
    return [];
  }
}

function saveNotifications(userId: string, notifications: AppNotification[]): void {
  try {
    if (typeof window === "undefined" || !window.localStorage) {
      return;
    }
    window.localStorage.setItem(storageKey(userId), JSON.stringify(notifications));
  } catch {
    // Storage can be unavailable in private/restricted contexts; notifications stay in memory.
  }
}

function textValue(data: Record<string, unknown>, key: string): string {
  const value = data[key];
  return typeof value === "string" ? value : "";
}

function describeNotification(
  kind: NotificationKind,
  envelope: EventEnvelope,
  eventId: string | undefined,
): AppNotification | null {
  const data = isRecord(envelope.data) ? envelope.data : {};
  const ts = typeof envelope.ts === "string" ? envelope.ts : new Date().toISOString();
  const engagementId =
    typeof envelope.engagement_id === "string" ? envelope.engagement_id : null;
  const id = eventId ? `event:${eventId}` : `${kind}:${ts}:${Math.random().toString(36).slice(2)}`;

  if (kind === "approval.requested") {
    const risk = textValue(data, "risk_level");
    return {
      id,
      kind,
      title: "Approval requested",
      message: risk ? `A new approval request needs review · risk ${risk}.` : "A new approval request needs review.",
      ts,
      engagementId,
      tone: "warning",
      data,
      read: false,
    };
  }
  if (kind === "approval.decided") {
    const status = textValue(data, "status");
    const approved = status === "approved" || status === "allow" || status === "allowed";
    return {
      id,
      kind,
      title: approved ? "Approval approved" : "Approval decided",
      message: status ? `An approval request was ${status}.` : "An approval request has been decided.",
      ts,
      engagementId,
      tone: approved ? "success" : "danger",
      data,
      read: false,
    };
  }
  if (kind === "report.ready") {
    return {
      id,
      kind,
      title: "Report ready",
      message: "A generated report is ready to view or download.",
      ts,
      engagementId,
      tone: "success",
      data,
      read: false,
    };
  }
  if (kind === "system.killswitch") {
    const scope = textValue(data, "scope");
    const target = textValue(data, "target_id");
    const targetSuffix = target ? ` · target ${target.slice(0, 8)}` : "";
    return {
      id,
      kind,
      title: "Kill switch update",
      message: scope
        ? `Kill switch state changed for scope: ${scope}${targetSuffix}.`
        : "Kill switch state changed.",
      ts,
      engagementId,
      tone: "danger",
      data,
      read: false,
    };
  }
  if (kind === "resource.changed") {
    const resource = textValue(data, "resource") || "resource";
    const action = textValue(data, "action") || "changed";
    return {
      id,
      kind,
      title: "Workspace updated",
      message: `${resource} · ${action}.`,
      ts,
      engagementId,
      tone: "info",
      data,
      read: false,
    };
  }
  return null;
}

export function LiveStreamProvider({ userId, children }: { userId: string; children: ReactNode }) {
  const [status, setStatus] = useState<LiveStatusState>("connecting");
  const [notifications, setNotifications] = useState<AppNotification[]>(() =>
    loadNotifications(userId),
  );

  useEffect(() => {
    setNotifications(loadNotifications(userId));
  }, [userId]);

  useEffect(() => {
    saveNotifications(userId, notifications);
  }, [userId, notifications]);

  useEffect(() => {
    if (typeof EventSource === "undefined") {
      setStatus("offline");
      return;
    }

    const source = new EventSource("/api/v1/me/stream");
    source.onopen = () => {
      setStatus("live");
    };
    source.onerror = () => {
      setStatus(source.readyState === EventSource.CLOSED ? "offline" : "reconnecting");
    };

    const listeners: Array<[NotificationKind, EventListener]> = NOTIFICATION_EVENT_TYPES.map(
      (kind) => {
        const listener: EventListener = (event) => {
          const messageEvent = event as MessageEvent<string>;
          let envelope: EventEnvelope;
          try {
            const parsed: unknown = JSON.parse(messageEvent.data);
            if (!isRecord(parsed)) {
              return;
            }
            envelope = parsed;
          } catch {
            return;
          }
          const notification = describeNotification(kind, envelope, messageEvent.lastEventId);
          if (!notification) {
            return;
          }
          setNotifications((current) => {
            if (current.some((item) => item.id === notification.id)) {
              return current;
            }
            return [notification, ...current].slice(0, MAX_NOTIFICATIONS);
          });
        };
        return [kind, listener];
      },
    );
    for (const [kind, listener] of listeners) {
      source.addEventListener(kind, listener);
    }

    return () => {
      for (const [kind, listener] of listeners) {
        source.removeEventListener(kind, listener);
      }
      source.close();
    };
  }, [userId]);

  const markRead = useCallback((id: string) => {
    setNotifications((current) =>
      current.map((item) => (item.id === id ? { ...item, read: true } : item)),
    );
  }, []);

  const markAllRead = useCallback(() => {
    setNotifications((current) => current.map((item) => ({ ...item, read: true })));
  }, []);

  const clearNotifications = useCallback(() => {
    setNotifications([]);
  }, []);

  const unreadCount = useMemo(
    () => notifications.filter((item) => !item.read).length,
    [notifications],
  );

  const value = useMemo<LiveStreamContextValue>(
    () => ({
      status,
      notifications,
      unreadCount,
      markRead,
      markAllRead,
      clearNotifications,
    }),
    [status, notifications, unreadCount, markRead, markAllRead, clearNotifications],
  );

  return <LiveStreamContext.Provider value={value}>{children}</LiveStreamContext.Provider>;
}

export function useLiveStream(): LiveStreamContextValue {
  const context = useContext(LiveStreamContext);
  if (!context) {
    throw new Error("useLiveStream must be used within LiveStreamProvider");
  }
  return context;
}
