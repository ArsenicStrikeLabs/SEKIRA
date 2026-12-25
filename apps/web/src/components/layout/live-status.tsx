import { useLiveStream, type LiveStatusState } from "@/components/layout/live-stream";
import { cn } from "@/lib/utils";

export type { LiveStatusState } from "@/components/layout/live-stream";

const STATUS_META: Record<
  LiveStatusState,
  { label: string; description: string; dotClass: string; textClass: string }
> = {
  connecting: {
    label: "Connecting",
    description: "Connecting to the SEKIRA live event stream",
    dotClass: "bg-[var(--amber)]",
    textClass: "text-[var(--amber)]",
  },
  live: {
    label: "Live",
    description: "SEKIRA live event stream is connected",
    dotClass: "bg-[var(--green)]",
    textClass: "text-[var(--green)]",
  },
  reconnecting: {
    label: "Reconnecting",
    description: "Live event stream disconnected; reconnecting automatically",
    dotClass: "bg-[var(--amber)]",
    textClass: "text-[var(--amber)]",
  },
  offline: {
    label: "Offline",
    description: "Live event stream is unavailable",
    dotClass: "bg-[var(--red)]",
    textClass: "text-[var(--red)]",
  },
};

export function LiveStatus() {
  const { status } = useLiveStream();
  const meta = STATUS_META[status];

  return (
    <span
      role="status"
      aria-label={`Live stream status: ${meta.label}`}
      title={meta.description}
      data-live-status={status}
      className={cn(
        "flex h-8 shrink-0 items-center gap-1.5 rounded-[6px] border border-[var(--line)] bg-[var(--panel2)] px-2 text-[10px] font-medium",
        meta.textClass,
      )}
    >
      <span className="relative flex size-2 shrink-0 items-center justify-center">
        {status === "live" ? (
          <span
            className="absolute inline-flex size-2 animate-ping rounded-full bg-[var(--green)] opacity-40"
            aria-hidden="true"
          />
        ) : null}
        <span
          className={cn("relative inline-flex size-1.5 rounded-full", meta.dotClass)}
          aria-hidden="true"
        />
      </span>
      <span className="mono hidden uppercase tracking-[0.12em] sm:inline">{meta.label}</span>
    </span>
  );
}
