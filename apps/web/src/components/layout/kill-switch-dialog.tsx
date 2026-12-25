import { Power, ShieldAlert, X } from "lucide-react";
import { useEffect, useRef, useState } from "react";

import { Button } from "@/components/ui/button";
import { type Engagement } from "@/lib/api";

interface KillSwitchDialogProps {
  open: boolean;
  engagement: Engagement | null;
  pending: boolean;
  error: string | null;
  onCancel: () => void;
  onConfirm: () => void;
}

const CONSEQUENCES = [
  "Cancel all active agent runs and objectives",
  "Stop every active shell session",
  "Terminate every active C2 session",
  "Block new execution until the kill switch is reset",
] as const;

export function KillSwitchDialog({
  open,
  engagement,
  pending,
  error,
  onCancel,
  onConfirm,
}: KillSwitchDialogProps) {
  const [acknowledged, setAcknowledged] = useState(false);
  const dialogRef = useRef<HTMLDivElement | null>(null);
  const cancelButtonRef = useRef<HTMLButtonElement | null>(null);
  const onCancelRef = useRef(onCancel);

  useEffect(() => {
    onCancelRef.current = onCancel;
  }, [onCancel]);

  useEffect(() => {
    if (!open) {
      return;
    }
    setAcknowledged(false);
    const previousFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    cancelButtonRef.current?.focus();

    function handleKeyDown(event: KeyboardEvent) {
      if (event.key === "Escape") {
        event.preventDefault();
        onCancelRef.current();
        return;
      }
      if (event.key !== "Tab") {
        return;
      }
      const focusable = dialogRef.current?.querySelectorAll<HTMLElement>(
        'button:not([disabled]), input:not([disabled]), [href], select:not([disabled]), textarea:not([disabled])',
      );
      if (!focusable || focusable.length === 0) {
        return;
      }
      const first = focusable[0];
      const last = focusable[focusable.length - 1];
      if (!first || !last) {
        return;
      }
      if (event.shiftKey && document.activeElement === first) {
        event.preventDefault();
        last.focus();
      } else if (!event.shiftKey && document.activeElement === last) {
        event.preventDefault();
        first.focus();
      }
    }

    document.addEventListener("keydown", handleKeyDown);
    return () => {
      document.removeEventListener("keydown", handleKeyDown);
      previousFocus?.focus?.();
    };
  }, [open]);

  if (!open) {
    return null;
  }

  const alreadyActive = Boolean(engagement?.kill_switched_at);
  const canConfirm = Boolean(engagement) && acknowledged && !alreadyActive && !pending;

  return (
    <div
      className="fixed inset-0 z-[100] flex items-center justify-center bg-black/70 p-4 backdrop-blur-sm"
      onMouseDown={(event) => {
        if (event.target === event.currentTarget) {
          onCancelRef.current();
        }
      }}
    >
      <div
        ref={dialogRef}
        role="dialog"
        aria-modal="true"
        aria-labelledby="kill-switch-title"
        aria-describedby="kill-switch-description"
        className="w-full max-w-[450px] overflow-hidden rounded-[12px] border border-[var(--red-border)] bg-[var(--panel)] shadow-2xl shadow-black/60"
      >
        <div className="flex items-start justify-between gap-3 border-b border-[var(--line)] px-4 py-3.5">
          <div className="flex items-start gap-3">
            <div className="flex size-9 shrink-0 items-center justify-center rounded-[8px] border border-[var(--red-border)] bg-[var(--red-dim)]">
              <ShieldAlert className="size-4 text-[var(--red-text)]" aria-hidden="true" />
            </div>
            <div>
              <p className="mono text-[9.5px] uppercase tracking-[0.18em] text-[var(--red-text)]">
                Emergency control
              </p>
              <h2 id="kill-switch-title" className="mt-1 text-[15px] font-semibold tracking-tight">
                Activate kill switch?
              </h2>
            </div>
          </div>
          <button
            type="button"
            aria-label="Close kill switch dialog"
            onClick={() => onCancelRef.current()}
            disabled={pending}
            className="flex size-7 shrink-0 items-center justify-center rounded-[6px] text-[var(--faint)] transition-colors hover:bg-[var(--panel3)] hover:text-[var(--text)] disabled:cursor-not-allowed disabled:opacity-45"
          >
            <X className="size-3.5" aria-hidden="true" />
          </button>
        </div>

        <div className="space-y-3.5 px-4 py-4">
          {engagement ? (
            <p id="kill-switch-description" className="text-[12px] leading-relaxed text-[var(--sub)]">
              This will immediately stop all active execution in{" "}
              <span className="font-semibold text-[var(--text)]">{engagement.name}</span>.
            </p>
          ) : (
            <div
              id="kill-switch-description"
              className="rounded-[7px] border border-[var(--amber)]/40 bg-[var(--status-warn-bg)] px-3 py-2.5 text-[11.5px] leading-relaxed text-[var(--status-warn-fg)]"
            >
              No engagement is selected. Choose an engagement from the topbar before activating
              the kill switch.
            </div>
          )}

          {!engagement ? null : (
            <ul className="space-y-1.5 rounded-[8px] border border-[var(--line)] bg-[var(--panel2)] px-3 py-2.5 text-[11.5px] leading-relaxed text-[var(--sub)]">
              {CONSEQUENCES.map((item) => (
                <li key={item} className="flex items-start gap-2">
                  <span
                    className="mt-1.5 size-1 shrink-0 rounded-full bg-[var(--red)]"
                    aria-hidden="true"
                  />
                  <span>{item}</span>
                </li>
              ))}
            </ul>
          )}

          {alreadyActive && engagement ? (
            <p className="rounded-[7px] border border-[var(--red-border)] bg-[var(--red-dim)] px-3 py-2 text-[11.5px] text-[var(--red-text)]">
              Kill switch is already active for this engagement.
            </p>
          ) : null}

          {engagement && !alreadyActive ? (
            <label className="flex cursor-pointer items-start gap-2.5 rounded-[7px] border border-[var(--line)] bg-[var(--panel2)]/60 px-3 py-2.5 text-[11.5px] leading-relaxed text-[var(--sub)]">
              <input
                type="checkbox"
                checked={acknowledged}
                disabled={pending}
                onChange={(event) => setAcknowledged(event.target.checked)}
                className="mt-0.5 size-3.5 shrink-0 accent-[var(--red)]"
              />
              <span>I understand this action immediately stops all active operations.</span>
            </label>
          ) : null}

          {error ? (
            <p
              role="alert"
              className="rounded-[7px] border border-[var(--red-border)] bg-[var(--red-dim)] px-3 py-2 text-[11.5px] text-[var(--red-text)]"
            >
              {error}
            </p>
          ) : null}
        </div>

        <div className="flex items-center justify-end gap-2 border-t border-[var(--line)] bg-[var(--panel2)]/40 px-4 py-3">
          <button
            ref={cancelButtonRef}
            type="button"
            disabled={pending}
            onClick={() => onCancelRef.current()}
            className="inline-flex h-7 items-center justify-center rounded-[6px] border border-[var(--line)] bg-transparent px-2.5 text-[11.5px] font-semibold text-[var(--text)] transition-colors hover:bg-[var(--panel3)] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--red-border)] focus-visible:ring-offset-1 focus-visible:ring-offset-[var(--bg)] disabled:pointer-events-none disabled:opacity-50"
          >
            Cancel
          </button>
          <Button
            type="button"
            size="sm"
            disabled={!canConfirm}
            onClick={onConfirm}
            className="bg-[var(--red)] text-white hover:brightness-110"
          >
            <Power className="size-3.5" aria-hidden="true" />
            {pending ? "Activating…" : "Activate Kill Switch"}
          </Button>
        </div>
      </div>
    </div>
  );
}
