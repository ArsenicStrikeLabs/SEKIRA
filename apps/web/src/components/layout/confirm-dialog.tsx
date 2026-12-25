import { X, type LucideIcon } from "lucide-react";
import { useEffect, useId, useRef, type ReactNode } from "react";

interface ConfirmDialogProps {
  open: boolean;
  icon: LucideIcon;
  confirmIcon?: LucideIcon;
  eyebrow: string;
  title: string;
  description: ReactNode;
  confirmLabel: string;
  pendingLabel?: string;
  cancelLabel?: string;
  pending?: boolean;
  error?: string | null;
  onCancel: () => void;
  onConfirm: () => void;
}

export function ConfirmDialog({
  open,
  icon: Icon,
  confirmIcon: ConfirmIcon,
  eyebrow,
  title,
  description,
  confirmLabel,
  pendingLabel,
  cancelLabel = "Cancel",
  pending = false,
  error = null,
  onCancel,
  onConfirm,
}: ConfirmDialogProps) {
  const titleId = useId();
  const descriptionId = useId();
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
    const previousFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    cancelButtonRef.current?.focus();

    function handleKeyDown(event: KeyboardEvent) {
      if (event.key === "Escape") {
        event.preventDefault();
        if (!pending) {
          onCancelRef.current();
        }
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
  }, [open, pending]);

  if (!open) {
    return null;
  }

  return (
    <div
      className="fixed inset-0 z-[110] flex items-center justify-center bg-black/70 p-4 backdrop-blur-sm"
      onMouseDown={(event) => {
        if (event.target === event.currentTarget && !pending) {
          onCancelRef.current();
        }
      }}
    >
      <div
        ref={dialogRef}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        aria-describedby={descriptionId}
        className="w-full max-w-[430px] overflow-hidden rounded-[12px] border border-[var(--red-border)] bg-[var(--panel)] shadow-2xl shadow-black/60"
      >
        <div className="flex items-start justify-between gap-3 border-b border-[var(--line)] px-4 py-3.5">
          <div className="flex items-start gap-3">
            <div className="flex size-9 shrink-0 items-center justify-center rounded-[8px] border border-[var(--red-border)] bg-[var(--red-dim)]">
              <Icon className="size-4 text-[var(--red-text)]" aria-hidden="true" />
            </div>
            <div>
              <p className="mono text-[9.5px] uppercase tracking-[0.18em] text-[var(--red-text)]">
                {eyebrow}
              </p>
              <h2 id={titleId} className="mt-1 text-[15px] font-semibold tracking-tight">
                {title}
              </h2>
            </div>
          </div>
          <button
            type="button"
            aria-label="Close dialog"
            onClick={() => {
              if (!pending) {
                onCancelRef.current();
              }
            }}
            disabled={pending}
            className="flex size-7 shrink-0 items-center justify-center rounded-[6px] text-[var(--faint)] transition-colors hover:bg-[var(--panel3)] hover:text-[var(--text)] disabled:cursor-not-allowed disabled:opacity-45"
          >
            <X className="size-3.5" aria-hidden="true" />
          </button>
        </div>

        <div className="space-y-3 px-4 py-4">
          <div id={descriptionId} className="text-[12px] leading-relaxed text-[var(--sub)]">
            {description}
          </div>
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
            {cancelLabel}
          </button>
          <button
            type="button"
            disabled={pending}
            onClick={onConfirm}
            className="inline-flex h-7 items-center justify-center gap-1.5 whitespace-nowrap rounded-[6px] bg-[var(--red)] px-2.5 text-[11.5px] font-semibold text-white transition-colors hover:brightness-110 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--red-border)] focus-visible:ring-offset-1 focus-visible:ring-offset-[var(--bg)] disabled:pointer-events-none disabled:opacity-50"
          >
            {ConfirmIcon ? <ConfirmIcon className="size-3.5" aria-hidden="true" /> : null}
            {pending ? (pendingLabel ?? confirmLabel) : confirmLabel}
          </button>
        </div>
      </div>
    </div>
  );
}
