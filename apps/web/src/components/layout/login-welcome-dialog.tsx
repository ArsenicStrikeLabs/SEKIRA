import { CheckCircle2, Sparkles, X } from "lucide-react";
import { useEffect, useRef } from "react";

import { DonateButton } from "@/components/layout/donate-button";
import { type User } from "@/lib/api";

interface LoginWelcomeDialogProps {
  open: boolean;
  user: User;
  onClose: () => void;
}

export function LoginWelcomeDialog({ open, user, onClose }: LoginWelcomeDialogProps) {
  const enterButtonRef = useRef<HTMLButtonElement | null>(null);
  const onCloseRef = useRef(onClose);

  useEffect(() => {
    onCloseRef.current = onClose;
  }, [onClose]);

  useEffect(() => {
    if (!open) {
      return;
    }
    const previousFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    enterButtonRef.current?.focus();
    function handleKeyDown(event: KeyboardEvent) {
      if (event.key === "Escape") {
        event.preventDefault();
        onCloseRef.current();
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

  const roles = user.roles.length > 0 ? user.roles.join(" · ") : "member";

  return (
    <div
      className="fixed inset-0 z-[100] flex items-center justify-center bg-black/70 p-4 backdrop-blur-sm"
      onMouseDown={(event) => {
        if (event.target === event.currentTarget) {
          onCloseRef.current();
        }
      }}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby="login-welcome-title"
        className="relative w-full max-w-[420px] overflow-hidden rounded-[12px] border border-[var(--red-border)] bg-[var(--panel)] shadow-2xl shadow-black/60"
      >
        <button
          type="button"
          aria-label="Close welcome dialog"
          onClick={() => onCloseRef.current()}
          className="absolute right-3 top-3 flex size-7 items-center justify-center rounded-[6px] text-[var(--faint)] transition-colors hover:bg-[var(--panel3)] hover:text-[var(--text)]"
        >
          <X className="size-3.5" aria-hidden="true" />
        </button>

        <div className="px-5 pb-4 pt-6 text-center">
          <div className="relative mx-auto flex size-12 items-center justify-center rounded-[12px] border border-[var(--red-border)] bg-[var(--red-dim)]">
            <Sparkles className="size-5 text-[var(--red-text)]" aria-hidden="true" />
            <span className="absolute -bottom-1 -right-1 flex size-5 items-center justify-center rounded-full border border-[var(--panel)] bg-[var(--status-ok-bg)]">
              <CheckCircle2 className="size-3.5 text-[var(--green)]" aria-hidden="true" />
            </span>
          </div>
          <p className="mono mt-4 text-[9.5px] uppercase tracking-[0.2em] text-[var(--red-text)]">
            Login successful
          </p>
          <h2
            id="login-welcome-title"
            className="mt-1.5 text-[19px] font-bold leading-tight tracking-tight text-[var(--text)]"
          >
            Welcome back, {user.nickname}!
          </h2>
          <p className="mt-2 text-[12px] leading-relaxed text-[var(--sub)]">
            You are signed in as <span className="text-[var(--text)]">{user.email}</span> with
            role <span className="font-medium text-[var(--text)]">{roles}</span>.
          </p>
          <p className="mt-1.5 text-[11px] leading-relaxed text-[var(--faint)]">
            The live event stream and workspace are ready.
          </p>

          <div className="mt-5 flex justify-center">
            <DonateButton />
          </div>
        </div>

        <div className="border-t border-[var(--line)] bg-[var(--panel2)]/40 px-5 py-3">
          <button
            ref={enterButtonRef}
            type="button"
            className="inline-flex h-8 w-full items-center justify-center rounded-[7px] bg-[var(--red)] px-3 text-[12.5px] font-semibold text-white transition-colors hover:brightness-110 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--red-border)] focus-visible:ring-offset-1 focus-visible:ring-offset-[var(--bg)]"
            onClick={() => onCloseRef.current()}
          >
            Enter workspace
          </button>
        </div>
      </div>
    </div>
  );
}
