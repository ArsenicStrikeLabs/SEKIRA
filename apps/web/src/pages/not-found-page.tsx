import { Link } from "@tanstack/react-router";
import { ShieldAlert } from "lucide-react";

export function NotFoundPage() {
  return (
    <main className="flex h-full min-h-screen items-center justify-center bg-[var(--bg)] p-6 text-[var(--text)]">
      <div className="w-full max-w-sm rounded-[10px] border border-[var(--line)] bg-[var(--panel)] p-6 text-center">
        <div className="mx-auto flex size-10 items-center justify-center rounded-[8px] border border-[var(--danger-l2)] bg-[var(--danger-l3)]">
          <ShieldAlert className="size-5 text-[var(--danger-l1)]" aria-hidden="true" />
        </div>
        <p className="mono mt-4 text-[11px] tracking-[0.2em] text-[var(--danger-l1)]">404</p>
        <h1 className="mt-1 text-[18px] font-bold tracking-tight">Page not found</h1>
        <p className="mt-1.5 text-[12px] leading-relaxed text-[var(--sub)]">
          This route is not part of the SEKIRA operator console.
        </p>
        <Link
          to="/"
          className="mt-4 inline-flex h-8 items-center rounded-[7px] bg-[var(--red-l1)] px-3 text-[12px] font-semibold text-white hover:brightness-110"
        >
          Return to dashboard
        </Link>
      </div>
    </main>
  );
}
