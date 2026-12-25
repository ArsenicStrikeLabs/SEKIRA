import { Sparkles } from "lucide-react";

import { DonateButton } from "@/components/layout/donate-button";
import { type User } from "@/lib/api";

export function WelcomeView({ user }: { user: User }) {
  const roles = user.roles.length > 0 ? user.roles.join(" · ") : "member";
  return (
    <section
      aria-label="Welcome"
      className="flex h-full min-h-[320px] flex-col items-center justify-center rounded-[10px] border border-dashed border-[var(--line)] bg-[var(--panel)]/30 p-8 text-center"
    >
      <div className="flex size-12 items-center justify-center rounded-[10px] border border-[var(--red-border)] bg-[var(--red-dim)]">
        <Sparkles className="size-5 text-[var(--red-text)]" aria-hidden="true" />
      </div>
      <p className="mono mt-4 text-[9.5px] uppercase tracking-[0.24em] text-[var(--faint)]">
        SEKIRA workspace
      </p>
      <h1 className="mt-2 max-w-xl text-[22px] font-bold leading-tight tracking-tight text-[var(--text)]">
        Welcome to SEKIRA, <span className="text-[var(--red-text)]">{user.nickname}</span>
      </h1>
      <p className="mt-2.5 max-w-md text-[12px] leading-relaxed text-[var(--sub)]">
        You are signed in with role{" "}
        <span className="font-medium text-[var(--text)]">{roles}</span>. Use search in the topbar
        or choose a section from the sidebar to begin.
      </p>
      <div className="mt-6 flex flex-col items-center gap-2">
        <DonateButton />
        <p className="text-[10.5px] text-[var(--faint)]">
          Enjoying SEKIRA? Support development at{" "}
          <span className="text-[var(--sub)]">ko-fi.com/arsenicstrike</span>
        </p>
      </div>
    </section>
  );
}
