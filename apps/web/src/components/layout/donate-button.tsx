import { ExternalLink, HeartHandshake } from "lucide-react";
import { useState } from "react";

import { ConfirmDialog } from "@/components/layout/confirm-dialog";
import { cn } from "@/lib/utils";

export const KOFI_URL = "https://ko-fi.com/arsenicstrike";

export function DonateButton({ className }: { className?: string }) {
  const [confirmOpen, setConfirmOpen] = useState(false);

  function openKoFi() {
    setConfirmOpen(false);
    window.open(KOFI_URL, "_blank", "noopener,noreferrer");
  }

  return (
    <>
      <a
        href={KOFI_URL}
        target="_blank"
        rel="noopener noreferrer"
        onClick={(event) => {
          event.preventDefault();
          setConfirmOpen(true);
        }}
        className={cn(
          "inline-flex h-9 items-center gap-2 rounded-[8px] border border-[var(--red-border)] bg-[var(--red-dim)] px-3 text-[12px] font-semibold text-[var(--red-text)] transition-colors hover:brightness-110 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--red-border)] focus-visible:ring-offset-1 focus-visible:ring-offset-[var(--bg)]",
          className,
        )}
      >
        <HeartHandshake className="size-4 shrink-0" aria-hidden="true" />
        <span>Donate on Ko-fi</span>
        <span className="mono rounded-[4px] border border-[var(--red-border)]/70 bg-[var(--panel)]/50 px-1.5 py-0.5 text-[9.5px] font-medium tracking-[0.04em] text-[var(--sub)]">
          @arsenicstrike
        </span>
        <ExternalLink className="size-3.5 shrink-0" aria-hidden="true" />
      </a>
      <ConfirmDialog
        open={confirmOpen}
        icon={HeartHandshake}
        confirmIcon={ExternalLink}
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
        onCancel={() => setConfirmOpen(false)}
        onConfirm={openKoFi}
      />
    </>
  );
}
