import type * as React from "react";

import { cn } from "@/lib/utils";

function Input({ className, type, ...props }: React.ComponentProps<"input">) {
  return (
    <input
      type={type}
      className={cn(
        "flex h-8 w-full rounded-[7px] border border-[var(--line)] bg-[var(--panel2)] px-2.5 py-1.5 text-[12.5px] text-[var(--text)] transition-colors placeholder:text-[var(--faint)] focus-visible:border-[var(--red-border)] focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-[var(--red-border)] disabled:cursor-not-allowed disabled:opacity-50",
        className,
      )}
      {...props}
    />
  );
}

export { Input };
