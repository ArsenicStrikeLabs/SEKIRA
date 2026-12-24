import type * as React from "react";

import { cn } from "@/lib/utils";

function Label({ className, ...props }: React.ComponentProps<"label">) {
  return (
    <label
      className={cn("text-[11.5px] font-medium leading-none text-[var(--sub)]", className)}
      {...props}
    />
  );
}

export { Label };
