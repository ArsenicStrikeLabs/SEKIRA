import { Slot } from "@radix-ui/react-slot";
import { cva, type VariantProps } from "class-variance-authority";
import type * as React from "react";

import { cn } from "@/lib/utils";

const buttonVariants = cva(
  "inline-flex items-center justify-center gap-1.5 whitespace-nowrap rounded-[7px] text-[12.5px] font-semibold transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--red-border)] focus-visible:ring-offset-1 focus-visible:ring-offset-[var(--bg)] disabled:pointer-events-none disabled:opacity-50",
  {
    variants: {
      variant: {
        default: "bg-[var(--red)] text-white hover:brightness-110",
        destructive:
          "border border-[var(--red-border)] bg-[var(--red-dim)] text-[var(--red-text)] hover:brightness-110",
        outline:
          "border border-[var(--line)] bg-transparent text-[var(--text)] hover:bg-[var(--panel3)]",
        secondary:
          "border border-[var(--line)] bg-[var(--panel2)] text-[var(--text)] hover:bg-[var(--panel3)]",
        ghost: "text-[var(--sub)] hover:bg-[var(--panel3)] hover:text-[var(--text)]",
        link: "text-[var(--red-text)] underline-offset-4 hover:underline",
      },
      size: {
        default: "h-8 px-3 py-1.5",
        sm: "h-7 rounded-[6px] px-2.5 text-[11.5px]",
        lg: "h-10 px-4",
        icon: "size-8",
      },
    },
    defaultVariants: {
      variant: "default",
      size: "default",
    },
  },
);

export interface ButtonProps
  extends React.ButtonHTMLAttributes<HTMLButtonElement>,
    VariantProps<typeof buttonVariants> {
  asChild?: boolean;
}

function Button({ className, variant, size, asChild = false, ...props }: ButtonProps) {
  const Comp = asChild ? Slot : "button";
  return <Comp className={cn(buttonVariants({ variant, size, className }))} {...props} />;
}

export { Button, buttonVariants };
