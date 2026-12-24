import sekiraMark from "@/assets/brand/icon.svg";
import { cn } from "@/lib/utils";

/** Shared SEKIRA brand mark for in-app UI. */
export function SekiraIcon({ className }: { className?: string }) {
  return (
    <img
      src={sekiraMark}
      alt=""
      aria-hidden="true"
      draggable={false}
      className={cn("shrink-0 object-contain", className)}
    />
  );
}
