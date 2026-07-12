import clsx from "clsx";
import type { ReactNode } from "react";
import type { Severity } from "@/types";

type BadgeVariant = Exclude<Severity, "info"> | "secondary";

const tone: Record<BadgeVariant, string> = {
  success: "bg-[#D4EDDA] text-success dark:bg-success dark:text-[#D4EDDA]",
  warning: "bg-[#FEE2C3] text-warning dark:bg-warning dark:text-[#FEE2C3]",
  danger: "bg-[#FADBD8] text-danger dark:bg-danger dark:text-[#FADBD8]",
  secondary: "bg-slate-600/30 text-text-muted-light dark:bg-slate-700/40 dark:text-text-muted-dark",
};

interface BadgeProps {
  severity?: Severity;
  variant?: BadgeVariant;
  text?: string;
  size?: "sm" | "md";
  children?: ReactNode;
}

export function Badge({ severity, variant, text, size, children }: BadgeProps) {
  const v = variant ?? (severity === "info" ? "secondary" : severity ?? "secondary");
  const content = children ?? text ?? "";
  return (
    <span
      className={clsx(
        "rounded-full font-semibold inline-flex items-center",
        size === "sm" ? "px-1.5 py-0.5 text-[10px]" : "px-2 py-1 text-xs",
        tone[v]
      )}
    >
      {content}
    </span>
  );
}
