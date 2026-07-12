import clsx from "clsx";
import type { ButtonHTMLAttributes } from "react";

type Variant = "primary" | "secondary" | "danger";
type Size = "sm" | "md" | "lg";

interface Props extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: Variant;
  size?: Size;
}

const sizeMap: Record<Size, string> = {
  sm: "h-8 px-3 text-sm",
  md: "h-10 px-4 text-sm",
  lg: "h-12 px-6 text-base"
};

const variantMap: Record<Variant, string> = {
  primary: "bg-gradient-to-r from-brand-light to-brand-dark text-white hover:brightness-110",
  secondary:
    "bg-slate-200 text-slate-900 hover:bg-slate-300 dark:bg-slate-700 dark:text-slate-100 dark:hover:bg-slate-600",
  danger: "bg-danger text-white hover:brightness-110"
};

export function Button({ variant = "primary", size = "md", className, ...props }: Props) {
  return (
    <button
      className={clsx(
        "inline-flex shrink-0 items-center justify-center gap-1 whitespace-nowrap rounded-app-md font-medium transition-all duration-300 ease-smooth disabled:cursor-not-allowed disabled:opacity-50",
        sizeMap[size],
        variantMap[variant],
        className
      )}
      {...props}
    />
  );
}
