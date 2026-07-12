import clsx from "clsx";
import type { InputHTMLAttributes } from "react";

export function Input({ className, ...props }: InputHTMLAttributes<HTMLInputElement>) {
  return (
    <input
      className={clsx(
        "h-10 w-full rounded-app-sm border border-slate-500 bg-transparent px-3 text-sm placeholder:text-text-muted-light transition-all duration-300 ease-smooth focus:border-brand-dark focus:shadow-[0_0_0_3px_rgba(102,126,234,0.2)] dark:placeholder:text-text-muted-dark",
        className
      )}
      {...props}
    />
  );
}
