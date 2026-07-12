import { X } from "lucide-react";
import type { ReactNode } from "react";

interface Props {
  open: boolean;
  title: string;
  onClose: () => void;
  children: ReactNode;
}

export function Modal({ open, title, onClose, children }: Props) {
  if (!open) return null;
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4">
      <div className="min-w-[320px] max-w-4xl max-h-[90vh] overflow-y-auto rounded-app-lg bg-surface-light shadow-[0_20px_25px_rgba(0,0,0,0.25)] dark:bg-surface-dark">
        <div className="sticky top-0 z-20 mb-4 flex items-center justify-between border-b border-slate-200 bg-surface-light px-6 py-5 dark:border-slate-700 dark:bg-surface-dark">
          <h2 className="text-lg font-semibold text-text-light dark:text-text-dark">{title}</h2>
          <button type="button" onClick={onClose} className="rounded-full p-1 text-text-muted-light hover:bg-slate-200 hover:text-text-light transition-colors dark:text-white/50 dark:hover:bg-white/10 dark:hover:text-white">
            <X size={18} />
          </button>
        </div>
        <div className="px-6 pb-6">
          {children}
        </div>
      </div>
    </div>
  );
}
