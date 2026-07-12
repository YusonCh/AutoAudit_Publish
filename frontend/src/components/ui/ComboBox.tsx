import { ChevronDown, X } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import clsx from "clsx";

export interface ComboOption {
  value: string;
  label: string;
}

interface Props {
  value: string;
  onChange: (value: string) => void;
  placeholder?: string;
  options: ComboOption[];
  loading?: boolean;
  disabled?: boolean;
  className?: string;
}

export function ComboBox({
  value,
  onChange,
  placeholder = "Type or select...",
  options,
  loading = false,
  disabled = false,
  className
}: Props) {
  const [open, setOpen] = useState(false);
  const [filter, setFilter] = useState(value);
  const wrapperRef = useRef<HTMLDivElement>(null);
  const inputRef = useRef<HTMLInputElement>(null);
  const [highlightIndex, setHighlightIndex] = useState(-1);

  // Sync filter when value changes externally, but keep label if already showing one
  useEffect(() => {
    if (!value) { setFilter(""); return; }
    const matched = options.find(o => o.value === value);
    setFilter(matched ? matched.label : value);
  }, [value, options]);

  // Close on outside click
  useEffect(() => {
    function handleClick(e: MouseEvent) {
      if (wrapperRef.current && !wrapperRef.current.contains(e.target as Node)) {
        setOpen(false);
      }
    }
    document.addEventListener("mousedown", handleClick);
    return () => document.removeEventListener("mousedown", handleClick);
  }, []);

  const filtered = options.filter(
    (opt) =>
      opt.label.toLowerCase().includes(filter.toLowerCase()) ||
      opt.value.includes(filter)
  );

  function select(opt: ComboOption) {
    onChange(opt.value);
    setFilter(opt.label);
    setOpen(false);
    setHighlightIndex(-1);
  }

  function clear() {
    onChange("");
    setFilter("");
    setOpen(false);
    setHighlightIndex(-1);
    inputRef.current?.focus();
  }

  function handleKeyDown(e: React.KeyboardEvent) {
    if (e.key === "ArrowDown") {
      e.preventDefault();
      setHighlightIndex((prev) => Math.min(prev + 1, filtered.length - 1));
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      setHighlightIndex((prev) => Math.max(prev - 1, -1));
    } else if (e.key === "Enter") {
      e.preventDefault();
      if (highlightIndex >= 0 && highlightIndex < filtered.length) {
        select(filtered[highlightIndex]);
      } else {
        // Submit free text
        onChange(filter);
        setOpen(false);
      }
    } else if (e.key === "Escape") {
      setOpen(false);
      setHighlightIndex(-1);
    }
  }

  return (
    <div ref={wrapperRef} className={clsx("relative", className)}>
      <div className="relative flex items-center">
        <input
          ref={inputRef}
          type="text"
          value={filter}
          onChange={(e) => {
            setFilter(e.target.value);
            setOpen(true);
            setHighlightIndex(-1);
          }}
          onFocus={() => setOpen(true)}
          onKeyDown={handleKeyDown}
          placeholder={placeholder}
          disabled={disabled}
          className="h-10 w-full rounded-app-sm border border-slate-500 bg-transparent px-3 pr-16 text-sm placeholder:text-text-muted-light transition-all duration-300 ease-smooth focus:border-brand-dark focus:shadow-[0_0_0_3px_rgba(102,126,234,0.2)] dark:placeholder:text-text-muted-dark"
        />
        <div className="absolute right-0 flex h-full items-center gap-0.5 pr-1">
          {filter && (
            <button
              type="button"
              onClick={clear}
              className="rounded p-0.5 hover:bg-slate-200 dark:hover:bg-slate-700"
              tabIndex={-1}
            >
              <X size={14} />
            </button>
          )}
          <button
            type="button"
            onClick={() => setOpen((v) => !v)}
            className="rounded p-0.5 hover:bg-slate-200 dark:hover:bg-slate-700"
            tabIndex={-1}
          >
            <ChevronDown size={16} className={clsx("transition-transform", open && "rotate-180")} />
          </button>
        </div>
      </div>

      {open && (
        <div className="absolute z-50 mt-1 w-full rounded-app-sm border border-slate-300 bg-white shadow-lg dark:border-slate-600 dark:bg-slate-800">
          {loading ? (
            <p className="px-3 py-2 text-sm text-text-muted-light dark:text-text-muted-dark">Loading...</p>
          ) : filtered.length === 0 ? (
            <p className="px-3 py-2 text-sm text-text-muted-light dark:text-text-muted-dark">No matches. Enter ID directly.</p>
          ) : (
            <ul className="max-h-52 overflow-auto py-1">
              {filtered.map((opt, idx) => (
                <li
                  key={opt.value}
                  onMouseDown={(e) => {
                    e.preventDefault();
                    select(opt);
                  }}
                  onMouseEnter={() => setHighlightIndex(idx)}
                  className={clsx(
                    "cursor-pointer px-3 py-2 text-sm transition-colors",
                    idx === highlightIndex
                      ? "bg-brand-dark/10 text-brand-dark dark:bg-brand-dark/20"
                      : "hover:bg-slate-100 dark:hover:bg-slate-700"
                  )}
                >
                  {opt.label}
                </li>
              ))}
            </ul>
          )}
        </div>
      )}
    </div>
  );
}
