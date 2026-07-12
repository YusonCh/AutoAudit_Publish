import {
  Bot,
  Boxes,
  ChevronLeft,
  ChevronRight,
  Code2,
  Home,
  PlusSquare,
  Settings,
  ShieldCheck,
  Wrench
} from "lucide-react";
import clsx from "clsx";
import { NavLink } from "react-router-dom";

const items = [
  { to: "/", label: "Dashboard", icon: Home },
  { to: "/workbench", label: "New Audit", icon: PlusSquare },
  { to: "/generation", label: "Generate", icon: Code2 },
  { to: "/fix", label: "Fix", icon: ShieldCheck },
  { to: "/chat", label: "Chat", icon: Bot },
  { to: "/ops", label: "Ops", icon: Boxes },
  { to: "/tools", label: "Tools", icon: Wrench },
  { to: "/settings", label: "Settings", icon: Settings }
];

export function Sidebar({ collapsed, onToggle }: { collapsed: boolean; onToggle: () => void }) {
  return (
    <aside
      className={clsx(
        "flex flex-col border-r border-slate-700/40 p-3 transition-all duration-300 ease-smooth",
        collapsed ? "w-20" : "w-64"
      )}
    >
      <nav className="flex-1 space-y-2">
        {items.map((item) => (
          <NavLink
            key={item.to}
            to={item.to}
            className={({ isActive }) =>
              clsx(
                "flex items-center gap-3 rounded-app-md px-3 py-2 text-sm transition-all",
                isActive ? "bg-brand-dark text-white" : "hover:bg-slate-200 dark:hover:bg-slate-700"
              )
            }
          >
            <item.icon size={18} />
            {!collapsed && <span>{item.label}</span>}
          </NavLink>
        ))}
      </nav>

      <button
        type="button"
        onClick={onToggle}
        className="mt-2 flex items-center gap-2 rounded-app-md px-3 py-2 text-sm text-text-muted-light transition-colors hover:bg-slate-200 dark:text-text-muted-dark dark:hover:bg-slate-700"
      >
        {collapsed ? <ChevronRight size={18} /> : <ChevronLeft size={18} />}
        {!collapsed && <span>Collapse</span>}
      </button>
    </aside>
  );
}
