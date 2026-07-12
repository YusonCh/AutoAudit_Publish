import { LogOut, Moon, Sun, UserCircle2 } from "lucide-react";
import { Link, useNavigate } from "react-router-dom";
import { Button } from "@/components/ui/Button";
import { useAuthStore } from "@/stores/authStore";

interface Props {
  dark: boolean;
  toggleTheme: () => void;
}

export function Navbar({ dark, toggleTheme }: Props) {
  const navigate = useNavigate();
  const accessToken = useAuthStore((s) => s.accessToken);
  const username = useAuthStore((s) => s.username);
  const logout = useAuthStore((s) => s.logout);

  return (
    <header className="sticky top-0 z-40 flex h-16 items-center justify-between border-b border-slate-700/40 bg-bg-light/90 px-4 backdrop-blur dark:bg-bg-dark/90">
      <div className="flex items-center gap-4">
        <Link to="/" className="text-lg font-bold text-brand-dark">
          AutoAudit
        </Link>
      </div>
      <div className="flex items-center gap-2 sm:gap-3">
        <button
          type="button"
          aria-label="toggle theme"
          onClick={toggleTheme}
          className="rounded-app-sm p-2 hover:bg-slate-200 dark:hover:bg-slate-700"
        >
          {dark ? <Sun size={18} /> : <Moon size={18} />}
        </button>
        <span className="hidden items-center gap-1 text-sm text-text-muted-light sm:inline-flex dark:text-text-muted-dark">
          <UserCircle2 size={16} className="shrink-0" />
          <span className="max-w-[140px] truncate">{username ?? "Guest"}</span>
        </span>
        {accessToken ? (
          <Button
            type="button"
            variant="secondary"
            size="sm"
            onClick={() => {
              logout();
            }}
            className="gap-1"
          >
            <LogOut size={14} /> Logout
          </Button>
        ) : (
          <Button type="button" variant="secondary" size="sm" onClick={() => navigate("/login")}>
            Login
          </Button>
        )}
      </div>
    </header>
  );
}
