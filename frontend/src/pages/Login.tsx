import { FormEvent, useState } from "react";
import { Navigate, useLocation, useNavigate } from "react-router-dom";
import { Button } from "@/components/ui/Button";
import { Card } from "@/components/ui/Card";
import { Input } from "@/components/ui/Input";
import { useAuthStore } from "@/stores/authStore";
import { getApiErrorMessage } from "@/utils/apiError";

type Mode = "login" | "register";

export default function Login() {
  const accessToken = useAuthStore((s) => s.accessToken);
  const login = useAuthStore((s) => s.login);
  const register = useAuthStore((s) => s.register);
  const navigate = useNavigate();
  const location = useLocation();
  const from = (location.state as { from?: string } | null)?.from ?? "/";

  const [mode, setMode] = useState<Mode>("login");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [email, setEmail] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  if (accessToken) {
    return <Navigate to={from} replace />;
  }

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      if (mode === "register") {
        await register(username.trim(), password, email.trim() || undefined);
        await login(username.trim(), password);
      } else {
        await login(username.trim(), password);
      }
      navigate(from, { replace: true });
    } catch (e) {
      setError(getApiErrorMessage(e, mode === "register" ? "Register failed" : "Login failed"));
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="flex min-h-screen items-center justify-center bg-bg-light p-4 dark:bg-bg-dark">
      <Card className="w-full max-w-md space-y-6">
        <div>
          <h1 className="text-xl font-bold text-brand-dark">AutoAudit</h1>
          <p className="mt-1 text-sm text-text-muted-light dark:text-text-muted-dark">
            Demo Account：<code className="rounded bg-slate-200 px-1 dark:bg-slate-700">test</code> /{" "}
            <code className="rounded bg-slate-200 px-1 dark:bg-slate-700">test123456</code>
            （Run in backend <code className="text-xs">python manage.py create_demo_user</code>）
          </p>
        </div>

        <div className="flex gap-2">
          <Button type="button" variant={mode === "login" ? "primary" : "secondary"} className="flex-1" onClick={() => setMode("login")}>
            Login
          </Button>
          <Button
            type="button"
            variant={mode === "register" ? "primary" : "secondary"}
            className="flex-1"
            onClick={() => setMode("register")}
          >
            Register
          </Button>
        </div>

        <form className="space-y-4" onSubmit={onSubmit}>
          <div>
            <label className="mb-1 block text-sm font-medium" htmlFor="username">
              Username
            </label>
            <Input
              id="username"
              name="username"
              autoComplete="username"
              value={username}
              onChange={(ev) => setUsername(ev.target.value)}
              required
            />
          </div>
          {mode === "register" && (
            <div>
              <label className="mb-1 block text-sm font-medium" htmlFor="email">
                Email (optional)
              </label>
              <Input
                id="email"
                name="email"
                type="email"
                autoComplete="email"
                value={email}
                onChange={(ev) => setEmail(ev.target.value)}
              />
            </div>
          )}
          <div>
            <label className="mb-1 block text-sm font-medium" htmlFor="password">
              Password
            </label>
            <Input
              id="password"
              name="password"
              type="password"
              autoComplete={mode === "register" ? "new-password" : "current-password"}
              value={password}
              onChange={(ev) => setPassword(ev.target.value)}
              required
              minLength={6}
            />
          </div>
          {error && <p className="text-sm text-danger">{error}</p>}
          <Button className="w-full" type="submit" size="lg" disabled={loading}>
            {loading ? "Processing…" : mode === "register" ? "Register & Login" : "Login"}
          </Button>
        </form>
      </Card>
    </div>
  );
}
