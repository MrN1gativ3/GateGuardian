import { useState } from "react";
import { useNavigate, useLocation } from "react-router-dom";
import { useAuth } from "../auth.jsx";
import { ErrorNote } from "../components/ui.jsx";

export default function Login() {
  const { login } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const submit = async (e) => {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      await login(username, password);
      navigate(location.state?.from?.pathname || "/", { replace: true });
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="flex h-full items-center justify-center bg-surface-950 px-4">
      <div className="w-full max-w-sm">
        <div className="mb-8 flex flex-col items-center gap-3">
          <img src="/logo_mark_dark.png" alt="GateGuardian" className="h-16 w-16 object-contain" />
          <div className="text-center">
            <h1 className="text-xl font-bold text-zinc-100">GateGuardian</h1>
            <p className="text-xs uppercase tracking-widest text-zinc-500">
              Security Console
            </p>
          </div>
        </div>

        <form
          onSubmit={submit}
          noValidate
          className="space-y-4 rounded-lg border border-surface-700 bg-surface-900 p-6"
        >
          {error && <ErrorNote>{error}</ErrorNote>}
          <div>
            <label htmlFor="username" className="mb-1.5 block text-xs font-medium uppercase tracking-wide text-zinc-500">
              Username
            </label>
            <input
              autoFocus
              id="username"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              className="w-full rounded-md border border-surface-600 bg-surface-800 px-3 py-2 text-sm text-zinc-100 outline-none focus:border-brand-500"
              autoComplete="username"
            />
          </div>
          <div>
            <label htmlFor="password" className="mb-1.5 block text-xs font-medium uppercase tracking-wide text-zinc-500">
              Password
            </label>
            <input
              type="password"
              id="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              className="w-full rounded-md border border-surface-600 bg-surface-800 px-3 py-2 text-sm text-zinc-100 outline-none focus:border-brand-500"
              autoComplete="current-password"
            />
          </div>
          <button
            type="submit"
            disabled={busy || !username || !password}
            className="w-full rounded-md bg-brand-500 px-4 py-2 text-sm font-semibold text-white transition hover:bg-brand-600 disabled:opacity-50"
          >
            {busy ? "Signing in…" : "Sign in"}
          </button>
        </form>

        <p className="mt-4 text-center text-xs text-zinc-600">
          Administrator credentials are configured during server setup.
        </p>
      </div>
    </div>
  );
}
