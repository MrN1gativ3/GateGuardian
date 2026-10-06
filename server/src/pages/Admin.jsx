import { useCallback, useEffect, useState } from "react";
import { api, formatTime, timeAgo } from "../api.js";
import { useAuth } from "../auth.jsx";
import { ErrorNote, Panel, Spinner } from "../components/ui.jsx";

const ROLES = ["viewer", "analyst", "admin"];

export default function Admin() {
  const { user: me } = useAuth();
  const [tab, setTab] = useState("users");

  return (
    <div className="space-y-4 p-6">
      <header>
        <h1 className="text-lg font-bold text-zinc-100">Administration</h1>
        <p className="text-sm text-zinc-500">Users, enrollment tokens, and audit history</p>
      </header>

      <div className="flex gap-1 border-b border-surface-700">
        {[
          ["users", "Users"],
          ["tokens", "Agent tokens"],
          ["audit", "Audit log"],
        ].map(([key, label]) => (
          <button
            key={key}
            onClick={() => setTab(key)}
            className={`-mb-px border-b-2 px-4 py-2 text-sm font-medium transition ${
              tab === key
                ? "border-brand-500 text-brand-400"
                : "border-transparent text-zinc-500 hover:text-zinc-300"
            }`}
          >
            {label}
          </button>
        ))}
      </div>

      {tab === "users" && <UsersTab me={me} />}
      {tab === "tokens" && <TokensTab />}
      {tab === "audit" && <AuditTab />}
    </div>
  );
}

// --- users ------------------------------------------------------------------

function UsersTab({ me }) {
  const [users, setUsers] = useState(null);
  const [error, setError] = useState("");
  const [form, setForm] = useState({ username: "", password: "", role: "viewer" });
  const [busy, setBusy] = useState(false);

  const load = useCallback(() => {
    api
      .get("/api/users")
      .then((d) => setUsers(d.users))
      .catch((e) => setError(e.message));
  }, []);
  useEffect(load, [load]);

  const create = async (e) => {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      await api.post("/api/users", form);
      setForm({ username: "", password: "", role: "viewer" });
      load();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  const update = async (id, body) => {
    setError("");
    try {
      await api.patch(`/api/users/${id}`, body);
      load();
    } catch (err) {
      setError(err.message);
    }
  };

  if (!users) return <Spinner />;

  return (
    <div className="space-y-4">
      {error && <ErrorNote>{error}</ErrorNote>}

      <Panel title="Create user">
        <form noValidate onSubmit={create} className="flex flex-wrap items-end gap-3 px-4 py-3">
          <div>
            <label className="mb-1 block text-xs uppercase tracking-wide text-zinc-500">
              Username
            </label>
            <input
              value={form.username}
              onChange={(e) => setForm({ ...form, username: e.target.value })}
              className="rounded-md border border-surface-600 bg-surface-800 px-3 py-1.5 text-sm text-zinc-100 outline-none focus:border-brand-500"
            />
          </div>
          <div>
            <label className="mb-1 block text-xs uppercase tracking-wide text-zinc-500">
              Password (min 8)
            </label>
            <input
              type="password"
              value={form.password}
              onChange={(e) => setForm({ ...form, password: e.target.value })}
              className="rounded-md border border-surface-600 bg-surface-800 px-3 py-1.5 text-sm text-zinc-100 outline-none focus:border-brand-500"
            />
          </div>
          <div>
            <label className="mb-1 block text-xs uppercase tracking-wide text-zinc-500">
              Role
            </label>
            <select
              value={form.role}
              onChange={(e) => setForm({ ...form, role: e.target.value })}
              className="rounded-md border border-surface-600 bg-surface-800 px-3 py-1.5 text-sm text-zinc-200 outline-none"
            >
              {ROLES.map((r) => (
                <option key={r} value={r}>
                  {r}
                </option>
              ))}
            </select>
          </div>
          <button
            disabled={busy || !form.username || form.password.length < 8}
            className="rounded-md bg-brand-500 px-3 py-1.5 text-sm font-semibold text-white hover:bg-brand-600 disabled:opacity-50"
          >
            Create
          </button>
        </form>
      </Panel>

      <Panel title="Users">
        <table className="w-full text-sm">
          <thead>
            <tr className="border-b border-surface-700 text-left text-xs uppercase tracking-wide text-zinc-500">
              <th className="px-4 py-2.5 font-medium">Username</th>
              <th className="px-2 py-2.5 font-medium">Role</th>
              <th className="px-2 py-2.5 font-medium">Created</th>
              <th className="px-4 py-2.5 text-right font-medium">Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-surface-700/70">
            {users.map((u) => (
              <tr key={u.id} className="hover:bg-surface-800/60">
                <td className="px-4 py-2.5 font-medium text-zinc-200">
                  {u.username}
                  {u.id === me.id && (
                    <span className="ml-2 text-xs text-zinc-600">(you)</span>
                  )}
                  {u.disabled ? (
                    <span className="ml-2 rounded bg-red-500/15 px-1.5 py-0.5 text-xs text-red-400">
                      disabled
                    </span>
                  ) : null}
                </td>
                <td className="px-2 py-2.5">
                  <select
                    value={u.role}
                    disabled={u.id === me.id}
                    onChange={(e) => update(u.id, { role: e.target.value })}
                    className="rounded border border-surface-600 bg-surface-800 px-2 py-1 text-xs text-zinc-200 outline-none disabled:opacity-50"
                  >
                    {ROLES.map((r) => (
                      <option key={r} value={r}>
                        {r}
                      </option>
                    ))}
                  </select>
                </td>
                <td className="px-2 py-2.5 text-xs text-zinc-500">
                  {formatTime(u.created_at)}
                </td>
                <td className="px-4 py-2.5 text-right">
                  {u.id !== me.id && (
                    <button
                      onClick={() => update(u.id, { disabled: !u.disabled })}
                      className={`rounded px-2 py-1 text-xs ${
                        u.disabled
                          ? "text-emerald-400 hover:bg-emerald-500/10"
                          : "text-red-400 hover:bg-red-500/10"
                      }`}
                    >
                      {u.disabled ? "Enable" : "Disable"}
                    </button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </Panel>
    </div>
  );
}

// --- tokens -----------------------------------------------------------------

function TokensTab() {
  const [tokens, setTokens] = useState(null);
  const [error, setError] = useState("");

  const load = useCallback(() => {
    api
      .get("/api/agents/tokens")
      .then((d) => setTokens(d.tokens))
      .catch((e) => setError(e.message));
  }, []);
  useEffect(load, [load]);

  const revoke = async (tokenId) => {
    setError("");
    try {
      await api.delete(`/api/agents/tokens/${tokenId}`);
    } catch (err) {
      setError(err.message);
    }
    load();
  };

  if (!tokens) return <Spinner />;

  return (
    <div className="space-y-4">
      {error && <ErrorNote>{error}</ErrorNote>}
      <Panel
        title="Agent enrollment tokens"
        subtitle="mint new tokens from the Agents page (Enroll agent)"
      >
        <table className="w-full text-sm">
          <thead>
            <tr className="border-b border-surface-700 text-left text-xs uppercase tracking-wide text-zinc-500">
              <th className="px-4 py-2.5 font-medium">Token ID</th>
              <th className="px-2 py-2.5 font-medium">Label</th>
              <th className="px-2 py-2.5 font-medium">Bound host</th>
              <th className="px-2 py-2.5 font-medium">Created</th>
              <th className="px-4 py-2.5 text-right font-medium">Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-surface-700/70">
            {tokens.map((t) => (
              <tr key={t.token_id} className="hover:bg-surface-800/60">
                <td className="px-4 py-2.5 font-mono text-xs text-zinc-300">{t.token_id}</td>
                <td className="px-2 py-2.5 text-zinc-300">{t.name}</td>
                <td className="px-2 py-2.5 text-zinc-400">{t.hostname || "—"}</td>
                <td className="px-2 py-2.5 text-xs text-zinc-500">{timeAgo(t.created_at)}</td>
                <td className="px-4 py-2.5 text-right">
                  {t.revoked_at ? (
                    <span className="text-xs text-red-400">revoked</span>
                  ) : (
                    <button
                      onClick={() => revoke(t.token_id)}
                      className="rounded px-2 py-1 text-xs text-red-400 hover:bg-red-500/10"
                    >
                      Revoke
                    </button>
                  )}
                </td>
              </tr>
            ))}
            {tokens.length === 0 && (
              <tr>
                <td colSpan={5} className="px-4 py-4 text-sm text-zinc-500">
                  No tokens created yet.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </Panel>
    </div>
  );
}

// --- audit ------------------------------------------------------------------

const ACTION_TONE = {
  "auth.login": "text-zinc-400",
  "auth.logout": "text-zinc-500",
  "alert.update": "text-sky-300",
  "alert.note": "text-zinc-300",
  "alert.export": "text-zinc-300",
  "user.create": "text-emerald-300",
  "user.update": "text-amber-300",
  "agent.token.create": "text-brand-400",
  "agent.token.revoke": "text-red-400",
  "ingest.alerts": "text-zinc-600",
};

function AuditTab() {
  const [entries, setEntries] = useState(null);
  const [error, setError] = useState("");

  useEffect(() => {
    api
      .get("/api/audit?limit=200")
      .then((d) => setEntries(d.entries))
      .catch((e) => setError(e.message));
  }, []);

  if (error) return <ErrorNote>{error}</ErrorNote>;
  if (!entries) return <Spinner />;

  return (
    <Panel title="Audit log" subtitle="latest 200 actions, immutable">
      <table className="w-full text-sm">
        <thead>
          <tr className="border-b border-surface-700 text-left text-xs uppercase tracking-wide text-zinc-500">
            <th className="px-4 py-2.5 font-medium">Time</th>
            <th className="px-2 py-2.5 font-medium">Actor</th>
            <th className="px-2 py-2.5 font-medium">Action</th>
            <th className="px-2 py-2.5 font-medium">Target</th>
            <th className="px-4 py-2.5 font-medium">Detail</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-surface-700/70">
          {entries.map((e) => (
            <tr key={e.id} className="hover:bg-surface-800/60">
              <td className="whitespace-nowrap px-4 py-2 font-mono text-xs text-zinc-500">
                {formatTime(e.ts)}
              </td>
              <td className="px-2 py-2 text-zinc-300">{e.username || "—"}</td>
              <td className={`px-2 py-2 font-mono text-xs ${ACTION_TONE[e.action] || "text-zinc-400"}`}>
                {e.action}
              </td>
              <td className="px-2 py-2 font-mono text-xs text-zinc-400">{e.target}</td>
              <td className="px-4 py-2 text-xs text-zinc-500">{e.detail}</td>
            </tr>
          ))}
          {entries.length === 0 && (
            <tr>
              <td colSpan={5} className="px-4 py-4 text-sm text-zinc-500">
                No audit entries yet.
              </td>
            </tr>
          )}
        </tbody>
      </table>
    </Panel>
  );
}
