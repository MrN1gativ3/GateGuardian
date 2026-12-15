import { useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { api, formatBytes, formatRate, timeAgo } from "../api.js";
import { useAuth, hasRole } from "../auth.jsx";
import {
  EmptyState,
  ErrorNote,
  HealthBadge,
  Panel,
  Spinner,
  StatCard,
} from "../components/ui.jsx";

export default function Agents() {
  const [params, setParams] = useSearchParams();
  const filter = params.get("filter") || "";
  const { user } = useAuth();
  const [data, setData] = useState(null);
  const [error, setError] = useState("");
  const [showEnroll, setShowEnroll] = useState(false);

  useEffect(() => {
    let live = true;
    const load = () =>
      api
        .get("/api/agents")
        .then((d) => live && setData(d))
        .catch((e) => live && setError(e.message));
    load();
    const t = setInterval(load, 10000);
    return () => {
      live = false;
      clearInterval(t);
    };
  }, []);

  if (error && !data) return <div className="p-6"><ErrorNote>{error}</ErrorNote></div>;
  if (!data) return <Spinner />;

  const counts = { healthy: 0, degraded: 0, offline: 0 };
  for (const a of data.agents) counts[a.status]++;

  const visible = data.agents.filter((agent) => {
    if (filter === "drops") return agent.drops_total > 0;
    if (filter === "older-policy") return data.latest_signed_revision != null &&
      agent.pack_revision < data.latest_signed_revision;
    return !filter || agent.status === filter;
  });

  return (
    <div className="space-y-4 p-6">
      <header className="flex items-center justify-between">
        <div>
          <h1 className="text-lg font-bold text-zinc-100">Agents</h1>
          <p className="text-sm text-zinc-500">
            {data.agents.length} enrolled host(s) · refreshing every 10s
          </p>
        </div>
        {hasRole(user, "admin") && (
          <button
            onClick={() => setShowEnroll((v) => !v)}
            className="rounded-md bg-brand-500 px-3 py-1.5 text-sm font-semibold text-white hover:bg-brand-600"
          >
            {showEnroll ? "Close" : "Enroll agent"}
          </button>
        )}
      </header>

      {showEnroll && <EnrollCard onClose={() => setShowEnroll(false)} />}

      <div className="grid grid-cols-3 gap-3">
        <StatCard label="Healthy" value={counts.healthy} tone="ok" />
        <StatCard label="Degraded" value={counts.degraded} tone={counts.degraded ? "warning" : "muted"} />
        <StatCard label="Offline" value={counts.offline} tone={counts.offline ? "critical" : "muted"} />
      </div>

      <label className="flex items-center gap-2 text-sm text-zinc-300">
        Fleet filter
        <select value={filter} onChange={(event) => setParams(event.target.value ? { filter: event.target.value } : {})}
          className="rounded border border-surface-600 bg-surface-900 p-2">
          <option value="">All agents</option><option value="offline">Offline</option>
          <option value="degraded">Degraded</option><option value="drops">Reported drops</option>
          <option value="older-policy">Older than latest signed revision</option>
        </select>
      </label>
      <Panel>
        {data.agents.length === 0 ? (
          <EmptyState
            title="No agents yet"
            hint="Click “Enroll agent” to mint a token, then configure the agent with it"
          />
        ) : visible.length === 0 ? <EmptyState title="No agents match this filter" /> : (
          <div className="overflow-x-auto"><table className="w-full text-sm">
            <thead>
              <tr className="border-b border-surface-700 text-left text-xs uppercase tracking-wide text-zinc-500">
                <th className="px-4 py-2.5 font-medium">Host</th>
                <th className="px-2 py-2.5 font-medium">Status</th>
                <th className="px-2 py-2.5 font-medium">Heartbeat / telemetry</th>
                <th className="px-2 py-2.5 font-medium">Components</th>
                <th className="px-2 py-2.5 font-medium">CPU</th>
                <th className="px-2 py-2.5 font-medium">Memory</th>
                <th className="px-2 py-2.5 font-medium">Event rate</th>
                <th className="px-2 py-2.5 font-medium">Drops</th>
                <th className="px-4 py-2.5 font-medium">Versions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-surface-700/70">
              {visible.map((a) => (
                <tr key={a.id} className="group hover:bg-surface-800/60">
                  <td className="px-4 py-2.5">
                    <Link
                      to={`/agents/${a.id}`}
                      className="font-medium text-zinc-200 group-hover:text-brand-400"
                    >
                      {a.hostname || a.host_id}
                    </Link>
                    <div className="font-mono text-xs text-zinc-600">{a.host_id}</div>
                  </td>
                  <td className="px-2 py-2.5">
                    <HealthBadge status={a.status} />
                  </td>
                  <td className="whitespace-nowrap px-2 py-2.5 text-xs text-zinc-400">
                    <div>Contact {timeAgo(a.last_seen_at)}</div>
                    <div>Telemetry {a.last_telemetry_at ? timeAgo(a.last_telemetry_at) : "unavailable"}</div>
                  </td>
                  <td className="px-2 py-2.5">
                    <div className="flex gap-1">
                      {a.sensors.map((s) => (
                        <SensorDot key={s.name} sensor={s} />
                      ))}
                    </div>
                  </td>
                  <td className="px-2 py-2.5 tabular-nums text-zinc-300">
                    {a.cpu_pct.toFixed(1)}%
                  </td>
                  <td className="px-2 py-2.5 tabular-nums text-zinc-300">
                    {formatBytes(a.mem_rss_bytes)}
                  </td>
                  <td className="px-2 py-2.5 tabular-nums text-zinc-300">
                    {formatRate(a.event_rate)}
                  </td>
                  <td
                    className={`px-2 py-2.5 tabular-nums ${
                      a.drops_total > 0 ? "font-semibold text-red-400" : "text-zinc-500"
                    }`}
                  >
                    {a.drops_total.toLocaleString()}
                  </td>
                  <td className="px-4 py-2.5 text-xs text-zinc-400">
                    <div>agent {a.agent_version || "—"}</div>
                    <div className="font-mono text-zinc-600">
                      {a.rule_version || "—"} · reported r{a.pack_revision}
                      {data.latest_signed_revision != null && <div>Latest signed r{data.latest_signed_revision}</div>}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table></div>
        )}
      </Panel>
    </div>
  );
}

function SensorDot({ sensor }) {
  const color =
    sensor.status === "ok"
      ? "bg-emerald-400"
      : sensor.status === "degraded"
        ? "bg-amber-400"
        : "bg-red-500";
  return (
    <span
      className={`h-2.5 w-2.5 rounded-full ${color}`}
      title={`${sensor.name}: ${sensor.status}${sensor.drops ? ` (${sensor.drops} drops)` : ""}${sensor.queued ? ` (${sensor.queued} queued)` : ""}`}
    />
  );
}

function EnrollCard({ onClose }) {
  const [name, setName] = useState("");
  const [token, setToken] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const create = async (e) => {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      const res = await api.post("/api/agents/tokens", { name: name || "new agent" });
      setToken(res.token);
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Panel
      title="Enroll a new agent"
      subtitle="mint a bearer token — shown once"
      action={
        <button onClick={onClose} className="text-xs text-zinc-500 hover:text-zinc-300">
          ✕
        </button>
      }
    >
      <div className="space-y-3 px-4 py-3">
        {error && <ErrorNote>{error}</ErrorNote>}
        {!token ? (
          <form noValidate onSubmit={create} className="flex gap-2">
            <input
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="Label (e.g. web-02)"
              className="flex-1 rounded-md border border-surface-600 bg-surface-800 px-3 py-1.5 text-sm text-zinc-100 outline-none focus:border-brand-500"
            />
            <button
              disabled={busy}
              className="rounded-md bg-brand-500 px-3 py-1.5 text-sm font-semibold text-white hover:bg-brand-600 disabled:opacity-50"
            >
              Create token
            </button>
          </form>
        ) : (
          <div>
            <pre className="overflow-x-auto rounded bg-surface-950 p-3 font-mono text-xs text-brand-400">
              {token}
            </pre>
            <p className="mt-2 text-xs text-zinc-500">
              Store it now — the secret is not shown again. Configure the agent with:
            </p>
            <pre className="mt-1.5 overflow-x-auto rounded bg-surface-950 p-3 font-mono text-xs text-zinc-400">
{`export GG_SERVER=http://<server-ip>:3000
export GG_AGENT_TOKEN=${token}`}
            </pre>
          </div>
        )}
      </div>
    </Panel>
  );
}
