import { useCallback, useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { api, formatBytes, formatRate, formatTime, timeAgo } from "../api.js";
import {
  ErrorNote,
  HealthBadge,
  Panel,
  SeverityBadge,
  Spinner,
  StatCard,
} from "../components/ui.jsx";

export default function AgentDetail() {
  const { id } = useParams();
  const [agent, setAgent] = useState(null);
  const [error, setError] = useState("");

  const load = useCallback(() => {
    api
      .get(`/api/agents/${id}`)
      .then(setAgent)
      .catch((e) => setError(e.message));
  }, [id]);

  useEffect(() => {
    load();
    const t = setInterval(load, 10000);
    return () => clearInterval(t);
  }, [load]);

  if (error && !agent) return <div className="p-6"><ErrorNote>{error}</ErrorNote></div>;
  if (!agent) return <Spinner />;

  const sevTotals = {};
  for (const row of agent.alert_counts) sevTotals[row.severity] = row.n;

  return (
    <div className="space-y-4 p-6">
      <header className="flex items-start justify-between">
        <div>
          <div className="flex items-center gap-2.5">
            <h1 className="text-xl font-bold text-zinc-100">
              {agent.hostname || agent.host_id}
            </h1>
            <HealthBadge status={agent.status} />
          </div>
          <p className="mt-1 font-mono text-sm text-zinc-500">{agent.host_id}</p>
        </div>
        <div className="text-right text-sm text-zinc-500">
          <div>
            first seen {timeAgo(agent.first_seen_at)} · last{" "}
            {timeAgo(agent.last_seen_at)}
          </div>
          <div className="font-mono text-xs text-zinc-600">
            {formatTime(agent.last_seen_at)}
          </div>
        </div>
      </header>

      {agent.last_error && (
        <ErrorNote>
          Agent reported: {agent.last_error}
        </ErrorNote>
      )}

      {/* Metrics */}
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-5">
        <StatCard label="Uptime" value={formatDuration(agent.uptime_s)} />
        <StatCard label="CPU" value={`${agent.cpu_pct.toFixed(1)}%`} />
        <StatCard label="Memory (RSS)" value={formatBytes(agent.mem_rss_bytes)} />
        <StatCard label="Event rate" value={formatRate(agent.event_rate)} />
        <StatCard
          label="Total drops"
          value={agent.drops_total.toLocaleString()}
          tone={agent.drops_total > 0 ? "critical" : "ok"}
        />
      </div>

      <div className="grid gap-4 lg:grid-cols-3">
        <div className="space-y-4 lg:col-span-2">
          {/* Sensors, detection, enrichment, and delivery health. */}
          <Panel title="Agent components" subtitle="latest cumulative health counters">
            <div className="grid gap-2 p-3 sm:grid-cols-3">
              {agent.sensors.length === 0 && (
                <div className="text-sm text-zinc-500">No sensor data reported yet.</div>
              )}
              {agent.sensors.map((s) => (
                <div
                  key={s.name}
                  className="rounded-md border border-surface-700 bg-surface-800 px-3 py-2.5"
                >
                  <div className="flex items-center justify-between">
                    <span className="font-medium text-zinc-200">{s.name}</span>
                    <span
                      className={`text-xs font-medium ${
                        s.status === "ok"
                          ? "text-emerald-400"
                          : s.status === "degraded"
                            ? "text-amber-400"
                            : "text-red-400"
                      }`}
                    >
                      {s.status}
                    </span>
                  </div>
                  {s.drops !== undefined && (
                    <div className="mt-1 text-xs text-zinc-500">
                      drops:{" "}
                      <span className={s.drops > 0 ? "text-red-400" : "text-zinc-400"}>
                        {s.drops.toLocaleString()}
                      </span>
                    </div>
                  )}
                  {s.queued !== undefined && (
                    <div className="mt-1 text-xs text-zinc-500">
                      queued: <span className="text-zinc-300">{s.queued.toLocaleString()}</span>
                    </div>
                  )}
                  {Object.keys(s.metrics || {}).length > 0 && (
                    <dl className="mt-2 space-y-0.5 border-t border-surface-700 pt-2 font-mono text-[11px]">
                      {Object.entries(s.metrics).map(([name, value]) => (
                        <div key={name} className="flex justify-between gap-2">
                          <dt className="truncate text-zinc-600" title={name}>{name}</dt>
                          <dd className="text-zinc-400">{value.toLocaleString()}</dd>
                        </div>
                      ))}
                    </dl>
                  )}
                </div>
              ))}
            </div>
          </Panel>

          {/* Recent alerts */}
          <Panel
            title="Recent alerts"
            subtitle="from this host"
            action={
              <Link
                to={`/alerts?host_id=${encodeURIComponent(agent.host_id)}`}
                className="text-xs text-brand-400 hover:text-brand-300"
              >
                View all →
              </Link>
            }
          >
            {agent.recent_alerts.length === 0 ? (
              <div className="px-4 py-4 text-sm text-zinc-500">No alerts from this host.</div>
            ) : (
              <ul className="divide-y divide-surface-700/70">
                {agent.recent_alerts.map((a) => (
                  <li key={a.id} className="flex items-center justify-between gap-3 px-4 py-2">
                    <div className="min-w-0">
                      <Link
                        to={`/alerts/${a.id}`}
                        className="block truncate text-sm text-zinc-300 hover:text-brand-400"
                      >
                        {a.rule_name}
                      </Link>
                      <span className="text-xs text-zinc-600">
                        {a.comm} · {a.status}
                      </span>
                    </div>
                    <div className="flex shrink-0 items-center gap-2">
                      <SeverityBadge severity={a.severity} />
                      <span className="font-mono text-xs text-zinc-500">
                        {timeAgo(a.ts)}
                      </span>
                    </div>
                  </li>
                ))}
              </ul>
            )}
          </Panel>
        </div>

        {/* Right column */}
        <div className="space-y-4">
          <Panel title="Versions">
            <dl className="divide-y divide-surface-700/70 text-sm">
              <Row label="Agent" value={agent.agent_version || "—"} />
              <Row label="Rule version" value={agent.rule_version || "—"} mono />
              <Row label="Pack revision" value={`r${agent.pack_revision}`} mono />
              <Row
                label="Pack hash"
                value={agent.pack_hash ? agent.pack_hash.slice(0, 16) + "…" : "—"}
                mono
              />
            </dl>
          </Panel>

          <Panel title="Alert totals" subtitle="all time, this host">
            <div className="space-y-2 p-3">
              {["critical", "high", "medium", "low", "info"].map((sev) => (
                <div key={sev} className="flex items-center gap-2">
                  <div className="w-20">
                    <SeverityBadge severity={sev} />
                  </div>
                  <div className="h-2 flex-1 overflow-hidden rounded bg-surface-800">
                    <div
                      className="h-full rounded"
                      style={{
                        width: `${barWidth(sev, sevTotals)}%`,
                        background: "currentColor",
                      }}
                    />
                  </div>
                  <span className="w-8 text-right text-xs tabular-nums text-zinc-400">
                    {sevTotals[sev] || 0}
                  </span>
                </div>
              ))}
            </div>
          </Panel>

          <Panel title="Enrollment">
            <ul className="divide-y divide-surface-700/70 text-sm">
              {agent.tokens.length === 0 && (
                <li className="px-4 py-3 text-zinc-500">No tokens bound to this host.</li>
              )}
              {agent.tokens.map((t) => (
                <li key={t.token_id} className="flex items-center justify-between px-4 py-2">
                  <span className="font-mono text-xs text-zinc-400">{t.token_id}</span>
                  <span
                    className={`text-xs ${t.revoked_at ? "text-red-400" : "text-emerald-400"}`}
                  >
                    {t.revoked_at ? "revoked" : "active"}
                  </span>
                </li>
              ))}
            </ul>
          </Panel>
        </div>
      </div>
    </div>
  );
}

function Row({ label, value, mono }) {
  return (
    <div className="flex items-center justify-between px-4 py-2">
      <dt className="text-zinc-500">{label}</dt>
      <dd className={`${mono ? "font-mono" : ""} text-zinc-200`}>{value}</dd>
    </div>
  );
}

function barWidth(sev, totals) {
  const max = Math.max(1, ...Object.values(totals));
  return ((totals[sev] || 0) / max) * 100;
}

function formatDuration(seconds) {
  if (!seconds) return "—";
  const d = Math.floor(seconds / 86400);
  const h = Math.floor((seconds % 86400) / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  if (d > 0) return `${d}d ${h}h`;
  if (h > 0) return `${h}h ${m}m`;
  return `${m}m`;
}
