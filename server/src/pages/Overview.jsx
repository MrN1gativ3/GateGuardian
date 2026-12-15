import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import {
  Area,
  AreaChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { api } from "../api.js";
import {
  EmptyState,
  ErrorNote,
  Panel,
  SeverityBadge,
  SEVERITY_ORDER,
  Spinner,
  StatCard,
} from "../components/ui.jsx";

const SEV_COLOR = {
  critical: "#ff5c12",
  high: "#ff8a50",
  medium: "#fbbf24",
  low: "#60a5fa",
  info: "#9ca3af",
};

export default function Overview() {
  const [data, setData] = useState(null);
  const [error, setError] = useState("");

  useEffect(() => {
    let live = true;
    const load = () =>
      api
        .get("/api/stats/overview")
        .then((d) => live && setData(d))
        .catch((e) => live && setError(e.message));
    load();
    const t = setInterval(load, 15000); // live-ish refresh
    return () => {
      live = false;
      clearInterval(t);
    };
  }, []);

  if (error) return <div className="p-6"><ErrorNote>{error}</ErrorNote></div>;
  if (!data) return <Spinner />;

  const { alerts, fleet } = data;

  // Dense hourly buckets for the full window so quiet hours plot as zeros
  // instead of gaps that visually merge unrelated spikes.
  const HOUR = 3600000;
  const nowBucket = Math.floor(Date.now() / HOUR) * HOUR;
  const bucketMap = new Map();
  for (let i = 23; i >= 0; i--) {
    const hour = nowBucket - i * HOUR;
    bucketMap.set(hour, { hour, critical: 0, high: 0, medium: 0, low: 0, info: 0 });
  }
  for (const row of alerts.by_hour) {
    const bucket = bucketMap.get(row.hour);
    if (bucket && row.severity in bucket) bucket[row.severity] = row.n;
  }
  const chartData = [...bucketMap.values()];

  return (
    <div className="space-y-4 p-6">
      <header>
        <h1 className="text-lg font-bold text-zinc-100">Overview</h1>
        <p className="text-sm text-zinc-500">
          Last 24 hours · refreshing every 15s
        </p>
      </header>

      {data.attention && (
        <Panel title="Needs attention">
          <div className="grid gap-2 p-3 sm:grid-cols-2 xl:grid-cols-4">
            {[
              ["Open high or critical", "severe_open", "/alerts?status=open&severity=high&severity=critical"],
              ["Offline agents", "offline", "/agents?filter=offline"],
              ["Agents reporting drops", "drops", "/agents?filter=drops"],
              ["Older reported policy", "older_policy", "/agents?filter=older-policy"],
            ].map(([label, key, to]) => (
              <Link key={key} to={to} className="rounded-md border border-surface-700 p-3 hover:border-brand-500">
                <span className="block text-lg font-semibold text-zinc-100">{data.attention[key]}</span>
                <span className="text-xs text-zinc-400">{label}</span>
              </Link>
            ))}
          </div>
        </Panel>
      )}
      {/* KPI row */}
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-6">
        <StatCard
          label="Alerts 24h"
          value={alerts.total}
          sub={`${alerts.open} open · ${alerts.acknowledged} ack`}
        />
        <StatCard
          label="Critical"
          value={alerts.by_severity.critical}
          tone="critical"
        />
        <StatCard label="High" value={alerts.by_severity.high} tone="warning" />
        <StatCard
          label="Agents"
          value={fleet.total}
          sub={`${fleet.healthy} healthy`}
          tone={fleet.offline ? "warning" : "ok"}
        />
        <StatCard
          label="Degraded"
          value={fleet.degraded}
          tone={fleet.degraded ? "warning" : "muted"}
        />
        <StatCard
          label="Offline"
          value={fleet.offline}
          tone={fleet.offline ? "critical" : "muted"}
        />
      </div>

      <div className="grid items-start gap-4 lg:grid-cols-3">
        {/* Alert volume chart */}
        <Panel
          title="Alert volume"
          subtitle="stacked by severity, hourly"
          className="lg:col-span-2"
        >
          <div className="h-64 px-2 py-3">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={chartData} stackOffset="none">
                <defs>
                  {SEVERITY_ORDER.map((sev) => (
                    <linearGradient key={sev} id={`g-${sev}`} x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor={SEV_COLOR[sev]} stopOpacity={0.55} />
                      <stop offset="95%" stopColor={SEV_COLOR[sev]} stopOpacity={0.1} />
                    </linearGradient>
                  ))}
                </defs>
                <CartesianGrid stroke="#1e242b" vertical={false} />
                <XAxis
                  dataKey="hour"
                  tickFormatter={(h) =>
                    new Date(h).toLocaleTimeString(undefined, {
                      hour: "2-digit",
                      minute: "2-digit",
                    })
                  }
                  stroke="#4b5563"
                  fontSize={11}
                  tickLine={false}
                />
                <YAxis stroke="#4b5563" fontSize={11} width={30} allowDecimals={false} />
                <Tooltip
                  contentStyle={{
                    background: "#161a1f",
                    border: "1px solid #2a323b",
                    borderRadius: 6,
                    fontSize: 12,
                  }}
                  labelFormatter={(h) =>
                    new Date(h).toLocaleString(undefined, {
                      month: "short",
                      day: "2-digit",
                      hour: "2-digit",
                      minute: "2-digit",
                    })
                  }
                />
                {SEVERITY_ORDER.map((sev) => (
                  <Area
                    key={sev}
                    type="monotone"
                    dataKey={sev}
                    stackId="1"
                    stroke={SEV_COLOR[sev]}
                    fill={`url(#g-${sev})`}
                    strokeWidth={1.5}
                  />
                ))}
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </Panel>

        {/* Top rules */}
        <Panel title="Top rules" subtitle="by alert count, 24h">
          {alerts.top_rules.length === 0 ? (
            <EmptyState title="No alerts yet" hint="Agents post to /api/v1/ingest/alerts" />
          ) : (
            <ul className="divide-y divide-surface-700">
              {alerts.top_rules.map((r) => (
                <li key={r.rule_id} className="flex items-center justify-between gap-2 px-4 py-2.5">
                  <div className="min-w-0">
                    <Link
                      to={`/alerts?rule_id=${encodeURIComponent(r.rule_id)}`}
                      className="block truncate text-sm text-zinc-200 hover:text-brand-400"
                    >
                      {r.rule_name}
                    </Link>
                    <span className="font-mono text-xs text-zinc-500">{r.rule_id}</span>
                  </div>
                  <div className="flex shrink-0 items-center gap-2">
                    <SeverityBadge severity={r.severity} />
                    <span className="w-8 text-right text-sm font-semibold tabular-nums text-zinc-300">
                      {r.n}
                    </span>
                  </div>
                </li>
              ))}
            </ul>
          )}
        </Panel>
      </div>

      {/* Fleet strip */}
      <Panel title="Fleet health" subtitle="last contact and reported status">
        {fleet.total === 0 ? (
          <EmptyState
            title="No agents enrolled"
            hint="Create an agent token from the Agents page and configure your agent with it"
          />
        ) : (
          <FleetStrip />
        )}
      </Panel>
    </div>
  );
}

function FleetStrip() {
  const [agents, setAgents] = useState([]);
  useEffect(() => {
    api.get("/api/agents").then((d) => setAgents(d.agents)).catch(() => {});
  }, []);
  return (
    <div className="grid gap-2 p-3 sm:grid-cols-2 xl:grid-cols-4">
      {agents.map((a) => (
        <Link
          key={a.id}
          to={`/agents/${a.id}`}
          className="rounded-md border border-surface-700 bg-surface-800 px-3 py-2.5 hover:border-brand-500/50"
        >
          <div className="flex items-center justify-between">
            <span className="font-medium text-zinc-200">{a.hostname || a.host_id}</span>
            <HealthDot status={a.status} />
          </div>
          <div className="mt-1 flex items-center justify-between text-xs text-zinc-500">
            <span>{a.rule_version || "—"} · pack r{a.pack_revision}</span>
            <span>{a.seconds_since_seen}s ago</span>
          </div>
        </Link>
      ))}
    </div>
  );
}

function HealthDot({ status }) {
  const color =
    status === "healthy" ? "bg-emerald-400" : status === "degraded" ? "bg-amber-400" : "bg-red-500";
  return <span className={`h-2 w-2 rounded-full ${color}`} title={status} />;
}
