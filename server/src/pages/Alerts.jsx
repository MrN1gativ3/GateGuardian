import { useAuth, hasRole } from "../auth.jsx";
import { useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { api, qs, timeAgo, formatTime } from "../api.js";
import {
  ClassificationBadge,
  EmptyState,
  ErrorNote,
  SEVERITY_ORDER,
  SeverityBadge,
  Spinner,
  StatusBadge,
} from "../components/ui.jsx";

const STATUS_OPTIONS = ["open", "acknowledged", "closed"];
const PAGE_SIZE = 50;

export default function Alerts() {
  const { user } = useAuth();
  const canTriage = hasRole(user, "analyst");
  const [selected, setSelected] = useState([]);
  const [refresh, setRefresh] = useState(0);
  const [updating, setUpdating] = useState(false);
  const [params, setParams] = useSearchParams();
  const [data, setData] = useState(null);
  const [error, setError] = useState("");
  const [agents, setAgents] = useState([]);
  const [search, setSearch] = useState(params.get("q") || "");

  const grouped = params.get("group") === "rule-host";
  const filters = {
    severity: params.getAll("severity"),
    status: params.getAll("status"),
    rule_id: params.get("rule_id") || "",
    host_id: params.get("host_id") || "",
    q: params.get("q") || "",
    offset: Number(params.get("offset") || 0),
  };

  const setFilter = (key, value) => {
    const next = new URLSearchParams(params);
    if (value === "" || value === undefined || (Array.isArray(value) && !value.length)) {
      next.delete(key);
    } else {
      next.delete(key);
      (Array.isArray(value) ? value : [value]).forEach((v) => next.append(key, v));
    }
    if (key !== "offset") next.delete("offset"); // new filter resets paging
    setParams(next);
  };

  const toggleMulti = (key, value) => {
    const current = new Set(params.getAll(key));
    current.has(value) ? current.delete(value) : current.add(value);
    setFilter(key, [...current]);
  };

  useEffect(() => {
    let live = true;
    setError("");
    setData(null);
    setSelected([]);
    api
      .get(
        "/api/alerts" +
          qs({
            severity: filters.severity,
            status: filters.status,
            rule_id: filters.rule_id,
            host_id: filters.host_id,
            q: filters.q,
            group: grouped ? "rule-host" : "",
            limit: PAGE_SIZE,
            offset: filters.offset,
          })
      )
      .then((d) => live && setData(d))
      .catch((e) => live && setError(e.message));
    return () => {
      live = false;
    };
  }, [params, refresh]);

  useEffect(() => {
    api.get("/api/agents").then((d) => setAgents(d.agents)).catch(() => {});
  }, []);

  async function bulkStatus(status) {
    setUpdating(true);
    setError("");
    try {
      await api.post("/api/alerts/bulk-status", { ids: selected, status });
      setRefresh((value) => value + 1);
    } catch (err) {
      setError(err.message);
    } finally {
      setUpdating(false);
    }
  }

  const activeFilterCount =
    filters.severity.length +
    filters.status.length +
    (filters.rule_id ? 1 : 0) +
    (filters.host_id ? 1 : 0) +
    (filters.q ? 1 : 0);

  return (
    <div className="space-y-4 p-6">
      <header className="flex items-center justify-between">
        <div>
          <h1 className="text-lg font-bold text-zinc-100">Alerts</h1>
          <p className="text-sm text-zinc-500">
            {data ? `${data.total} matching` : "loading…"}
            {activeFilterCount > 0 && ` · ${activeFilterCount} filter(s) active`}
          </p>
        </div>
        {/* Search */}
        <form
          noValidate
          onSubmit={(e) => {
            e.preventDefault();
            setFilter("q", search.trim());
          }}
          className="flex gap-2"
        >
          <input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search rule, process, host, operation…"
            className="w-72 rounded-md border border-surface-600 bg-surface-800 px-3 py-1.5 text-sm text-zinc-100 outline-none placeholder:text-zinc-600 focus:border-brand-500"
          />
          <button className="rounded-md bg-surface-700 px-3 py-1.5 text-sm text-zinc-200 hover:bg-surface-600">
            Search
          </button>
        </form>
      </header>

      <div className="flex flex-wrap items-center gap-4">
        <button type="button" aria-pressed={grouped} onClick={() => setFilter("group", grouped ? "" : "rule-host")}
          className="rounded border border-surface-600 px-2 py-1 text-xs text-zinc-200">
          {grouped ? "Show individual alerts" : "Group by rule and host"}
        </button>
        {canTriage && selected.length > 0 && (
          <div className="flex items-center gap-2 text-xs text-zinc-300">
            <span>{selected.length} selected</span>
            <button type="button" disabled={updating} onClick={() => bulkStatus("acknowledged")}>Acknowledge selected</button>
            <button type="button" disabled={updating} onClick={() => bulkStatus("closed")}>Close selected</button>
          </div>
        )}
        {/* Severity toggles */}
        <div className="flex items-center gap-1.5">
          <span className="mr-1 text-xs font-medium uppercase tracking-wide text-zinc-500">
            Severity
          </span>
          {SEVERITY_ORDER.map((sev) => {
            const on = filters.severity.includes(sev);
            return (
              <button
                key={sev}
                onClick={() => toggleMulti("severity", sev)}
                className={`rounded px-2 py-1 text-xs font-semibold uppercase transition ${
                  on ? "" : "opacity-35 hover:opacity-70"
                } sev-${sev}`}
                style={{ background: on ? "color-mix(in srgb, currentColor 16%, transparent)" : "transparent", border: "1px solid currentColor" }}
              >
                {sev}
              </button>
            );
          })}
        </div>

        {/* Status toggles */}
        <div className="flex items-center gap-1.5">
          <span className="mr-1 text-xs font-medium uppercase tracking-wide text-zinc-500">
            Status
          </span>
          {STATUS_OPTIONS.map((st) => (
            <button
              key={st}
              onClick={() => toggleMulti("status", st)}
              className={`rounded px-2 py-1 text-xs font-medium ${
                filters.status.includes(st)
                  ? "bg-surface-600 text-zinc-100"
                  : "border border-surface-600 text-zinc-500 hover:text-zinc-300"
              }`}
            >
              {st}
            </button>
          ))}
        </div>

        {/* Host select */}
        <select
          value={filters.host_id}
          onChange={(e) => setFilter("host_id", e.target.value)}
          className="rounded-md border border-surface-600 bg-surface-800 px-2 py-1.5 text-xs text-zinc-200 outline-none"
        >
          <option value="">All hosts</option>
          {agents.map((a) => (
            <option key={a.id} value={a.host_id}>
              {a.hostname || a.host_id}
            </option>
          ))}
        </select>

        {activeFilterCount > 0 && (
          <button
            onClick={() => setParams(new URLSearchParams())}
            className="text-xs text-zinc-500 underline hover:text-zinc-300"
          >
            Clear all
          </button>
        )}

        {filters.rule_id && (
          <span className="rounded bg-brand-500/15 px-2 py-1 font-mono text-xs text-brand-400">
            rule: {filters.rule_id}
            <button
              onClick={() => setFilter("rule_id", "")}
              className="ml-1.5 hover:text-white"
            >
              ✕
            </button>
          </span>
        )}
      </div>

      {error && <ErrorNote>{error}</ErrorNote>}
      {!data && !error && <Spinner />}

      {data && (grouped ? Array.isArray(data.groups) : Array.isArray(data.alerts)) && (
        <div className="overflow-hidden rounded-lg border border-surface-700 bg-surface-900">
          {grouped ? (
            <div className="divide-y divide-surface-700">
              {data.groups.length === 0 && <EmptyState title="No matching groups" />}
              {data.groups.map((group) => (
                <Link key={JSON.stringify([group.rule_id, group.host_id])} className="block p-3 text-sm hover:bg-surface-800"
                  to={`/alerts${qs({ severity: filters.severity, status: filters.status, q: filters.q,
                    rule_id: group.rule_id, host_id: group.host_id })}`}>
                  <span className="font-mono text-brand-400">{group.rule_id}</span>
                  <span className="ml-2 text-zinc-200">{group.hostname || group.host_id} · {group.count} alerts</span>
                  <span className="block text-xs text-zinc-400">First {formatTime(group.first_seen)} · Last {formatTime(group.last_seen)}</span>
                </Link>
              ))}
            </div>
          ) : data.alerts.length === 0 ? (
            <EmptyState title="No alerts match these filters" />
          ) : (
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b border-surface-700 text-left text-xs uppercase tracking-wide text-zinc-500">
                  {canTriage && <th scope="col" className="px-2"><input type="checkbox" aria-label="Select all visible alerts"
                    checked={selected.length === data.alerts.length}
                    onChange={(event) => setSelected(event.target.checked ? data.alerts.map((alert) => alert.id) : [])} /></th>}
                  <th className="px-4 py-2.5 font-medium">Time</th>
                  <th className="px-2 py-2.5 font-medium">Severity</th>
                  <th className="px-2 py-2.5 font-medium">Rule</th>
                  <th className="px-2 py-2.5 font-medium">Process</th>
                  <th className="px-2 py-2.5 font-medium">Host</th>
                  <th className="px-2 py-2.5 font-medium">Status</th>
                  <th className="px-4 py-2.5 text-right font-medium">Age</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-surface-700/70">
                {data.alerts.map((a) => (
                  <tr key={a.id} className="group hover:bg-surface-800/60">
                    {canTriage && <td className="px-2"><input type="checkbox" aria-label={`Select alert ${a.id}`}
                      checked={selected.includes(a.id)}
                      onChange={(event) => setSelected((ids) => event.target.checked
                        ? [...ids, a.id] : ids.filter((id) => id !== a.id))} /></td>}
                    <td className="whitespace-nowrap px-4 py-2.5 font-mono text-xs text-zinc-500">
                      {formatTime(a.ts)}
                    </td>
                    <td className="px-2 py-2.5">
                      <SeverityBadge severity={a.severity} />
                    </td>
                    <td className="max-w-xs px-2 py-2.5">
                      <Link
                        to={`/alerts/${a.id}`}
                        className="block truncate font-medium text-zinc-200 group-hover:text-brand-400"
                      >
                        {a.rule_name}
                      </Link>
                      <span className="font-mono text-xs text-zinc-500">{a.rule_id}</span>
                      {a.occurrences > 1 && <span className="ml-2 text-xs text-zinc-400">{a.occurrences} occurrences</span>}
                    </td>
                    <td className="max-w-md px-2 py-2.5">
                      <div className="font-mono text-xs text-zinc-300">{a.comm || "—"}</div>
                      {a.preview && (
                        <div
                          className="truncate font-mono text-xs text-brand-400/90"
                          title={a.preview}
                        >
                          {a.preview}
                        </div>
                      )}
                      <div className="text-xs text-zinc-600">
                        {a.source} · {a.operation || "—"}
                      </div>
                    </td>
                    <td className="px-2 py-2.5 text-xs text-zinc-400">
                      {a.hostname || a.host_id}
                    </td>
                    <td className="px-2 py-2.5">
                      <div className="flex items-center gap-1.5">
                        <StatusBadge status={a.status} />
                        <ClassificationBadge value={a.classification} />
                      </div>
                    </td>
                    <td className="whitespace-nowrap px-4 py-2.5 text-right text-xs text-zinc-500">
                      {timeAgo(a.ts)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}

          {/* Paging */}
          {data.total > PAGE_SIZE && (
            <div className="flex items-center justify-between border-t border-surface-700 px-4 py-2.5">
              <button
                disabled={filters.offset === 0}
                onClick={() =>
                  setFilter("offset", String(Math.max(0, filters.offset - PAGE_SIZE)))
                }
                className="rounded px-3 py-1 text-xs text-zinc-300 hover:bg-surface-700 disabled:opacity-30"
              >
                ← Previous
              </button>
              <span className="text-xs text-zinc-500">
                {filters.offset + 1}–{Math.min(filters.offset + PAGE_SIZE, data.total)} of{" "}
                {data.total}
              </span>
              <button
                disabled={filters.offset + PAGE_SIZE >= data.total}
                onClick={() => setFilter("offset", String(filters.offset + PAGE_SIZE))}
                className="rounded px-3 py-1 text-xs text-zinc-300 hover:bg-surface-700 disabled:opacity-30"
              >
                Next →
              </button>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
