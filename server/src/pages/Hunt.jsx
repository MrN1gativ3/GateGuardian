import { useSearchParams } from "react-router-dom";
import { useEffect, useState } from "react";
import { api, formatTime, qs } from "../api.js";
import { Panel } from "../components/ui.jsx";

const EXAMPLES = [
  { label: "Process", query: "python3", detail: "Find activity by executable or process name." },
  { label: "File", query: "gateguardian-hunt-", detail: "Find activity by full path or filename." },
  { label: "Network", query: "127.0.0.1", detail: "Find events that reference an IP address." },
];

function evidence(event) {
  const f = event.fields;
  if (f.ADDRESS === "unavailable") {
    return f.CAPTURE_ERRORS === "8" ? "Peer address not requested" : "Address unavailable";
  }
  if (f.ADDRESS) {
    const address = f.ADDRESS.includes(":") ? `[${f.ADDRESS}]` : f.ADDRESS;
    return f.PORT && f.PORT !== "0" ? `${address}:${f.PORT}` : f.ADDRESS;
  }
  if (f.NEW_PATH || f.NEW_NAME) {
    return `${f.PATH || f.NAME || "Unknown path"} → ${f.NEW_PATH || f.NEW_NAME}`;
  }
  return f.FILE || f.PATH || f.NAME || f.PROCESS_EXE || f.COMM || "Unavailable";
}

const EVENT_FIELDS = {
  file: [
    ["Path", "PATH"], ["File name", "NAME"], ["Destination path", "NEW_PATH"],
    ["Destination name", "NEW_NAME"], ["Mode (octal)", "MODE"], ["Inode", "INODE"],
    ["Device", "DEV"], ["Open flags", "FLAGS"], ["Rename flags", "RENAME_FLAGS"],
    ["Requested owner UID", "NEW_UID"], ["Requested group GID", "NEW_GID"],
    ["Prior security hook result", "PRIOR_LSM_RET"],
  ],
  process: [
    ["Executable path", "FILE"], ["Executable name", "EXE_NAME"],
    ["Executable inode", "EXE_INODE"], ["Parent process", "PARENT_COMM"], ["Parent PID", "PPID"],
  ],
  network: [
    ["Address role", "ADDRESS_ROLE"], ["Address", "ADDRESS"], ["Port", "PORT"],
    ["Protocol", "PROTOCOL"], ["Address family", "FAMILY"], ["Scope ID", "SCOPE_ID"],
    ["Result", "RESULT"], ["System call return", "SYSCALL_RET"], ["Errno", "ERRNO"],
  ],
};

function EventDetails({ event }) {
  const f = event.fields;
  const source = f.SOURCE || (["CONNECT", "BIND", "ACCEPT"].includes(event.operation)
    ? "network" : event.operation === "EXEC" ? "process" : "file");
  const args = Object.keys(f).filter((key) => /^ARGV\d+$/.test(key))
    .sort((a, b) => Number(a.slice(4)) - Number(b.slice(4)))
    .map((key) => JSON.stringify(f[key]));
  const address = f.ADDRESS;
  const loopback = address === "::1" || /^127\./.test(address || "");
  const recorded = Number(f.WALL_MS);
  const rows = [
    ["Host", event.hostname || event.host_id], ["Sensor", source], ["Outcome", f.OUTCOME],
    ...(Number.isFinite(recorded) && recorded > 0 ? [["Observed", formatTime(recorded)]] : []),
    ["Received", formatTime(event.received_at)],
    ["Process", f.COMM], ["Process executable", f.PROCESS_EXE],
    ["PID", f.PID], ["Process ID (TGID)", f.TGID], ["UID", f.UID], ["GID", f.GID],
    ...(EVENT_FIELDS[source] || [])
      .filter(([, key]) => f.ADDRESS !== "unavailable" ||
        !["ADDRESS", "PORT", "ADDRESS_ROLE", "FAMILY", "SCOPE_ID"].includes(key))
      .map(([label, key]) => [label, f[key]]),
    ["Arguments", args.join(" ")], ["Partial argument", f.ARGV_PARTIAL],
    ["Arguments truncated", f.ARGS_TRUNCATED === "1" ? "Yes" : undefined],
    ["Capture error flags", f.CAPTURE_ERRORS && f.CAPTURE_ERRORS !== "0" ? f.CAPTURE_ERRORS : undefined],
  ];
  return (
    <div className="mt-2 space-y-2">
      {source === "network" && f.ADDRESS === "unavailable" && f.CAPTURE_ERRORS === "8" &&
        <p className="text-xs text-zinc-400">The accept call succeeded without requesting the peer address.</p>}
      {source === "file" && f.OUTCOME === "attempt" &&
        <p className="text-xs text-zinc-400">The sensor recorded a file permission check or operation attempt.</p>}
      {source === "network" && loopback &&
        <p className="text-xs text-zinc-400">Loopback address on the reporting host.</p>}
      <dl className="grid grid-cols-[minmax(6rem,auto)_minmax(0,1fr)] gap-x-3 gap-y-1 text-sm">
        {rows.filter(([, value]) => value !== undefined && value !== "").map(([label, value]) => (
          <div key={label} className="contents">
            <dt className="text-zinc-400">{label}</dt>
            <dd className="break-words font-mono text-xs text-zinc-200">{value}</dd>
          </div>
        ))}
      </dl>
    </div>
  );
}

function ActivityGraph({ hit, related, isSearch }) {
  const [selected, setSelected] = useState(hit.id);
  const events = [hit, ...related];
  const current = events.find((event) => event.id === selected) ?? hit;
  const process = hit.fields.PROCESS_EXE || hit.fields.EXE_NAME || hit.fields.COMM;

  return (
    <div className="grid gap-4 p-4 xl:grid-cols-[minmax(0,1fr)_minmax(0,1fr)]">
      <div className="max-h-[32rem] overflow-auto rounded-lg border border-surface-700 bg-surface-950">
        <div className="relative min-w-[17rem]" style={{ height: Math.max(180, events.length * 58 + 24) }}>
          <svg aria-hidden="true" className="pointer-events-none absolute inset-0 h-full w-full">
            {events.map((event, index) => (
              <path key={event.id} d={`M 110 80 H 126 V ${index * 58 + 41} H 144`}
                fill="none" stroke={event.id === current.id ? "#fb923c" : "#52525b"} strokeWidth="2" />
            ))}
          </svg>
          <div className="absolute left-3 top-12 w-[98px] rounded-lg border border-brand-500/50 bg-surface-900 p-2">
            <p className="text-xs text-zinc-400">{process ? "Process" : "Host"}</p>
            <p className="truncate font-mono text-sm text-zinc-100" title={process || hit.host_id}>
              {process?.split("/").at(-1) || hit.hostname || hit.host_id}
            </p>
          </div>
          <ul aria-label="Linked event nodes" className="absolute left-[144px] right-3 top-3 space-y-2">
            {events.map((event) => (
              <li key={event.id}>
                <button type="button" aria-pressed={event.id === current.id}
                  onClick={() => setSelected(event.id)}
                  className={`block h-[50px] w-full rounded-md border bg-surface-900 px-3 text-left text-sm ${event.id === current.id
                    ? "border-brand-500" : "border-surface-700 hover:border-zinc-500"}`}>
                  <span className="font-medium text-zinc-200">{event.operation}</span>
                  {isSearch && event.id === hit.id && <span className="ml-2 text-xs text-brand-400">Match</span>}
                  <span className="block truncate font-mono text-xs text-zinc-400">{evidence(event)}</span>
                </button>
              </li>
            ))}
          </ul>
        </div>
      </div>
      <section aria-label="Selected event" className="min-w-0 self-start rounded-md border border-surface-700 bg-surface-950 p-4">
        <h3 className="font-semibold text-zinc-100">{current.operation}</h3>
        <p className="mt-2 break-all font-mono text-sm text-zinc-300">{evidence(current)}</p>
        <EventDetails event={current} />
      </section>
    </div>
  );
}

export default function Hunt() {
  const [params] = useSearchParams();
  const alertId = params.get("alert");
  const evidenceNs = params.get("ns");
  const [query, setQuery] = useState("");
  const [filters, setFilters] = useState({ host: "", sensor: "", hours: "", hideLoopback: false });
  const [hosts, setHosts] = useState([]);
  const [result, setResult] = useState(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(true);
  const [activeActivity, setActiveActivity] = useState(null);
  const [view, setView] = useState("graph");

  useEffect(() => {
    let active = true;
    setBusy(true);
    setResult(null);
    setActiveActivity(null);
    setError("");
    api.get(`/api/hunt${qs({ alert: alertId, ns: evidenceNs })}`)
      .then((response) => {
        if (!active) return;
        setHosts(response.hosts || []);
        setResult({ ...response, indicator: "" });
      })
      .catch((err) => { if (active) setError(err.message); })
      .finally(() => { if (active) setBusy(false); });
    return () => { active = false; };
  }, [alertId, evidenceNs]);

  async function search(term) {
    const indicator = term.trim();
    if (busy) return;
    setBusy(true);
    setError("");
    setResult(null);
    setActiveActivity(null);
    try {
      const response = await api.get(`/api/hunt${qs({ q: indicator, alert: alertId, ns: evidenceNs, ...filters, hideLoopback: filters.hideLoopback ? "1" : "" })}`);
      setHosts(response.hosts || []);
      setResult({ ...response, indicator });
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="mx-auto max-w-6xl space-y-5 p-6">
      <header>
        <h1 className="text-2xl font-semibold text-zinc-100">Hunt</h1>
        <p className="mt-1 text-sm text-zinc-400">
          Investigate file, process, and network activity from enrolled hosts.
        </p>
      </header>
      {alertId && <p className="text-sm text-zinc-300">Activity for alert #{alertId}</p>}
      <Panel title="Search telemetry" subtitle="Searches up to 5,000 recent events after applying filters. Time ranges use server receipt time.">
      <form onSubmit={(event) => { event.preventDefault(); search(query); }}
        className="flex flex-wrap items-end gap-2 p-4">
        <label className="min-w-56 flex-1 text-sm text-zinc-300">
          Process name, file path, or IP address
          <input value={query} onChange={(event) => setQuery(event.target.value)}
            maxLength={200} placeholder="Name, path, or IP"
            className="mt-1 block w-full rounded-md border border-surface-600 bg-surface-900 px-3 py-2" />
        </label>
        <div className="grid w-full gap-2 sm:grid-cols-3">
          {[
            ["host", "Host", [["", "All hosts"], ...hosts.map((host) => [host.host_id, host.hostname || host.host_id])]],
            ["sensor", "Sensor", [["", "All sensors"], ["file", "File"], ["process", "Process"], ["network", "Network"]]],
            ["hours", "Received", [["", "Any time"], ["1", "Last hour"], ["24", "Last 24 hours"], ["168", "Last 7 days"]]],
          ].map(([key, label, options]) => (
            <label key={key} className="min-w-0 text-sm text-zinc-300">
              {label}
              <select value={filters[key]} onChange={(event) => setFilters({ ...filters, [key]: event.target.value })}
                className="mt-1 block w-full rounded-md border border-surface-600 bg-surface-900 px-2 py-2">
                {options.map(([value, name]) => <option key={value} value={value}>{name}</option>)}
              </select>
            </label>
          ))}
        </div>
        <label className="mr-auto flex items-center gap-2 py-2 text-sm text-zinc-300">
          <input type="checkbox" checked={filters.hideLoopback}
            onChange={(event) => setFilters({ ...filters, hideLoopback: event.target.checked })} />
          Hide loopback
        </label>
        <button disabled={busy}
          className="rounded-md bg-brand-500 px-4 py-2 text-sm font-semibold text-white disabled:opacity-50">
          {busy ? "Loading…" : query.trim() ? "Search" : "Show recent"}
        </button>
      </form>
      <div className="grid gap-2 px-4 pb-4 sm:grid-cols-3">
        {EXAMPLES.map((example) => (
          <button key={example.label} type="button" disabled={busy}
            onClick={() => { setQuery(example.query); search(example.query); }}
            className="rounded-md border border-surface-700 p-3 text-left text-sm hover:border-brand-500 disabled:opacity-50">
            <span className="block font-medium text-zinc-200">{example.label}</span>
            <code className="text-brand-400">{example.query}</code>
            <span className="mt-1 block text-xs text-zinc-400">{example.detail}</span>
          </button>
        ))}
      </div>
      </Panel>
      {hosts.length > 0 && (
        <details className="rounded-lg border border-surface-700 bg-surface-900 p-3 text-sm">
          <summary className="cursor-pointer font-medium text-zinc-200">Host telemetry health</summary>
          <ul className="mt-2 divide-y divide-surface-700">
            {hosts.filter((host) => !filters.host || filters.host === host.host_id).map((host) => (
              <li key={host.host_id} className="space-y-1 py-2">
                <p className="font-medium text-zinc-200">{host.hostname || host.host_id}</p>
                <p className="text-zinc-400">
                  Last stored Hunt event {host.last_event_at ? formatTime(host.last_event_at) : "unavailable"}
                  {" · "}Sensor drops {host.capture_drops ?? "—"}
                  {" · "}Queued {host.queued ?? "—"}
                  {" · "}Outbox drops {host.outbox_drops ?? "—"}
                  {" · "}Rate limited {host.rate_limited ?? "—"}
                </p>
              </li>
            ))}
          </ul>
        </details>
      )}
      {error && <p role="alert" className="text-sm text-red-400">{error}</p>}
      {!result && !error && !busy && (
        <Panel title="Reading your results">
          <p className="p-4 text-sm text-zinc-400">
            Results identify the reporting host and operation. Expand related events to see other
            activity from the same process on that host. File permission checks describe attempts.
          </p>
        </Panel>
      )}
      {result?.matches === 0 && (
        <Panel title={result.pivot ? "No related telemetry" : result.scanned ? "No matching events" : "No Hunt telemetry received"}>
          <p role="status" className="p-4 text-sm text-zinc-400">
            {result.identityUnavailable
              ? "This alert has no complete process and boot identity for a telemetry pivot."
              : result.pivot
                ? "No related events matched in the retained Hunt search window."
                : result.scanned
              ? `No events matched “${result.indicator}” in the ${result.scanned.toLocaleString()} records searched. Try a shorter name or path segment.`
              : hosts.some((host) => host.last_event_at)
                ? "No retained events fit these filters. Try widening the time range or clearing a filter."
                : "Hunt uses opt-in endpoint telemetry. Check that Hunt is enabled on an agent and that the agent is connected."}
          </p>
        </Panel>
      )}
      {result?.matches > 0 && (
        <div className="flex flex-wrap items-center justify-between gap-3">
          <p role="status" className="text-sm text-zinc-400">
            {result.indicator ? `${result.matches} matches in ${result.scanned} recent events.` : `${result.scanned} recent events.`}
            Showing {result.groups.length} activities.
          </p>
          <div aria-label="Results view" role="group" className="flex rounded-md border border-surface-700 p-1">
            {["graph", "list"].map((option) => (
              <button key={option} type="button" aria-pressed={view === option}
                onClick={() => setView(option)}
                className={`rounded px-3 py-1 text-sm capitalize ${view === option
                  ? "bg-brand-500/15 text-brand-400" : "text-zinc-400 hover:text-zinc-200"}`}>
                {option}
              </button>
            ))}
          </div>
        </div>
      )}
      {result?.groups.map(({ hit, related }, index) => {
        const expanded = activeActivity === null ? index === 0 : activeActivity === hit.id;
        const process = hit.fields.PROCESS_EXE?.split("/").at(-1) || hit.fields.COMM;
        return (
        <section key={hit.id} className="rounded-lg border border-surface-700 bg-surface-900">
          <button type="button" aria-expanded={expanded} aria-controls={`activity-${hit.id}`}
            onClick={() => setActiveActivity(expanded ? false : hit.id)}
            className="flex w-full items-start justify-between gap-3 px-4 py-3 text-left hover:bg-surface-800">
            <span className="min-w-0">
              <span className="block truncate text-sm font-semibold text-zinc-100">
                {process || hit.operation} <span className="font-normal text-zinc-400">· {hit.hostname || hit.host_id}</span>
              </span>
              <span className="block truncate text-xs text-zinc-400">{hit.operation} · {evidence(hit)}</span>
            </span>
            <span className="shrink-0 text-xs text-zinc-400">{related.length + 1} events {expanded ? "▴" : "▾"}</span>
          </button>
          <div id={`activity-${hit.id}`} hidden={!expanded} className="border-t border-surface-700">
          {expanded && (view === "graph" ? <ActivityGraph hit={hit} related={related} isSearch={Boolean(result.indicator)} /> : (
          <div className="space-y-2 p-4 text-sm">
            <div className="rounded-md border border-brand-500/40 px-3 py-2">
              <span className="font-semibold text-brand-400">{hit.operation}</span>
              <p className="break-all font-mono text-zinc-200">{evidence(hit)}</p>
              <EventDetails event={hit} />
            </div>
            {related.length > 0 && (
              <ul aria-label="Events from the same process" className="ml-4 space-y-2 border-l border-surface-600 pl-4">
                {related.map((event) => (
                  <li key={event.id}>
                    <details className="rounded-md border border-surface-700 p-2">
                      <summary className="cursor-pointer break-all text-zinc-300">
                        {event.operation} · {evidence(event)}
                      </summary>
                      <EventDetails event={event} />
                    </details>
                  </li>
                ))}
              </ul>
            )}
          </div>
          ))}
          </div>
        </section>
        );
      })}
    </div>
  );
}
