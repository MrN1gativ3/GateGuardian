import { useState } from "react";
import { api, formatTime, qs } from "../api.js";
import { Panel } from "../components/ui.jsx";

const EXAMPLES = [
  { label: "Process", query: "python3", detail: "Find activity by executable or process name." },
  { label: "File", query: "gateguardian-hunt-", detail: "Find activity by full path or filename." },
  { label: "Network", query: "127.0.0.1", detail: "Find events that reference an IP address." },
];

function evidence(event) {
  const f = event.fields;
  if (f.ADDRESS) return f.PORT ? `[${f.ADDRESS}]:${f.PORT}` : f.ADDRESS;
  if (f.NEW_PATH || f.NEW_NAME) {
    return `${f.PATH || f.NAME || "Unknown path"} → ${f.NEW_PATH || f.NEW_NAME}`;
  }
  return f.FILE || f.PATH || f.NAME || f.PROCESS_EXE || f.COMM || "Unavailable";
}

export default function Hunt() {
  const [query, setQuery] = useState("");
  const [result, setResult] = useState(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  async function search(term) {
    const indicator = term.trim();
    if (!indicator || busy) return;
    setBusy(true);
    setError("");
    setResult(null);
    try {
      const response = await api.get(`/api/hunt${qs({ q: indicator })}`);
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
      <Panel title="Search telemetry" subtitle="Searches the newest 5,000 events received by this server. Partial matches work.">
      <form onSubmit={(event) => { event.preventDefault(); search(query); }}
        className="flex flex-wrap items-end gap-2 p-4">
        <label className="min-w-56 flex-1 text-sm text-zinc-300">
          Process name, file path, or IP address
          <input value={query} onChange={(event) => setQuery(event.target.value)}
            maxLength={200} required placeholder="Name, path, or IP"
            className="mt-1 block w-full rounded-md border border-surface-600 bg-surface-900 px-3 py-2" />
        </label>
        <button disabled={busy || !query.trim()}
          className="rounded-md bg-brand-500 px-4 py-2 text-sm font-semibold text-white disabled:opacity-50">
          {busy ? "Searching…" : "Search"}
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
        <Panel title={result.scanned ? "No matching events" : "No Hunt telemetry received"}>
          <p role="status" className="p-4 text-sm text-zinc-400">
            {result.scanned
              ? `No events matched “${result.indicator}” in the ${result.scanned.toLocaleString()} records searched. Try a shorter name or path segment.`
              : "Hunt uses opt-in endpoint telemetry. Check that Hunt is enabled on an agent and that the agent is connected."}
          </p>
        </Panel>
      )}
      {result?.matches > 0 && (
        <p role="status" className="text-sm text-zinc-400">
          {result.matches} matches in {result.scanned} recent events.
          Showing up to 30 matching activities and 20 related events per activity.
        </p>
      )}
      {result?.groups.map(({ hit, related }) => (
        <Panel key={hit.id} title={hit.hostname || hit.host_id} subtitle={hit.host_id}>
          <div className="space-y-2 p-4 text-sm">
            <div className="rounded-md border border-brand-500/40 px-3 py-2">
              <span className="font-semibold text-brand-400">{hit.operation}</span>
              <p className="break-all font-mono text-zinc-200">{evidence(hit)}</p>
              <p className="text-xs text-zinc-400">Received {formatTime(hit.received_at)}</p>
            </div>
            {related.length > 0 && (
              <ul aria-label="Events from the same process" className="ml-4 space-y-2 border-l border-surface-600 pl-4">
                {related.map((event) => (
                  <li key={event.id}>
                    <details className="rounded-md border border-surface-700 p-2">
                      <summary className="cursor-pointer break-all text-zinc-300">
                        {event.operation} · {evidence(event)}
                      </summary>
                      <p className="mt-1 text-xs text-zinc-400">
                        Received {formatTime(event.received_at)} · {event.fields.OUTCOME || "Outcome unavailable"}
                      </p>
                    </details>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </Panel>
      ))}
    </div>
  );
}
