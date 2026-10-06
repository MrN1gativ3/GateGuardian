import { useCallback, useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { api, formatTime, timeAgo } from "../api.js";
import { useAuth, hasRole } from "../auth.jsx";
import {
  ClassificationBadge,
  ErrorNote,
  Panel,
  SeverityBadge,
  Spinner,
  StatusBadge,
} from "../components/ui.jsx";

const STATUSES = ["open", "acknowledged", "closed"];
const CLASSIFICATIONS = ["pending", "true_positive", "false_positive", "benign"];

export default function AlertDetail() {
  const { id } = useParams();
  const { user } = useAuth();
  const canTriage = hasRole(user, "analyst");

  const [alert, setAlert] = useState(null);
  const [error, setError] = useState("");
  const [note, setNote] = useState("");
  const [saving, setSaving] = useState(false);

  const load = useCallback(() => {
    api
      .get(`/api/alerts/${id}`)
      .then(setAlert)
      .catch((e) => setError(e.message));
  }, [id]);

  useEffect(load, [load]);

  const patch = async (body) => {
    setSaving(true);
    setError("");
    try {
      await api.patch(`/api/alerts/${id}`, body);
      load();
    } catch (e) {
      setError(e.message);
    } finally {
      setSaving(false);
    }
  };

  const addNote = async (e) => {
    e.preventDefault();
    if (!note.trim()) return;
    setSaving(true);
    try {
      await api.post(`/api/alerts/${id}/notes`, { body: note });
      setNote("");
      load();
    } catch (err) {
      setError(err.message);
    } finally {
      setSaving(false);
    }
  };

  if (error && !alert) return <div className="p-6"><ErrorNote>{error}</ErrorNote></div>;
  if (!alert) return <Spinner />;

  return (
    <div className="space-y-4 p-6">
      {/* Header */}
      <header className="flex items-start justify-between gap-4">
        <div className="min-w-0">
          <div className="flex items-center gap-2.5">
            <SeverityBadge severity={alert.severity} />
            <StatusBadge status={alert.status} />
            <ClassificationBadge value={alert.classification} />
          </div>
          <h1 className="mt-2 text-xl font-bold text-zinc-100">{alert.rule_name}</h1>
          <div className="mt-1 flex flex-wrap items-center gap-x-4 gap-y-1 text-sm text-zinc-500">
            <span className="font-mono text-brand-400">{alert.rule_id}</span>
            <span>author: {alert.author || "—"}</span>
            <span>confidence: {alert.confidence}</span>
            <span>pack r{alert.pack_revision}</span>
            <span title={formatTime(alert.ts)}>{timeAgo(alert.ts)}</span>
          </div>
        </div>
        <div className="flex shrink-0 gap-2">
          <a
            href={`/api/alerts/${alert.id}/export`}
            className="rounded-md border border-surface-600 px-3 py-1.5 text-sm text-zinc-300 hover:bg-surface-700"
            download
          >
            Export JSON
          </a>
        </div>
      </header>

      {error && <ErrorNote>{error}</ErrorNote>}

      <div className="grid gap-4 lg:grid-cols-3">
        {/* Main column */}
        <div className="space-y-4 lg:col-span-2">
          {/* What happened */}
          <Panel title="Detection">
            <dl className="grid grid-cols-2 gap-x-6 gap-y-3 px-4 py-3 text-sm sm:grid-cols-3">
              <Field label="Host" value={alert.hostname || alert.host_id} />
              <Field label="Process" value={alert.comm || "—"} mono />
              <Field label="Source" value={alert.source || "—"} />
              <Field label="Operation" value={alert.operation || "—"} mono />
              <Field label="Outcome" value={alert.outcome || "—"} mono />
              <Field label="Block action" value={alert.action_block ? "requested" : "monitor only"} />
              <Field label="TGID" value={alert.tgid || "—"} mono />
              <Field
                label="Process start (ns)"
                value={alert.process_start_ns || "—"}
                mono
              />
              <Field label="Timestamp (ns)" value={alert.monotonic_ns || "—"} mono />
            </dl>
          </Panel>

          {/* Sequence timeline */}
          <Panel
            title="Sequence"
            subtitle={
              alert.steps.length
                ? `${alert.steps.length} ordered stages`
                : "single-stage rule (no Next chain)"
            }
          >
            <div className="px-4 py-3">
              <ol className="relative space-y-3 border-l border-surface-600 pl-5">
                <TimelineStep
                  label={`Matched: ${alert.source} ${alert.operation}`}
                  time={formatTime(alert.ts)}
                  ns={alert.monotonic_ns}
                  primary
                />
                {alert.steps.map((s, i) => (
                  <TimelineStep
                    key={i}
                    label={`Stage ${s.index} evidence`}
                    time={i === alert.steps.length - 1 ? formatTime(alert.ts) : "earlier stage"}
                    ns={s.monotonic_ns}
                  />
                ))}
              </ol>
            </div>
          </Panel>

          {/* Evidence */}
          <Panel
            title="Matched conditions"
            subtitle="rule source locations that produced this alert"
          >
            <ul className="divide-y divide-surface-700/70">
              {alert.evidence.map((ev) => (
                <li key={ev.index} className="flex items-center justify-between px-4 py-2">
                  <span className="text-sm text-zinc-300">Condition {ev.index}</span>
                  <code className="rounded bg-surface-800 px-2 py-0.5 font-mono text-xs text-brand-400">
                    {ev.location}
                  </code>
                </li>
              ))}
            </ul>
            <div className="border-t border-surface-700 px-4 py-2.5">
              <details>
                <summary className="cursor-pointer text-xs text-zinc-500 hover:text-zinc-300">
                  Raw record + all parsed fields
                </summary>
                <pre className="mt-2 max-h-64 overflow-auto whitespace-pre-wrap rounded bg-surface-950 p-3 font-mono text-xs leading-relaxed text-zinc-400">
                  {alert.raw || JSON.stringify(alert.fields, null, 2)}
                </pre>
              </details>
            </div>
          </Panel>

          {/* Related activity */}
          <Panel
            title="Related alerts"
            subtitle="same process lifetime on this host, ±5 min"
          >
            {alert.related.length === 0 ? (
              <div className="px-4 py-4 text-sm text-zinc-500">
                No other alerts from this process lifetime.
              </div>
            ) : (
              <ul className="divide-y divide-surface-700/70">
                {alert.related.map((r) => (
                  <li key={r.id} className="flex items-center justify-between px-4 py-2">
                    <Link
                      to={`/alerts/${r.id}`}
                      className="truncate text-sm text-zinc-300 hover:text-brand-400"
                    >
                      {r.rule_name}
                    </Link>
                    <div className="flex shrink-0 items-center gap-2 pl-3">
                      <SeverityBadge severity={r.severity} />
                      <span className="font-mono text-xs text-zinc-500">
                        {formatTime(r.ts)}
                      </span>
                    </div>
                  </li>
                ))}
              </ul>
            )}
          </Panel>
        </div>

        {/* Right column: triage */}
        <div className="space-y-4">
          <Panel title="Triage">
            {!canTriage ? (
              <div className="px-4 py-3 text-sm text-zinc-500">
                Viewer role — triage requires analyst.
              </div>
            ) : (
              <div className="space-y-4 px-4 py-3">
                <div>
                  <Label>Status</Label>
                  <div className="flex gap-1.5">
                    {STATUSES.map((s) => (
                      <button
                        key={s}
                        disabled={saving || alert.status === s}
                        onClick={() => patch({ status: s })}
                        className={`rounded px-2.5 py-1 text-xs font-medium disabled:cursor-default ${
                          alert.status === s
                            ? "bg-brand-500 text-white"
                            : "border border-surface-600 text-zinc-400 hover:text-zinc-200"
                        }`}
                      >
                        {s}
                      </button>
                    ))}
                  </div>
                </div>

                <div>
                  <Label>Classification</Label>
                  <div className="flex flex-wrap gap-1.5">
                    {CLASSIFICATIONS.map((c) => (
                      <button
                        key={c}
                        disabled={saving || alert.classification === c}
                        onClick={() => patch({ classification: c })}
                        className={`rounded px-2.5 py-1 text-xs font-medium disabled:cursor-default ${
                          alert.classification === c
                            ? "bg-surface-600 text-zinc-100"
                            : "border border-surface-600 text-zinc-400 hover:text-zinc-200"
                        }`}
                      >
                        {c.replace("_", " ")}
                      </button>
                    ))}
                  </div>
                </div>

                <div>
                  <Label>Assignee</Label>
                  <select
                    value={alert.assignee_id ?? ""}
                    disabled={saving}
                    onChange={(e) =>
                      patch({ assignee_id: e.target.value ? Number(e.target.value) : null })
                    }
                    className="w-full rounded-md border border-surface-600 bg-surface-800 px-2 py-1.5 text-sm text-zinc-200 outline-none"
                  >
                    <option value="">Unassigned</option>
                    <UserOptions />
                  </select>
                  {alert.assignee && (
                    <p className="mt-1 text-xs text-zinc-500">Currently: {alert.assignee}</p>
                  )}
                </div>
              </div>
            )}
          </Panel>

          {/* Notes */}
          <Panel title="Analyst notes" subtitle={`${alert.notes.length} note(s)`}>
            <ul className="divide-y divide-surface-700/70">
              {alert.notes.map((n) => (
                <li key={n.id} className="px-4 py-2.5">
                  <div className="flex items-baseline justify-between">
                    <span className="text-xs font-semibold text-zinc-300">{n.username}</span>
                    <span className="text-xs text-zinc-600">{timeAgo(n.created_at)}</span>
                  </div>
                  <p className="mt-1 whitespace-pre-wrap text-sm text-zinc-400">{n.body}</p>
                </li>
              ))}
              {alert.notes.length === 0 && (
                <li className="px-4 py-3 text-sm text-zinc-500">No notes yet.</li>
              )}
            </ul>
            {canTriage && (
              <form noValidate onSubmit={addNote} className="border-t border-surface-700 p-3">
                <textarea
                  value={note}
                  onChange={(e) => setNote(e.target.value)}
                  rows={2}
                  placeholder="Add an investigation note…"
                  className="w-full resize-none rounded-md border border-surface-600 bg-surface-800 px-3 py-2 text-sm text-zinc-100 outline-none placeholder:text-zinc-600 focus:border-brand-500"
                />
                <button
                  disabled={saving || !note.trim()}
                  className="mt-2 w-full rounded-md bg-surface-700 px-3 py-1.5 text-sm font-medium text-zinc-200 hover:bg-surface-600 disabled:opacity-50"
                >
                  Add note
                </button>
              </form>
            )}
          </Panel>
        </div>
      </div>
    </div>
  );
}

function Field({ label, value, mono }) {
  return (
    <div>
      <dt className="text-xs font-medium uppercase tracking-wide text-zinc-500">{label}</dt>
      <dd className={`mt-0.5 text-sm text-zinc-200 ${mono ? "font-mono break-all" : ""}`}>
        {value}
      </dd>
    </div>
  );
}

function Label({ children }) {
  return (
    <div className="mb-1.5 text-xs font-medium uppercase tracking-wide text-zinc-500">
      {children}
    </div>
  );
}

function TimelineStep({ label, time, ns, primary }) {
  return (
    <li className="relative">
      <span
        className={`absolute -left-[26px] top-1 h-2.5 w-2.5 rounded-full ${
          primary ? "bg-brand-500" : "bg-surface-600"
        }`}
      />
      <div className="text-sm text-zinc-300">{label}</div>
      <div className="text-xs text-zinc-500">
        {time} {ns && <span className="font-mono">· {ns} ns</span>}
      </div>
    </li>
  );
}

function UserOptions() {
  const [users, setUsers] = useState([]);
  useEffect(() => {
    api.get("/api/users").then((d) => setUsers(d.users)).catch(() => {});
  }, []);
  return users.map((u) => (
    <option key={u.id} value={u.id}>
      {u.username} ({u.role})
    </option>
  ));
}
