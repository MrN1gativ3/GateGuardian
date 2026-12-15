import { useCallback, useEffect, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { api, formatSinceBoot, formatTime, offsetFrom, timeAgo, wallClockAt } from "../api.js";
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
  const navigate = useNavigate();
  const { user } = useAuth();
  const canTriage = hasRole(user, "analyst");

  const [alert, setAlert] = useState(null);
  const [error, setError] = useState("");
  const [note, setNote] = useState("");
  const [exceptionScope, setExceptionScope] = useState("host");
  const [exceptionReason, setExceptionReason] = useState("");
  const [exceptionHours, setExceptionHours] = useState("24");
  const [exceptionNotice, setExceptionNotice] = useState("");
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

  async function deleteAlert() {
    if (!window.confirm("Permanently delete this alert and its notes?")) return;
    setSaving(true);
    setError("");
    try {
      await api.delete(`/api/alerts/${id}`);
      navigate("/alerts", { replace: true });
    } catch (err) {
      setError(err.message);
      setSaving(false);
    }
  }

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

  const fields = alert.fields || {};
  const techniques = [...new Set(String(fields.MITRE ?? "").split(",")
    .filter((id) => /^T[0-9]{4}(\.[0-9]{3})?$/.test(id)))];
  const has = (keys) => keys.some((k) => fields[k] !== undefined && fields[k] !== "");
  const PROCESS_KEYS = [
    "PROCESS_PATH", "PROCESS_EXE", "PROCESS_EXE_NAME", "PARENT_COMM",
    "PARENT_PATH", "USER", "UID", "GID", "EUID", "INDICATOR",
  ];
  const FILE_KEYS = [
    "FILE", "FILE_DIR", "FILE_NAME", "FILE_OWNER", "FILE_TYPE",
    "FILE_MODE", "FILE_EXECUTABLE", "LINK_TARGET",
  ];
  const NETWORK_KEYS = ["NETWORK_PROTOCOL", "SRC_IP", "SRC_PORT", "DST_IP", "DST_PORT"];
  const RENDERED = new Set([
    "MITRE", "COMMAND_LINE", "ARGS_TRUNCATED", ...PROCESS_KEYS, ...FILE_KEYS, ...NETWORK_KEYS,
  ]);
  const extra = Object.entries(fields).filter(([k]) => !RENDERED.has(k));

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
          {hasRole(user, "admin") && (
            <Link to={`/hunt?alert=${id}`}
              className="rounded-md border border-surface-600 px-3 py-1.5 text-sm text-zinc-300 hover:bg-surface-700">
              Investigate in Hunt
            </Link>
          )}
          {hasRole(user, "admin") && (
            <button type="button" disabled={saving} onClick={deleteAlert}
              className="rounded-md border border-surface-600 px-3 py-1.5 text-sm text-red-300 hover:bg-surface-700 disabled:opacity-50">
              Delete alert
            </button>
          )}
        </div>
      </header>

      {alert.occurrences > 1 && (
        <p className="text-sm text-zinc-300">
          {alert.occurrences} occurrences · First received {formatTime(alert.received_at)} · Last received {formatTime(alert.last_occurrence_received_at)}
        </p>
      )}
      {hasRole(user, "admin") && alert.host_id && !alert.action_block && (
        <details className="rounded-md border border-surface-700 bg-surface-900 p-3 text-sm">
          <summary className="cursor-pointer">Create alert exception</summary>
          <p className="mt-2 text-xs text-zinc-400">Suppress future dashboard alerts for this rule on this host until expiry.</p>
          <form className="mt-2 flex flex-wrap items-end gap-2" onSubmit={async (event) => {
            event.preventDefault();
            setSaving(true); setError(""); setExceptionNotice("");
            try {
              await api.post("/api/alert-exceptions", {
                alert_id: Number(id), scope: exceptionScope, reason: exceptionReason, hours: Number(exceptionHours),
              });
              setExceptionReason(""); setExceptionNotice("Exception saved.");
            } catch (err) { setError(err.message); }
            finally { setSaving(false); }
          }}>
            <label>Scope <select className="bg-surface-800 p-1" value={exceptionScope} onChange={(event) => setExceptionScope(event.target.value)}>
              <option value="host">This host</option>
              {(fields.PROCESS_EXE || fields.PROCESS_PATH) && <option value="path">This executable on this host</option>}
              {fields.USER && <option value="user">This user on this host</option>}
            </select></label>
            <label>Hours <input className="w-20 bg-surface-800 p-1" required type="number" min={1} max={720} value={exceptionHours}
              onChange={(event) => setExceptionHours(event.target.value)} /></label>
            <label>Reason <input className="bg-surface-800 p-1" required maxLength={500} value={exceptionReason}
              onChange={(event) => setExceptionReason(event.target.value)} /></label>
            <button type="submit" disabled={saving} className="rounded border border-surface-600 px-2 py-1">Save exception</button>
          </form>
          {exceptionNotice && <p role="status" className="mt-2 text-emerald-300">{exceptionNotice}</p>}
        </details>
      )}
      {error && <ErrorNote>{error}</ErrorNote>}

      <div className="grid gap-4 lg:grid-cols-3">
        {/* Main column */}
        <div className="space-y-4 lg:col-span-2">
          {/* The question every triage starts with */}
          <Panel
            title="Command line"
            subtitle="captured from the kernel argument area at exec"
          >
            {fields.COMMAND_LINE ? (
              <div className="px-4 py-3">
                <pre className="overflow-x-auto whitespace-pre-wrap break-all rounded-md border border-surface-700 bg-surface-950 p-3 font-mono text-sm leading-relaxed text-brand-300">
{fields.COMMAND_LINE}
                </pre>
                <div className="mt-2 flex items-center justify-between gap-3">
                  <span className="text-xs text-zinc-500">
                    {fields.ARGS_TRUNCATED === undefined
                      ? "argument area as recorded by the sensor"
                      : String(fields.ARGS_TRUNCATED) === "1"
                        ? "arguments were truncated — the line may be incomplete"
                        : "complete argument list"}
                  </span>
                  <CopyButton text={String(fields.COMMAND_LINE)} />
                </div>
              </div>
            ) : (
              <div className="px-4 py-3 text-sm text-zinc-500">
                Not captured on this alert.{" "}
                {alert.source
                  ? `${alert.source} events do not carry argv, or the argument area could not be read.`
                  : "The sensor recorded no argument area for this event."}
              </div>
            )}
          </Panel>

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
              <Field label="Process started" value={wallText(alert, alert.process_start_ns)} mono />
              <Field label="Event time" value={formatTime(alert.ts)} mono />
              <Field
                label="Uptime at event"
                value={formatSinceBoot(alert.monotonic_ns) || "—"}
                mono
              />
            </dl>
          </Panel>

          {techniques.length > 0 && (
            <Panel title="MITRE ATT&CK">
              <ul className="flex flex-wrap gap-3 px-4 py-3 text-sm">
                {techniques.map((id) => (
                  <li key={id}>
                    <a
                      className="font-mono text-brand-400 underline"
                      href={`https://attack.mitre.org/techniques/${id.replace(".", "/")}/`}
                    >
                      {id}
                    </a>
                  </li>
                ))}
              </ul>
            </Panel>
          )}

          {/* Process that caused it */}
          {has(PROCESS_KEYS) && (
            <Panel title="Process" subtitle="executing image and its ancestry">
              <dl className="grid grid-cols-2 gap-x-6 gap-y-3 px-4 py-3 text-sm sm:grid-cols-3">
                <Field
                  label="Executable"
                  value={fields.PROCESS_EXE || fields.PROCESS_PATH || "—"}
                  mono
                />
                <Field label="Image name" value={fields.PROCESS_EXE_NAME || "—"} mono />
                <Field label="Parent" value={fields.PARENT_COMM || "—"} mono />
                <Field label="Parent path" value={fields.PARENT_PATH || "—"} mono />
                <Field label="User" value={fields.USER || "—"} />
                <Field
                  label="UID / GID / EUID"
                  value={join3(fields.UID, fields.GID, fields.EUID)}
                  mono
                />
                {fields.INDICATOR && <Field label="Indicator" value={fields.INDICATOR} mono />}
              </dl>
            </Panel>
          )}

          {/* File that was read, written, renamed or executed */}
          {has(FILE_KEYS) && (
            <Panel title="File" subtitle="object this event acted on">
              <dl className="grid grid-cols-2 gap-x-6 gap-y-3 px-4 py-3 text-sm sm:grid-cols-3">
                <Field label="Path" value={fields.FILE || "—"} mono />
                <Field label="Directory" value={fields.FILE_DIR || "—"} mono />
                <Field label="Name" value={fields.FILE_NAME || "—"} mono />
                <Field label="Owner" value={fields.FILE_OWNER || "—"} />
                <Field label="Type" value={fields.FILE_TYPE || "—"} />
                <Field label="Mode" value={octalMode(fields.FILE_MODE)} mono />
                <Field
                  label="Executable"
                  value={
                    fields.FILE_EXECUTABLE === undefined
                      ? "—"
                      : String(fields.FILE_EXECUTABLE) === "1"
                        ? "yes"
                        : "no"
                  }
                />
                <Field label="Link target" value={fields.LINK_TARGET || "—"} mono />
              </dl>
            </Panel>
          )}

          {/* Network endpoint involved */}
          {has(NETWORK_KEYS) && (
            <Panel title="Network" subtitle="connection this event observed">
              <dl className="grid grid-cols-2 gap-x-6 gap-y-3 px-4 py-3 text-sm sm:grid-cols-3">
                <Field label="Protocol" value={fields.NETWORK_PROTOCOL || "—"} mono />
                <Field label="Source" value={addrPort(fields.SRC_IP, fields.SRC_PORT)} mono />
                <Field
                  label="Destination"
                  value={addrPort(fields.DST_IP, fields.DST_PORT)}
                  mono
                />
              </dl>
            </Panel>
          )}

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
                  sub={uptimeLabel(alert.monotonic_ns)}
                  primary
                  href={hasRole(user, "admin") && alert.monotonic_ns ? `/hunt?alert=${id}&ns=${alert.monotonic_ns}` : undefined}
                />
                {alert.steps.map((s, i) => (
                  <TimelineStep
                    key={i}
                    label={`Stage ${s.index} evidence`}
                    href={hasRole(user, "admin") ? `/hunt?alert=${id}&ns=${s.monotonic_ns}` : undefined}
                    time={wallText(alert, s.monotonic_ns)}
                    sub={offsetFrom(alert, s.monotonic_ns) || undefined}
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
                  Raw record as received
                </summary>
                <pre className="mt-2 max-h-64 overflow-auto whitespace-pre-wrap rounded bg-surface-950 p-3 font-mono text-xs leading-relaxed text-zinc-400">
                  {alert.raw || "(no raw record stored)"}
                </pre>
              </details>
            </div>
          </Panel>

          {/* Everything else the sensor attached — nothing is hidden */}
          <Panel
            title="Additional captured fields"
            subtitle={`${extra.length} field(s) recorded but not shown above`}
          >
            {extra.length === 0 ? (
              <div className="px-4 py-3 text-sm text-zinc-500">
                No further fields were captured on this alert.
              </div>
            ) : (
              <table className="w-full">
                <tbody className="divide-y divide-surface-700/70">
                  {extra.map(([k, v]) => (
                    <tr key={k} className="align-top">
                      <td className="w-56 px-4 py-1.5 text-xs font-medium uppercase tracking-wide text-zinc-500">
                        {humanize(k)}
                      </td>
                      <td className="break-all px-4 py-1.5 font-mono text-xs text-zinc-300">
                        {formatValue(k, v)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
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

// Wall clock for a monotonic reading on this alert. When there is no wall
// timestamp to anchor it to, fall back to the uptime reading rather than
// showing raw digits.
function wallText(alert, ns) {
  const wall = wallClockAt(alert, ns);
  if (wall) return formatTime(wall);
  const since = formatSinceBoot(ns);
  return since ? `${since} after boot` : "—";
}

function uptimeLabel(ns) {
  const since = formatSinceBoot(ns);
  return since ? `${since} after boot` : undefined;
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

function TimelineStep({ label, time, sub, primary, href }) {
  return (
    <li className="relative">
      <span
        className={`absolute -left-[26px] top-1 h-2.5 w-2.5 rounded-full ${
          primary ? "bg-brand-500" : "bg-surface-600"
        }`}
      />
      <div className="text-sm text-zinc-300">{href ? <Link className="text-brand-400 hover:underline" to={href}>{label}</Link> : label}</div>
      <div className="text-xs text-zinc-500">
        {time}
        {sub && <span className="font-mono"> · {sub}</span>}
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

function CopyButton({ text }) {
  const [copied, setCopied] = useState(false);
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch {
      /* Clipboard unavailable outside a secure context; the text stays selectable. */
    }
  };
  return (
    <button
      type="button"
      onClick={copy}
      className="shrink-0 rounded border border-surface-600 px-2 py-1 text-xs text-zinc-400 hover:bg-surface-700 hover:text-zinc-200"
    >
      {copied ? "Copied" : "Copy"}
    </button>
  );
}

function humanize(key) {
  return key.replace(/_/g, " ").toLowerCase();
}

function formatValue(key, value) {
  if (value === null || value === undefined || value === "") return "—";
  if (typeof value === "object") return JSON.stringify(value);
  const text = String(value);
  // CLOCK_MONOTONIC readings keep their exact digits for correlation, with the
  // human meaning appended so nobody has to decode 301401776793204 themselves.
  if (typeof key === "string" && key.endsWith("_NS")) {
    const since = formatSinceBoot(value);
    if (since) return `${text} ns · ${since} after boot`;
  }
  return text;
}

/* The sensor emits mode in decimal; analysts read permissions in octal. */
function octalMode(mode) {
  const n = Number(mode);
  if (!Number.isFinite(n)) return mode ? String(mode) : "—";
  return n.toString(8).padStart(4, "0");
}

function addrPort(ip, port) {
  if (ip && port !== undefined && port !== "") return `${ip}:${port}`;
  if (ip) return String(ip);
  if (port !== undefined && port !== "") return String(port);
  return "—";
}

function join3(a, b, c) {
  const parts = [a, b, c].filter((v) => v !== undefined && v !== null && v !== "");
  return parts.length ? parts.join(" / ") : "—";
}
