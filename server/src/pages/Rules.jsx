import { formatTime } from "../api.js";
import GgrEditor from "../components/GgrEditor.jsx";
import { normalizeRuleName } from "../../server/rule-name.js";
import { useEffect, useRef, useState } from "react";
import { api } from "../api.js";
import { ErrorNote, Panel, Spinner } from "../components/ui.jsx";

const control = "rounded-md border border-surface-600 px-3 py-1.5 text-sm text-zinc-200 hover:bg-surface-700 disabled:opacity-50";
const input = "w-full rounded-md border border-surface-600 bg-surface-950 px-3 py-2 text-sm text-zinc-100";
const starter = `version 1;

rule MY_RULE {
  Metadata {
    id "GGR-CUSTOM-0001";
    author "Local administrator";
    severity medium;
    confidence medium;
    mitre [];
  }
  Match process {
    operation = "exec";
    process.path = "/tmp/example";
  }
  Action { alert; }
}
`;
const draft = () => ({ name: "", source: starter });

export default function Rules() {
  const [metadataFilter, setMetadataFilter] = useState({ sensor: "", severity: "", mitre: "" });
  const [fleet, setFleet] = useState([]);
  const [stats, setStats] = useState([]);
  const [original, setOriginal] = useState(null);
  const [search, setSearch] = useState("");
  const [originFilter, setOriginFilter] = useState("");
  const [statusFilter, setStatusFilter] = useState("");
  const [exceptions, setExceptions] = useState([]);
  const [tab, setTab] = useState("library");
  const [rules, setRules] = useState(null);
  const [signing, setSigning] = useState(null);
  const [editor, setEditor] = useState(draft);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState(false);
  const filePicker = useRef(null);
  const folderPicker = useRef(null);
  const saved = rules?.find((rule) => rule.id === editor.id);
  const filename = normalizeRuleName(editor.name);
  const dirty = (saved?.name ?? "") !== editor.name || (saved?.source ?? starter) !== editor.source;

  useEffect(() => {
    Promise.all([api.get("/api/rules"), api.get("/api/rules/packs"), api.get("/api/agents")])
      .then(([data, packs, agents]) => { setFleet(agents.agents); setRules(data.rules); setStats(data.stats || []); setSigning(packs); }).catch((err) => setError(err.message));
  }, []);

  function select(rule) {
    if (!dirty || window.confirm("Discard unsaved editor changes?")) { setOriginal(null); setEditor(rule); }
  }

  async function update(work, message, onSuccess) {
    setBusy(true);
    setError("");
    setNotice("");
    try {
      const result = await work();
      setRules(result.rules);
      setSigning(await api.get("/api/rules/packs"));
      onSuccess?.(result.rules);
      setNotice(message);
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  function load(event) {
    const files = Array.from(event.target.files);
    event.target.value = "";
    if (!files.length) return;
    void update(async () => {
      if (files.some((file) => !file.name.endsWith(".ggr"))) {
        throw new Error("Every selected file must have a .ggr extension.");
      }
      if (files.length > 100 || files.reduce((sum, file) => sum + file.size, 0) > 512 * 1024) {
        throw new Error("Choose up to 100 files and 512 KiB total.");
      }
      const entries = await Promise.all(files.map(async (file) => ({
        name: normalizeRuleName(file.name), source: await file.text(),
      })));
      return api.post("/api/rules/import", { files: entries });
    }, `Imported ${files.length} ${files.length === 1 ? "file" : "files"} as disabled.`);
  }

  function save(event) {
    event.preventDefault();
    if (!filename) return;
    const file = { name: filename, source: editor.source };
    void update(() => editor.id ? api.patch(`/api/rules/${editor.id}`, file) :
      api.post("/api/rules/import", { files: [file] }), "Rule file saved.", (items) => {
      setEditor(items.find((item) => item.name === file.name));
    });
  }

  async function sign() {
    setBusy(true);
    setError("");
    setNotice("");
    try {
      const pack = await api.post("/api/rules/sign", {});
      setSigning(await api.get("/api/rules/packs"));
      setNotice(`Signed and verified revision ${pack.revision}.`);
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  const enabled = rules?.filter((rule) => rule.enabled).length ?? 0;
  const origins = { builtin: "Built-in", example: "Example", custom: "Custom" };
  const ruleStats = new Map(stats.map((row) => [row.rule_id, row]));
  const visible = (rules ?? []).filter((rule) =>
    (!originFilter || originFilter === rule.origin) &&
    (!statusFilter || rule.enabled === (statusFilter === "enabled")) &&
    (!metadataFilter.sensor || new RegExp(`\\b(?:Match|Next)\\s+${metadataFilter.sensor}\\b`).test(rule.source)) &&
    (!metadataFilter.severity || new RegExp(`\\bseverity\\s+${metadataFilter.severity}\\s*;`).test(rule.source)) &&
    (!metadataFilter.mitre || [...rule.source.matchAll(/\bmitre\s*\[([^\]]*)\]/g)]
      .some((match) => match[1].toUpperCase().includes(metadataFilter.mitre.trim().toUpperCase()))) &&
    [rule.name, ...rule.rule_ids].some((value) => value.toLowerCase().includes(search.trim().toLowerCase())));
  return (
    <div className="space-y-4 p-4 sm:p-6">
      <header className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold text-zinc-100">Rules</h1>
          <p className="mt-1 max-w-xl text-sm text-zinc-400">
            Manage GGR rule files. Enabled files are included in the export for signing and deploying to agents.
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <button className={control} disabled={busy || !rules} onClick={() => filePicker.current.click()}>Import files</button>
          <button className={control} disabled={busy || !rules} onClick={() => folderPicker.current.click()}>Import folder</button>
          {enabled > 0 && <a className={control} href="/api/rules/enabled.ggr" download>Export enabled ({enabled})</a>}
          <button className={control} type="button" disabled={busy || !enabled} onClick={sign}>
            Sign enabled ({enabled})
          </button>
          <input ref={filePicker} type="file" hidden multiple accept=".ggr" onChange={load} />
          <input ref={folderPicker} type="file" hidden webkitdirectory="" onChange={load} />
        </div>
      </header>
      {error && <div className="whitespace-pre-wrap" role="alert"><ErrorNote>{error}</ErrorNote></div>}
      {notice && <p role="status" className="text-sm text-emerald-300">{notice}</p>}
      <nav aria-label="Rules sections" className="flex gap-2 border-b border-surface-700 pb-2">
        {Object.entries({ library: "Rule library", packs: "Signing history", exceptions: "Alert exceptions" }).map(([id, label]) => (
          <button key={id} type="button" className={control + (tab === id ? " border-brand-500 text-brand-400" : "")}
            aria-pressed={tab === id} onClick={async () => {
              setTab(id);
              if (id === "exceptions") {
                try { setExceptions((await api.get("/api/alert-exceptions")).exceptions); }
                catch (err) { setError(err.message); }
              }
            }}>{label}</button>
        ))}
      </nav>
      {tab === "library" && (!rules ? (!error && <Spinner />) : (
        <div className="grid min-w-0 gap-4 xl:grid-cols-[minmax(0,1.15fr)_minmax(0,1fr)]">
          <Panel title="Rule files" subtitle={`${visible.length} of ${rules.length} files`}
            action={<button className={control} disabled={busy} onClick={() => select(draft())}>New rule</button>}>
            <div className="grid gap-2 border-b border-surface-700 p-3 sm:grid-cols-[minmax(0,1fr)_auto_auto]">
              <input className={input} aria-label="Search rule files" placeholder="Search name or rule identifier"
                value={search} onChange={(event) => setSearch(event.target.value)} />
              <select className={input} aria-label="Rule origin" value={originFilter}
                onChange={(event) => setOriginFilter(event.target.value)}>
                <option value="">All origins</option>
                {Object.entries(origins).map(([key, label]) => <option key={key} value={key}>{label}</option>)}
              </select>
              <select className={input} aria-label="Rule status" value={statusFilter}
                onChange={(event) => setStatusFilter(event.target.value)}>
                <option value="">All statuses</option><option value="enabled">Enabled</option>
                <option value="disabled">Disabled</option>
              </select>
            </div>
            <div className="grid gap-2 border-b border-surface-700 p-3 sm:grid-cols-3">
              {[["sensor", ["file", "process", "network"]], ["severity", ["info", "low", "medium", "high", "critical"]]].map(([key, choices]) => (
                <select key={key} aria-label={key} className={input} value={metadataFilter[key]}
                  onChange={(event) => setMetadataFilter({ ...metadataFilter, [key]: event.target.value })}>
                  <option value="">Any {key}</option>
                  {choices.map((value) => <option key={value}>{value}</option>)}
                </select>
              ))}
              <input className={input} aria-label="MITRE technique" placeholder="MITRE technique"
                value={metadataFilter.mitre} onChange={(event) => setMetadataFilter({ ...metadataFilter, mitre: event.target.value })} />
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead className="text-xs text-zinc-400">
                  <tr><th scope="col" className="px-3 py-2">Rule file</th><th scope="col" className="px-3 py-2">Origin</th>
                    <th scope="col" className="px-3 py-2">Status</th><th scope="col" className="px-3 py-2">Actions</th></tr>
                </thead>
                <tbody className="divide-y divide-surface-700">
                {visible.map((rule) => (
                  <tr key={rule.id} className={editor.id === rule.id ? "bg-brand-500/10" : "hover:bg-surface-800"}>
                    <td className="min-w-36 px-3 py-2">
                      <button type="button" className="block break-all text-left font-mono text-xs text-brand-400 hover:underline"
                        disabled={busy} aria-pressed={editor.id === rule.id} onClick={() => select(rule)}>{rule.name}</button>
                      <p className="break-all text-xs text-zinc-400">{rule.rule_ids.join(", ")}</p>
                      {[...rule.source.matchAll(/\bid\s+"([^"]+)"/g)].map(([, id]) => ruleStats.has(id) && (
                        <a key={id} href={`/alerts?rule_id=${encodeURIComponent(id)}`} className="block text-xs text-zinc-400 hover:text-brand-400">
                          {id} · {ruleStats.get(id).count} in 7d · {formatTime(ruleStats.get(id).last_match)}
                        </a>
                      ))}
                      {rule.dirty && <span className="mr-2 text-xs text-amber-300">Edited</span>}
                      {rule.update_available && <span className="text-xs text-amber-300">Update available</span>}
                    </td>
                    <td className="px-3 py-2 text-xs text-zinc-300">{origins[rule.origin]}</td>
                    <td className={`px-3 py-2 text-xs ${rule.enabled ? "text-emerald-300" : "text-zinc-400"}`}>
                      {rule.enabled ? "Enabled" : "Disabled"}
                    </td>
                    <td className="px-3 py-2">
                    <div className="flex flex-wrap items-center gap-1">
                    <button type="button" className={control} disabled={busy}
                      aria-label={(rule.enabled ? "Disable " : "Enable ") + rule.name}
                      onClick={() => void update(() => api.patch(`/api/rules/${rule.id}`, { enabled: !rule.enabled }),
                        rule.enabled ? "Rule file disabled." : "Rule file enabled.")}>
                      {rule.enabled ? "Disable" : "Enable"}
                    </button>
                    {(rule.dirty || rule.update_available) && rule.origin !== "custom" && (
                      <button type="button" className={control} disabled={busy}
                        onClick={() => {
                          if (!window.confirm(`Restore the shipped source for ${rule.name}?`)) return;
                          void update(() => api.post(`/api/rules/${rule.id}/reset`, {}), "Shipped source restored.",
                            (items) => {
                              if (editor.id === rule.id) setEditor(items.find((item) => item.id === rule.id));
                            });
                        }}>Reset</button>
                    )}
                    <button type="button" className="rounded-md px-2 py-1.5 text-sm text-zinc-400 hover:bg-red-500/10 hover:text-red-300 disabled:opacity-50" disabled={busy}
                      aria-label={`Delete ${rule.name}`}
                      onClick={() => {
                        if (!window.confirm(`Delete ${rule.name} from the library? Agents keep their currently installed packs.`)) return;
                        void update(() => api.delete(`/api/rules/${rule.id}`), "Rule file deleted.",
                          () => { if (editor.id === rule.id) setEditor(draft()); });
                      }}>Delete</button>
                    </div>
                    </td>
                  </tr>
                ))}
                </tbody>
              </table>
              {!visible.length && <p className="p-4 text-sm text-zinc-400">No rule files match these filters.</p>}
            </div>
          </Panel>
          <Panel title={editor.id ? "Edit rule file" : "New rule file"}>
            <form onSubmit={save} className="space-y-3 p-4">
              <label className="block space-y-1 text-sm text-zinc-300">
                <span>Filename</span>
                <input className={input} required maxLength={128} disabled={busy || Boolean(saved && saved.origin !== "custom")} placeholder="my-rule" value={editor.name}
                  onChange={(event) => setEditor({ ...editor, name: event.target.value })} />
                {editor.name && <p className="text-xs text-zinc-400">
                  {filename ? `Saved as ${filename}` : "Enter a valid rule filename."}
                </p>}
              </label>
              <div className="space-y-1 text-sm text-zinc-300">
                <label htmlFor="ggr-source">GGR source</label>
                <GgrEditor id="ggr-source" className={input + " min-h-72 resize-y font-mono"} required rows={16} spellCheck={false} disabled={busy}
                  value={editor.source} onChange={(source) => setEditor({ ...editor, source })} />
              </div>
              {saved && saved.origin !== "custom" && (
                <button type="button" className={control} onClick={async () => {
                  if (original) { setOriginal(null); return; }
                  try { setOriginal({ id: saved.id, ...(await api.get(`/api/rules/${saved.id}/original`)) }); }
                  catch (err) { setError(err.message); }
                }}>{original?.id === saved.id ? "Hide shipped comparison" : "Compare with shipped"}</button>
              )}
              {original?.id === saved?.id && original && (
                <div className="grid gap-2 sm:grid-cols-2">
                  {[["Shipped", original.source, editor.source], ["Editor", editor.source, original.source]].map(([label, text, other]) => {
                    const otherLines = new Set(other.split("\n"));
                    return <section key={label} className="min-w-0">
                      <h3 className="text-xs text-zinc-400">{label}</h3>
                      <pre className="max-h-64 overflow-auto bg-surface-950 p-2 text-xs">
                        {text.split("\n").map((line, index) => <span key={index}
                          className={otherLines.has(line) ? "" : label === "Shipped" ? "text-red-300" : "text-emerald-300"}>
                          {line + "\n"}
                        </span>)}
                      </pre>
                    </section>;
                  })}
                </div>
              )}
              <button className={control + " border-brand-500/60"} disabled={busy || !dirty || !filename}>Validate and save</button>
            </form>
          </Panel>
        </div>
      ))}
      {tab === "packs" && !signing?.packs.length && <p className="text-sm text-zinc-400">No signed rule packs yet.</p>}
      {tab === "packs" && signing?.packs.length > 0 && (
        <Panel title="Signed rule packs" action={<a className={control} href="/api/rules/public.key" download>Public key</a>}>
          <ul className="divide-y divide-surface-700 px-4">
            {signing.packs.slice(0, 1).map((pack, index) => (
              <li key={pack.id} className="flex flex-wrap items-center justify-between gap-2 py-2 text-sm text-zinc-300">
                <span>{pack.identifier} · Revision {pack.revision} · {pack.signer} · {pack.created}</span>
                <span className="text-xs text-zinc-400">
                  {fleet.filter((agent) => agent.pack_revision === pack.revision && agent.pack_hash === pack.library_hash).length}
                  {" of "}{fleet.length} agents report this pack
                </span>
                {index === 0 && signing.current_hash !== pack.library_hash && (
                  <span className="text-amber-300">Enabled rules changed since signing</span>
                )}
                <a className={control} href={`/api/rules/packs/${pack.id}/download`} download>Download pack</a>
              </li>
            ))}
          </ul>
          {signing.packs.length > 1 && (
            <details className="border-t border-surface-700 px-4 py-3 text-sm">
              <summary className="cursor-pointer text-zinc-400 hover:text-zinc-200">
                Older revisions ({signing.packs.length - 1})
              </summary>
              <ul className="mt-2 divide-y divide-surface-700">
                {signing.packs.slice(1).map((pack) => (
                  <li key={pack.id} className="flex flex-wrap items-center justify-between gap-2 py-2 text-zinc-300">
                    <span>Revision {pack.revision} · {pack.created}</span>
                    <a className={control} href={`/api/rules/packs/${pack.id}/download`} download>Download pack</a>
                  </li>
                ))}
              </ul>
            </details>
          )}
        </Panel>
      )}
      {tab === "exceptions" && (
        <Panel title="Alert exceptions" subtitle="Create exceptions from an alert.">
          {!exceptions.length && <p className="p-4 text-sm text-zinc-400">No exceptions recorded.</p>}
          <ul className="divide-y divide-surface-700 px-4">
            {exceptions.map((item) => (
              <li key={item.id} className="flex flex-wrap items-center justify-between gap-2 py-3 text-sm">
                <div>
                  <p>{item.rule_id} · {item.host_id} · {item.scope} {item.value}</p>
                  <p className="text-xs text-zinc-400">{item.reason} · {item.expires_at > Date.now() ? "Expires" : "Expired"} {formatTime(item.expires_at)}</p>
                </div>
                <button type="button" className={control} onClick={async () => {
                  if (!window.confirm("Remove this alert exception?")) return;
                  try {
                    await api.delete(`/api/alert-exceptions/${item.id}`);
                    setExceptions((items) => items.filter((entry) => entry.id !== item.id));
                  } catch (err) { setError(err.message); }
                }}>Remove</button>
              </li>
            ))}
          </ul>
        </Panel>
      )}
    </div>
  );
}
