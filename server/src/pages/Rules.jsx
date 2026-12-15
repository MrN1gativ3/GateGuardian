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
  const [rules, setRules] = useState(null);
  const [editor, setEditor] = useState(draft);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState(false);
  const filePicker = useRef(null);
  const folderPicker = useRef(null);
  const saved = rules?.find((rule) => rule.id === editor.id);
  const dirty = (saved?.name ?? "") !== editor.name || (saved?.source ?? starter) !== editor.source;

  useEffect(() => {
    api.get("/api/rules").then((data) => setRules(data.rules)).catch((err) => setError(err.message));
  }, []);

  function select(rule) {
    if (!dirty || window.confirm("Discard unsaved editor changes?")) setEditor(rule);
  }

  async function update(work, message, onSuccess) {
    setBusy(true);
    setError("");
    setNotice("");
    try {
      const result = await work();
      setRules(result.rules);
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
        name: file.name, source: await file.text(),
      })));
      return api.post("/api/rules/import", { files: entries });
    }, `Imported ${files.length} ${files.length === 1 ? "file" : "files"} as disabled.`);
  }

  function save(event) {
    event.preventDefault();
    const file = { name: editor.name, source: editor.source };
    void update(() => editor.id ? api.patch(`/api/rules/${editor.id}`, file) :
      api.post("/api/rules/import", { files: [file] }), "Rule file saved.", (items) => {
      setEditor(items.find((item) => item.name === file.name));
    });
  }

  const enabled = rules?.filter((rule) => rule.enabled).length ?? 0;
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
          <input ref={filePicker} type="file" hidden multiple accept=".ggr" onChange={load} />
          <input ref={folderPicker} type="file" hidden webkitdirectory="" onChange={load} />
        </div>
      </header>
      {error && <div className="whitespace-pre-wrap" role="alert"><ErrorNote>{error}</ErrorNote></div>}
      {notice && <p role="status" className="text-sm text-emerald-300">{notice}</p>}
      {!rules ? (!error && <Spinner />) : (
        <div className="grid min-w-0 gap-4 lg:grid-cols-[minmax(15rem,1fr)_minmax(0,2fr)]">
          <Panel title="Rule files">
            <div className="space-y-3 p-4">
              <button className={control} disabled={busy} onClick={() => select(draft())}>New rule</button>
              {!rules.length && <p className="text-sm text-zinc-400">No custom rule files yet.</p>}
              <ul className="divide-y divide-surface-700">
                {rules.map((rule) => (
                  <li key={rule.id} className="flex flex-wrap items-center justify-between gap-2 py-2">
                    <div className="min-w-0">
                      <button type="button" className="block break-all text-left font-mono text-sm text-brand-400 hover:underline"
                        disabled={busy} aria-pressed={editor.id === rule.id} onClick={() => select(rule)}>
                        {rule.name}
                      </button>
                      <span className="text-xs text-zinc-400">{rule.enabled ? "Enabled" : "Disabled"}</span>
                    </div>
                    <button type="button" className={control} disabled={busy}
                      aria-label={(rule.enabled ? "Disable " : "Enable ") + rule.name}
                      onClick={() => void update(() => api.patch(`/api/rules/${rule.id}`, { enabled: !rule.enabled }),
                        rule.enabled ? "Rule file disabled." : "Rule file enabled.")}>
                      {rule.enabled ? "Disable" : "Enable"}
                    </button>
                  </li>
                ))}
              </ul>
            </div>
          </Panel>
          <Panel title={editor.id ? "Edit rule file" : "New rule file"}>
            <form onSubmit={save} className="space-y-3 p-4">
              <label className="block space-y-1 text-sm text-zinc-300">
                <span>Filename</span>
                <input className={input} required maxLength={128} disabled={busy} placeholder="my-rule.ggr" value={editor.name}
                  onChange={(event) => setEditor({ ...editor, name: event.target.value })} />
              </label>
              <label className="block space-y-1 text-sm text-zinc-300">
                <span>GGR source</span>
                <textarea className={input + " min-h-72 resize-y font-mono"} required rows={16} spellCheck={false} disabled={busy}
                  value={editor.source} onChange={(event) => setEditor({ ...editor, source: event.target.value })} />
              </label>
              <button className={control + " border-brand-500/60"} disabled={busy || !dirty}>Validate and save</button>
            </form>
          </Panel>
        </div>
      )}
    </div>
  );
}
