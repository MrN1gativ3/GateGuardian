import { useRef, useState } from "react";
import { completionsAt } from "../lib/ggrCompletion.js";

export default function GgrEditor({ value, onChange, ...props }) {
  const textarea = useRef(null);
  const [completion, setCompletion] = useState(null);
  const [active, setActive] = useState(0);
  const items = completion?.source === value ? completion.items : [];

  function suggest(node) {
    setCompletion(node.selectionStart === node.selectionEnd
      ? { ...completionsAt(node.value, node.selectionStart), source: node.value } : null);
    setActive(0);
  }

  function insert(item) {
    const { replaceStart, replaceEnd } = completion;
    onChange(value.slice(0, replaceStart) + item + value.slice(replaceEnd));
    setCompletion(null);
    requestAnimationFrame(() => {
      const caret = replaceStart + item.length - Number(item === '""');
      textarea.current?.setSelectionRange(caret, caret);
    });
  }

  return (
    <div>
      <textarea {...props} ref={textarea} value={value} aria-describedby="ggr-completion"
        onBlur={() => setCompletion(null)} onClick={() => setCompletion(null)}
        onChange={(event) => { onChange(event.target.value); suggest(event.target); }}
        onKeyDown={(event) => {
          if ((event.ctrlKey || event.metaKey) && event.code === "Space") {
            event.preventDefault();
            suggest(event.currentTarget);
          } else if (items.length && ["ArrowDown", "ArrowUp", "Enter", "Tab", "Escape"].includes(event.key)) {
            if (event.key === "Tab" && event.shiftKey) return;
            event.preventDefault();
            if (event.key === "Escape") setCompletion(null);
            else if (event.key === "Enter" || event.key === "Tab") insert(items[active]);
            else setActive((active + (event.key === "ArrowDown" ? 1 : items.length - 1)) % items.length);
          } else if (["ArrowLeft", "ArrowRight", "Home", "End", "PageUp", "PageDown"].includes(event.key)) {
            setCompletion(null);
          }
        }} />
      <p id="ggr-completion" className="text-xs text-zinc-400">Ctrl+Space for suggestions.</p>
      {items.length > 0 && (
        <div className="flex flex-wrap gap-1 rounded border border-surface-600 p-2" aria-label="GGR suggestions">
          {items.map((item, index) => (
            <button key={item} type="button" tabIndex={-1}
              className={`rounded px-2 py-1 font-mono text-xs ${index === active ? "bg-brand-500/20 text-brand-400" : "text-zinc-300"}`}
              onMouseDown={(event) => event.preventDefault()} onClick={() => insert(item)}>
              {item}
            </button>
          ))}
          <span className="sr-only" role="status">{items[active]}</span>
        </div>
      )}
    </div>
  );
}
