// Shared UI primitives: severity/status badges, stat cards, panels.

export const SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"];

export function SeverityBadge({ severity, count }) {
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded px-2 py-0.5 text-xs font-semibold uppercase tracking-wide sev-${severity}`}
      style={{ background: "color-mix(in srgb, currentColor 14%, transparent)" }}
    >
      <span className="h-1.5 w-1.5 rounded-full bg-current" />
      {severity}
      {count !== undefined && <span className="opacity-70">{count}</span>}
    </span>
  );
}

const STATUS_STYLE = {
  open: "bg-amber-500/15 text-amber-300",
  acknowledged: "bg-sky-500/15 text-sky-300",
  closed: "bg-zinc-500/15 text-zinc-400",
};

export function StatusBadge({ status }) {
  return (
    <span className={`rounded px-2 py-0.5 text-xs font-medium ${STATUS_STYLE[status] || STATUS_STYLE.open}`}>
      {status}
    </span>
  );
}

const CLASS_STYLE = {
  pending: "bg-zinc-500/15 text-zinc-400",
  true_positive: "bg-red-500/15 text-red-300",
  false_positive: "bg-emerald-500/15 text-emerald-300",
  benign: "bg-teal-500/15 text-teal-300",
};

export function ClassificationBadge({ value }) {
  if (!value || value === "pending") return null;
  return (
    <span className={`rounded px-2 py-0.5 text-xs font-medium ${CLASS_STYLE[value]}`}>
      {value.replace("_", " ")}
    </span>
  );
}

const HEALTH_STYLE = {
  healthy: "bg-emerald-500/15 text-emerald-300",
  degraded: "bg-amber-500/15 text-amber-300",
  offline: "bg-red-500/15 text-red-300",
};

export function HealthBadge({ status }) {
  return (
    <span className={`inline-flex items-center gap-1.5 rounded px-2 py-0.5 text-xs font-medium ${HEALTH_STYLE[status]}`}>
      <span className="h-1.5 w-1.5 rounded-full bg-current" />
      {status}
    </span>
  );
}

export function Panel({ title, subtitle, action, children, className = "" }) {
  return (
    <section
      className={`rounded-lg border border-surface-700 bg-surface-900 ${className}`}
    >
      {(title || action) && (
        <header className="flex items-center justify-between border-b border-surface-700 px-4 py-3">
          <div>
            <h2 className="text-sm font-semibold text-zinc-200">{title}</h2>
            {subtitle && <p className="text-xs text-zinc-500">{subtitle}</p>}
          </div>
          {action}
        </header>
      )}
      {children}
    </section>
  );
}

export function StatCard({ label, value, sub, tone = "default" }) {
  const tones = {
    default: "text-zinc-100",
    critical: "text-brand-400",
    warning: "text-amber-300",
    ok: "text-emerald-300",
    muted: "text-zinc-400",
  };
  return (
    <div className="rounded-lg border border-surface-700 bg-surface-900 px-4 py-3">
      <div className="text-xs font-medium uppercase tracking-wide text-zinc-500">
        {label}
      </div>
      <div className={`mt-1 text-2xl font-bold tabular-nums ${tones[tone]}`}>{value}</div>
      {sub && <div className="mt-0.5 text-xs text-zinc-500">{sub}</div>}
    </div>
  );
}

export function EmptyState({ title, hint }) {
  return (
    <div className="px-4 py-10 text-center">
      <div className="text-sm font-medium text-zinc-400">{title}</div>
      {hint && <div className="mt-1 text-xs text-zinc-600">{hint}</div>}
    </div>
  );
}

export function Spinner() {
  return (
    <div className="flex justify-center py-10">
      <div className="h-6 w-6 animate-spin rounded-full border-2 border-surface-600 border-t-brand-500" />
    </div>
  );
}

export function ErrorNote({ children }) {
  return (
    <div className="rounded border border-red-500/30 bg-red-500/10 px-3 py-2 text-sm text-red-300">
      {children}
    </div>
  );
}
