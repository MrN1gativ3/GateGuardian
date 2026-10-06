// Thin API client. Session cookie is sent automatically (same-origin).

async function request(path, options = {}) {
  const res = await fetch(path, {
    headers: options.body ? { "content-type": "application/json" } : {},
    ...options,
    body: options.body ? JSON.stringify(options.body) : undefined,
  });
  if (res.status === 401) {
    // Session expired / not logged in — let the auth layer react.
    const err = new Error("authentication required");
    err.status = 401;
    throw err;
  }
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const err = new Error(data.error || `request failed (${res.status})`);
    err.status = res.status;
    throw err;
  }
  return data;
}

export const api = {
  get: (path) => request(path),
  post: (path, body) => request(path, { method: "POST", body }),
  patch: (path, body) => request(path, { method: "PATCH", body }),
  delete: (path) => request(path, { method: "DELETE" }),
};

// Query-string builder that drops empty values.
export function qs(params) {
  const sp = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v === undefined || v === null || v === "" || (Array.isArray(v) && !v.length)) continue;
    sp.set(k, Array.isArray(v) ? v.join(",") : String(v));
  }
  const s = sp.toString();
  return s ? `?${s}` : "";
}

// --- formatting helpers -----------------------------------------------------

export function timeAgo(ms) {
  if (!ms) return "never";
  const diff = Date.now() - ms;
  if (diff < 0) return "just now";
  const s = Math.floor(diff / 1000);
  if (s < 60) return `${s}s ago`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m ago`;
  const h = Math.floor(m / 60);
  if (h < 24) return `${h}h ago`;
  const d = Math.floor(h / 24);
  return `${d}d ago`;
}

export function formatTime(ms) {
  if (!ms) return "—";
  return new Date(ms).toLocaleString(undefined, {
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

export function formatBytes(n) {
  if (!n) return "—";
  const units = ["B", "KiB", "MiB", "GiB"];
  let i = 0;
  let v = n;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return `${v.toFixed(v < 10 ? 1 : 0)} ${units[i]}`;
}

export function formatRate(n) {
  if (n === undefined || n === null) return "—";
  if (n >= 1000) return `${(n / 1000).toFixed(1)}k/s`;
  return `${Math.round(n)}/s`;
}

// --- monotonic time ---------------------------------------------------------
// The sensors stamp every event with CLOCK_MONOTONIC: nanoseconds elapsed since
// boot. So 301401776793204 is not a date, it is "the host had been up for
// 3d 11h 43m". Reading it raw is impossible, so convert it to a duration, and
// map it back to wall clock using the alert's own pair of clocks.

const NS_PER_MS = 1000000n;

function toNs(value) {
  if (value === undefined || value === null || value === "") return null;
  try {
    const n = BigInt(String(value).trim());
    return n >= 0n ? n : null;
  } catch {
    return null;
  }
}

// Parse as BigInt first: a nanosecond counter passes Number.MAX_SAFE_INTEGER
// after ~104 days of uptime, and Number() would silently round it away.
function nsDeltaMs(from, to) {
  const a = toNs(from);
  const b = toNs(to);
  if (a === null || b === null) return null;
  return Number(b - a) / 1e6;
}

function durationMs(totalMs) {
  const total = Math.floor(totalMs);
  const ms = total % 1000;
  const s = Math.floor(total / 1000) % 60;
  const m = Math.floor(total / 60000) % 60;
  const h = Math.floor(total / 3600000) % 24;
  const d = Math.floor(total / 86400000);
  const parts = [];
  if (d) parts.push(`${d}d`);
  if (d || h) parts.push(`${h}h`);
  if (d || h || m) parts.push(`${m}m`);
  parts.push(`${s}.${String(ms).padStart(3, "0")}s`);
  return parts.join(" ");
}

// "3d 11h 43m 21.776s" for a monotonic reading; null when it is not one.
export function formatSinceBoot(ns) {
  const n = toNs(ns);
  if (n === null) return null;
  return durationMs(Number(n / NS_PER_MS));
}

// Wall clock for any monotonic reading carried by an alert. alert.ts is the
// wall time of alert.monotonic_ns, so shifting by the monotonic delta lands on
// the right instant. The agent posts in ~0.5s batches and the two clocks may
// drift, so this is accurate to about a second — formatTime already stops at
// whole seconds, which is the honest resolution.
export function wallClockAt(alert, ns) {
  if (!alert) return null;
  const delta = nsDeltaMs(alert.monotonic_ns, ns);
  const ts = Number(alert.ts);
  if (delta === null || !Number.isFinite(ts)) return null;
  const wall = ts + delta;
  return Number.isFinite(wall) ? wall : null;
}

// Distance of a reading from the alert's own event time, for ordering steps on
// a timeline: "2.404s before match".
export function offsetFrom(alert, ns) {
  const delta = nsDeltaMs(alert.monotonic_ns, ns);
  if (delta === null) return null;
  const abs = Math.abs(delta);
  if (abs < 1) return "at match";
  const magnitude = durationMs(abs);
  return delta < 0 ? `${magnitude} before match` : `${magnitude} after match`;
}
