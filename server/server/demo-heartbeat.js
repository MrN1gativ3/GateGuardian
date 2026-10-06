// Demo heartbeat: keeps the seeded demo-* hosts reporting so the fleet pages
// show healthy agents instead of everything timing out to "offline".
// Real agents send their own /api/v1/ingest/health — this is only for the
// seeded demo environment.
//
//   node server/demo-heartbeat.js

import { openDb } from "./db.js";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const DB_PATH = process.env.GG_DB || join(__dirname, "..", "data", "gateguardian.db");
const INTERVAL_MS = 10_000;

const db = openDb(DB_PATH);

function beat() {
  const rows = db.prepare("SELECT id, host_id, event_rate FROM agents WHERE host_id LIKE 'demo-%'").all();
  for (const a of rows) {
    // Jitter the metrics a little so the UI looks alive.
    const rate = Math.max(20, Math.round(a.event_rate * (0.9 + Math.random() * 0.25)));
    db.prepare(
      `UPDATE agents SET last_seen_at = ?, event_rate = ?, cpu_pct = ?,
         mem_rss_bytes = ? WHERE id = ?`
    ).run(
      Date.now(),
      rate,
      Math.round((0.5 + Math.random() * 5) * 10) / 10,
      44 * 1024 * 1024 + Math.floor(Math.random() * 16 * 1024 * 1024),
      a.id
    );
  }
  if (rows.length) {
    process.stdout.write(`\r[demo-heartbeat] refreshed ${rows.length} demo agents ${new Date().toISOString()}   `);
  }
}

beat();
setInterval(beat, INTERVAL_MS);
console.log(`demo heartbeat running against ${DB_PATH} (ctrl-c to stop)`);
