// SQLite storage for the GateGuardian central server.
//
// Uses the built-in node:sqlite driver so the server has no native
// dependencies. One file database, WAL mode, safe for a single-machine
// deployment with concurrent readers.

import { DatabaseSync } from "node:sqlite";
import { chmodSync, existsSync, lstatSync, mkdirSync } from "node:fs";
import { dirname } from "node:path";

const SCHEMA = `
CREATE TABLE IF NOT EXISTS users (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  username      TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  role          TEXT NOT NULL CHECK (role IN ('viewer','analyst','admin')),
  created_at    INTEGER NOT NULL,
  disabled      INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS sessions (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  token_hash TEXT NOT NULL UNIQUE,
  user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);

-- One row per enrolled agent (endpoint host).
CREATE TABLE IF NOT EXISTS agents (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  host_id       TEXT NOT NULL UNIQUE,   -- stable host identity reported by agent
  hostname      TEXT NOT NULL DEFAULT '',
  display_name  TEXT NOT NULL DEFAULT '',
  first_seen_at INTEGER NOT NULL,
  last_seen_at  INTEGER NOT NULL,
  agent_version TEXT NOT NULL DEFAULT '',
  rule_version  TEXT NOT NULL DEFAULT '',
  pack_revision INTEGER NOT NULL DEFAULT 0,
  pack_hash     TEXT NOT NULL DEFAULT '',
  -- latest health sample
  uptime_s      INTEGER NOT NULL DEFAULT 0,
  cpu_pct       REAL NOT NULL DEFAULT 0,
  mem_rss_bytes INTEGER NOT NULL DEFAULT 0,
  event_rate    REAL NOT NULL DEFAULT 0,
  drops_total   INTEGER NOT NULL DEFAULT 0,
  sensors       TEXT NOT NULL DEFAULT '[]',  -- JSON array of sensor status objects
  last_error    TEXT NOT NULL DEFAULT ''
);

-- Bearer tokens agents use to authenticate to the ingest API.
CREATE TABLE IF NOT EXISTS agent_tokens (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  token_id   TEXT NOT NULL UNIQUE,   -- public token id (looks up the row)
  hash       TEXT NOT NULL,          -- sha256 of the secret part
  name       TEXT NOT NULL,
  agent_id   INTEGER REFERENCES agents(id) ON DELETE SET NULL, -- NULL = unassigned
  created_at INTEGER NOT NULL,
  created_by INTEGER REFERENCES users(id),
  revoked_at INTEGER
);

CREATE TABLE IF NOT EXISTS enrollment_tokens (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  token_id    TEXT NOT NULL UNIQUE,
  hash        TEXT NOT NULL,
  name        TEXT NOT NULL,
  group_name  TEXT NOT NULL DEFAULT '',
  created_at  INTEGER NOT NULL,
  expires_at  INTEGER NOT NULL,
  created_by  INTEGER REFERENCES users(id),
  consumed_at INTEGER,
  agent_id    INTEGER REFERENCES agents(id)
);

CREATE TABLE IF NOT EXISTS agent_certificates (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  agent_id    INTEGER NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
  serial      TEXT NOT NULL UNIQUE,
  fingerprint TEXT NOT NULL UNIQUE,
  issued_at   INTEGER NOT NULL,
  expires_at  INTEGER NOT NULL,
  revoked_at  INTEGER
);

CREATE TABLE IF NOT EXISTS alerts (
  id               INTEGER PRIMARY KEY AUTOINCREMENT,
  dedup_hash       TEXT NOT NULL UNIQUE, -- prevents duplicate delivery on retry
  agent_id         INTEGER REFERENCES agents(id),
  host_id          TEXT NOT NULL DEFAULT '',
  hostname         TEXT NOT NULL DEFAULT '',
  ts               INTEGER NOT NULL,     -- wall clock ms (agent clock, fall back to receipt)
  monotonic_ns     TEXT NOT NULL DEFAULT '', -- TEXT: ns values exceed safe integer range
  received_at      INTEGER NOT NULL,
  rule_id          TEXT NOT NULL,
  rule_name        TEXT NOT NULL DEFAULT '',
  severity         TEXT NOT NULL CHECK (severity IN ('info','low','medium','high','critical')),
  confidence       TEXT NOT NULL DEFAULT 'medium',
  author           TEXT NOT NULL DEFAULT '',
  action_alert     INTEGER NOT NULL DEFAULT 0,
  action_block     INTEGER NOT NULL DEFAULT 0,
  source           TEXT NOT NULL DEFAULT '',  -- file|process|network
  operation        TEXT NOT NULL DEFAULT '',
  outcome          TEXT NOT NULL DEFAULT '',
  comm             TEXT NOT NULL DEFAULT '',
  tgid             INTEGER NOT NULL DEFAULT 0,
  -- nanosecond timestamps stored as TEXT: they exceed Number.MAX_SAFE_INTEGER,
  -- and node:sqlite refuses to return out-of-range integers to JS.
  process_start_ns TEXT NOT NULL DEFAULT '',
  pack_revision    INTEGER NOT NULL DEFAULT 0,
  pack_hash        TEXT NOT NULL DEFAULT '',
  evidence         TEXT NOT NULL DEFAULT '[]', -- JSON: matched conditions w/ source locations
  steps            TEXT NOT NULL DEFAULT '[]', -- JSON: sequence step timestamps
  fields           TEXT NOT NULL DEFAULT '{}', -- JSON: any other parsed fields
  raw              TEXT NOT NULL DEFAULT '',   -- original line for export/debug
  -- triage
  status           TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open','acknowledged','closed')),
  classification   TEXT NOT NULL DEFAULT 'pending'
                   CHECK (classification IN ('pending','true_positive','false_positive','benign')),
  assignee_id      INTEGER REFERENCES users(id),
  updated_at       INTEGER NOT NULL,
  updated_by       INTEGER
);
CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(ts DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_agent ON alerts(agent_id, ts DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity, ts DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status, ts DESC);

CREATE TABLE IF NOT EXISTS alert_exceptions (
  id INTEGER PRIMARY KEY,
  rule_id TEXT NOT NULL,
  host_id TEXT NOT NULL,
  scope TEXT NOT NULL CHECK(scope IN ('host','path','user')),
  value TEXT NOT NULL,
  reason TEXT NOT NULL,
  expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_alert_exceptions_lookup ON alert_exceptions(rule_id,host_id,expires_at);
CREATE TABLE IF NOT EXISTS alert_repeat_receipts (
  dedup_hash TEXT PRIMARY KEY,
  alert_id INTEGER REFERENCES alerts(id) ON DELETE SET NULL,
  received_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_alert_repeat_receipts_alert ON alert_repeat_receipts(alert_id);

CREATE TABLE IF NOT EXISTS event_batches (
  id             INTEGER PRIMARY KEY AUTOINCREMENT,
  agent_id       INTEGER NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
  boot_id        TEXT NOT NULL,
  batch_id       TEXT NOT NULL,
  digest         TEXT NOT NULL,
  first_sequence INTEGER NOT NULL,
  last_sequence  INTEGER NOT NULL,
  record_count   INTEGER NOT NULL,
  received_at    INTEGER NOT NULL,
  UNIQUE(agent_id, batch_id)
);

CREATE TABLE IF NOT EXISTS agent_events (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  agent_id     INTEGER NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
  host_id      TEXT NOT NULL,
  boot_id      TEXT NOT NULL,
  event_id     TEXT NOT NULL,
  sequence     INTEGER NOT NULL,
  record_class TEXT NOT NULL CHECK (record_class IN ('alert','event','health')),
  payload      TEXT NOT NULL,
  received_at  INTEGER NOT NULL,
  UNIQUE(agent_id, event_id),
  UNIQUE(agent_id, boot_id, sequence)
);
CREATE INDEX IF NOT EXISTS idx_agent_events_time ON agent_events(agent_id, received_at);
CREATE INDEX IF NOT EXISTS idx_agent_events_class ON agent_events(record_class, id);
CREATE INDEX IF NOT EXISTS idx_agent_events_retention ON agent_events(received_at, id) WHERE record_class = 'event';

CREATE TABLE IF NOT EXISTS agent_acknowledgements (
  agent_id             INTEGER NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
  boot_id              TEXT NOT NULL,
  acknowledged_sequence INTEGER NOT NULL,
  PRIMARY KEY(agent_id, boot_id)
);

CREATE TABLE IF NOT EXISTS custom_rules (
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  source TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1))
);

CREATE TABLE IF NOT EXISTS agent_state (
  agent_id                    INTEGER PRIMARY KEY REFERENCES agents(id) ON DELETE CASCADE,
  desired_revision            INTEGER NOT NULL DEFAULT 0,
  desired_artifacts           TEXT NOT NULL DEFAULT '{}',
  desired_updated_at          INTEGER NOT NULL DEFAULT 0,
  reported_desired_revision   INTEGER NOT NULL DEFAULT 0,
  reported_revision           INTEGER NOT NULL DEFAULT 0,
  reported_status             TEXT NOT NULL DEFAULT 'pending'
                              CHECK (reported_status IN ('pending','applied','failed')),
  reported_error              TEXT NOT NULL DEFAULT '',
  reported_at                 INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS alert_notes (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  alert_id   INTEGER NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
  user_id    INTEGER NOT NULL REFERENCES users(id),
  body       TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_alert_notes ON alert_notes(alert_id, created_at);

CREATE TABLE IF NOT EXISTS audit_log (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  ts         INTEGER NOT NULL,
  user_id    INTEGER,
  username   TEXT NOT NULL DEFAULT '',
  action     TEXT NOT NULL,
  target     TEXT NOT NULL DEFAULT '',
  detail     TEXT NOT NULL DEFAULT '',
  ip         TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_log(ts DESC);
`;

export function openDb(path) {
  if (path !== ":memory:") {
    // Keep the database, WAL, and SHM private even when the service inherits
    // a permissive shell umask.
    process.umask(0o077);
    const directory = dirname(path);
    if (!existsSync(directory)) mkdirSync(directory, { recursive: true, mode: 0o700 });
    secureStoragePath(directory, "directory", 0o700, false);
    if (existsSync(path)) secureStoragePath(path, "file", 0o600, true);
  }
  const db = new DatabaseSync(path);
  db.exec("PRAGMA journal_mode = WAL;");
  db.exec("PRAGMA foreign_keys = ON;");
  db.exec(SCHEMA);
  if (path !== ":memory:") {
    for (const candidate of [path, `${path}-wal`, `${path}-shm`]) {
      if (existsSync(candidate)) secureStoragePath(candidate, "file", 0o600, true);
    }
  }
  return db;
}

function secureStoragePath(path, kind, mode, repairMode) {
  const status = lstatSync(path);
  const expected = kind === "directory" ? status.isDirectory() : status.isFile();
  const owner = typeof process.geteuid === "function" ? process.geteuid() : status.uid;
  if (!expected || status.isSymbolicLink() || status.uid !== owner ||
      (kind === "file" && status.nlink !== 1)) {
    throw new Error(`unsafe database ${kind}: ${path}`);
  }
  if (kind === "directory" && (status.mode & 0o777) !== mode) {
    throw new Error(`database directory must have mode 0700: ${path}`);
  }
  if (repairMode) chmodSync(path, mode);
}

export function now() {
  return Date.now();
}

// node:sqlite has no built-in transaction helper. Runs fn inside
// BEGIN IMMEDIATE ... COMMIT, rolling back on any throw.
export function transaction(db, fn) {
  db.exec("BEGIN IMMEDIATE");
  try {
    const result = fn();
    db.exec("COMMIT");
    return result;
  } catch (err) {
    try {
      db.exec("ROLLBACK");
    } catch {
      /* connection may already be unwound */
    }
    throw err;
  }
}
