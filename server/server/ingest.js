// Agent ingest API.
//
// This is the contract endpoint agents running on other machines POST to.
// Authentication: `Authorization: Bearer <token>` where the token was created
// by an administrator in the dashboard (Agents page).
//
//   POST /api/v1/ingest/alerts   batch of detection alerts (JSON or raw lines)
//   POST /api/v1/ingest/health   agent heartbeat + sensor/resource status
//
// Alerts may be supplied either pre-parsed (objects) or as the raw
// line-oriented records the loader prints (`KEY=[value]` pairs). Raw lines are
// parsed here so agents can forward loader output without reimplementing it.
// Duplicate deliveries are dropped by a deterministic dedup hash.

import { createHash, timingSafeEqual } from "node:crypto";
import { transaction } from "./db.js";

const SEVERITIES = new Set(["info", "low", "medium", "high", "critical"]);
const HOST_ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;

// Parse `KEY=[value]` records as printed by agent/loader/alerts.c.
// Values may contain escaped bytes (\xNN) but never an unescaped ']'.
export function parseAlertLine(line) {
  const out = {};
  const typeMatch = /^(ALERT|RULE_MATCH)\s/.exec(line);
  if (!typeMatch) return null;
  out.record_type = typeMatch[1];
  const re = / ([A-Z0-9_]+)=\[([^\]]*)\]/g;
  let m;
  while ((m = re.exec(line)) !== null) out[m[1]] = unescapeValue(m[2]);
  return Object.keys(out).length > 1 ? out : null;
}

function unescapeValue(value) {
  if (!value.includes("\\")) return value;
  return value.replace(/\\x([0-9a-fA-F]{2})/g, (_, hex) =>
    String.fromCharCode(parseInt(hex, 16))
  );
}

// Normalize one alert record (parsed object or raw line) into the DB row shape.
function normalizeAlert(rec, host, nowMs) {
  const ruleId = rec.RULE_ID ?? rec.rule_id ?? "";
  if (!ruleId) return null;
  const severity = String(rec.SEVERITY ?? rec.severity ?? "info").toLowerCase();
  const evidence = [];
  const count = Number(rec.EVIDENCE_COUNT ?? 0);
  for (let i = 1; i <= count && i <= 64; i++) {
    const loc = rec[`EVIDENCE_${i}`];
    if (loc) evidence.push({ index: i, location: loc });
  }
  const steps = [];
  const stepCount = Number(rec.SEQUENCE_STEPS ?? 0);
  for (let i = 1; i <= stepCount && i <= 32; i++) {
    const ns = rec[`STEP_${i}_NS`];
    if (ns !== undefined && String(ns) !== "" && String(ns) !== "0") {
      steps.push({ index: i, monotonic_ns: String(ns) });
    }
  }
  const monotonicNs = String(rec.MONOTONIC_NS ?? rec.monotonic_ns ?? "");
  const eventId = String(rec.EVENT_ID ?? rec.event_id ?? "");
  const raw = String(rec.raw ?? "");
  // A monotonic timestamp is unique only within one boot. An explicit event
  // ID may stand alone; otherwise the sender must provide its boot identity.
  if (!eventId && (!monotonicNs || !host.boot_id)) return null;
  const recordBootId = String(rec.BOOT_ID ?? rec.boot_id ?? "");
  if (recordBootId && recordBootId !== host.boot_id) return null;

  // Wall-clock: prefer an explicit agent timestamp, else use receipt time.
  // Monotonic-to-wall mapping is done agent-side when available.
  const mappedTs = Number(rec.WALL_MS ?? rec.wall_ms ?? rec.ts);
  const ts = Number.isFinite(mappedTs) && mappedTs > 0 ? Math.trunc(mappedTs) : nowMs;

  const fields = {};
  for (const [k, v] of Object.entries(rec)) {
    if (!/^[A-Z0-9_]+$/.test(k) || k.startsWith("EVIDENCE_") || k.startsWith("STEP_")) continue;
    fields[k] = v;
  }

  return {
    dedup_hash: dedupHash(host.host_id, host.boot_id, eventId, monotonicNs, ruleId,
                          String(rec.PROCESS_START_NS ?? ""), String(rec.TGID ?? ""), raw),
    host_id: host.host_id,
    hostname: host.hostname,
    ts,
    monotonic_ns: monotonicNs,
    received_at: nowMs,
    rule_id: ruleId,
    rule_name: rec.RULE ?? rec.rule_name ?? ruleId,
    severity: SEVERITIES.has(severity) ? severity : "info",
    confidence: String(rec.CONFIDENCE ?? "medium").toLowerCase(),
    author: rec.AUTHOR ?? "",
    action_alert: Number(rec.ACTION_ALERT ?? 1),
    action_block: Number(rec.ACTION_BLOCK ?? 0),
    source: rec.SOURCE ?? "",
    operation: rec.OPERATION ?? "",
    outcome: rec.OUTCOME ?? "",
    comm: rec.COMM ?? "",
    tgid: Number(rec.TGID ?? 0),
    // ns values exceed Number.MAX_SAFE_INTEGER — keep them as strings end to
    // end. Agents should send them as JSON strings to avoid precision loss.
    process_start_ns: String(rec.PROCESS_START_NS ?? ""),
    pack_revision: Number(rec.PACK_REVISION ?? 0),
    pack_hash: rec.PACK_HASH ?? "",
    evidence: JSON.stringify(evidence),
    steps: JSON.stringify(steps),
    fields: JSON.stringify(fields),
    raw,
  };
}

// Retries may re-serialize a line differently (extra fields, whitespace), so
// dedup keys on event identity rather than raw text: host + rule + monotonic
// timestamp + process lifetime + thread. Monotonic clock resets on reboot are
// covered by the agent's host/boot identity.
function dedupHash(hostId, bootId, eventId, monotonicNs, ruleId, processStartNs, tgid, raw) {
  const identity = eventId || (monotonicNs
    ? `${bootId}|${monotonicNs}|${ruleId}|${processStartNs}|${tgid}`
    : raw);
  return createHash("sha256").update(`${hostId}|${identity}`).digest("hex");
}

// --- token auth -------------------------------------------------------------

export function authenticateAgent(db, req) {
  const header = req.headers.authorization || "";
  if (!header.startsWith("Bearer ")) return null;
  const token = header.slice(7).trim();
  const dot = token.indexOf(".");
  if (dot <= 0) return null;
  const tokenId = token.slice(0, dot);
  const secret = token.slice(dot + 1);
  const row = db
    .prepare("SELECT * FROM agent_tokens WHERE token_id = ? AND revoked_at IS NULL")
    .get(tokenId);
  if (!row) return null;
  const hash = createHash("sha256").update(secret).digest();
  const expected = Buffer.from(row.hash, "hex");
  if (hash.length !== expected.length || !timingSafeEqual(hash, expected)) return null;
  return row;
}

function claimAgent(db, token, hostId, hostname, nowMs) {
  if (token.agent_id) {
    const agent = db.prepare("SELECT id, host_id FROM agents WHERE id = ?").get(token.agent_id);
    if (!agent || agent.host_id !== hostId) throw new Error("HOST_BINDING");
    return agent.id;
  }

  // A fresh token may enroll a fresh host only. Existing hosts require a
  // token that an administrator has explicitly associated with that agent.
  if (db.prepare("SELECT id FROM agents WHERE host_id = ?").get(hostId)) {
    throw new Error("HOST_BINDING");
  }
  const result = db.prepare(
    "INSERT INTO agents (host_id, hostname, first_seen_at, last_seen_at) VALUES (?, ?, ?, ?)"
  ).run(hostId, hostname || hostId, nowMs, nowMs);
  const agentId = Number(result.lastInsertRowid);
  const bound = db.prepare(
    "UPDATE agent_tokens SET agent_id = ? WHERE id = ? AND agent_id IS NULL"
  ).run(agentId, token.id);
  if (Number(bound.changes) !== 1) throw new Error("HOST_BINDING");
  return agentId;
}

// --- route registration -----------------------------------------------------

export function registerIngestRoutes(app, db, audit) {
  // Heartbeat: upserts agent identity + latest health sample.
  app.post("/api/v1/ingest/health", async (req, reply) => {
    const token = authenticateAgent(db, req);
    if (!token) return reply.code(401).send({ error: "invalid agent token" });

    const b = req.body || {};
    const hostId = String(b.host_id || "");
    if (!HOST_ID.test(hostId)) return reply.code(400).send({ error: "invalid host_id" });
    const nowTs = Date.now();
    let agentId;
    try {
      agentId = transaction(db, () => {
        const claimed = claimAgent(db, token, hostId, String(b.hostname ?? "").slice(0, 255), nowTs);
      db.prepare(
        `UPDATE agents SET hostname=?, agent_version=?, rule_version=?, pack_revision=?,
           pack_hash=?, uptime_s=?, cpu_pct=?, mem_rss_bytes=?, event_rate=?, drops_total=?,
           sensors=?, last_error=?, last_seen_at=? WHERE id=?`
      ).run(
        String(b.hostname ?? "").slice(0, 255),
        String(b.agent_version ?? "").slice(0, 64),
        String(b.rule_version ?? "").slice(0, 64),
        Number(b.pack_revision ?? 0),
        String(b.pack_hash ?? "").slice(0, 128),
        Number(b.uptime_s ?? 0),
        Number(b.cpu_pct ?? 0),
        Number(b.mem_rss_bytes ?? 0),
        Number(b.event_rate ?? 0),
        Number(b.drops_total ?? 0),
        JSON.stringify(Array.isArray(b.sensors) ? b.sensors.slice(0, 32) : []),
        String(b.last_error ?? "").slice(0, 1024),
        nowTs,
        claimed
      );
        return claimed;
      });
    } catch (error) {
      if (error.message === "HOST_BINDING") {
        return reply.code(403).send({ error: "agent token is not authorized for this host" });
      }
      throw error;
    }
    return { ok: true, agent_id: agentId };
  });

  // Alerts: accepts { alerts: [...] } where items are raw loader lines
  // (strings) or already-parsed objects, plus optional host metadata.
  app.post("/api/v1/ingest/alerts", async (req, reply) => {
    const token = authenticateAgent(db, req);
    if (!token) return reply.code(401).send({ error: "invalid agent token" });

    const b = req.body || {};
    // text/plain batches carry identity in query params instead of a JSON body.
    const hostId = String(b.host_id || req.query.host_id || "");
    const hostname = String(b.hostname || req.query.hostname || "").slice(0, 255);
    const bootId = String(b.boot_id || req.query.boot_id || "");
    if (!HOST_ID.test(hostId)) return reply.code(400).send({ error: "invalid host_id" });
    if (bootId && !HOST_ID.test(bootId)) {
      return reply.code(400).send({ error: "invalid boot_id" });
    }
    const list = Array.isArray(b.alerts) ? b.alerts.slice(0, 1000) : null;
    if (!list) return reply.code(400).send({ error: "alerts array required" });

    let agentId;
    try {
      agentId = transaction(db, () => claimAgent(db, token, hostId, hostname, Date.now()));
    } catch (error) {
      if (error.message === "HOST_BINDING") {
        return reply.code(403).send({ error: "agent token is not authorized for this host" });
      }
      throw error;
    }

    const host = { host_id: hostId, hostname, boot_id: bootId };
    const nowMs = Date.now();
    const insert = db.prepare(
      `INSERT OR IGNORE INTO alerts
       (dedup_hash, agent_id, host_id, hostname, ts, monotonic_ns, received_at, rule_id,
        rule_name, severity, confidence, author, action_alert, action_block, source,
        operation, outcome, comm, tgid, process_start_ns, pack_revision, pack_hash,
        evidence, steps, fields, raw, updated_at)
       VALUES (@dedup_hash, @agent_id, @host_id, @hostname, @ts, @monotonic_ns, @received_at,
        @rule_id, @rule_name, @severity, @confidence, @author, @action_alert, @action_block,
        @source, @operation, @outcome, @comm, @tgid, @process_start_ns, @pack_revision,
        @pack_hash, @evidence, @steps, @fields, @raw, @received_at)`
    );

    let accepted = 0;
    let duplicates = 0;
    let rejected = 0;
    transaction(db, () => {
      for (const item of list) {
        let parsed = null;
        let raw = "";
        if (typeof item === "string") {
          raw = item;
          parsed = parseAlertLine(item);
        } else if (item && typeof item === "object") {
          parsed = item;
          raw = item.raw ?? "";
        }
        if (!parsed) continue;
        const row = normalizeAlert({ ...parsed, raw }, host, nowMs);
        if (!row) {
          rejected++;
          continue;
        }
        row.agent_id = agentId;
        const res = insert.run(row);
        if (Number(res.changes) > 0) accepted++;
        else duplicates++;
      }
      if (agentId) {
        db.prepare("UPDATE agents SET last_seen_at = ? WHERE id = ?").run(nowMs, agentId);
      }
    });

    if (accepted > 0) {
      req.user = { id: null, username: `agent:${token.token_id}` };
      audit(db, req, "ingest.alerts", hostId,
        `accepted=${accepted} dup=${duplicates} rejected=${rejected}`);
    }
    return { ok: true, accepted, duplicates, rejected };
  });
}
