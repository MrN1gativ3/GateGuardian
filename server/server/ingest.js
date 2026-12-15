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
const RECORD_CLASSES = new Set(["alert", "event", "health"]);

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
  if (host.boot_id) fields.BOOT_ID = host.boot_id;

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

function prepareAlertInsert(db) {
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
  const receipt = db.prepare("INSERT OR IGNORE INTO alert_repeat_receipts VALUES (?, ?, ?)");
  const exception = db.prepare(`SELECT 1 FROM alert_exceptions WHERE rule_id=? AND host_id=?
    AND expires_at>? AND (scope='host' OR (scope='path' AND value=?) OR (scope='user' AND value=?))
    LIMIT 1`);
  const existing = db.prepare("SELECT 1 FROM alerts WHERE dedup_hash=?");
  const seen = db.prepare("SELECT 1 FROM alert_repeat_receipts WHERE dedup_hash=?");
  const previous = db.prepare(`SELECT id FROM alerts WHERE agent_id=? AND host_id=?
    AND rule_id=? AND source=? AND operation=? AND outcome=? AND pack_hash=? AND pack_revision=?
    AND tgid=? AND process_start_ns=? AND json_extract(fields,'$.BOOT_ID')=?
    AND action_block=0 AND status='open' AND received_at>=? ORDER BY received_at DESC,id DESC LIMIT 1`);
  return { run(row) {
    if (seen.get(row.dedup_hash) || existing.get(row.dedup_hash)) return { changes: 0 };
    const fields = JSON.parse(row.fields);
    if (!row.action_block && exception.get(row.rule_id, row.host_id, row.received_at,
      fields.PROCESS_EXE || fields.PROCESS_PATH || "", fields.USER || "")) {
      return receipt.run(row.dedup_hash, null, row.received_at);
    }
    if (!row.action_block && row.agent_id && fields.BOOT_ID && row.tgid &&
        /^[1-9]\d*$/.test(row.process_start_ns)) {
      const match = previous.get(row.agent_id, row.host_id, row.rule_id, row.source,
        row.operation, row.outcome, row.pack_hash, row.pack_revision, row.tgid,
        row.process_start_ns, fields.BOOT_ID, row.received_at - 60000);
      if (match) return receipt.run(row.dedup_hash, match.id, row.received_at);
    }
    return insert.run(row);
  } };

}

function validateBatch(body) {
  if (body.schema_version !== 1 && body.schema_version !== 2) {
    return "unsupported schema_version";
  }
  if (!HOST_ID.test(String(body.batch_id || ""))) return "invalid batch_id";
  if (!HOST_ID.test(String(body.host_id || ""))) return "invalid host_id";
  if (!HOST_ID.test(String(body.boot_id || ""))) return "invalid boot_id";
  if (!Array.isArray(body.records) || body.records.length < 1 || body.records.length > 1000) {
    return "records must contain between 1 and 1000 items";
  }
  const first = body.first_sequence;
  const last = body.last_sequence;
  if (!Number.isSafeInteger(first) || first < 1 || !Number.isSafeInteger(last) ||
      body.records[0]?.sequence !== first || body.records.at(-1)?.sequence !== last) {
    return "invalid sequence range";
  }
  for (let index = 0; index < body.records.length; index++) {
    const record = body.records[index];
    if (!record || typeof record !== "object" ||
        !HOST_ID.test(String(record.event_id || "")) ||
        !Number.isSafeInteger(record.sequence) ||
        (index > 0 && record.sequence <= body.records[index - 1].sequence) ||
        (body.schema_version === 1 && record.sequence !== first + index) ||
        !RECORD_CLASSES.has(record.record_class) ||
        typeof record.payload !== "string") {
      return `invalid record at index ${index}`;
    }
    if (record.record_class === "alert") {
      const parsed = parseAlertLine(record.payload);
      const host = { host_id: body.host_id, hostname: body.hostname || "", boot_id: body.boot_id };
      if (!parsed || !normalizeAlert({ ...parsed, raw: record.payload }, host, Date.now())) {
        return `invalid alert at index ${index}`;
      }
    }
  }
  return null;
}

function batchDigest(body) {
  const canonical = {
    schema_version: body.schema_version,
    batch_id: body.batch_id,
    host_id: body.host_id,
    boot_id: body.boot_id,
    first_sequence: body.first_sequence,
    last_sequence: body.last_sequence,
    records: body.records.map((record) => ({
      event_id: record.event_id,
      sequence: record.sequence,
      record_class: record.record_class,
      payload: record.payload,
    })),
  };
  return createHash("sha256").update(JSON.stringify(canonical)).digest("hex");
}

// --- token auth -------------------------------------------------------------

export function authenticateAgent(db, req,
                                  requireCertificate = process.env.GG_REQUIRE_AGENT_MTLS === "1") {
  const socket = req.raw?.socket;
  const peer = socket?.getPeerCertificate?.();
  if (socket?.authorized && peer?.fingerprint256) {
    const certificate = db.prepare(
      `SELECT c.*, ('cert:' || c.id) AS token_id
       FROM agent_certificates c
       WHERE c.fingerprint = ? AND c.revoked_at IS NULL AND c.expires_at > ?`
    ).get(peer.fingerprint256, Date.now());
    if (certificate) return certificate;
  }
  if (requireCertificate) return null;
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

  app.post("/api/v1/ingest/batches", async (req, reply) => {
    const token = authenticateAgent(db, req);
    if (!token) return reply.code(401).send({ error: "invalid agent token" });
    const body = req.body || {};
    const validationError = validateBatch(body);
    if (validationError) return reply.code(400).send({ error: validationError });

    const nowMs = Date.now();
    const digest = batchDigest(body);
    let result;
    try {
      result = transaction(db, () => {
        const agentId = claimAgent(
          db, token, body.host_id, String(body.hostname || "").slice(0, 255), nowMs,
        );
        const existingBatch = db.prepare(
          "SELECT digest, last_sequence, record_count FROM event_batches " +
          "WHERE agent_id = ? AND batch_id = ?"
        ).get(agentId, body.batch_id);
        const current = db.prepare(
          "SELECT acknowledged_sequence FROM agent_acknowledgements " +
          "WHERE agent_id = ? AND boot_id = ?"
        ).get(agentId, body.boot_id)?.acknowledged_sequence ?? 0;
        if (existingBatch) {
          if (existingBatch.digest !== digest) throw new Error("BATCH_CONFLICT");
          return {
            agentId, accepted: 0, duplicates: existingBatch.record_count,
            acknowledged: body.schema_version === 2 ? existingBatch.last_sequence :
              Math.max(current, existingBatch.last_sequence),
          };
        }

        if (body.schema_version === 1 && body.first_sequence > current + 1) throw new Error("SEQUENCE_GAP");

        const bySequence = db.prepare(
          "SELECT event_id, record_class, payload FROM agent_events " +
          "WHERE agent_id = ? AND boot_id = ? AND sequence = ?"
        );
        const byEvent = db.prepare(
          "SELECT boot_id, sequence, record_class, payload FROM agent_events " +
          "WHERE agent_id = ? AND event_id = ?"
        );
        const insertEvent = db.prepare(
          `INSERT INTO agent_events
           (agent_id, host_id, boot_id, event_id, sequence, record_class, payload, received_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
        );
        const insertAlert = prepareAlertInsert(db);
        let accepted = 0;
        let duplicates = 0;
        for (const record of body.records) {
          const sequenceRow = bySequence.get(agentId, body.boot_id, record.sequence);
          const eventRow = byEvent.get(agentId, record.event_id);
          if (sequenceRow || eventRow) {
            const exact = sequenceRow?.event_id === record.event_id &&
              eventRow?.boot_id === body.boot_id && eventRow?.sequence === record.sequence &&
              sequenceRow.record_class === record.record_class &&
              sequenceRow.payload === record.payload;
            if (!exact) throw new Error("BATCH_CONFLICT");
            duplicates++;
            continue;
          }
          insertEvent.run(
            agentId, body.host_id, body.boot_id, record.event_id, record.sequence,
            record.record_class, record.payload, nowMs,
          );
          if (record.record_class === "alert") {
            const parsed = parseAlertLine(record.payload);
            const row = normalizeAlert(
              { ...parsed, raw: record.payload },
              { host_id: body.host_id, hostname: body.hostname || "", boot_id: body.boot_id },
              nowMs,
            );
            row.agent_id = agentId;
            insertAlert.run(row);
          }
          accepted++;
        }
        // Sparse batches acknowledge their own records and do not advance the v1 cursor.
        const acknowledged = body.schema_version === 2 ? body.last_sequence :
          Math.max(current, body.last_sequence);
        if (body.schema_version === 1) db.prepare(
          `INSERT INTO agent_acknowledgements (agent_id, boot_id, acknowledged_sequence)
           VALUES (?, ?, ?)
           ON CONFLICT(agent_id, boot_id) DO UPDATE SET
             acknowledged_sequence = excluded.acknowledged_sequence`
        ).run(agentId, body.boot_id, acknowledged);
        db.prepare(
          `INSERT INTO event_batches
           (agent_id, boot_id, batch_id, digest, first_sequence, last_sequence,
            record_count, received_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
        ).run(
          agentId, body.boot_id, body.batch_id, digest, body.first_sequence,
          body.last_sequence, body.records.length, nowMs,
        );
        db.prepare("UPDATE agents SET last_seen_at = ? WHERE id = ?").run(nowMs, agentId);
        return { agentId, accepted, duplicates, acknowledged };
      });
    } catch (error) {
      if (error.message === "HOST_BINDING") {
        return reply.code(403).send({ error: "agent token is not authorized for this host" });
      }
      if (error.message === "BATCH_CONFLICT" || error.message === "SEQUENCE_GAP") {
        return reply.code(409).send({ error: error.message.toLowerCase() });
      }
      throw error;
    }
    if (result.accepted > 0) {
      req.user = { id: null, username: `agent:${token.token_id}` };
      audit(db, req, "ingest.batch", body.host_id,
        `accepted=${result.accepted} dup=${result.duplicates}`);
    }
    return {
      ok: true,
      acknowledged_sequence: result.acknowledged,
      accepted: result.accepted,
      duplicates: result.duplicates,
    };
  });

  app.get("/api/v1/agent/desired-state", async (req, reply) => {
    const token = authenticateAgent(db, req);
    if (!token) return reply.code(401).send({ error: "invalid agent token" });
    if (!token.agent_id) return reply.code(409).send({ error: "agent is not enrolled" });
    const state = db.prepare(
      "SELECT desired_revision, desired_artifacts FROM agent_state WHERE agent_id = ?"
    ).get(token.agent_id);
    return {
      schema_version: 1,
      revision: state?.desired_revision ?? 0,
      artifacts: JSON.parse(state?.desired_artifacts ?? "{}"),
    };
  });

  app.post("/api/v1/agent/reported-state", async (req, reply) => {
    const token = authenticateAgent(db, req);
    if (!token) return reply.code(401).send({ error: "invalid agent token" });
    if (!token.agent_id) return reply.code(409).send({ error: "agent is not enrolled" });
    const body = req.body || {};
    const desiredRevision = body.desired_revision;
    const appliedRevision = body.applied_revision;
    const status = String(body.status || "");
    if (!Number.isSafeInteger(desiredRevision) || desiredRevision < 0 ||
        !Number.isSafeInteger(appliedRevision) || appliedRevision < 0 ||
        !new Set(["applied", "failed"]).has(status) ||
        (status === "applied" && appliedRevision !== desiredRevision)) {
      return reply.code(400).send({ error: "invalid reported state" });
    }
    const state = db.prepare("SELECT * FROM agent_state WHERE agent_id = ?").get(token.agent_id);
    const serverRevision = state?.desired_revision ?? 0;
    const currentRevision = state?.reported_revision ?? 0;
    const lastAttempt = state?.reported_desired_revision ?? 0;
    if (desiredRevision !== serverRevision || desiredRevision < lastAttempt ||
        appliedRevision < currentRevision) {
      return reply.code(409).send({ error: "stale reported state" });
    }
    const nextApplied = status === "applied" ? appliedRevision : currentRevision;
    db.prepare(
      `INSERT INTO agent_state
       (agent_id, desired_revision, desired_artifacts, desired_updated_at,
        reported_desired_revision, reported_revision, reported_status,
        reported_error, reported_at)
       VALUES (?, ?, '{}', 0, ?, ?, ?, ?, ?)
       ON CONFLICT(agent_id) DO UPDATE SET
         reported_desired_revision=excluded.reported_desired_revision,
         reported_revision=excluded.reported_revision,
         reported_status=excluded.reported_status,
         reported_error=excluded.reported_error,
         reported_at=excluded.reported_at`
    ).run(
      token.agent_id, serverRevision, desiredRevision, nextApplied, status,
      String(body.error || "").slice(0, 1024), Date.now(),
    );
    return { ok: true };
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
    const insert = prepareAlertInsert(db);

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
