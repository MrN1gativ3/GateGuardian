import { transaction } from "./db.js";
// Dashboard API: alerts, triage, fleet health, stats, audit, users.
// All routes here require an authenticated dashboard session.

import { audit, hashPassword, getUserForToken } from "./auth.js";
import { createHash, randomBytes } from "node:crypto";

const SEVERITIES = ["critical", "high", "medium", "low", "info"];
const STATUSES = ["open", "acknowledged", "closed"];
const CLASSIFICATIONS = ["pending", "true_positive", "false_positive", "benign"];
const HUNT_FIELDS = new Set([
  "FILE", "PATH", "NEW_PATH", "NAME", "NEW_NAME", "PROCESS_EXE", "ADDRESS", "PORT", "COMM", "EXE_NAME",
  "TGID", "PROCESS_START_NS", "OUTCOME", "SOURCE", "WALL_MS", "PID", "UID", "GID",
  "PPID", "PARENT_COMM", "EXE_INODE", "ARGS_TRUNCATED", "ARGV_PARTIAL",
  "PROTOCOL", "FAMILY", "ADDRESS_ROLE", "RESULT", "SYSCALL_RET", "ERRNO", "SCOPE_ID",
  "INODE", "DEV", "MODE", "FLAGS", "RENAME_FLAGS", "NEW_UID", "NEW_GID",
  "PRIOR_LSM_RET", "CAPTURE_ERRORS",
]);

// How long since the last heartbeat before an agent counts as offline.
const AGENT_OFFLINE_MS = 90 * 1000;

function parseJson(text, fallback) {
  try {
    return JSON.parse(text);
  } catch {
    return fallback;
  }
}

export function registerApiRoutes(app, db) {
  const authed = (req, reply) => {
    const token = req.cookies?.gg_session;
    const user = getUserForToken(db, token);
    if (!user) {
      reply.code(401).send({ error: "authentication required" });
      return null;
    }
    req.user = user;
    return user;
  };

  const role = (req, reply, min) => {
    const ranks = { viewer: 1, analyst: 2, admin: 3 };
    if (ranks[req.user.role] < ranks[min]) {
      reply.code(403).send({ error: `requires ${min} role` });
      return false;
    }
    return true;
  };

  app.get("/api/hunt", async (req, reply) => {
    if (!authed(req, reply) || !role(req, reply, "admin")) return;
    const query = typeof req.query.q === "string" ? req.query.q.trim() : "";
    if (query.length > 200) {
      return reply.code(400).send({ error: "Enter an indicator of 1–200 characters" });
    }
    let alert;
    if (req.query.alert !== undefined) {
      const id = Number(req.query.alert);
      if (!Number.isSafeInteger(id) || id < 1) {
        return reply.code(400).send({ error: "Invalid alert ID" });
      }
      alert = db.prepare(
        "SELECT agent_id, host_id, tgid, process_start_ns, fields, steps, monotonic_ns FROM alerts WHERE id=?"
      ).get(id);
      if (!alert) return reply.code(404).send({ error: "Alert not found" });
      alert.boot_id = parseJson(alert.fields, {})?.BOOT_ID;
      if (req.query.ns !== undefined &&
          ![alert.monotonic_ns, ...parseJson(alert.steps, []).map((step) => step.monotonic_ns)].includes(req.query.ns)) {
        return reply.code(400).send({ error: "Timestamp is outside this alert evidence" });
      }
      if (!alert.agent_id || !alert.boot_id || (!req.query.ns && (!alert.tgid || !/^[1-9]\d*$/.test(alert.process_start_ns)))) {
        return { groups: [], matches: 0, scanned: 0, pivot: true, identityUnavailable: true };
      }
    }
    const { host, sensor, hours, hideLoopback } = req.query;
    if ((host !== undefined && (typeof host !== "string" || host.length > 128)) ||
        (sensor !== undefined && !["file", "process", "network"].includes(sensor)) ||
        (hours !== undefined && !["1", "24", "168"].includes(hours)) ||
        (hideLoopback !== undefined && hideLoopback !== "1")) {
      return reply.code(400).send({ error: "Invalid Hunt filters" });
    }
    const conditions = ["record_class = 'event'"];
    const args = [];
    if (alert) {
      conditions.push("agent_id=? AND boot_id=?");
      args.push(alert.agent_id, alert.boot_id);
    }
    if (alert && req.query.ns) {
      conditions.push("instr(payload, ?) > 0");
      args.push(` MONOTONIC_NS=[${req.query.ns}]`);
    }
    if (host) {
      conditions.push("agent_id IN (SELECT id FROM agents WHERE host_id=?)");
      args.push(host);
    }
    if (sensor) {
      // Older records may lack SOURCE. The runner only uploads these operations.
      const legacy = { file: "'CREATE','WRITE_CHECK','DELETE','RENAME','CHMOD'",
        process: "'EXEC'", network: "'CONNECT','ACCEPT','BIND'" };
      conditions.push(`(instr(payload, ?) > 0 OR (instr(payload, ' SOURCE=[') = 0
        AND substr(payload,1,instr(payload,' ')-1) IN (${legacy[sensor]})))`);
      args.push(` SOURCE=[${sensor}]`);
    }
    if (hours) {
      conditions.push("received_at >= ?");
      args.push(Date.now() - Number(hours) * 3600000);
    }
    if (hideLoopback) {
      conditions.push(
        "(substr(payload,1,instr(payload,' ')-1) NOT IN ('CONNECT','ACCEPT','BIND') OR " +
        "(payload NOT GLOB '* ADDRESS=[[]127.*' AND instr(payload,' ADDRESS=[::1]')=0 " +
        "AND payload NOT GLOB '* ADDRESS=[[]::ffff:127.*'))"
      );
    }
    const filter = conditions.join(" AND ");
    const events = db.prepare(
      `SELECT recent.id, recent.host_id, recent.boot_id, recent.received_at,
              recent.payload, agents.hostname
         FROM (SELECT id, agent_id, host_id, boot_id, received_at, payload
                 FROM agent_events WHERE ${filter}
                 ORDER BY id DESC LIMIT 5000) AS recent
         JOIN agents ON agents.id = recent.agent_id
        ORDER BY recent.id DESC`
    ).all(...args).map((row) => {
      const fields = Object.fromEntries(Array.from(
        row.payload.matchAll(/ ([A-Z0-9_]+)=\[([^\]]*)\]/g)
      ).filter(([, key]) => (HUNT_FIELDS.has(key) || /^ARGV\d{1,2}$/.test(key))).map(([, key, value]) => [
        key, value.replace(/\\x([0-9a-f]{2})/gi, (_, hex) => String.fromCharCode(parseInt(hex, 16))),
      ]));
      const { payload, ...event } = row;
      return { ...event, operation: payload.split(" ", 1)[0], fields };
    });
    const indicator = query.toLowerCase();
    const scoped = alert && !req.query.ns ? events.filter((event) => event.host_id === alert.host_id &&
      event.fields.TGID === String(alert.tgid) && event.fields.PROCESS_START_NS === alert.process_start_ns) : events;
    const hits = query ? scoped.filter(({ fields }) => [
      fields.FILE, fields.PATH, fields.NEW_PATH, fields.NAME, fields.NEW_NAME,
      fields.PROCESS_EXE, fields.ADDRESS,
      fields.COMM, fields.EXE_NAME,
    ].some((value) => value?.toLowerCase().includes(indicator))) : scoped;
    const processKey = ({ host_id, boot_id, fields }) => {
      if (!/^[1-9]\d*$/.test(fields.TGID) || !/^[1-9]\d*$/.test(fields.PROCESS_START_NS)) return "";
      return JSON.stringify([host_id, boot_id, fields.TGID, fields.PROCESS_START_NS]);
    };
    const groups = new Map();
    for (const hit of hits.slice(0, 30)) {
      const key = processKey(hit);
      const groupKey = key || hit.id;
      if (groups.has(groupKey)) continue;
      groups.set(groupKey, {
        hit,
        related: key ? events.filter((event) => event.id !== hit.id &&
          processKey(event) === key).slice(0, 20) : [],
      });
    }
    const hosts = db.prepare(`
      SELECT host_id, hostname, sensors,
        (SELECT received_at FROM agent_events WHERE agent_id=agents.id AND record_class='event'
          ORDER BY id DESC LIMIT 1) AS last_event_at
      FROM agents ORDER BY hostname, host_id
    `).all().map(({ sensors, ...agent }) => {
      const parsed = parseJson(sensors, []);
      const reports = Array.isArray(parsed) ? parsed.filter(Boolean) : [];
      const outbox = reports.find((item) => item.name === "outbox");
      const hunt = reports.find((item) => item.name === "hunt");
      const captures = reports.filter((item) => ["file", "process", "network"].includes(item.name));
      return { ...agent, queued: outbox?.queued ?? null, outbox_drops: outbox?.drops ?? null,
        rate_limited: hunt?.metrics?.rate_limited ?? null,
        capture_drops: captures.length ? captures.reduce((sum, item) => sum + (Number(item.drops) || 0), 0) : null };
    });
    return { groups: [...groups.values()], matches: hits.length, scanned: events.length,
      hosts, pivot: Boolean(alert) };
  });

  // --- overview stats -------------------------------------------------------

  app.get("/api/stats/overview", async (req, reply) => {
    if (!authed(req, reply)) return;
    const since = Date.now() - 24 * 3600 * 1000;

    const bySeverity = {};
    for (const s of SEVERITIES) bySeverity[s] = 0;
    for (const row of db
      .prepare("SELECT severity, COUNT(*) AS n FROM alerts WHERE ts >= ? GROUP BY severity")
      .all(since)) {
      bySeverity[row.severity] = row.n;
    }

    const byHour = db
      .prepare(
        `SELECT (ts / 3600000) * 3600000 AS hour, severity, COUNT(*) AS n
         FROM alerts WHERE ts >= ? GROUP BY hour, severity ORDER BY hour`
      )
      .all(since);

    const totals = db
      .prepare(
        `SELECT
           COUNT(*) AS alerts_total,
           SUM(CASE WHEN status = 'open' THEN 1 ELSE 0 END) AS open_count,
           SUM(CASE WHEN status = 'acknowledged' THEN 1 ELSE 0 END) AS ack_count
         FROM alerts WHERE ts >= ?`
      )
      .get(since);

    const agents = fleetSummary(db);
    const policy = db.prepare("SELECT revision FROM rule_packs ORDER BY revision DESC LIMIT 1").get();
    const attention = {
      severe_open: db.prepare("SELECT COUNT(*) AS n FROM alerts WHERE status='open' AND severity IN ('high','critical')").get().n,
      offline: agents.offline,
      drops: db.prepare("SELECT COUNT(*) AS n FROM agents WHERE drops_total>0").get().n,
      older_policy: policy ? db.prepare("SELECT COUNT(*) AS n FROM agents WHERE pack_revision<?").get(policy.revision).n : 0,
    };
    const topRules = db
      .prepare(
        `SELECT rule_id, rule_name, severity, COUNT(*) AS n
         FROM alerts WHERE ts >= ? GROUP BY rule_id ORDER BY n DESC LIMIT 8`
      )
      .all(since);

    return {
      window_hours: 24,
      alerts: {
        total: totals.alerts_total ?? 0,
        open: totals.open_count ?? 0,
        acknowledged: totals.ack_count ?? 0,
        by_severity: bySeverity,
        by_hour: byHour,
        top_rules: topRules,
      },
      fleet: agents,
      attention,
    };
  });

  // --- alerts ---------------------------------------------------------------

  app.get("/api/alerts", async (req, reply) => {
    if (!authed(req, reply)) return;
    const q = req.query;
    const limit = Math.min(Number(q.limit) || 50, 200);
    const offset = Math.max(Number(q.offset) || 0, 0);

    const where = [];
    const params = [];
    if (q.severity) {
      const list = String(q.severity).split(",").filter((s) => SEVERITIES.includes(s));
      if (list.length) {
        where.push(`severity IN (${list.map(() => "?").join(",")})`);
        params.push(...list);
      }
    }
    if (q.status) {
      const list = String(q.status).split(",").filter((s) => STATUSES.includes(s));
      if (list.length) {
        where.push(`status IN (${list.map(() => "?").join(",")})`);
        params.push(...list);
      }
    }
    if (q.rule_id) {
      where.push("rule_id = ?");
      params.push(String(q.rule_id));
    }
    if (q.host_id) {
      where.push("host_id = ?");
      params.push(String(q.host_id));
    }
    if (q.q) {
      // Search rule id/name, process, operation, host, and the captured
      // forensic fields, so an analyst can find "curl" or "/tmp/" directly.
      where.push(
        "(rule_id LIKE ? OR rule_name LIKE ? OR comm LIKE ? OR hostname LIKE ? OR operation LIKE ? OR fields LIKE ?)"
      );
      const like = `%${String(q.q).slice(0, 200)}%`;
      params.push(like, like, like, like, like, like);
    }
    if (q.from) {
      where.push("ts >= ?");
      params.push(Number(q.from));
    }
    if (q.to) {
      where.push("ts <= ?");
      params.push(Number(q.to));
    }

    const clause = where.length ? `WHERE ${where.join(" AND ")}` : "";
    if (q.group === "rule-host") {
      const groups = db.prepare(`SELECT rule_id, host_id, MAX(hostname) AS hostname,
        COUNT(*) AS count, MIN(ts) AS first_seen, MAX(ts) AS last_seen
        FROM alerts ${clause} GROUP BY rule_id, host_id
        ORDER BY last_seen DESC LIMIT ? OFFSET ?`).all(...params, limit, offset);
      const total = db.prepare(`SELECT COUNT(*) AS n FROM (
        SELECT 1 FROM alerts ${clause} GROUP BY rule_id, host_id)`).get(...params).n;
      return { groups, total, limit, offset };
    }
    const total = db.prepare(`SELECT COUNT(*) AS n FROM alerts ${clause}`).get(...params).n;
    const rows = db
      .prepare(
        `SELECT id, ts, received_at, host_id, hostname, rule_id, rule_name, severity,
                confidence, source, operation, outcome, comm, status, classification,
                assignee_id, action_block, tgid, process_start_ns, fields,
                1 + (SELECT COUNT(*) FROM alert_repeat_receipts WHERE alert_id=alerts.id) AS occurrences
         FROM alerts ${clause} ORDER BY ts DESC LIMIT ? OFFSET ?`
      )
      .all(...params, limit, offset);

    // A one-line preview of what the alert was actually about, so the list
    // answers "what ran" without opening every row.
    const alerts = rows.map((row) => {
      const f = parseJson(row.fields, {});
      const preview =
        f.COMMAND_LINE || f.FILE || f.DST_IP || f.PROCESS_PATH || f.NETWORK_ADDRESS || "";
      return { ...row, fields: undefined, preview };
    });

    return { total, limit, offset, alerts };
  });

  app.get("/api/alert-exceptions", async (req, reply) => {
    if (!authed(req, reply) || !role(req, reply, "admin")) return;
    return { exceptions: db.prepare("SELECT * FROM alert_exceptions ORDER BY id DESC LIMIT 200").all() };
  });
  app.post("/api/alert-exceptions", async (req, reply) => {
    if (!authed(req, reply) || !role(req, reply, "admin")) return;
    const { alert_id, scope, reason, hours } = req.body ?? {};
    if (!Number.isSafeInteger(alert_id) || !["host", "path", "user"].includes(scope) ||
        typeof reason !== "string" || !reason.trim() || reason.length > 500 ||
        !Number.isInteger(hours) || hours < 1 || hours > 720) {
      return reply.code(400).send({ error: "Choose a scope, reason, and duration of 1–720 hours" });
    }
    const alert = db.prepare("SELECT rule_id, host_id, fields FROM alerts WHERE id=?").get(alert_id);
    const fields = parseJson(alert?.fields, {});
    const value = scope === "path" ? fields.PROCESS_EXE || fields.PROCESS_PATH : scope === "user" ? fields.USER : "";
    if (!alert?.host_id || (scope !== "host" && (typeof value !== "string" || !value))) {
      return reply.code(400).send({ error: "The alert lacks the selected scope" });
    }
    const id = transaction(db, () => {
      const row = db.prepare(`INSERT INTO alert_exceptions
        (rule_id,host_id,scope,value,reason,expires_at) VALUES (?,?,?,?,?,?)`)
        .run(alert.rule_id, alert.host_id, scope, value, reason.trim(), Date.now() + hours * 3600000);
      audit(db, req, "alert.exception.create", String(row.lastInsertRowid), reason.trim());
      return Number(row.lastInsertRowid);
    });
    return reply.code(201).send({ id });
  });
  app.delete("/api/alert-exceptions/:id", async (req, reply) => {
    if (!authed(req, reply) || !role(req, reply, "admin")) return;
    const deleted = transaction(db, () => {
      const row = db.prepare("DELETE FROM alert_exceptions WHERE id=?").run(req.params.id);
      if (row.changes) audit(db, req, "alert.exception.delete", req.params.id);
      return row.changes;
    });
    if (!deleted) return reply.code(404).send({ error: "Exception not found" });
    return { ok: true };
  });

  app.get("/api/alerts/:id", async (req, reply) => {
    if (!authed(req, reply)) return;
    const alert = db.prepare("SELECT * FROM alerts WHERE id = ?").get(Number(req.params.id));
    if (!alert) return reply.code(404).send({ error: "alert not found" });

    alert.evidence = parseJson(alert.evidence, []);
    alert.steps = parseJson(alert.steps, []);
    alert.fields = parseJson(alert.fields, {});

    const notes = db
      .prepare(
        `SELECT n.id, n.body, n.created_at, u.username
         FROM alert_notes n JOIN users u ON u.id = n.user_id
         WHERE n.alert_id = ? ORDER BY n.created_at`
      )
      .all(alert.id);
    alert.notes = notes;
    const repeats = db.prepare(`SELECT COUNT(*) AS count, MAX(received_at) AS last
      FROM alert_repeat_receipts WHERE alert_id=?`).get(alert.id);
    alert.occurrences = repeats.count + 1;
    alert.last_occurrence_received_at = repeats.last ?? alert.received_at;

    // Related activity: same process lifetime on the same host within ±5 min.
    alert.related = db
      .prepare(
        `SELECT id, ts, rule_id, rule_name, severity, comm, operation, source, status
         FROM alerts
         WHERE host_id = ? AND process_start_ns = ? AND process_start_ns != 0
           AND id != ? AND ts BETWEEN ? AND ?
         ORDER BY ts LIMIT 50`
      )
      .all(alert.host_id, alert.process_start_ns, alert.id,
           alert.ts - 300000, alert.ts + 300000);

    const assignee = alert.assignee_id
      ? db.prepare("SELECT username FROM users WHERE id = ?").get(alert.assignee_id)
      : null;
    alert.assignee = assignee?.username ?? null;

    return alert;
  });

  app.delete("/api/alerts/:id", async (req, reply) => {
    if (!authed(req, reply) || !role(req, reply, "admin")) return;
    const id = Number(req.params.id);
    if (!Number.isSafeInteger(id) || id < 1) {
      return reply.code(400).send({ error: "Invalid alert ID" });
    }
    const deleted = transaction(db, () => {
      const result = db.prepare("DELETE FROM alerts WHERE id=?").run(id);
      if (result.changes) audit(db, req, "alert.delete", String(id), "");
      return Boolean(result.changes);
    });
    if (!deleted) return reply.code(404).send({ error: "Alert not found" });
    return { ok: true };
  });

  app.post("/api/alerts/bulk-status", async (req, reply) => {
    if (!authed(req, reply) || !role(req, reply, "analyst")) return;
    const { ids, status } = req.body ?? {};
    if (!Array.isArray(ids) || ids.length < 1 || ids.length > 200 ||
        !ids.every((id) => Number.isSafeInteger(id) && id > 0) ||
        !["acknowledged", "closed"].includes(status)) {
      return reply.code(400).send({ error: "Select up to 200 alerts and a valid status" });
    }
    const unique = [...new Set(ids)];
    const result = transaction(db, () => {
      const change = db.prepare(`UPDATE alerts SET status=?, updated_at=?, updated_by=?
        WHERE id IN (${unique.map(() => "?").join(",")}) AND status<>?`)
        .run(status, Date.now(), req.user.id, ...unique, status);
      if (change.changes) audit(db, req, "alert.bulk_status", status, unique.join(","));
      return Number(change.changes);
    });
    return { updated: result };
  });

  app.patch("/api/alerts/:id", async (req, reply) => {
    if (!authed(req, reply)) return;
    if (!role(req, reply, "analyst")) return;
    const id = Number(req.params.id);
    const alert = db.prepare("SELECT * FROM alerts WHERE id = ?").get(id);
    if (!alert) return reply.code(404).send({ error: "alert not found" });

    const b = req.body || {};
    const changes = [];
    const updates = [];
    const params = [];

    if (b.status !== undefined) {
      if (!STATUSES.includes(b.status)) return reply.code(400).send({ error: "bad status" });
      if (b.status !== alert.status) changes.push(`status ${alert.status}->${b.status}`);
      updates.push("status = ?");
      params.push(b.status);
    }
    if (b.classification !== undefined) {
      if (!CLASSIFICATIONS.includes(b.classification)) {
        return reply.code(400).send({ error: "bad classification" });
      }
      if (b.classification !== alert.classification) {
        changes.push(`classification ${alert.classification}->${b.classification}`);
      }
      updates.push("classification = ?");
      params.push(b.classification);
    }
    if (b.assignee_id !== undefined) {
      const target = b.assignee_id === null ? null : Number(b.assignee_id);
      if (target !== null && !db.prepare("SELECT id FROM users WHERE id = ?").get(target)) {
        return reply.code(400).send({ error: "unknown user" });
      }
      changes.push(`assignee ${alert.assignee_id ?? "-"}->${target ?? "-"}`);
      updates.push("assignee_id = ?");
      params.push(target);
    }
    if (!updates.length) return reply.code(400).send({ error: "nothing to update" });

    updates.push("updated_at = ?", "updated_by = ?");
    params.push(Date.now(), req.user.id);
    db.prepare(`UPDATE alerts SET ${updates.join(", ")} WHERE id = ?`).run(...params, id);
    audit(db, req, "alert.update", String(id), changes.join(", "));
    return { ok: true };
  });

  app.post("/api/alerts/:id/notes", async (req, reply) => {
    if (!authed(req, reply)) return;
    if (!role(req, reply, "analyst")) return;
    const id = Number(req.params.id);
    const alert = db.prepare("SELECT id FROM alerts WHERE id = ?").get(id);
    if (!alert) return reply.code(404).send({ error: "alert not found" });
    const body = String(req.body?.body ?? "").trim().slice(0, 4000);
    if (!body) return reply.code(400).send({ error: "note body required" });
    const res = db
      .prepare("INSERT INTO alert_notes (alert_id, user_id, body, created_at) VALUES (?, ?, ?, ?)")
      .run(id, req.user.id, body, Date.now());
    audit(db, req, "alert.note", String(id), "");
    return { ok: true, id: Number(res.lastInsertRowid) };
  });

  // Export an alert with related activity as JSON.
  app.get("/api/alerts/:id/export", async (req, reply) => {
    if (!authed(req, reply)) return;
    const alert = db.prepare("SELECT * FROM alerts WHERE id = ?").get(Number(req.params.id));
    if (!alert) return reply.code(404).send({ error: "alert not found" });
    const payload = {
      exported_at: new Date().toISOString(),
      exported_by: req.user.username,
      alert: {
        ...alert,
        evidence: parseJson(alert.evidence, []),
        steps: parseJson(alert.steps, []),
        fields: parseJson(alert.fields, {}),
      },
      related: db
        .prepare(
          `SELECT id, ts, rule_id, rule_name, severity, comm, operation, source, status
           FROM alerts WHERE host_id = ? AND process_start_ns = ? AND id != ? ORDER BY ts LIMIT 200`
        )
        .all(alert.host_id, alert.process_start_ns, alert.id),
      notes: db
        .prepare(
          `SELECT n.body, n.created_at, u.username FROM alert_notes n
           JOIN users u ON u.id = n.user_id WHERE n.alert_id = ? ORDER BY n.created_at`
        )
        .all(alert.id),
    };
    audit(db, req, "alert.export", String(alert.id), "");
    reply.header("content-disposition", `attachment; filename="gateguardian-alert-${alert.id}.json"`);
    return payload;
  });

  // --- fleet ----------------------------------------------------------------

  app.get("/api/agents", async (req, reply) => {
    if (!authed(req, reply)) return;
    const rows = db
      .prepare(`SELECT agents.*, (SELECT MAX(received_at) FROM agent_events
        WHERE agent_id=agents.id) AS last_telemetry_at FROM agents ORDER BY last_seen_at DESC`)
      .all()
      .map((a) => withAgentHealth(a));
    const latest = db.prepare("SELECT revision, library_hash FROM rule_packs ORDER BY revision DESC LIMIT 1").get();
    return { agents: rows, latest_signed_revision: latest?.revision ?? null };
  });

  app.get("/api/agents/:id", async (req, reply) => {
    if (!authed(req, reply)) return;
    const agent = db.prepare("SELECT * FROM agents WHERE id = ?").get(Number(req.params.id));
    if (!agent) return reply.code(404).send({ error: "agent not found" });
    agent.sensors = parseJson(agent.sensors, []);
    agent.status = agentStatus(agent);

    agent.recent_alerts = db
      .prepare(
        `SELECT id, ts, rule_id, rule_name, severity, comm, status, classification
         FROM alerts WHERE agent_id = ? ORDER BY ts DESC LIMIT 20`
      )
      .all(agent.id);
    agent.alert_counts = db
      .prepare(
        `SELECT severity, COUNT(*) AS n FROM alerts WHERE agent_id = ?
         GROUP BY severity`
      )
      .all(agent.id);
    agent.tokens = db
      .prepare(
        `SELECT token_id, name, created_at, revoked_at FROM agent_tokens
         WHERE agent_id = ? ORDER BY created_at DESC`
      )
      .all(agent.id);
    return agent;
  });

  // --- agent enrollment tokens (admin) --------------------------------------

  app.post("/api/agents/enrollment-tokens", async (req, reply) => {
    if (!authed(req, reply)) return;
    if (!role(req, reply, "admin")) return;
    const name = String(req.body?.name ?? "agent").trim().slice(0, 64) || "agent";
    const seconds = Number(req.body?.expires_in_seconds ?? 900);
    if (!Number.isSafeInteger(seconds) || seconds < 60 || seconds > 86_400) {
      return reply.code(400).send({ error: "expires_in_seconds must be 60..86400" });
    }
    const tokenId = randomBytes(6).toString("hex");
    const secret = randomBytes(24).toString("base64url");
    const createdAt = Date.now();
    db.prepare(
      `INSERT INTO enrollment_tokens
       (token_id, hash, name, created_at, expires_at, created_by)
       VALUES (?, ?, ?, ?, ?, ?)`
    ).run(tokenId, createHash("sha256").update(secret).digest("hex"), name,
      createdAt, createdAt + seconds * 1000, req.user.id);
    audit(db, req, "agent.enrollment_token.create", tokenId,
      `name=${name} expires_in_seconds=${seconds}`);
    return { token: `${tokenId}.${secret}`, token_id: tokenId,
             expires_at: createdAt + seconds * 1000 };
  });

  app.post("/api/agents/tokens", async (req, reply) => {
    if (!authed(req, reply)) return;
    if (!role(req, reply, "admin")) return;
    const name = String(req.body?.name ?? "agent").trim().slice(0, 64) || "agent";
    const requestedAgent = req.body?.agent_id;
    let agentId = null;
    if (requestedAgent !== undefined && requestedAgent !== null) {
      agentId = Number(requestedAgent);
      if (!Number.isSafeInteger(agentId) || agentId <= 0 ||
          !db.prepare("SELECT id FROM agents WHERE id = ?").get(agentId)) {
        return reply.code(400).send({ error: "invalid agent_id" });
      }
    }
    const tokenId = randomBytes(6).toString("hex");
    const secret = randomBytes(24).toString("base64url");
    db.prepare(
      `INSERT INTO agent_tokens (token_id, hash, name, agent_id, created_at, created_by)
       VALUES (?, ?, ?, ?, ?, ?)`
    ).run(tokenId, createHash("sha256").update(secret).digest("hex"), name,
          agentId, Date.now(), req.user.id);
    audit(db, req, "agent.token.create", tokenId,
          `name=${name} agent_id=${agentId ?? "unbound"}`);
    return { token: `${tokenId}.${secret}`, token_id: tokenId };
  });

  app.get("/api/agents/tokens", async (req, reply) => {
    if (!authed(req, reply)) return;
    if (!role(req, reply, "admin")) return;
    const rows = db
      .prepare(
        `SELECT t.token_id, t.name, t.created_at, t.revoked_at, a.hostname
         FROM agent_tokens t LEFT JOIN agents a ON a.id = t.agent_id
         ORDER BY t.created_at DESC`
      )
      .all();
    return { tokens: rows };
  });

  app.delete("/api/agents/tokens/:tokenId", async (req, reply) => {
    if (!authed(req, reply)) return;
    if (!role(req, reply, "admin")) return;
    const tokenId = String(req.params.tokenId);
    const res = db
      .prepare("UPDATE agent_tokens SET revoked_at = ? WHERE token_id = ? AND revoked_at IS NULL")
      .run(Date.now(), tokenId);
    if (!res.changes) return reply.code(404).send({ error: "token not found or already revoked" });
    audit(db, req, "agent.token.revoke", tokenId, "");
    return { ok: true };
  });

  // --- audit log ------------------------------------------------------------

  app.get("/api/audit", async (req, reply) => {
    if (!authed(req, reply)) return;
    if (!role(req, reply, "admin")) return;
    const limit = Math.min(Number(req.query.limit) || 100, 500);
    const rows = db
      .prepare("SELECT * FROM audit_log ORDER BY ts DESC LIMIT ?")
      .all(limit);
    return { entries: rows };
  });

  // --- users (admin) --------------------------------------------------------

  // Read-only list — analyst+ (needed for assignee pickers); management stays admin.
  app.get("/api/users", async (req, reply) => {
    if (!authed(req, reply)) return;
    if (!role(req, reply, "analyst")) return;
    const rows = db
      .prepare("SELECT id, username, role, created_at, disabled FROM users ORDER BY username")
      .all();
    return { users: rows };
  });

  app.post("/api/users", async (req, reply) => {
    if (!authed(req, reply)) return;
    if (!role(req, reply, "admin")) return;
    const username = String(req.body?.username ?? "").trim().slice(0, 64);
    const password = String(req.body?.password ?? "");
    const userRole = String(req.body?.role ?? "viewer");
    if (!/^[a-zA-Z0-9._-]{2,64}$/.test(username)) {
      return reply.code(400).send({ error: "invalid username" });
    }
    if (password.length < 8) return reply.code(400).send({ error: "password too short (min 8)" });
    if (!["viewer", "analyst", "admin"].includes(userRole)) {
      return reply.code(400).send({ error: "invalid role" });
    }
    try {
      const res = db
        .prepare(
          "INSERT INTO users (username, password_hash, role, created_at) VALUES (?, ?, ?, ?)"
        )
        .run(username, hashPassword(password), userRole, Date.now());
      audit(db, req, "user.create", username, `role=${userRole}`);
      return { ok: true, id: Number(res.lastInsertRowid) };
    } catch {
      return reply.code(409).send({ error: "username already exists" });
    }
  });

  app.patch("/api/users/:id", async (req, reply) => {
    if (!authed(req, reply)) return;
    if (!role(req, reply, "admin")) return;
    const id = Number(req.params.id);
    const user = db.prepare("SELECT * FROM users WHERE id = ?").get(id);
    if (!user) return reply.code(404).send({ error: "user not found" });

    const changes = [];
    if (req.body?.role !== undefined) {
      if (!["viewer", "analyst", "admin"].includes(req.body.role)) {
        return reply.code(400).send({ error: "invalid role" });
      }
      db.prepare("UPDATE users SET role = ? WHERE id = ?").run(req.body.role, id);
      changes.push(`role ${user.role}->${req.body.role}`);
    }
    if (req.body?.password !== undefined) {
      const password = String(req.body.password);
      if (password.length < 8) return reply.code(400).send({ error: "password too short (min 8)" });
      db.prepare("UPDATE users SET password_hash = ? WHERE id = ?").run(hashPassword(password), id);
      changes.push("password reset");
      db.prepare("DELETE FROM sessions WHERE user_id = ?").run(id);
    }
    if (req.body?.disabled !== undefined) {
      db.prepare("UPDATE users SET disabled = ? WHERE id = ?").run(req.body.disabled ? 1 : 0, id);
      changes.push(`disabled=${!!req.body.disabled}`);
      if (req.body.disabled) db.prepare("DELETE FROM sessions WHERE user_id = ?").run(id);
    }
    audit(db, req, "user.update", user.username, changes.join(", "));
    return { ok: true };
  });
}

// --- fleet helpers ----------------------------------------------------------

function agentStatus(agent) {
  const age = Date.now() - agent.last_seen_at;
  if (age > AGENT_OFFLINE_MS) return "offline";
  if (agent.drops_total > 0 || agent.last_error) return "degraded";
  return "healthy";
}

function withAgentHealth(agent) {
  const row = { ...agent };
  row.sensors = parseJson(agent.sensors, []);
  row.status = agentStatus(agent);
  row.seconds_since_seen = Math.max(0, Math.round((Date.now() - agent.last_seen_at) / 1000));
  return row;
}

function fleetSummary(db) {
  const rows = db.prepare("SELECT * FROM agents").all();
  const summary = { total: rows.length, healthy: 0, degraded: 0, offline: 0 };
  for (const a of rows) summary[agentStatus(a)]++;
  return summary;
}
