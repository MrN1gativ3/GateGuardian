// Seed the dashboard database: an admin user, a demo analyst, one agent
// enrollment token, and (with --demo) a realistic spread of alerts and agents
// so the UI has something to show before real agents connect.
//
//   node server/seed.js [--demo]
//
// Idempotent: skips anything that already exists.

import { openDb, transaction } from "./db.js";
import { hashPassword } from "./auth.js";
import { createHash, randomBytes } from "node:crypto";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const DB_PATH = process.env.GG_DB || join(__dirname, "..", "data", "gateguardian.db");
const DEMO = process.argv.includes("--demo");

const db = openDb(DB_PATH);

function ensureUser(username, password, role) {
  const existing = db.prepare("SELECT id FROM users WHERE username = ?").get(username);
  if (existing) return existing.id;
  const res = db
    .prepare(
      "INSERT INTO users (username, password_hash, role, created_at) VALUES (?, ?, ?, ?)"
    )
    .run(username, hashPassword(password), role, Date.now());
  console.log(`created user ${username} (${role})`);
  return Number(res.lastInsertRowid);
}

const adminPassword = String(process.env.GG_ADMIN_PASSWORD || "");
const analystPassword = String(process.env.GG_ANALYST_PASSWORD || "");
if (adminPassword.length < 12) {
  throw new Error("set GG_ADMIN_PASSWORD to at least 12 characters before seeding");
}
if (DEMO && analystPassword.length < 12) {
  throw new Error("set GG_ANALYST_PASSWORD to at least 12 characters for --demo");
}
const adminId = ensureUser(process.env.GG_ADMIN_USER || "admin", adminPassword, "admin");
if (DEMO) {
  ensureUser("analyst", analystPassword, "analyst");
}

// One enrollment token, printed once for use in agent config.
const existingTokens = db.prepare("SELECT COUNT(*) AS n FROM agent_tokens").get().n;
if (existingTokens === 0) {
  const tokenId = randomBytes(6).toString("hex");
  const secret = randomBytes(24).toString("base64url");
  db.prepare(
    `INSERT INTO agent_tokens (token_id, hash, name, created_at, created_by)
     VALUES (?, ?, 'default agent', ?, ?)`
  ).run(tokenId, createHash("sha256").update(secret).digest("hex"), Date.now(), adminId);
  console.log("\nAgent ingest token (shown once, store it now):");
  console.log(`  ${tokenId}.${secret}\n`);
  console.log("Configure an agent with:");
  console.log(`  export GG_SERVER=http://<this-machine>:3000`);
  console.log(`  export GG_AGENT_TOKEN=${tokenId}.${secret}\n`);
}

if (DEMO) seedDemo();

function seedDemo() {
  const hosts = [
    { host_id: "demo-web-01", hostname: "web-01", agent_version: "0.4.0", rule_version: "ggr-v1", pack: 7 },
    { host_id: "demo-db-01", hostname: "db-01", agent_version: "0.4.0", rule_version: "ggr-v1", pack: 7 },
    { host_id: "demo-edge-01", hostname: "edge-01", agent_version: "0.3.2", rule_version: "ggr-v1", pack: 6 },
    { host_id: "demo-laptop-07", hostname: "laptop-07", agent_version: "0.4.0", rule_version: "ggr-v1", pack: 7 },
  ];

  const agentIds = [];
  for (const [i, h] of hosts.entries()) {
    const stale = i === 2 ? 10 * 60 * 1000 : i === 3 ? 40 * 1000 : 0;
    const drops = i === 1 ? 1207 : 0;
    const sensors = [
      { name: "file", status: drops ? "degraded" : "ok", drops },
      { name: "process", status: "ok", drops: 0 },
      { name: "network", status: i === 2 ? "detached" : "ok", drops: 0 },
    ];
    const existing = db.prepare("SELECT id FROM agents WHERE host_id = ?").get(h.host_id);
    let id;
    if (existing) {
      id = existing.id;
    } else {
      id = Number(
        db
          .prepare(
            `INSERT INTO agents (host_id, hostname, first_seen_at, last_seen_at, agent_version,
               rule_version, pack_revision, pack_hash, uptime_s, cpu_pct, mem_rss_bytes,
               event_rate, drops_total, sensors, last_error)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
          )
          .run(
            h.host_id,
            h.hostname,
            Date.now() - 86400000,
            Date.now() - stale,
            h.agent_version,
            h.rule_version,
            h.pack,
            createHash("sha256").update(h.host_id).digest("hex"),
            86400 + i * 1000,
            [2.1, 5.4, 0.8, 1.9][i],
            48 * 1024 * 1024 + i * 4 * 1024 * 1024,
            [420, 1180, 95, 640][i],
            drops,
            JSON.stringify(sensors),
            drops ? "file ring buffer overflow under load" : ""
          ).lastInsertRowid
      );
    }
    agentIds.push({ id, host: h });
  }

  const rules = [
    { id: "GG-PROC-0002", name: "Anonymous memory execution followed by network connect", sev: "critical", src: "process", op: "connect", comm: "curl" },
    { id: "GG-PROC-0001", name: "Suspicious download command", sev: "high", src: "process", op: "exec", comm: "bash" },
    { id: "GG-FILE-0003", name: "SSH authorized_keys modification attempt", sev: "high", src: "file", op: "write", comm: "sshd" },
    { id: "GG-FILE-0001", name: "Service unit file change attempt", sev: "medium", src: "file", op: "write", comm: "systemd" },
    { id: "GG-NET-0001", name: "Outbound connection from unusual parent process", sev: "medium", src: "network", op: "connect", comm: "python3" },
    { id: "GG-PROC-0004", name: "Process injection via process_vm_writev", sev: "high", src: "process", op: "process_vm_writev", comm: "gdb" },
    { id: "GG-FILE-0005", name: "ld.so.preload change attempt", sev: "critical", src: "file", op: "write", comm: "vi" },
    { id: "GG-PROC-0003", name: "Temporary executable execution", sev: "low", src: "process", op: "exec", comm: "sh" },
  ];

  const hasAlerts = db.prepare("SELECT COUNT(*) AS n FROM alerts").get().n;
  if (hasAlerts > 0) {
    console.log(`demo alerts already present (${hasAlerts}), skipping`);
    return;
  }

  const insert = db.prepare(
    `INSERT INTO alerts (dedup_hash, agent_id, host_id, hostname, ts, monotonic_ns, received_at,
       rule_id, rule_name, severity, confidence, author, action_alert, action_block, source,
       operation, outcome, comm, tgid, process_start_ns, pack_revision, pack_hash, evidence,
       steps, fields, raw, updated_at, status, classification)
     VALUES (@dedup_hash, @agent_id, @host_id, @hostname, @ts, @monotonic_ns, @received_at,
       @rule_id, @rule_name, @severity, @confidence, @author, @action_alert, @action_block,
       @source, @operation, @outcome, @comm, @tgid, @process_start_ns, @pack_revision,
       @pack_hash, @evidence, @steps, @fields, @raw, @received_at, @status, @classification)`
  );

  transaction(db, () => {
    const nowMs = Date.now();
    let n = 0;
    // Spread alerts over the last 24h: a busy period 6-10h ago, sparse since.
    for (let i = 0; i < 140; i++) {
      const rule = rules[Math.floor(Math.random() * rules.length)];
      const host = agentIds[Math.floor(Math.random() * agentIds.length)];
      const age = i < 90
        ? (6 + Math.random() * 4) * 3600000 + Math.random() * 600000   // burst 6-10h ago
        : Math.random() * 24 * 3600000;                                 // spread over 24h
      const ts = nowMs - age;
      const tgid = 10000 + Math.floor(Math.random() * 5000);
      const startNs = String(ts * 1000000 - Math.floor(Math.random() * 30000));
      const status = i % 5 === 0 ? "acknowledged" : i % 11 === 0 ? "closed" : "open";
      const classification =
        status === "closed" ? (i % 22 === 0 ? "false_positive" : "true_positive") : "pending";
      const steps = rule.id === "GG-PROC-0002"
        ? JSON.stringify([{ index: 1, monotonic_ns: startNs },
                          { index: 2, monotonic_ns: String(BigInt(startNs) + 12000000000n) }])
        : "[]";
      const raw = `ALERT RULE=[${rule.name}] RULE_ID=[${rule.id}] SEVERITY=[${rule.sev}] ` +
        `CONFIDENCE=[high] AUTHOR=[GateGuardian] ACTION_ALERT=[1] ACTION_BLOCK=[0] ` +
        `MONOTONIC_NS=[${startNs}] SOURCE=[${rule.src}] OPERATION=[${rule.op}] OUTCOME=[success] ` +
        `COMM=[${rule.comm}] TGID=[${tgid}] PROCESS_START_NS=[${startNs}]`;
      insert.run({
        dedup_hash: `demo-${i}`,
        agent_id: host.id,
        host_id: host.host.host_id,
        hostname: host.host.hostname,
        ts: Math.round(ts),
        monotonic_ns: startNs,
        received_at: Math.round(ts),
        rule_id: rule.id,
        rule_name: rule.name,
        severity: rule.sev,
        confidence: "high",
        author: "GateGuardian",
        action_alert: 1,
        action_block: 0,
        source: rule.src,
        operation: rule.op,
        outcome: "success",
        comm: rule.comm,
        tgid,
        process_start_ns: startNs,
        pack_revision: host.host.pack,
        pack_hash: "f3a1c0ffee",
        evidence: JSON.stringify([
          { index: 1, location: "24:3" },
          { index: 2, location: "31:5" },
        ]),
        steps,
        fields: JSON.stringify({ SOURCE: rule.src, OPERATION: rule.op }),
        raw,
        status,
        classification,
      });
      n++;
    }
    console.log(`seeded ${n} demo alerts across ${agentIds.length} hosts`);
  });
}

console.log(`database ready at ${DB_PATH}`);
