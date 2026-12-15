import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";

import { hashPassword } from "./auth.js";
import { buildServer } from "./index.js";


function agentToken(db, tokenId = "batch", secret = "batch-secret") {
  db.prepare(
    "INSERT INTO agent_tokens (token_id, hash, name, created_at) VALUES (?, ?, ?, ?)"
  ).run(tokenId, createHash("sha256").update(secret).digest("hex"), tokenId, Date.now());
  return { authorization: `Bearer ${tokenId}.${secret}` };
}

function batch(batchId, first, records, overrides = {}) {
  return {
    schema_version: 1,
    batch_id: batchId,
    host_id: "batch-host",
    hostname: "batch-hostname",
    boot_id: "boot-one",
    first_sequence: first,
    last_sequence: first + records.length - 1,
    records: records.map((record, index) => ({
      event_id: record.event_id,
      sequence: first + index,
      record_class: "alert",
      payload: `ALERT RULE_ID=[GGR-BATCH-1] EVENT_ID=[${record.event_id}] ` +
        `MONOTONIC_NS=[${first + index}] BOOT_ID=[boot-one]`,
      ...record,
    })),
    ...overrides,
  };
}


test("versioned batches acknowledge atomically and replay without duplicates", async () => {
  const { app, db } = buildServer({ dbPath: ":memory:", logger: false });
  const headers = agentToken(db);

  const original = batch("batch-one", 1, [
    { event_id: "event-one" }, { event_id: "event-two" },
  ]);
  const accepted = await app.inject({
    method: "POST", url: "/api/v1/ingest/batches", headers, payload: original,
  });
  assert.equal(accepted.statusCode, 200);
  assert.deepEqual(accepted.json(), {
    ok: true, acknowledged_sequence: 2, accepted: 2, duplicates: 0,
  });

  const replay = await app.inject({
    method: "POST", url: "/api/v1/ingest/batches", headers, payload: original,
  });
  assert.equal(replay.statusCode, 200);
  assert.deepEqual(replay.json(), {
    ok: true, acknowledged_sequence: 2, accepted: 0, duplicates: 2,
  });

  const overlap = batch("batch-two", 2, [
    original.records[1], { event_id: "event-three" },
  ]);
  const resumed = await app.inject({
    method: "POST", url: "/api/v1/ingest/batches", headers, payload: overlap,
  });
  assert.equal(resumed.statusCode, 200);
  assert.deepEqual(resumed.json(), {
    ok: true, acknowledged_sequence: 3, accepted: 1, duplicates: 1,
  });
  const staleReplay = await app.inject({
    method: "POST", url: "/api/v1/ingest/batches", headers, payload: original,
  });
  assert.equal(staleReplay.statusCode, 200);
  assert.equal(staleReplay.json().acknowledged_sequence, 3);
  assert.equal(db.prepare("SELECT COUNT(*) AS n FROM agent_events").get().n, 3);
  assert.equal(db.prepare("SELECT COUNT(*) AS n FROM alerts").get().n, 3);

  const reusedId = structuredClone(original);
  reusedId.records[0].payload += " CHANGED=[1]";
  const collision = await app.inject({
    method: "POST", url: "/api/v1/ingest/batches", headers, payload: reusedId,
  });
  assert.equal(collision.statusCode, 409);

  const invalidBatches = [
    { payload: batch("wrong-boot", 4, [{
      event_id: "wrong-boot-event",
      payload: "ALERT RULE_ID=[GGR-BATCH-1] EVENT_ID=[wrong-boot-event] " +
        "MONOTONIC_NS=[4] BOOT_ID=[boot-two]",
    }]), status: 400 },
    { payload: batch("gap", 5, [{ event_id: "gap-event" }]), status: 409 },
    { payload: { ...batch("version", 4, [{ event_id: "version-event" }]),
                 schema_version: 3 }, status: 400 },
    { payload: batch("malformed", 4, [{ event_id: "" }]), status: 400 },
    { payload: batch("oversized", 4,
        Array.from({ length: 1001 }, (_, i) => ({ event_id: `large-${i}` }))),
      status: 400 },
  ];
  for (const invalid of invalidBatches) {
    const response = await app.inject({
      method: "POST", url: "/api/v1/ingest/batches", headers, payload: invalid.payload,
    });
    assert.equal(response.statusCode, invalid.status);
  }

  const conflicting = batch("conflicting", 3, [
    { event_id: "replacement-three" }, { event_id: "must-roll-back" },
  ]);
  const rolledBack = await app.inject({
    method: "POST", url: "/api/v1/ingest/batches", headers, payload: conflicting,
  });
  assert.equal(rolledBack.statusCode, 409);
  assert.equal(db.prepare("SELECT COUNT(*) AS n FROM agent_events").get().n, 3);
  assert.equal(
    db.prepare("SELECT acknowledged_sequence FROM agent_acknowledgements").get()
      .acknowledged_sequence,
    3,
  );

  await app.close();
  db.close();
});


test("an agent fetches its desired state and reports convergence without stale rollback", async () => {
  const { app, db } = buildServer({ dbPath: ":memory:", logger: false });
  const headers = agentToken(db, "state", "state-secret");
  const claimed = await app.inject({
    method: "POST", url: "/api/v1/ingest/health", headers,
    payload: { host_id: "state-host", hostname: "state-host" },
  });
  assert.equal(claimed.statusCode, 200);
  const agentId = claimed.json().agent_id;
  db.prepare(
    `INSERT INTO agent_state
     (agent_id, desired_revision, desired_artifacts, desired_updated_at)
     VALUES (?, 2, ?, ?)`
  ).run(agentId, JSON.stringify({ rule_pack: { path: "/missing/rules.ggp" } }), Date.now());

  const desired = await app.inject({
    method: "GET", url: "/api/v1/agent/desired-state", headers,
  });
  assert.equal(desired.statusCode, 200);
  assert.deepEqual(desired.json(), {
    schema_version: 1,
    revision: 2,
    artifacts: { rule_pack: { path: "/missing/rules.ggp" } },
  });

  const failed = await app.inject({
    method: "POST", url: "/api/v1/agent/reported-state", headers,
    payload: {
      desired_revision: 2, applied_revision: 0, status: "failed",
      error: "rule pack is unavailable",
    },
  });
  assert.equal(failed.statusCode, 200);
  let state = db.prepare("SELECT * FROM agent_state WHERE agent_id = ?").get(agentId);
  assert.equal(state.reported_desired_revision, 2);
  assert.equal(state.reported_revision, 0);
  assert.equal(state.reported_status, "failed");

  const applied = await app.inject({
    method: "POST", url: "/api/v1/agent/reported-state", headers,
    payload: { desired_revision: 2, applied_revision: 2, status: "applied", error: "" },
  });
  assert.equal(applied.statusCode, 200);
  const stale = await app.inject({
    method: "POST", url: "/api/v1/agent/reported-state", headers,
    payload: { desired_revision: 1, applied_revision: 1, status: "applied", error: "" },
  });
  assert.equal(stale.statusCode, 409);
  state = db.prepare("SELECT * FROM agent_state WHERE agent_id = ?").get(agentId);
  assert.equal(state.reported_revision, 2);
  assert.equal(state.reported_desired_revision, 2);

  const unclaimedHeaders = agentToken(db, "other-state", "other-secret");
  const unclaimed = await app.inject({
    method: "GET", url: "/api/v1/agent/desired-state", headers: unclaimedHeaders,
  });
  assert.equal(unclaimed.statusCode, 409);

  await app.close();
  db.close();
});


test("an enrolled token cannot impersonate a second host", async () => {
  const { app, db } = buildServer({ dbPath: ":memory:", logger: false });
  const secret = "test-secret";
  db.prepare(
    "INSERT INTO agent_tokens (token_id, hash, name, created_at) VALUES (?, ?, ?, ?)"
  ).run("token1", createHash("sha256").update(secret).digest("hex"), "test", Date.now());
  const headers = { authorization: `Bearer token1.${secret}` };

  const enrolled = await app.inject({
    method: "POST",
    url: "/api/v1/ingest/health",
    headers,
    payload: { host_id: "host-a", hostname: "alpha" },
  });
  assert.equal(enrolled.statusCode, 200);

  const invalidHost = await app.inject({
    method: "POST",
    url: "/api/v1/ingest/health",
    headers,
    payload: { host_id: "host-a\nforged" },
  });
  assert.equal(invalidHost.statusCode, 400);

  const heartbeat = await app.inject({
    method: "POST",
    url: "/api/v1/ingest/health",
    headers,
    payload: { host_id: "host-b", hostname: "beta" },
  });
  assert.equal(heartbeat.statusCode, 403);

  const alerts = await app.inject({
    method: "POST",
    url: "/api/v1/ingest/alerts",
    headers,
    payload: { host_id: "host-b", alerts: [] },
  });
  assert.equal(alerts.statusCode, 403);
  assert.equal(db.prepare("SELECT COUNT(*) AS n FROM agents").get().n, 1);

  await app.close();
  db.close();
});

test("a fresh token cannot take over an existing host", async () => {
  const { app, db } = buildServer({ dbPath: ":memory:", logger: false });
  for (const [id, secret] of [["first", "first-secret"], ["second", "second-secret"]]) {
    db.prepare(
      "INSERT INTO agent_tokens (token_id, hash, name, created_at) VALUES (?, ?, ?, ?)"
    ).run(id, createHash("sha256").update(secret).digest("hex"), id, Date.now());
  }
  const first = await app.inject({
    method: "POST", url: "/api/v1/ingest/health",
    headers: { authorization: "Bearer first.first-secret" },
    payload: { host_id: "protected-host", hostname: "alpha" },
  });
  assert.equal(first.statusCode, 200);

  const takeover = await app.inject({
    method: "POST", url: "/api/v1/ingest/health",
    headers: { authorization: "Bearer second.second-secret" },
    payload: { host_id: "protected-host", hostname: "attacker" },
  });
  assert.equal(takeover.statusCode, 403);
  assert.equal(db.prepare("SELECT hostname FROM agents WHERE host_id = ?").get("protected-host").hostname, "alpha");
  assert.equal(db.prepare("SELECT agent_id FROM agent_tokens WHERE token_id = ?").get("second").agent_id, null);

  await app.close();
  db.close();
});

test("pre-parsed alerts require a stable event identity", async () => {
  const { app, db } = buildServer({ dbPath: ":memory:", logger: false });
  const secret = "alert-secret";
  db.prepare(
    "INSERT INTO agent_tokens (token_id, hash, name, created_at) VALUES (?, ?, ?, ?)"
  ).run("alerts", createHash("sha256").update(secret).digest("hex"), "alerts", Date.now());
  const response = await app.inject({
    method: "POST", url: "/api/v1/ingest/alerts",
    headers: { authorization: `Bearer alerts.${secret}` },
    payload: {
      host_id: "alert-host",
      alerts: [
        { rule_id: "GGR-TEST-1", TGID: 7 },
        { rule_id: "GGR-TEST-1", TGID: 7, event_id: "event-a" },
        { rule_id: "GGR-TEST-1", TGID: 7, event_id: "event-b" },
      ],
    },
  });
  assert.equal(response.statusCode, 200);
  assert.equal(response.json().accepted, 2);
  assert.equal(response.json().rejected, 1);
  assert.equal(db.prepare("SELECT COUNT(*) AS n FROM alerts").get().n, 2);

  await app.close();
  db.close();
});

test("monotonic alert identity includes the host boot", async () => {
  const { app, db } = buildServer({ dbPath: ":memory:", logger: false });
  const secret = "boot-secret";
  db.prepare(
    "INSERT INTO agent_tokens (token_id, hash, name, created_at) VALUES (?, ?, ?, ?)"
  ).run("boot", createHash("sha256").update(secret).digest("hex"), "boot", Date.now());
  for (const bootId of ["boot-a", "boot-b"]) {
    const response = await app.inject({
      method: "POST", url: "/api/v1/ingest/alerts",
      headers: { authorization: `Bearer boot.${secret}` },
      payload: {
        host_id: "rebooted-host", boot_id: bootId,
        alerts: [{ rule_id: "GGR-TEST-2", monotonic_ns: "12345", TGID: 8 }],
      },
    });
    assert.equal(response.statusCode, 200);
    assert.equal(response.json().accepted, 1);
  }
  assert.equal(db.prepare("SELECT COUNT(*) AS n FROM alerts").get().n, 2);
  await app.close();
  db.close();
});

test("agent clock context sets event time and must match the batch boot", async () => {
  const { app, db } = buildServer({ dbPath: ":memory:", logger: false });
  const secret = "clock-secret";
  db.prepare(
    "INSERT INTO agent_tokens (token_id, hash, name, created_at) VALUES (?, ?, ?, ?)"
  ).run("clock", createHash("sha256").update(secret).digest("hex"), "clock", Date.now());
  const response = await app.inject({
    method: "POST", url: "/api/v1/ingest/alerts",
    headers: { authorization: `Bearer clock.${secret}` },
    payload: {
      host_id: "clock-host", boot_id: "boot-a",
      alerts: [
        "ALERT RULE_ID=[GGR-CLOCK-1] MONOTONIC_NS=[123] WALL_MS=[1700000000123] BOOT_ID=[boot-a] CLOCK_UNCERTAINTY_NS=[2000]",
        "ALERT RULE_ID=[GGR-CLOCK-2] MONOTONIC_NS=[124] WALL_MS=[1700000000124] BOOT_ID=[boot-b] CLOCK_UNCERTAINTY_NS=[2000]",
      ],
    },
  });
  assert.equal(response.statusCode, 200);
  assert.deepEqual(response.json(), { ok: true, accepted: 1, duplicates: 0, rejected: 1 });
  const alert = db.prepare("SELECT ts, fields FROM alerts").get();
  assert.equal(alert.ts, 1700000000123);
  assert.equal(JSON.parse(alert.fields).BOOT_ID, "boot-a");
  assert.equal(JSON.parse(alert.fields).CLOCK_UNCERTAINTY_NS, "2000");
  await app.close();
  db.close();
});

// The dashboard has to answer "what actually ran" without anyone returning to
// the host, so the forensic fields alerts.c emits must survive ingest and come
// back out of both list and detail.
test("forensic fields reach the dashboard", async () => {
  const { app, db } = buildServer({ dbPath: ":memory:", logger: false });
  const secret = "forensic-secret";
  db.prepare(
    "INSERT INTO agent_tokens (token_id, hash, name, created_at) VALUES (?, ?, ?, ?)"
  ).run("forensic", createHash("sha256").update(secret).digest("hex"), "forensic", Date.now());
  db.prepare(
    "INSERT INTO users (username, password_hash, role, created_at) VALUES (?, ?, 'admin', ?)"
  ).run("admin", hashPassword("correct-password"), Date.now());

  const ingested = await app.inject({
    method: "POST", url: "/api/v1/ingest/alerts",
    headers: { authorization: `Bearer forensic.${secret}` },
    payload: {
      host_id: "forensic-host", boot_id: "boot-1",
      alerts: [{
        rule_id: "GGR-PROC-0003", RULE: "TEMP_EXECUTION", SEVERITY: "high",
        CONFIDENCE: "high", SOURCE: "process", OPERATION: "exec",
        OUTCOME: "success", COMM: "payload", MITRE: "T1059.004,T1105",
        EVENT_ID: "evt-1", MONOTONIC_NS: "999",
        TGID: "4242", PROCESS_START_NS: "123",
        COMMAND_LINE: "/tmp/payload --stage2 http://10.0.0.5/x",
        ARGS_TRUNCATED: "0",
        PROCESS_PATH: "/tmp/payload",
        PROCESS_EXE: "/tmp/payload",
        PARENT_COMM: "bash", PARENT_PATH: "/bin/bash",
        USER: "root", UID: "0", GID: "0", EUID: "0",
        INDICATOR: "unlinked-exec",
        FILE: "/etc/crontab", FILE_MODE: "420", FILE_OWNER: "root",
        NETWORK_PROTOCOL: "tcp", DST_IP: "10.0.0.5", DST_PORT: "443",
      }],
    },
  });
  assert.equal(ingested.statusCode, 200);
  assert.equal(ingested.json().accepted, 1);

  const login = await app.inject({
    method: "POST", url: "/api/auth/login",
    payload: { username: "admin", password: "correct-password" },
  });
  assert.equal(login.statusCode, 200);
  const cookie = login.headers["set-cookie"].split(";", 1)[0];

  // The list must preview what the alert was about, not just name the rule.
  const list = await app.inject({ method: "GET", url: "/api/alerts", headers: { cookie } });
  assert.equal(list.statusCode, 200);
  const row = list.json().alerts[0];
  assert.equal(row.preview, "/tmp/payload --stage2 http://10.0.0.5/x");
  assert.equal(row.comm, "payload");

  // The detail must round-trip every field the sensor attached.
  const detail = await app.inject({
    method: "GET", url: `/api/alerts/${row.id}`, headers: { cookie },
  });
  assert.equal(detail.statusCode, 200);
  const f = detail.json().fields;
  assert.equal(f.MITRE, "T1059.004,T1105");
  const exported = await app.inject({
    method: "GET", url: `/api/alerts/${row.id}/export`, headers: { cookie },
  });
  assert.equal(exported.statusCode, 200);
  assert.equal(exported.json().alert.fields.MITRE, "T1059.004,T1105");
  assert.equal(f.COMMAND_LINE, "/tmp/payload --stage2 http://10.0.0.5/x");
  assert.equal(f.ARGS_TRUNCATED, "0");
  assert.equal(f.PROCESS_PATH, "/tmp/payload");
  assert.equal(f.PROCESS_EXE, "/tmp/payload");
  assert.equal(f.PARENT_COMM, "bash");
  assert.equal(f.PARENT_PATH, "/bin/bash");
  assert.equal(f.USER, "root");
  assert.equal(f.UID, "0");
  assert.equal(f.INDICATOR, "unlinked-exec");
  assert.equal(f.FILE, "/etc/crontab");
  assert.equal(f.FILE_MODE, "420");
  assert.equal(f.FILE_OWNER, "root");
  assert.equal(f.NETWORK_PROTOCOL, "tcp");
  assert.equal(f.DST_IP, "10.0.0.5");
  assert.equal(f.DST_PORT, "443");

  // Search must reach into the captured fields, not only the rule name.
  const search = await app.inject({
    method: "GET", url: "/api/alerts?q=stage2", headers: { cookie },
  });
  assert.equal(search.statusCode, 200);
  assert.equal(search.json().total, 1);

  await app.close();
  db.close();
});

test("sparse batches acknowledge only their own records across reboot and replay", async (t) => {
  const { app, db } = buildServer({ dbPath: ":memory:", logger: false });
  t.after(async () => { await app.close(); db.close(); });
  const headers = agentToken(db);
  const send = (payload) => app.inject({
    method: "POST", url: "/api/v1/ingest/batches", headers, payload,
  });
  assert.equal((await send(batch("old", 1, [{ event_id: "old" }]))).statusCode, 200);

  const old = batch("old", 1, [{ event_id: "old" }]);
  const afterUpgrade = await send({ ...old, schema_version: 2, batch_id: "old-v2" });
  assert.deepEqual(afterUpgrade.json(), {
    ok: true, acknowledged_sequence: 1, accepted: 0, duplicates: 1,
  });

  const sparse = batch("sparse", 2, [
    { event_id: "two", payload: "ALERT RULE_ID=[TEST] MONOTONIC_NS=[2] BOOT_ID=[boot-two]" },
    { event_id: "five", sequence: 5,
      payload: "ALERT RULE_ID=[TEST] MONOTONIC_NS=[5] BOOT_ID=[boot-two]" },
  ], { schema_version: 2, boot_id: "boot-two", last_sequence: 5 });
  const received = await send(sparse);
  assert.equal(received.statusCode, 200, received.body);
  assert.deepEqual(received.json(), {
    ok: true, acknowledged_sequence: 5, accepted: 2, duplicates: 0,
  });

  const later = batch("later", 8, [
    { event_id: "eight", payload: "ALERT RULE_ID=[TEST] MONOTONIC_NS=[8] BOOT_ID=[boot-two]" },
  ], { schema_version: 2, boot_id: "boot-two" });
  assert.equal((await send(later)).statusCode, 200);
  assert.deepEqual((await send(sparse)).json(), {
    ok: true, acknowledged_sequence: 5, accepted: 0, duplicates: 2,
  });

  const unordered = structuredClone(sparse);
  unordered.batch_id = "unordered";
  unordered.records[1].sequence = 2;
  unordered.last_sequence = 2;
  assert.equal((await send(unordered)).statusCode, 400);
  assert.equal(db.prepare("SELECT COUNT(*) AS n FROM alerts").get().n, 4);
});

test("repeat receipts coalesce matching open alerts and exceptions expire", async (t) => {
  const { app, db } = buildServer({ dbPath: ":memory:", logger: false });
  t.after(async () => { await app.close(); db.close(); });
  const headers = agentToken(db);
  const send = (sequence, path, extra = "") => app.inject({
    method: "POST", url: "/api/v1/ingest/batches", headers,
    payload: batch(`repeat-${sequence}`, sequence, [{
      event_id: `event-${sequence}`,
      payload: `ALERT RULE_ID=[DEMO] MONOTONIC_NS=[${sequence}] TGID=[10] PROCESS_START_NS=[40] PROCESS_EXE=[${path}]${extra}`,
    }]),
  });
  assert.equal((await send(1, "/usr/bin/demo")).statusCode, 200);
  assert.equal((await send(2, "/usr/bin/demo")).statusCode, 200);
  assert.equal((await send(2, "/usr/bin/demo")).json().duplicates, 1);
  assert.equal(db.prepare("SELECT COUNT(*) AS n FROM alerts").get().n, 1);
  assert.equal(db.prepare("SELECT COUNT(*) AS n FROM alert_repeat_receipts WHERE alert_id IS NOT NULL").get().n, 1);
  db.exec("UPDATE alerts SET status='closed'");
  const add = db.prepare("INSERT INTO alert_exceptions (rule_id,host_id,scope,value,reason,expires_at) VALUES ('DEMO','batch-host','path','/usr/bin/demo','test',?)");
  add.run(Date.now() + 60000);
  assert.equal((await send(3, "/usr/bin/demo")).statusCode, 200);
  assert.equal(db.prepare("SELECT COUNT(*) AS n FROM alerts").get().n, 1);
  assert.equal((await send(4, "/usr/bin/demo", " ACTION_BLOCK=[1]")).statusCode, 200);
  assert.equal(db.prepare("SELECT COUNT(*) AS n FROM alerts").get().n, 2);
  db.exec("UPDATE alert_exceptions SET expires_at=0");
  assert.equal((await send(5, "/usr/bin/demo")).statusCode, 200);
  assert.equal(db.prepare("SELECT COUNT(*) AS n FROM alerts").get().n, 3);
});
