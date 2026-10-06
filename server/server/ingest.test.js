import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";

import { buildServer } from "./index.js";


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
