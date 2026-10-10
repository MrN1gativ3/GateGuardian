import assert from "node:assert/strict";
import test from "node:test";

import { hashPassword } from "./auth.js";
import { buildServer } from "./index.js";


test("an administrator can create a replacement token bound to an agent", async () => {
  const { app, db } = buildServer({ dbPath: ":memory:", logger: false });
  db.prepare(
    "INSERT INTO users (username, password_hash, role, created_at) VALUES (?, ?, 'admin', ?)"
  ).run("admin", hashPassword("correct-password"), Date.now());
  const agent = db.prepare(
    "INSERT INTO agents (host_id, hostname, first_seen_at, last_seen_at) VALUES (?, ?, ?, ?)"
  ).run("existing-host", "existing-host", Date.now(), Date.now());
  const login = await app.inject({
    method: "POST", url: "/api/auth/login",
    payload: { username: "admin", password: "correct-password" },
  });
  assert.equal(login.statusCode, 200);
  const cookie = login.headers["set-cookie"].split(";", 1)[0];
  const created = await app.inject({
    method: "POST", url: "/api/agents/tokens",
    headers: { cookie },
    payload: { name: "replacement", agent_id: Number(agent.lastInsertRowid) },
  });
  assert.equal(created.statusCode, 200);
  const tokenId = created.json().token_id;
  assert.equal(
    db.prepare("SELECT agent_id FROM agent_tokens WHERE token_id = ?").get(tokenId).agent_id,
    Number(agent.lastInsertRowid),
  );
  const enrollment = await app.inject({
    method: "POST", url: "/api/agents/enrollment-tokens",
    headers: { cookie }, payload: { name: "new host", expires_in_seconds: 300 },
  });
  assert.equal(enrollment.statusCode, 200);
  assert.match(enrollment.json().token, /^[^.]+\.[^.]+$/);
  const enrollmentRow = db.prepare(
    "SELECT hash, expires_at, consumed_at FROM enrollment_tokens WHERE token_id=?"
  ).get(enrollment.json().token_id);
  assert.notEqual(enrollmentRow.hash, enrollment.json().token.split(".")[1]);
  assert.equal(enrollmentRow.consumed_at, null);
  assert.ok(enrollmentRow.expires_at > Date.now());
  await app.close();
  db.close();
});
