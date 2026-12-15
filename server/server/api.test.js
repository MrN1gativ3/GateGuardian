import assert from "node:assert/strict";
import test from "node:test";

import { hashPassword } from "./auth.js";
import { buildServer } from "./index.js";

test("Hunt searches across hosts and joins only the same process and boot", async (t) => {
  const { app, db } = buildServer({ dbPath: ":memory:", logger: false });
  t.after(async () => { await app.close(); db.close(); });
  const query = "/api/hunt?q=%2Ftmp%2Fhunt-demo";
  assert.equal((await app.inject(query)).statusCode, 401);
  const password = "correct-password";
  const insertUser = db.prepare(
    "INSERT INTO users (username, password_hash, role, created_at) VALUES (?, ?, ?, ?)"
  );
  for (const role of ["admin", "viewer"]) insertUser.run(role, hashPassword(password), role, Date.now());
  const login = async (username) => (await app.inject({
    method: "POST", url: "/api/auth/login", payload: { username, password },
  })).headers["set-cookie"].split(";", 1)[0];
  assert.equal((await app.inject({ url: query, headers: { cookie: await login("viewer") } })).statusCode, 403);

  const addAgent = db.prepare(
    "INSERT INTO agents (host_id, hostname, first_seen_at, last_seen_at) VALUES (?, ?, 1, 1)"
  );
  const addEvent = db.prepare(
    "INSERT INTO agent_events (agent_id, host_id, boot_id, event_id, sequence, record_class, payload, received_at) " +
    "VALUES (?, ?, ?, ?, ?, 'event', ?, 1)"
  );
  const identity = " TGID=[42] PROCESS_START_NS=[123]";
  for (const host of ["one", "two"]) {
    const id = addAgent.run(host, host).lastInsertRowid;
    addEvent.run(id, host, "a", "exec", 1, "EXEC FILE=[/tmp/hunt-demo]" + identity);
    addEvent.run(id, host, "a", "file", 2, "CREATE PATH=[/tmp/output] NAME=[basename-demo]" + identity);
    addEvent.run(id, host, "a", "net", 3, "CONNECT ADDRESS=[127.0.0.1]" + identity);
    addEvent.run(id, host, "b", "other-boot", 1, "DELETE PATH=[/tmp/output]" + identity);
  }
  const response = await app.inject({ url: query, headers: { cookie: await login("admin") } });
  assert.equal(response.statusCode, 200);
  const { groups, matches } = response.json();
  assert.equal(matches, 2);
  assert.deepEqual(groups.map(({ hit }) => hit.host_id).sort(), ["one", "two"]);
  for (const { hit, related } of groups) {
    assert.deepEqual(related.map((event) => event.operation), ["CONNECT", "CREATE"]);
    assert.ok(related.every((event) => event.host_id === hit.host_id && event.boot_id === hit.boot_id));
  }
  const byName = await app.inject({
    url: "/api/hunt?q=basename-demo", headers: { cookie: await login("admin") },
  });
  assert.equal(byName.json().matches, 2);
});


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
