import assert from "node:assert/strict";
import test from "node:test";

import { hashPassword, sessionCookieOptions } from "./auth.js";
import { buildServer, initialAdminPassword } from "./index.js";


test("first startup requires an explicit strong administrator password", () => {
  assert.throws(() => initialAdminPassword({}), /GG_ADMIN_PASSWORD/);
  assert.throws(() => initialAdminPassword({ GG_ADMIN_PASSWORD: "short" }), /12 characters/);
  assert.equal(
    initialAdminPassword({ GG_ADMIN_PASSWORD: "correct-horse-battery" }),
    "correct-horse-battery",
  );
});

test("secure cookies are explicit for TLS deployments", () => {
  assert.equal(sessionCookieOptions({}).secure, false);
  assert.equal(sessionCookieOptions({ GG_SECURE_COOKIES: "1" }).secure, true);
});

test("login failures do not lock out valid credentials", async () => {
  const { app, db } = buildServer({ dbPath: ":memory:", logger: false });
  db.prepare(
    "INSERT INTO users (username, password_hash, role, created_at) VALUES (?, ?, ?, ?)"
  ).run("admin", hashPassword("correct-password"), "admin", Date.now());
  for (let attempt = 0; attempt < 5; attempt++) {
    const response = await app.inject({
      method: "POST", url: "/api/auth/login",
      payload: { username: "admin", password: "wrong-password" },
    });
    assert.equal(response.statusCode, 401);
  }
  const valid = await app.inject({
    method: "POST", url: "/api/auth/login",
    payload: { username: "admin", password: "correct-password" },
  });
  assert.equal(valid.statusCode, 200);
  await app.close();
  db.close();
});
