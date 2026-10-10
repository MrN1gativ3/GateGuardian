import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { hashPassword, sessionCookieOptions } from "./auth.js";
import { buildServer, initialAdminPassword, isEntryFor, serverTlsOptions } from "./index.js";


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

test("mutual TLS mode fails closed when server material is incomplete", () => {
  assert.throws(
    () => serverTlsOptions({ GG_REQUIRE_AGENT_MTLS: "1" }),
    /GG_TLS_CERT, GG_TLS_KEY, and GG_AGENT_CA are required/,
  );
  assert.equal(serverTlsOptions({}), undefined);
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

test("entry point is detected through a release symlink", () => {
  // The systemd unit launches /opt/gateguardian/current/... where `current`
  // points at the active release. A plain string compare against argv[1]
  // never matches import.meta.url (which Node resolves to the real path),
  // so the server would exit silently without listening.
  const dir = mkdtempSync(join(tmpdir(), "gg-symlink-"));
  try {
    const release = join(dir, "releases", "1.0.0");
    mkdirSync(release, { recursive: true });
    const real = join(release, "server.js");
    writeFileSync(real, "export {};\n");
    symlinkSync(release, join(dir, "current"));
    const viaSymlink = join(dir, "current", "server.js");

    assert.notEqual(viaSymlink, real, "symlink path differs from real path");
    assert.equal(isEntryFor(viaSymlink, real), true,
      "must be recognized as entry point when launched via symlink");
    assert.equal(isEntryFor(join(dir, "missing.js"), real), false,
      "unrelated path must not match");
    assert.equal(isEntryFor(undefined, real), false,
      "absent argv[1] must not match");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
