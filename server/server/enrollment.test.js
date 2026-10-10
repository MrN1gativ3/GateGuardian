import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import test from "node:test";

import { buildServer } from "./index.js";
import { authenticateAgent } from "./ingest.js";

function openssl(...args) {
  const result = spawnSync("openssl", args, { encoding: "utf8" });
  assert.equal(result.status, 0, result.stderr);
}

test("enrollment consumes one token and binds a revocable client certificate", async () => {
  const directory = mkdtempSync(join(tmpdir(), "gg-enrollment-"));
  try {
    const caKey = join(directory, "ca.key");
    const caCert = join(directory, "ca.crt");
    const agentKey = join(directory, "agent.key");
    const csr = join(directory, "agent.csr");
    openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
      "-subj", "/CN=GateGuardian Test CA", "-keyout", caKey, "-out", caCert);
    openssl("req", "-new", "-newkey", "rsa:2048", "-nodes",
      "-subj", "/CN=test-agent", "-keyout", agentKey, "-out", csr);

    const { app, db } = buildServer({
      dbPath: ":memory:", logger: false,
      enrollment: { caKey, caCert, certificateDays: 1 },
    });
    const addToken = (id, secret, expiresAt) => db.prepare(
      `INSERT INTO enrollment_tokens
       (token_id, hash, name, created_at, expires_at) VALUES (?, ?, ?, ?, ?)`
    ).run(id, createHash("sha256").update(secret).digest("hex"), id, Date.now(), expiresAt);

    addToken("expired", "expired-secret", Date.now() - 1);
    const expired = await app.inject({
      method: "POST", url: "/api/v1/enroll",
      payload: { token: "expired.expired-secret", host_id: "expired-host",
                 hostname: "expired", csr: readFileSync(csr, "utf8") },
    });
    assert.equal(expired.statusCode, 410);

    addToken("valid", "valid-secret", Date.now() + 60_000);
    const invalid = await app.inject({
      method: "POST", url: "/api/v1/enroll",
      payload: { token: "valid.valid-secret", host_id: "cert-host",
                 hostname: "cert-host", csr: "not a csr" },
    });
    assert.equal(invalid.statusCode, 400);
    const enrolled = await app.inject({
      method: "POST", url: "/api/v1/enroll",
      payload: { token: "valid.valid-secret", host_id: "cert-host",
                 hostname: "cert-host", csr: readFileSync(csr, "utf8") },
    });
    assert.equal(enrolled.statusCode, 200, enrolled.body);
    assert.match(enrolled.json().certificate, /BEGIN CERTIFICATE/);
    assert.match(enrolled.json().ca_certificate, /BEGIN CERTIFICATE/);
    const certificate = db.prepare("SELECT * FROM agent_certificates").get();
    assert.ok(certificate.fingerprint);
    assert.equal(db.prepare(
      "SELECT consumed_at FROM enrollment_tokens WHERE token_id='valid'"
    ).get().consumed_at > 0, true);

    const reused = await app.inject({
      method: "POST", url: "/api/v1/enroll",
      payload: { token: "valid.valid-secret", host_id: "second-host",
                 hostname: "second", csr: readFileSync(csr, "utf8") },
    });
    assert.equal(reused.statusCode, 409);
    assert.equal(db.prepare("SELECT COUNT(*) AS n FROM agents").get().n, 1);

    const request = {
      headers: {},
      raw: { socket: { authorized: true, getPeerCertificate: () => ({
        fingerprint256: certificate.fingerprint,
      }) } },
    };
    assert.equal(authenticateAgent(db, request, true).agent_id, certificate.agent_id);
    db.prepare("UPDATE agent_certificates SET revoked_at=? WHERE id=?")
      .run(Date.now(), certificate.id);
    assert.equal(authenticateAgent(db, request, true), null);

    await app.close();
    db.close();
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});
