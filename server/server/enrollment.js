import { createHash, randomBytes, timingSafeEqual, X509Certificate } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";

import { transaction } from "./db.js";

const IDENTITY = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;

function tokenRecord(db, value) {
  const dot = value.indexOf(".");
  if (dot < 1) return null;
  const row = db.prepare("SELECT * FROM enrollment_tokens WHERE token_id=?")
    .get(value.slice(0, dot));
  if (!row) return null;
  const actual = createHash("sha256").update(value.slice(dot + 1)).digest();
  const expected = Buffer.from(row.hash, "hex");
  return actual.length === expected.length && timingSafeEqual(actual, expected) ? row : null;
}

function runOpenSsl(args) {
  const result = spawnSync("openssl", args, { encoding: "utf8", timeout: 10_000 });
  if (result.status !== 0) throw new Error("CERTIFICATE_ERROR");
}

function validCsr(pem) {
  if (typeof pem !== "string" || pem.length > 32 * 1024 ||
      !pem.includes("-----BEGIN CERTIFICATE REQUEST-----")) return false;
  const directory = mkdtempSync(join(tmpdir(), "gg-csr-"));
  try {
    const path = join(directory, "request.csr");
    writeFileSync(path, pem, { mode: 0o600 });
    runOpenSsl(["req", "-in", path, "-noout", "-verify"]);
    return true;
  } catch {
    return false;
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
}

function issueCertificate(csr, agentId, config) {
  const directory = mkdtempSync(join(tmpdir(), "gg-cert-"));
  try {
    const csrPath = join(directory, "request.csr");
    const certPath = join(directory, "agent.crt");
    const extensions = join(directory, "extensions.cnf");
    writeFileSync(csrPath, csr, { mode: 0o600 });
    writeFileSync(extensions,
      "basicConstraints=critical,CA:FALSE\n" +
      "keyUsage=critical,digitalSignature,keyEncipherment\n" +
      "extendedKeyUsage=clientAuth\n" +
      `subjectAltName=URI:urn:gateguardian:agent:${agentId}\n`, { mode: 0o600 });
    const serial = randomBytes(16).toString("hex");
    runOpenSsl(["x509", "-req", "-in", csrPath, "-CA", config.caCert,
      "-CAkey", config.caKey, "-set_serial", `0x${serial}`, "-days",
      String(config.certificateDays || 30), "-sha256", "-extfile", extensions,
      "-out", certPath]);
    return readFileSync(certPath, "utf8");
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
}

export function registerEnrollmentRoutes(app, db, audit, config) {
  app.post("/api/v1/enroll", async (req, reply) => {
    if (!config?.caKey || !config?.caCert) {
      return reply.code(503).send({ error: "enrollment is not configured" });
    }
    const body = req.body || {};
    const hostId = String(body.host_id || "");
    const hostname = String(body.hostname || "").slice(0, 255);
    const token = tokenRecord(db, String(body.token || ""));
    if (!token) return reply.code(401).send({ error: "invalid enrollment token" });
    if (token.expires_at <= Date.now()) {
      return reply.code(410).send({ error: "enrollment token expired" });
    }
    if (token.consumed_at) return reply.code(409).send({ error: "enrollment token used" });
    if (!IDENTITY.test(hostId) || !validCsr(body.csr)) {
      return reply.code(400).send({ error: "invalid enrollment request" });
    }
    try {
      const result = transaction(db, () => {
        const fresh = db.prepare(
          "SELECT consumed_at, expires_at FROM enrollment_tokens WHERE id=?"
        ).get(token.id);
        if (fresh.consumed_at) throw new Error("TOKEN_USED");
        if (fresh.expires_at <= Date.now()) throw new Error("TOKEN_EXPIRED");
        if (db.prepare("SELECT id FROM agents WHERE host_id=?").get(hostId)) {
          throw new Error("HOST_EXISTS");
        }
        const now = Date.now();
        const inserted = db.prepare(
          "INSERT INTO agents (host_id, hostname, first_seen_at, last_seen_at) VALUES (?, ?, ?, ?)"
        ).run(hostId, hostname || hostId, now, now);
        const agentId = Number(inserted.lastInsertRowid);
        const certificate = issueCertificate(body.csr, agentId, config);
        const parsed = new X509Certificate(certificate);
        db.prepare(
          `INSERT INTO agent_certificates
           (agent_id, serial, fingerprint, issued_at, expires_at)
           VALUES (?, ?, ?, ?, ?)`
        ).run(agentId, parsed.serialNumber, parsed.fingerprint256, now,
          Date.parse(parsed.validTo));
        const consumed = db.prepare(
          "UPDATE enrollment_tokens SET consumed_at=?, agent_id=? " +
          "WHERE id=? AND consumed_at IS NULL"
        ).run(now, agentId, token.id);
        if (Number(consumed.changes) !== 1) throw new Error("TOKEN_USED");
        return { agentId, certificate };
      });
      req.user = { id: null, username: `enrollment:${token.token_id}` };
      audit(db, req, "agent.enroll", hostId, `agent_id=${result.agentId}`);
      return {
        agent_id: result.agentId,
        certificate: result.certificate,
        ca_certificate: readFileSync(config.caCert, "utf8"),
      };
    } catch (error) {
      if (error.message === "TOKEN_USED") return reply.code(409).send({ error: "token used" });
      if (error.message === "TOKEN_EXPIRED") return reply.code(410).send({ error: "token expired" });
      if (error.message === "HOST_EXISTS") return reply.code(409).send({ error: "host exists" });
      if (error.message === "CERTIFICATE_ERROR") {
        return reply.code(400).send({ error: "certificate request rejected" });
      }
      throw error;
    }
  });
}
