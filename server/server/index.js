// GateGuardian central server entry point.
//
// Serves the dashboard API and the built React UI from one Node process.
// Storage is a single SQLite file — the whole deployment runs on one machine
// while agents on any number of hosts POST telemetry to /api/v1/ingest/*.
//
//   npm run build    (once, to produce dist/)
//   npm start        (PORT=3000 by default)
//
// In development: `npm run dev` runs the API and the Vite dev server together.

import Fastify from "fastify";
import fastifyCookie from "@fastify/cookie";
import { createReadStream, existsSync, readFileSync, realpathSync, statSync } from "node:fs";
import { dirname, extname, join, normalize } from "node:path";
import { fileURLToPath } from "node:url";

import { openDb } from "./db.js";
import {
  audit,
  createSession,
  destroySession,
  getUserForToken,
  hashPassword,
  sessionCookieOptions,
  verifyPassword,
  SESSION_COOKIE,
} from "./auth.js";
import { registerRuleRoutes } from "./rules.js";
import { startHuntRetention } from "./retention.js";
import { registerApiRoutes } from "./api.js";
import { registerIngestRoutes } from "./ingest.js";
import { registerEnrollmentRoutes } from "./enrollment.js";

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = join(__dirname, "..");
const DIST = join(ROOT, "dist");
const DB_PATH = process.env.GG_DB || join(ROOT, "data", "gateguardian.db");
const PORT = Number(process.env.PORT || 3000);
const HOST = process.env.GG_HOST || "127.0.0.1";
const DUMMY_PASSWORD_HASH = hashPassword("GateGuardian invalid-login placeholder");
const LOGIN_WINDOW_MS = 60_000;
const LOGIN_BUCKETS_MAX = 4096;

const MIME = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".ico": "image/x-icon",
  ".json": "application/json; charset=utf-8",
  ".woff2": "font/woff2",
};

export function buildServer({ dbPath = DB_PATH, logger = undefined,
                              enrollment = enrollmentOptions(),
                              https = serverTlsOptions() } = {}) {
  const db = openDb(dbPath);
  const loginFailures = new Map();

  function loginKeys(req, username) {
    return [`ip:${req.ip || "unknown"}`, `user:${username.toLowerCase()}`];
  }

  function recordLoginFailure(keys, nowMs) {
    let largest = 0;
    for (const key of keys) {
      const current = loginFailures.get(key);
      const bucket = !current || current.expiresAt <= nowMs
        ? { count: 0, expiresAt: nowMs + LOGIN_WINDOW_MS }
        : current;
      bucket.count++;
      largest = Math.max(largest, bucket.count);
      loginFailures.delete(key);
      loginFailures.set(key, bucket);
    }
    while (loginFailures.size > LOGIN_BUCKETS_MAX) {
      loginFailures.delete(loginFailures.keys().next().value);
    }
    return largest;
  }

  const app = Fastify({
    logger: logger === undefined ? { level: process.env.LOG_LEVEL || "info" } : logger,
    trustProxy: process.env.GG_TRUSTED_PROXIES
      ? process.env.GG_TRUSTED_PROXIES.split(",").map((value) => value.trim()).filter(Boolean)
      : false,
    // Agents on other machines connect here; keep body limits bounded.
    bodyLimit: 4 * 1024 * 1024,
    https,
  });

  // Fastify's default JSON parser is fine; ingest also accepts text/plain
  // batches of raw loader lines for simple agents.
  app.addContentTypeParser(
    "text/plain",
    { parseAs: "string" },
    (req, body, done) => {
      const lines = String(body)
        .split("\n")
        .map((l) => l.trim())
        .filter(Boolean);
      done(null, { alerts: lines });
    }
  );

  app.register(fastifyCookie);

  // --- auth routes ----------------------------------------------------------

  app.post("/api/auth/login", async (req, reply) => {
    const username = String(req.body?.username ?? "").trim();
    const password = String(req.body?.password ?? "");
    const keys = loginKeys(req, username);
    const nowMs = Date.now();
    const user = db
      .prepare("SELECT * FROM users WHERE username = ? AND disabled = 0")
      .get(username);
    const passwordValid = verifyPassword(password, user?.password_hash || DUMMY_PASSWORD_HASH);
    if (!user || !passwordValid) {
      const failures = recordLoginFailure(keys, nowMs);
      // Slow repeated failures without creating a shared-IP/account lockout.
      await new Promise((resolve) => setTimeout(resolve, Math.min(failures * 100, 1000)));
      // Deliberately identical message for unknown user vs wrong password.
      return reply.code(401).send({ error: "invalid username or password" });
    }
    for (const key of keys) loginFailures.delete(key);
    const token = createSession(db, user.id);
    reply.setCookie(SESSION_COOKIE, token, sessionCookieOptions());
    req.user = { id: user.id, username: user.username, role: user.role };
    audit(db, req, "auth.login", user.username, "");
    return { user: { id: user.id, username: user.username, role: user.role } };
  });

  app.post("/api/auth/logout", async (req, reply) => {
    const token = req.cookies?.[SESSION_COOKIE];
    if (token) {
      const user = getUserForToken(db, token);
      if (user) {
        req.user = user;
        audit(db, req, "auth.logout", user.username, "");
      }
    }
    destroySession(db, token);
    reply.clearCookie(SESSION_COOKIE, { path: "/" });
    return { ok: true };
  });

  app.get("/api/auth/me", async (req, reply) => {
    const user = getUserForToken(db, req.cookies?.[SESSION_COOKIE]);
    if (!user) return reply.code(401).send({ error: "authentication required" });
    return { user };
  });

  // --- domain routes --------------------------------------------------------

  registerApiRoutes(app, db);
  registerRuleRoutes(app, db, dbPath);
  registerIngestRoutes(app, db, audit);
  registerEnrollmentRoutes(app, db, audit, enrollment);
  if (dbPath !== ":memory:") startHuntRetention(app, db);

  // --- static UI ------------------------------------------------------------

  const serveStatic = (req, reply) => {
    if (req.raw.url?.startsWith("/api/")) return false;
    if (!existsSync(DIST)) return false;
    let rel = normalize(req.raw.url.split("?")[0]).replace(/^(\.\.[/\\])+/, "");
    if (rel === "/" || rel === "\\") rel = "/index.html";
    let file = join(DIST, rel);
    if (!file.startsWith(DIST) || !existsSync(file) || !statSync(file).isFile()) {
      file = join(DIST, "index.html"); // SPA fallback
      if (!existsSync(file)) return false;
    }
    reply.type(MIME[extname(file)] || "application/octet-stream");
    reply.send(createReadStream(file));
    return true;
  };

  app.setNotFoundHandler((req, reply) => {
    if (serveStatic(req, reply)) return;
    reply.code(404).send({ error: "not found" });
  });

  return { app, db };
}

export function initialAdminPassword(env = process.env) {
  const password = String(env.GG_ADMIN_PASSWORD || "");
  if (!password) throw new Error("GG_ADMIN_PASSWORD is required for first startup");
  if (password.length < 12) throw new Error("GG_ADMIN_PASSWORD must be at least 12 characters");
  return password;
}

export function serverTlsOptions(env = process.env) {
  const cert = String(env.GG_TLS_CERT || "");
  const key = String(env.GG_TLS_KEY || "");
  const ca = String(env.GG_AGENT_CA || "");
  const configured = [cert, key, ca].filter(Boolean).length;
  if (!configured && env.GG_REQUIRE_AGENT_MTLS !== "1") return undefined;
  if (configured !== 3) {
    throw new Error("GG_TLS_CERT, GG_TLS_KEY, and GG_AGENT_CA are required together");
  }
  return {
    cert: readFileSync(cert), key: readFileSync(key), ca: readFileSync(ca),
    requestCert: true, rejectUnauthorized: false,
  };
}

export function enrollmentOptions(env = process.env) {
  const caCert = String(env.GG_ENROLLMENT_CA_CERT || "");
  const caKey = String(env.GG_ENROLLMENT_CA_KEY || "");
  if (!caCert && !caKey) return undefined;
  if (!caCert || !caKey) {
    throw new Error("GG_ENROLLMENT_CA_CERT and GG_ENROLLMENT_CA_KEY are required together");
  }
  return { caCert, caKey, certificateDays: Number(env.GG_AGENT_CERTIFICATE_DAYS || 30) };
}

// --- bootstrap --------------------------------------------------------------

// True when this file is the entry point (node server/index.js).
//
// Compare *resolved* paths: the systemd unit launches
// /opt/gateguardian/current/server/server/index.js, where `current` is a
// symlink to the active release. Node reports import.meta.url as the real
// path, so a plain string comparison against argv[1] never matches and the
// server silently exits without listening.
export function isEntryFor(argvPath, selfPath) {
  if (!argvPath) return false;
  if (argvPath === selfPath) return true;
  try {
    return realpathSync(argvPath) === realpathSync(selfPath);
  } catch {
    return false;
  }
}

const isMain = isEntryFor(process.argv[1], fileURLToPath(import.meta.url));
async function start() {
  const { app, db } = buildServer();
  try {
    const userCount = db.prepare("SELECT COUNT(*) AS n FROM users").get().n;
    if (userCount === 0) {
      const username = process.env.GG_ADMIN_USER || "admin";
      const password = initialAdminPassword();
      db.prepare(
        "INSERT INTO users (username, password_hash, role, created_at) VALUES (?, ?, 'admin', ?)"
      ).run(username, hashPassword(password), Date.now());
      app.log.warn(`created initial administrator "${username}"`);
    }
    await app.listen({ port: PORT, host: HOST });
    app.log.info(`GateGuardian dashboard on http://${HOST}:${PORT}  (db: ${DB_PATH})`);
  } catch (error) {
    app.log.error(error.message);
    db.close();
    process.exitCode = 1;
  }
}

if (isMain) start();
