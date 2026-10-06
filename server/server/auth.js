// Authentication, sessions, role-based access control, and audit logging.
//
// Roles (least to most privileged):
//   viewer  — read alerts, agents, rules
//   analyst — viewer + triage (status, classification, notes, assignment)
//   admin   — analyst + users, agent tokens, audit log, deletions
//
// Passwords use scrypt (node:crypto). Session tokens are random 256-bit
// values stored only as SHA-256 hashes in the database.

import { createHash, randomBytes, scryptSync, timingSafeEqual } from "node:crypto";

const SESSION_TTL_MS = 12 * 60 * 60 * 1000; // 12 hours

const ROLE_RANK = { viewer: 1, analyst: 2, admin: 3 };

export function hashPassword(password) {
  const salt = randomBytes(16).toString("hex");
  const hash = scryptSync(password, salt, 64).toString("hex");
  return `scrypt:${salt}:${hash}`;
}

export function verifyPassword(password, stored) {
  const [scheme, salt, hash] = String(stored).split(":");
  if (scheme !== "scrypt" || !salt || !hash) return false;
  const candidate = scryptSync(password, salt, 64);
  const expected = Buffer.from(hash, "hex");
  return candidate.length === expected.length && timingSafeEqual(candidate, expected);
}

function sha256(value) {
  return createHash("sha256").update(value).digest("hex");
}

// --- sessions ---------------------------------------------------------------

export function createSession(db, userId) {
  const token = randomBytes(32).toString("base64url");
  const nowTs = Date.now();
  db.prepare(
    "INSERT INTO sessions (token_hash, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)"
  ).run(sha256(token), userId, nowTs, nowTs + SESSION_TTL_MS);
  return token;
}

export function destroySession(db, token) {
  if (token) db.prepare("DELETE FROM sessions WHERE token_hash = ?").run(sha256(token));
}

export function getUserForToken(db, token) {
  if (!token) return null;
  const row = db
    .prepare(
      `SELECT u.id, u.username, u.role, u.disabled
       FROM sessions s JOIN users u ON u.id = s.user_id
       WHERE s.token_hash = ? AND s.expires_at > ?`
    )
    .get(sha256(token), Date.now());
  if (!row || row.disabled) return null;
  return { id: row.id, username: row.username, role: row.role };
}

// --- access control ---------------------------------------------------------

export function requireUser(req, reply, db) {
  const token = req.cookies?.gg_session;
  const user = getUserForToken(db, token);
  if (!user) {
    reply.code(401).send({ error: "authentication required" });
    return null;
  }
  req.user = user;
  return user;
}

export function requireRole(req, reply, role) {
  if (ROLE_RANK[req.user.role] < ROLE_RANK[role]) {
    reply.code(403).send({ error: `requires ${role} role` });
    return false;
  }
  return true;
}

export const SESSION_COOKIE = "gg_session";

export function sessionCookieOptions(env = process.env) {
  return {
    httpOnly: true,
    sameSite: "lax",
    secure: env.GG_SECURE_COOKIES === "1",
    path: "/",
    maxAge: SESSION_TTL_MS / 1000,
  };
}

// --- audit ------------------------------------------------------------------

export function audit(db, req, action, target = "", detail = "") {
  const userId = req.user?.id ?? null;
  const username = req.user?.username ?? "";
  const ip = req.ip ?? "";
  db.prepare(
    "INSERT INTO audit_log (ts, user_id, username, action, target, detail, ip) VALUES (?, ?, ?, ?, ?, ?, ?)"
  ).run(Date.now(), userId, username, action, target, detail, ip);
}
