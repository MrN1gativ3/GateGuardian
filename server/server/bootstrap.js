// Create the first administrator and one agent token for a local beta install.
// Prints only the new bearer token to stdout so an installer can store it.

import { createHash, randomBytes } from "node:crypto";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { hashPassword } from "./auth.js";
import { openDb } from "./db.js";

const here = dirname(fileURLToPath(import.meta.url));
const dbPath = process.env.GG_DB || join(here, "..", "data", "gateguardian.db");
const username = String(process.env.GG_ADMIN_USER || "admin").trim();
const password = String(process.env.GG_ADMIN_PASSWORD || "");
const db = openDb(dbPath);

try {
  let admin = db.prepare("SELECT id FROM users WHERE username = ?").get(username);
  if (!admin) {
    if (password.length < 12) {
      throw new Error("GG_ADMIN_PASSWORD must be at least 12 characters for first setup");
    }
    const result = db.prepare(
      "INSERT INTO users (username, password_hash, role, created_at) VALUES (?, ?, 'admin', ?)"
    ).run(username, hashPassword(password), Date.now());
    admin = { id: Number(result.lastInsertRowid) };
  }
  const tokenId = randomBytes(6).toString("hex");
  const secret = randomBytes(24).toString("base64url");
  db.prepare(
    `INSERT INTO agent_tokens (token_id, hash, name, created_at, created_by)
     VALUES (?, ?, 'local beta agent', ?, ?)`
  ).run(tokenId, createHash("sha256").update(secret).digest("hex"), Date.now(), admin.id);
  process.stdout.write(`${tokenId}.${secret}\n`);
} finally {
  db.close();
}
