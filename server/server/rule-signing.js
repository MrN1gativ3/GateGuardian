import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, lstatSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { tmpdir } from "node:os";
import { fileURLToPath } from "node:url";
import { transaction } from "./db.js";
import { audit } from "./auth.js";

const installed = fileURLToPath(new URL("../../agent/ggrpack", import.meta.url));
const tool = process.env.GG_GGRPACK || (lstatSync(installed, { throwIfNoEntry: false })?.isFile()
  ? installed : fileURLToPath(new URL("../../agent/rules/ggrpack", import.meta.url)));
export const libraryHash = (source) => createHash("sha256").update(source).digest("hex");

function run(...args) {
  const result = spawnSync(tool, args, { timeout: 4000, maxBuffer: 64 * 1024 });
  if (result.status !== 0) throw new Error(`ggrpack ${args[0]} failed`);
}

export function registerSigningRoutes(routes, db, dbPath, enabledSource) {
  db.exec(`CREATE TABLE IF NOT EXISTS rule_packs (
    id INTEGER PRIMARY KEY,
    identifier TEXT NOT NULL,
    revision INTEGER NOT NULL UNIQUE,
    signer TEXT NOT NULL,
    created TEXT NOT NULL,
    library_hash TEXT NOT NULL,
    pack BLOB NOT NULL,
    created_at INTEGER NOT NULL
  )`);
  const temporary = dbPath === ":memory:";
  const keyRoot = temporary ? mkdtempSync(join(tmpdir(), "gg-signing-")) :
    join(dirname(dbPath), "rule-signing");
  if (temporary) routes.addHook("onClose", async () => rmSync(keyRoot, { recursive: true, force: true }));
  const configuredPrivate = !temporary && process.env.GG_RULE_SIGNING_KEY;
  const configuredPublic = !temporary && process.env.GG_RULE_SIGNING_PUBLIC_KEY;
  if (Boolean(configuredPrivate) !== Boolean(configuredPublic)) {
    throw new Error("Configure both signing key paths together");
  }
  const privateKey = resolve(configuredPrivate || join(keyRoot, "private.key"));
  const publicKey = resolve(configuredPublic || join(keyRoot, "public.key"));
  if (privateKey === publicKey) throw new Error("Signing key paths must differ");
  const metadata = "id, identifier, revision, signer, created, library_hash";

  function checkPublicKey() {
    const info = lstatSync(publicKey);
    const secret = lstatSync(privateKey, { throwIfNoEntry: false });
    if (!info.isFile() || info.size !== 32 ||
        (secret && info.dev === secret.dev && info.ino === secret.ino)) {
      throw new Error("Invalid signing public key");
    }
  }

  routes.get("/api/rules/packs", async (_req, reply) => {
    reply.header("cache-control", "no-store");
    return {
      packs: db.prepare(`SELECT ${metadata} FROM rule_packs ORDER BY revision DESC LIMIT 50`).all(),
      current_hash: libraryHash(enabledSource().source),
    };
  });

  routes.get("/api/rules/public.key", async (_req, reply) => {
    try {
      checkPublicKey();
      return reply.header("cache-control", "no-store")
        .header("content-disposition", 'attachment; filename="public.key"')
        .type("application/octet-stream").send(readFileSync(publicKey));
    } catch (error) {
      if (error.code !== "ENOENT") throw error;
      return reply.code(404).send({ error: "Signing public key unavailable" });
    }
  });

  routes.get("/api/rules/packs/:id/download", async (req, reply) => {
    const row = db.prepare("SELECT revision, pack FROM rule_packs WHERE id=?").get(req.params.id);
    if (!row) return reply.code(404).send({ error: "Signed pack unavailable" });
    return reply.header("cache-control", "no-store")
      .header("content-disposition", `attachment; filename="gateguardian-${row.revision}.ggp"`)
      .type("application/octet-stream").send(Buffer.from(row.pack));
  });

  routes.post("/api/rules/sign", async (req, reply) => {
    const { source, failure } = enabledSource(true);
    if (failure) return reply.code(failure.status).send({ error: failure.error });
    const directory = mkdtempSync(join(tmpdir(), "gg-pack-"));
    try {
      const signed = transaction(db, () => {
        if (!configuredPrivate) {
          mkdirSync(keyRoot, { recursive: true, mode: 0o700 });
          if (!lstatSync(privateKey, { throwIfNoEntry: false }) &&
              !lstatSync(publicKey, { throwIfNoEntry: false })) run("keygen", privateKey, publicKey);
        }
        const info = lstatSync(privateKey);
        if (!info.isFile() || info.uid !== process.getuid() || (info.mode & 0o077)) {
          throw new Error("Signing key must be private and owned by the server account");
        }
        checkPublicKey();
        const { revision } = db.prepare(
          "SELECT COALESCE(MAX(revision), 0) + 1 AS revision FROM rule_packs"
        ).get();
        const identifier = "gateguardian";
        const signer = "GateGuardian";
        const created = new Date().toISOString().slice(0, 10);
        const input = join(directory, "enabled.ggr");
        const output = join(directory, "enabled.ggp");
        writeFileSync(input, source, { mode: 0o600 });
        run("sign", input, output, privateKey, identifier, String(revision), signer, created);
        run("verify", output, publicKey, String(revision));
        const result = db.prepare(
          "INSERT INTO rule_packs (identifier,revision,signer,created,library_hash,pack,created_at) VALUES (?,?,?,?,?,?,?)"
        ).run(identifier, revision, signer, created, libraryHash(source), readFileSync(output), Date.now());
        audit(db, req, "rules.sign", identifier, `revision=${revision}`);
        return db.prepare(`SELECT ${metadata} FROM rule_packs WHERE id=?`).get(result.lastInsertRowid);
      });
      return reply.code(201).send(signed);
    } catch (error) {
      req.log.error({ err: error }, "Rule signing failed");
      return reply.code(503).send({ error: "Rule signing failed. Check the server signing key and logs." });
    } finally {
      rmSync(directory, { recursive: true, force: true });
    }
  });
}
