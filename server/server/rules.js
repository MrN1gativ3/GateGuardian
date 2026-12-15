import { spawnSync } from "node:child_process";
import { statSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { audit, getUserForToken } from "./auth.js";
import { transaction } from "./db.js";

const MAX_FILES = 100;
const MAX_BYTES = 512 * 1024;
const FILE_NAME = /^[A-Za-z0-9][A-Za-z0-9._-]{0,123}\.ggr$/;
const VERSION = /^(?:\s|#[^\n]*\n)*version(?:\s|#[^\n]*\n)+1(?:\s|#[^\n]*\n)*;/;
const installed = fileURLToPath(new URL("../../agent/ggrcheck", import.meta.url));
const compiler = process.env.GG_GGRCHECK || (statSync(installed, { throwIfNoEntry: false })?.isFile() ? installed :
  fileURLToPath(new URL("../../agent/rules/ggrcheck", import.meta.url)));

function validFile(file) {
  return typeof file?.name === "string" && FILE_NAME.test(file.name) &&
    typeof file.source === "string" && VERSION.test(file.source) && !file.source.includes("\0") &&
    Buffer.byteLength(file.source) <= MAX_BYTES;
}

function combine(files) {
  return "version 1;\n" + files.map(({ name, source }) =>
    `\n# ${name}\n${source.replace(VERSION, "")}\n`).join("");
}

function validate(files, combined = false) {
  const directory = mkdtempSync(join(tmpdir(), "gg-rules-"));
  try {
    const paths = files.map(({ name, source }, index) => {
      const path = join(directory, combined ? "library.ggr" : `${index}-${name}`);
      writeFileSync(path, source, { mode: 0o600 });
      return path;
    });
    const result = spawnSync(compiler, paths, { encoding: "utf8", timeout: 2500, maxBuffer: 64 * 1024 });
    if (result.error || result.signal) return { status: 503, error: "GGR validator unavailable or timed out" };
    if (result.status !== 0) return {
      status: 400, error: result.stderr.replaceAll(directory + "/", "").trim().slice(0, 4000) ||
        "GGR validation failed",
    };
    return null;
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
}

export function registerRuleRoutes(app, db) {
  function all() {
    return db.prepare("SELECT id, name, source, enabled FROM custom_rules ORDER BY id").all()
      .map((rule) => ({ ...rule, enabled: Boolean(rule.enabled) }));
  }

  function checkLibrary(files) {
    if (new Set(files.map((file) => file.name)).size !== files.length) {
      return { status: 409, error: "A rule file already uses that name" };
    }
    const source = combine(files);
    if (files.length > MAX_FILES || Buffer.byteLength(source) > MAX_BYTES) {
      return { status: 400, error: "Rule library limit is 100 files and 512 KiB total" };
    }
    return validate([{ source }], true);
  }

  app.register(async (routes) => {
    routes.addHook("preHandler", async (req, reply) => {
      const user = getUserForToken(db, req.cookies?.gg_session);
      if (!user) return reply.code(401).send({ error: "Authentication required" });
      if (user.role !== "admin") return reply.code(403).send({ error: "Administrator access required" });
      req.user = user;
    });
    routes.get("/api/rules", async (_req, reply) => {
      reply.header("cache-control", "no-store");
      return { rules: all() };
    });
    routes.get("/api/rules/enabled.ggr", async (_req, reply) => {
      const enabled = all().filter((rule) => rule.enabled);
      if (!enabled.length) return reply.code(409).send({ error: "Enable a rule file before exporting" });
      return reply.header("cache-control", "no-store")
        .header("content-disposition", 'attachment; filename="enabled.ggr"')
        .type("text/plain; charset=utf-8").send(combine(enabled));
    });
    routes.post("/api/rules/import", { bodyLimit: MAX_BYTES * 2 }, async (req, reply) => {
      const files = req.body?.files;
      if (!Array.isArray(files) || !files.length || files.length > MAX_FILES || !files.every(validFile)) {
        return reply.code(400).send({ error: "Supply valid .ggr files beginning with version 1; (512 KiB total)" });
      }
      const failure = checkLibrary([...all(), ...files]) || validate(files);
      if (failure) return reply.code(failure.status).send({ error: failure.error });
      transaction(db, () => {
        const insert = db.prepare("INSERT INTO custom_rules (name,source) VALUES (?,?)");
        for (const file of files) insert.run(file.name, file.source);
        audit(db, req, "rules.import", "", `files=${files.length}`);
      });
      return reply.code(201).send({ rules: all() });
    });
    routes.patch("/api/rules/:id", { bodyLimit: MAX_BYTES * 2 }, async (req, reply) => {
      const files = all();
      const index = files.findIndex((file) => String(file.id) === req.params.id);
      if (index === -1) return reply.code(404).send({ error: "Rule file not found" });
      const body = req.body;
      if (!body || typeof body !== "object" || Array.isArray(body) ||
          !Object.keys(body).length || Object.keys(body).some((key) => !["name", "source", "enabled"].includes(key))) {
        return reply.code(400).send({ error: "Invalid rule update" });
      }
      const file = { ...files[index], ...body };
      if (!validFile(file) || typeof file.enabled !== "boolean") {
        return reply.code(400).send({ error: "Invalid .ggr filename, source, or enabled status" });
      }
      if (file.source !== files[index].source || file.name !== files[index].name) {
        files[index] = file;
        const failure = checkLibrary(files) || validate([file]);
        if (failure) return reply.code(failure.status).send({ error: failure.error });
      }
      transaction(db, () => {
        db.prepare("UPDATE custom_rules SET name=?, source=?, enabled=? WHERE id=?")
          .run(file.name, file.source, Number(file.enabled), file.id);
        audit(db, req, "rules.update", String(file.id), `enabled=${file.enabled}`);
      });
      return { rules: all() };
    });
  });
}
