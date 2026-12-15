import { registerSigningRoutes } from "./rule-signing.js";
import { normalizeRuleName } from "./rule-name.js";
import { spawnSync } from "node:child_process";
import { statSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { audit, getUserForToken } from "./auth.js";
import { FILE_NAME, openRuleStore } from "./rule-store.js";

const MAX_FILES = 100;
const MAX_BYTES = 512 * 1024;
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

export function registerRuleRoutes(app, db, dbPath) {
  const store = openRuleStore(db, dbPath, app);
  const all = store.all;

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

  function enabledSource(check = false) {
    const enabled = all().filter((rule) => rule.enabled);
    const source = combine(enabled);
    const failure = !enabled.length ? { status: 409, error: "Enable a rule file first" } :
      check ? checkLibrary(enabled) : null;
    return { source, failure };
  }

  app.register(async (routes) => {
    routes.addHook("preHandler", async (req, reply) => {
      const user = getUserForToken(db, req.cookies?.gg_session);
      if (!user) return reply.code(401).send({ error: "Authentication required" });
      if (user.role !== "admin") return reply.code(403).send({ error: "Administrator access required" });
      req.user = user;
    });
    registerSigningRoutes(routes, db, dbPath, enabledSource);
    routes.get("/api/rules", async (_req, reply) => {
      reply.header("cache-control", "no-store");
      const stats = db.prepare(`SELECT rule_id, COUNT(*) AS count, MAX(ts) AS last_match
        FROM alerts WHERE ts >= ? GROUP BY rule_id`).all(Date.now() - 7 * 86400000);
      return { rules: all(), stats };
    });
    routes.get("/api/rules/:id/original", async (req, reply) => {
      const source = store.original(req.params.id);
      if (!source) return reply.code(404).send({ error: "Shipped source unavailable" });
      return { source };
    });
    routes.get("/api/rules/enabled.ggr", async (_req, reply) => {
      const { source, failure } = enabledSource(true);
      if (failure) return reply.code(failure.status).send({ error: failure.error });
      return reply.header("cache-control", "no-store")
        .header("content-disposition", 'attachment; filename="enabled.ggr"')
        .type("text/plain; charset=utf-8").send(source);
    });
    routes.post("/api/rules/import", { bodyLimit: MAX_BYTES * 2 }, async (req, reply) => {
      const input = req.body?.files;
      const files = Array.isArray(input) && input.map((file) =>
        ({ ...file, name: normalizeRuleName(file?.name) }));
      if (!Array.isArray(files) || !files.length || files.length > MAX_FILES || !files.every(validFile)) {
        return reply.code(400).send({ error: "Supply valid .ggr files beginning with version 1; (512 KiB total)" });
      }
      const failure = checkLibrary([...all(), ...files]) || validate(files);
      if (failure) return reply.code(failure.status).send({ error: failure.error });
      store.import(files, () => audit(db, req, "rules.import", "", `files=${files.length}`));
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
      const previous = files[index];
      const file = { ...previous, ...body };
      if (Object.hasOwn(body, "name") && file.name !== previous.name) file.name = normalizeRuleName(file.name);
      if (file.name !== previous.name && previous.origin !== "custom") {
        return reply.code(400).send({ error: "Shipped filenames are fixed" });
      }
      if (!validFile(file) || typeof file.enabled !== "boolean") {
        return reply.code(400).send({ error: "Invalid .ggr filename, source, or enabled status" });
      }
      if (file.source !== files[index].source || file.name !== files[index].name) {
        files[index] = file;
        const failure = checkLibrary(files) || validate([file]);
        if (failure) return reply.code(failure.status).send({ error: failure.error });
      }
      store.update(previous, file, () =>
        audit(db, req, "rules.update", file.name, `enabled=${file.enabled}`));
      return { rules: all() };
    });
    routes.delete("/api/rules/:id", async (req, reply) => {
      const file = all().find((item) => item.id === req.params.id);
      if (!file) return reply.code(404).send({ error: "Rule file not found" });
      store.remove(file, () => audit(db, req, "rules.delete", file.name, ""));
      return { rules: all() };
    });
    routes.post("/api/rules/:id/reset", async (req, reply) => {
      const files = all();
      const previous = files.find((file) => file.id === req.params.id);
      const source = previous?.origin !== "custom" && store.original(req.params.id);
      if (!previous || !source) return reply.code(404).send({ error: "Shipped rule file not found" });
      const file = { ...previous, source };
      const failure = checkLibrary(files.map((item) => item === previous ? file : item));
      if (failure) return reply.code(failure.status).send({ error: failure.error });
      store.update(previous, file, () => audit(db, req, "rules.reset", file.name, ""), true);
      return { rules: all() };
    });
  });
}
