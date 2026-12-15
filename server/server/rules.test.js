import { spawnSync } from "node:child_process";
import assert from "node:assert/strict";
import test from "node:test";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createSession } from "./auth.js";
import { buildServer } from "./index.js";
import { openDb } from "./db.js";

const source = (name, id) => `version 1;
rule ${name} {
  Metadata { id "${id}"; author "Test"; severity low; confidence high; mitre []; }
  Match process { operation = "exec"; process.name = "example"; }
  Action { alert; }
}`;

test("legacy rule sources migrate to disk and retain their enabled setting", async (t) => {
  const directory = mkdtempSync(join(tmpdir(), "gg-rule-migration-"));
  const dbPath = join(directory, "server.db");
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const old = openDb(dbPath);
  const saved = source("LEGACY", "GGR-LEGACY-0001");
  old.prepare("INSERT INTO custom_rules (name, source, enabled) VALUES (?, ?, 1)")
    .run("legacy.ggr", saved);
  old.close();

  for (let start = 0; start < 2; start++) {
    const { app, db } = buildServer({ dbPath, logger: false });
    try {
      assert.equal(readFileSync(join(directory, "rule-library", "legacy.ggr"), "utf8"), saved);
      assert.deepEqual({ ...db.prepare("SELECT origin, enabled FROM rule_files WHERE filename=?")
        .get("legacy.ggr") }, { origin: "custom", enabled: 1 });
      const removed = "GGR-PROC-0001-memfd-execution.ggr";
      if (start === 0) {
        const admin = db.prepare("INSERT INTO users (username,password_hash,role,created_at) VALUES (?,?,?,0)")
          .run("admin", "unused", "admin");
        const result = await app.inject({
          method: "DELETE", url: `/api/rules/${removed}`,
          headers: { cookie: `gg_session=${createSession(db, Number(admin.lastInsertRowid))}` },
        });
        assert.equal(result.statusCode, 200, result.body);
      }
      assert.equal(db.prepare("SELECT filename FROM rule_files WHERE filename=?").get(removed), undefined);
    } finally {
      await app.close();
      db.close();
    }
  }
});

test("admins can import, edit, and export enabled GGR sources", async (t) => {
  const { app, db } = buildServer({ dbPath: ":memory:", logger: false });
  t.after(async () => { await app.close(); db.close(); });
  function session(name, role) {
    const row = db.prepare("INSERT INTO users (username,password_hash,role,created_at) VALUES (?,?,?,0)")
      .run(name, "unused", role);
    return { cookie: `gg_session=${createSession(db, Number(row.lastInsertRowid))}` };
  }
  const admin = session("admin", "admin");
  const send = (method, suffix = "", payload, headers = admin) =>
    app.inject({method, url: "/api/rules" + suffix, payload, headers});
  assert.equal((await send("GET", "", undefined, session("viewer", "viewer"))).statusCode, 403);
  assert.equal((await send("POST", "/sign", {}, session("another-viewer", "viewer"))).statusCode, 403);
  const first = await send("POST", "/sign", {});
  assert.equal(first.statusCode, 201, first.body);
  const second = await send("POST", "/sign", {});
  assert.equal(second.statusCode, 201, second.body);
  assert.equal(second.json().revision, first.json().revision + 1);
  const directory = mkdtempSync(join(tmpdir(), "gg-verify-"));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const publicKey = join(directory, "public.key");
  const pack = join(directory, "signed.ggp");
  const keyResponse = await send("GET", "/public.key");
  assert.equal(keyResponse.statusCode, 200);
  writeFileSync(publicKey, keyResponse.rawPayload, { mode: 0o600 });
  const download = await send("GET", `/packs/${second.json().id}/download`);
  assert.equal(download.statusCode, 200);
  writeFileSync(pack, download.rawPayload, { mode: 0o600 });
  const verified = spawnSync(new URL("../../agent/rules/ggrpack", import.meta.url).pathname,
    ["verify", pack, publicKey, String(second.json().revision)]);
  assert.equal(verified.status, 0, verified.stderr?.toString());
  assert.equal(db.prepare("SELECT COUNT(*) AS n FROM audit_log WHERE action='rules.sign'").get().n, 2);
  const a = {name:"one.ggr", source:source("ONE", "GGR-TEST-0001")};
  const b = {name:"two.ggr", source:source("TWO", "GGR-TEST-0002")};
  assert.equal((await send("POST", "/import", {files:[a, {...b,name:"../bad.ggr"}]})).statusCode, 400);
  assert.equal((await send("POST", "/import", {files:[a,{...b,source:"version 1;"}]})).statusCode, 400);
  const shipped = (await send("GET")).json().rules;
  assert.equal(shipped.filter((file) => file.origin === "builtin").length, 12);
  assert.equal(shipped.filter((file) => file.origin === "example").length, 4);
  const builtin = shipped.find((file) => file.origin === "builtin");
  const edit = await send("PATCH", "/" + builtin.id, { source: builtin.source + "\n# local edit\n" });
  assert.equal(edit.statusCode, 200, edit.body);
  assert.equal(edit.json().rules.find((file) => file.id === builtin.id).dirty, true);
  const reset = await send("POST", "/" + builtin.id + "/reset");
  assert.equal(reset.statusCode, 200, reset.body);
  assert.equal(reset.json().rules.find((file) => file.id === builtin.id).source, builtin.source);
  assert.equal((await send("GET", "/enabled.ggr")).statusCode, 200);
  for (const file of shipped.filter((file) => file.enabled)) {
    assert.equal((await send("PATCH", "/" + file.id, { enabled: false })).statusCode, 200);
  }
  assert.equal((await send("POST", "/sign", {})).statusCode, 409);
  const custom = async () => (await send("GET")).json().rules.filter((file) => file.origin === "custom");
  assert.equal((await send("POST", "/import", {files:[{ ...a, name: " one " },b]})).statusCode, 201);
  const [one,two] = await custom();
  assert.equal(one.enabled, false);
  assert.equal((await send("PATCH", "/" + one.id, {enabled:true})).statusCode, 200);
  assert.equal((await send("PATCH", "/" + two.id, {source:a.source})).statusCode, 400);
  // A different rule name carrying an already-used metadata ID is rejected on
  // its own, not merely as a side effect of duplicating the rule name above.
  const clash = {name:"clash.ggr", source:source("CLASH", "GGR-TEST-0001")};
  const rejected = await send("POST", "/import", {files:[clash]});
  assert.equal(rejected.statusCode, 400);
  assert.match(rejected.json().error, /duplicate rule name or metadata id/);
  assert.deepEqual((await custom()).map((rule) => rule.name), ["one.ggr", "two.ggr"]);
  const edited = source("ONE_EDITED", "GGR-TEST-0001");
  assert.equal((await send("PATCH", "/" + one.id, {source:edited})).statusCode, 200);
  const exported = await send("GET", "/enabled.ggr");
  assert.equal(exported.statusCode, 200);
  assert.match(exported.body, /rule ONE_EDITED/);
  assert.doesNotMatch(exported.body, /rule TWO/);
  assert.equal((await send("PATCH", "/" + one.id, {enabled:false})).statusCode, 200);
  assert.equal((await send("GET", "/enabled.ggr")).statusCode, 409);
  assert.equal((await send("DELETE", "/" + builtin.id, undefined, session("delete-viewer", "viewer"))).statusCode, 403);
  const deleted = await send("DELETE", "/" + builtin.id);
  assert.equal(deleted.statusCode, 200, deleted.body);
  assert.ok(!deleted.json().rules.some((file) => file.id === builtin.id));
  assert.equal((await send("DELETE", "/" + builtin.id)).statusCode, 404);
});
