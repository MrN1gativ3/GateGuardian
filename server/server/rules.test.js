import assert from "node:assert/strict";
import test from "node:test";
import { createSession } from "./auth.js";
import { buildServer } from "./index.js";

const source = (name, id) => `version 1;
rule ${name} {
  Metadata { id "${id}"; author "Test"; severity low; confidence high; mitre []; }
  Match process { operation = "exec"; process.name = "example"; }
  Action { alert; }
}`;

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
  const a = {name:"one.ggr", source:source("ONE", "GGR-TEST-0001")};
  const b = {name:"two.ggr", source:source("TWO", "GGR-TEST-0002")};
  assert.equal((await send("POST", "/import", {files:[a, {...b,name:"bad.yaml"}]})).statusCode, 400);
  assert.equal((await send("POST", "/import", {files:[a,{...b,source:"version 1;"}]})).statusCode, 400);
  assert.deepEqual((await send("GET")).json().rules, []);
  assert.equal((await send("POST", "/import", {files:[a,b]})).statusCode, 201);
  const [one,two] = (await send("GET")).json().rules;
  assert.equal(one.enabled, false);
  assert.equal((await send("PATCH", "/" + one.id, {enabled:true})).statusCode, 200);
  assert.equal((await send("PATCH", "/" + two.id, {source:a.source})).statusCode, 400);
  // A different rule name carrying an already-used metadata ID is rejected on
  // its own, not merely as a side effect of duplicating the rule name above.
  const clash = {name:"clash.ggr", source:source("CLASH", "GGR-TEST-0001")};
  const rejected = await send("POST", "/import", {files:[clash]});
  assert.equal(rejected.statusCode, 400);
  assert.match(rejected.json().error, /duplicate rule name or metadata id/);
  assert.deepEqual((await send("GET")).json().rules.map((rule) => rule.name), ["one.ggr", "two.ggr"]);
  const edited = source("ONE_EDITED", "GGR-TEST-0001");
  assert.equal((await send("PATCH", "/" + one.id, {source:edited})).statusCode, 200);
  const exported = await send("GET", "/enabled.ggr");
  assert.equal(exported.statusCode, 200);
  assert.match(exported.body, /rule ONE_EDITED/);
  assert.doesNotMatch(exported.body, /rule TWO/);
  assert.equal((await send("PATCH", "/" + one.id, {enabled:false})).statusCode, 200);
  assert.equal((await send("GET", "/enabled.ggr")).statusCode, 409);
});
