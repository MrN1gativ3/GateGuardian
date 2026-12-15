import assert from "node:assert/strict";
import test from "node:test";
import { completionsAt } from "../src/lib/ggrCompletion.js";

test("completion filters by stage and replaces an operation without duplicating its quotes", () => {
  const file = 'rule DEMO { Match file { process.';
  assert.ok(completionsAt(file, file.length).items.includes("process.path"));
  assert.ok(!completionsAt(file, file.length).items.includes("process.parent_path"));
  const source = 'rule DEMO { Match network { operation = "co"; } }';
  const completion = completionsAt(source, source.indexOf('co"') + 2);
  assert.deepEqual(completion.items, ['"connect"']);
  assert.equal(source.slice(completion.replaceStart, completion.replaceEnd), '"co"');
});
