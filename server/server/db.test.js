import assert from "node:assert/strict";
import { chmodSync, lstatSync, mkdirSync, symlinkSync } from "node:fs";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { openDb } from "./db.js";

test("database storage is private and symlinks are rejected", async () => {
  const root = await mkdtemp(join(tmpdir(), "gateguardian-db-"));
  try {
    const path = join(root, "data", "server.db");
    const db = openDb(path);
    assert.equal(lstatSync(join(root, "data")).mode & 0o777, 0o700);
    assert.equal(lstatSync(path).mode & 0o777, 0o600);
    db.close();

    const target = join(root, "target.db");
    openDb(target).close();
    const linkedDirectory = join(root, "linked");
    mkdirSync(linkedDirectory, { mode: 0o700 });
    symlinkSync(target, join(linkedDirectory, "server.db"));
    assert.throws(() => openDb(join(linkedDirectory, "server.db")), /unsafe database file/);

    const shared = join(root, "shared");
    mkdirSync(shared, { mode: 0o755 });
    chmodSync(shared, 0o755);
    assert.throws(() => openDb(join(shared, "server.db")), /mode 0700/);
    assert.equal(lstatSync(shared).mode & 0o777, 0o755);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});
