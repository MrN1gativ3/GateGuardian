import { constants, closeSync, fstatSync, mkdirSync, mkdtempSync, openSync, readFileSync,
  readdirSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { tmpdir } from "node:os";
import { fileURLToPath } from "node:url";
import { createHash } from "node:crypto";
import { transaction } from "./db.js";

export const FILE_NAME = /^[A-Za-z0-9][A-Za-z0-9._-]{0,123}\.ggr$/;
const shippedRoot = fileURLToPath(new URL("../../rules/", import.meta.url));
const digest = (source) => createHash("sha256").update(source).digest("hex");

function read(path) {
  const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile() || stat.size > 512 * 1024) throw new Error("Invalid rule source file");
    return readFileSync(fd, "utf8");
  } finally {
    closeSync(fd);
  }
}

export function openRuleStore(db, dbPath, app) {
  const temporary = dbPath === ":memory:";
  const directory = temporary ? mkdtempSync(join(tmpdir(), "gg-library-")) :
    process.env.GG_RULES_DIR || join(dirname(dbPath), "rule-library");
  if (temporary) app.addHook("onClose", async () => rmSync(directory, { recursive: true, force: true }));
  mkdirSync(directory, { recursive: true, mode: 0o700 });
  db.exec(`CREATE TABLE IF NOT EXISTS rule_files (
    filename TEXT PRIMARY KEY,
    origin TEXT NOT NULL CHECK (origin IN ('builtin','example','custom')),
    enabled INTEGER NOT NULL CHECK (enabled IN (0,1)),
    shipped_hash TEXT NOT NULL DEFAULT '',
    updated_at INTEGER NOT NULL
  )`);
  db.exec("CREATE TABLE IF NOT EXISTS removed_shipped_rules (filename TEXT PRIMARY KEY)");
  const removed = db.prepare("SELECT 1 FROM removed_shipped_rules WHERE filename=?");
  const insert = db.prepare("INSERT INTO rule_files VALUES (?, ?, ?, ?, ?)");
  const row = db.prepare("SELECT * FROM rule_files WHERE filename=?");
  const shipped = new Map();

  function path(name) {
    if (!FILE_NAME.test(name)) throw new Error("Invalid rule filename");
    return join(directory, name);
  }

  function write(name, source, exclusive = false) {
    const target = path(name);
    if (exclusive) {
      writeFileSync(target, source, { flag: "wx", mode: 0o600 });
      return;
    }
    const staging = mkdtempSync(join(directory, ".write-"));
    try {
      const staged = join(staging, name);
      writeFileSync(staged, source, { mode: 0o600 });
      renameSync(staged, target);
    } finally {
      rmSync(staging, { recursive: true, force: true });
    }
  }

  function create(name, source, origin, enabled, hash = "") {
    try {
      write(name, source, true);
    } catch (error) {
      if (error.code !== "EEXIST" || read(path(name)) !== source) throw error;
    }
    insert.run(name, origin, Number(enabled), hash, Date.now());
  }

  transaction(db, () => {
    for (const legacy of db.prepare("SELECT * FROM custom_rules ORDER BY id").all()) {
      create(legacy.name, legacy.source, "custom", legacy.enabled);
    }
    db.exec("DELETE FROM custom_rules");
    for (const [folder, origin] of [["builtin", "builtin"], ["examples", "example"]]) {
      const from = join(shippedRoot, folder);
      for (const name of readdirSync(from).filter((file) => FILE_NAME.test(file)).sort()) {
        const source = read(join(from, name));
        shipped.set(name, source);
        if (!row.get(name) && !removed.get(name)) create(name, source, origin, origin === "builtin", digest(source));
      }
    }
  });

  return {
    all() {
      return db.prepare("SELECT * FROM rule_files ORDER BY filename").all().map((entry) => {
        const name = entry.filename;
        const source = read(path(name));
        const original = entry.origin !== "custom" && shipped.get(name);
        return {
          id: name, name, filename: name, origin: entry.origin, enabled: Boolean(entry.enabled),
          source, rule_ids: Array.from(source.matchAll(/^[ \t]*rule\s+(\w+)\s*\{/gm), (match) => match[1]),
          dirty: Boolean(entry.shipped_hash && digest(source) !== entry.shipped_hash),
          update_available: Boolean(original && digest(original) !== entry.shipped_hash),
        };
      });
    },
    original(name) { return shipped.get(name); },
    import(files, audit) {
      const created = [];
      try {
        transaction(db, () => {
          for (const file of files) {
            write(file.name, file.source, true);
            created.push(file.name);
            insert.run(file.name, "custom", 0, "", Date.now());
          }
          audit();
        });
      } catch (error) {
        for (const name of created) rmSync(path(name), { force: true });
        throw error;
      }
    },
    remove(file, audit) {
      const staging = mkdtempSync(join(directory, ".delete-"));
      const staged = join(staging, file.name);
      try {
        renameSync(path(file.name), staged);
        try {
          transaction(db, () => {
            if (shipped.has(file.name)) {
              db.prepare("INSERT OR IGNORE INTO removed_shipped_rules VALUES (?)").run(file.name);
            }
            db.prepare("DELETE FROM rule_files WHERE filename=?").run(file.name);
            audit();
          });
        } catch (error) {
          renameSync(staged, path(file.name));
          throw error;
        }
      } finally {
        rmSync(staging, { recursive: true, force: true });
      }
    },
    update(previous, file, audit, reset = false) {
      const renamed = previous.name !== file.name;
      const changed = previous.source !== file.source || renamed;
      let written = false;
      try {
        transaction(db, () => {
          if (changed) {
            write(file.name, file.source, renamed);
            written = true;
          }
          db.prepare(`UPDATE rule_files SET filename=?,enabled=?,shipped_hash=?,updated_at=?
                      WHERE filename=?`).run(file.name, Number(file.enabled),
            reset ? digest(file.source) : row.get(previous.name).shipped_hash, Date.now(), previous.name);
          audit();
        });
      } catch (error) {
        if (written && renamed) rmSync(path(file.name), { force: true });
        else if (written) write(previous.name, previous.source);
        throw error;
      }
      if (renamed) rmSync(path(previous.name), { force: true });
    },
  };
}
