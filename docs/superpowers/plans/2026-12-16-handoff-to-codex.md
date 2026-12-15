# Handoff: Phase 0 complete, Phases 1–5 remaining

**Date:** 2026-12-16
**Status:** Phase 0 is DONE and committed. Phases 1–5 are not started.
**Full plan:** `docs/superpowers/plans/2026-12-16-rules-library-autocomplete-signing.md`

---

## Verification commands (all green as of this handoff)

```sh
make clean && make                 # builds BPF objects, loader, ggrcheck, ggrpack
make rule-tests                    # 11 PASS
cd server && npm test              # 25 pass, 0 fail
cd server && npm run build         # clean
python3 tests/agent_runner_test.py # PASS
python3 -m py_compile agent/runner.py agent/enroll.py
for f in $(find . -name '*.sh' -not -path './build/*'); do sh -n "$f"; done
```

Root-only live suites (`tests/*_live.py`, `test-hunt.sh`, `test-mixed-load.sh`)
need sudo and a Fedora target — NOT run here.

---

## WHAT WAS ALREADY CHANGED (Phase 0 — do not redo)

Working tree was clean; ~63 files of uncommitted work landed as 5 commits,
then 1 commit of review fixes.

| Commit | Contents |
|---|---|
| `889f3fe` | Server rule library + Hunt search (`server/server/rules.js`, `rules.test.js`, `db.js`, `index.js`, `api.js`, `src/pages/Rules.jsx`, `Hunt.jsx`, `App.jsx`) |
| `e7e3a8e` | MITRE propagation + ingest schema v2 (`server/server/ingest.js`, `ingest.test.js`, `src/pages/AlertDetail.jsx`) |
| `0b216c4` | Agent sensors, correlation, MITRE, explicit signed-pack activation (`agent/bpf/*`, `agent/include/events.h`, `agent/loader/*`, `agent/rules/*`, `Makefile`, `rules/default.ggr`, deleted `agent/rules/embedded_rules.h` + `tools/embed_rule_source.py`) |
| `fb5761b` | Agent runner sparse batches, endpoint installer, Hunt tooling (`agent/runner.py`, `deploy/*`, `tests/agent_runner_test.py`, `test-hunt.sh`, `test-mixed-load.sh`, `update-fedora.sh`, `docs/fleet-quickstart.md`) |
| `acc3e3c` | Load harness, migration notes, plan doc (`tools/agent_stress.py`, `scripts/build-fedora.sh`, `docs/*`, `notes/*`) |
| `6cb0768` | **Review fixes (see below)** |

### The 5 review fixes in `6cb0768`

1. `docs/threat-model.md` — removed the stale "Embedded rules are part of the
   release" claim; a signed pack is now the only source of GGR rules.
2. `agent/runner.py` — removed `"hunt": {"rate_limited"}` from `LOSS_METRICS`.
   The Hunt rate cap is deliberate throttling, not loss; it was making agent
   health report `degraded`. The counter is still visible in metrics.
3. `agent/rules/rules_internal.h` — added a comment explaining that
   `GG_RULE_IMAGE_VERSION` guards a compile/runtime pair inside one process
   (images live in a sealed memfd; packs carry source). Bumping it does **not**
   invalidate `.ggp` packs.
4. `server/server/rules.test.js` — added an explicit duplicate-metadata-ID
   assertion. The old line-34 check also failed on a duplicated *rule name*, so
   it never actually pinned the ID check. Now asserts the error text
   `duplicate rule name or metadata id`.
5. `update-fedora.sh` — fails with `Build it first: ./scripts/build-fedora.sh`
   when `build/gateguardian-$VERSION.tar.gz` is missing, instead of letting
   `install-fedora.sh` die on a bad path.

---

## PHASE 1 — Shipped rules on the Rules page

**Goal:** `rules/default.ggr` (12 rules, one file) and `rules/examples/*.ggr`
(4 files) are invisible on the Rules page today, because the page reads only
the `custom_rules` SQLite table (`server/server/rules.js:49-52`).

### 1a. Split `rules/default.ggr` → `rules/builtin/*.ggr`, one rule per file

Naming: `<RULE_ID>-<snake_case_name>.ggr`. Each file = `version 1;` + exactly
one rule block. **Delete `rules/default.ggr`** so there is one copy of each rule.

| New file | Rule name |
|---|---|
| `rules/builtin/GGR-PROC-0001-memfd-execution.ggr` | `MEMFD_EXECUTION` |
| `rules/builtin/GGR-PROC-0003-temp-execution.ggr` | `TEMP_EXECUTION` |
| `rules/builtin/GGR-PROC-0004-shell-download-command.ggr` | `SHELL_DOWNLOAD_COMMAND` |
| `rules/builtin/GGR-PROC-0005-process-injection-attempt.ggr` | `PROCESS_INJECTION_ATTEMPT` |
| `rules/builtin/GGR-FILE-0001-systemd-persistence-change.ggr` | `SYSTEMD_PERSISTENCE_CHANGE` |
| `rules/builtin/GGR-FILE-0002-cron-persistence-change.ggr` | `CRON_PERSISTENCE_CHANGE` |
| `rules/builtin/GGR-FILE-0003-ssh-authorized-keys-change.ggr` | `SSH_AUTHORIZED_KEYS_CHANGE` |
| `rules/builtin/GGR-FILE-0004-ld-preload-change.ggr` | `LD_PRELOAD_CHANGE` |
| `rules/builtin/GGR-NET-0001-shell-network-connection.ggr` | `SHELL_NETWORK_CONNECTION` |
| `rules/builtin/GGR-CORR-0001-file-change-then-exec.ggr` | `FILE_CHANGE_THEN_EXEC` |
| `rules/builtin/GGR-CORR-0002-temp-exec-then-network.ggr` | `TEMP_EXEC_THEN_NETWORK` |
| `rules/builtin/GGR-CORR-0003-memory-exec-then-network.ggr` | `MEMORY_EXEC_THEN_NETWORK` |

> Note: IDs 0002 are absent from the original — that is correct, two rules
> were removed earlier (`EXECUTABLE_PERMISSION_CHANGE`, `PROC_FD_EXECUTION`).
> Keep the numbering as-is.

### 1b. Fix the 4 references to `rules/default.ggr`

**Critical gotcha:** a GGR pack is `version 1; rule… { rule…` — the parser
accepts exactly ONE `version` header (`docs/rule-language.md` grammar:
`pack = "version","1",";",rule,{rule}`). So concatenating 12 per-rule files
means **stripping `version 1;` from every file except the first**. The server
already does this — copy the approach from `combine()` in
`server/server/rules.js:23-26` (regex `VERSION` at line 12).

1. **`agent/rules/rule_parity_test.c:160`**
   ```c
   struct gg_rule_image *image = compile_file("rules/default.ggr", 12);
   verify_default_behavior(image);
   ```
   `verify_default_behavior()` needs ALL 12 rules in ONE image (it asserts
   `matches.memfd`, `matches.memory_network`, etc. on one engine). Replace
   `compile_file("rules/default.ggr", 12)` with a `compile_builtin()`
   helper that reads every `rules/builtin/*.ggr`, strips all but the first
   `version 1;`, concatenates in a stable (sorted) order, and parses once.
   Assert the resulting image holds 12 rules. `verify_default_behavior()`
   and the four `rules/examples/*` calls stay unchanged.

2. **`tests/ggrpack_cli.py:31` and `:48`** — both sign
   `ROOT / "rules/default.ggr"`. Build the same concatenation into a temp
   file first and sign that. (Two `sign` calls: revision 7 expected to pass,
   revision 8 expected to fail as a rollback.)

3. **`tests/unified_loader_live.py:60`** — signs `ROOT / "rules/default.ggr"`
   into the live test pack. Same concatenation helper.

4. **`docs/rule-language.md:12`**
   ```text
   agent/rules/ggrcheck rules/default.ggr rules/examples/file.ggr
   ```
   → `agent/rules/ggrcheck rules/builtin/*.ggr rules/examples/file.ggr`

Also update `rules/custom/README.md:16` which points at `../default.ggr`.

### 1c. New `server/server/rule-store.js`

Single read/write layer for rule files.

- `GG_RULES_DIR` env var. Dev default: `rules/` relative to repo root.
  Packaged installs point it at a writable data dir (the install prefix is
  read-only — see `deploy/systemd/gateguardian-agent.service:21`
  `ProtectSystem=strict`).
- **Seed-once:** on first start copy the shipped bundle (`rules/builtin`,
  `rules/examples`) from the read-only install prefix into `GG_RULES_DIR`.
  **Never overwrite an existing file** — that is what preserves user tuning
  across upgrades. New shipped files get added; changed ones surface as
  "update available", never clobbered.
- Read / write / `reset to shipped` per file, `0600`, `O_NOFOLLOW`.

### 1d. Replace `custom_rules` with `rule_files`

Current table at `server/server/db.js:166-171`:
```sql
CREATE TABLE IF NOT EXISTS custom_rules (
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  source TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1))
);
```
Replace with metadata-only (source of truth moves to disk):
```sql
CREATE TABLE IF NOT EXISTS rule_files (
  filename     TEXT PRIMARY KEY,
  origin       TEXT NOT NULL CHECK (origin IN ('builtin','example','custom')),
  enabled      INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0,1)),
  shipped_hash TEXT NOT NULL DEFAULT '',   -- sha256 of the shipped original
  updated_at   INTEGER NOT NULL DEFAULT 0
);
```
Migration: `CREATE TABLE IF NOT EXISTS` won't rename an existing table.
Existing installs have `custom_rules` data — write an explicit migration
(see how `db.js` handles other schema changes) that maps each `custom_rules`
row to `rule_files(origin='custom')` and writes its source to
`GG_RULES_DIR`.

### 1e. Rework `server/server/rules.js`

- `all()` → read from disk via `rule-store.js`, join `rule_files` for
  `origin`/`enabled`/`shipped_hash`.
- `GET /api/rules` returns per file: `filename`, `origin`, `enabled`,
  `rule_ids` (parsed from `rule NAME {` blocks), `dirty` (current source
  differs from `shipped_hash`), `source`.
- `PATCH /api/rules/:id` writes through to disk inside the existing
  `transaction()`.
- New `POST /api/rules/:id/reset` restores the shipped original.
- `GET /api/rules/enabled.ggr` includes enabled builtin + example + custom.
- Keep the existing limits: 100 files, 512 KiB, `ggrcheck` validation of the
  combined library, admin-only `preHandler`.

### 1f. `server/src/pages/Rules.jsx`

- Group the list under **Built-in** / **Examples** / **Custom** headings with
  per-group counts.
- Show `rule_ids` and a dirty badge + **Reset** on builtin files.
- Keep import/folder import; new files land as `origin='custom'`.

**Exit criteria:** all 12 shipped + 4 example rules visible, individually
editable and disable-able, resettable, and the enabled export still compiles
through `ggrcheck`.

---

## PHASE 2 — Filename without the extension

Currently `Rules.jsx:139` requires `.ggr` and `FILE_NAME` at
`server/server/rules.js:10` enforces it:
```js
const FILE_NAME = /^[A-Za-z0-9][A-Za-z0-9._-]{0,123}\.ggr$/;
```

- Add `normalizeRuleName()` in the UI: trim → strip a trailing `.ggr` →
  validate stem against `^[A-Za-z0-9][A-Za-z0-9._-]{0,123}$` → append `.ggr`.
- Show the final name live beside the field (`my-rule` → `my-rule.ggr`).
- Apply to: filename input, single-file import, folder import, rename.
- Relax `validFile()` server-side to accept a bare stem and normalize too, so
  the API is forgiving regardless of client.
- Guard: `my-rule.ggr` must NOT become `my-rule.ggr.ggr`. Empty stem rejected.
- Keep the 512 KiB / 100-file limits.

---

## PHASE 3 — Full GGR grammar autocomplete

Editor today: plain `<textarea>` at `Rules.jsx:144`. **No new dependencies** —
textarea + custom caret-tracked dropdown (confirmed choice).

### 3a. `tools/gen_ggr_schema.py` → `server/src/ggr-schema.json`

Generate from the C compiler so it cannot drift from `ggrcheck`:

| Data | Source |
|---|---|
| Attributes, value types, per-event-class availability | `fields[]` table, `agent/rules/rule_schema.c:9-45`. The `GG_SOURCE_MASK_*` arg decides whether e.g. `file.*` is legal inside `Match network`. |
| Operation enums per class | `file_operations`, `process_operations`, `network_operations`, `agent/rules/rule_compile.c:339-349` |
| Block keywords, Metadata fields, severity/confidence/action values | `agent/rules/rule_parse.c:508-598` (`"info","low","medium","high","critical"`; `"low","medium","high"`; `alert`/`block`) |
| Grammar skeleton | `docs/rule-language.md` "Grammar" + "Keywords" sections |

Commit the generated JSON. **Add a drift test** that regenerates and fails on
any difference — wire into `make` and `npm test`.

Attribute inventory (from `rule_schema.c`):
`operation`; `file.name`, `file.path`, `file.owner`, `file.executable`;
`process.name`, `process.path`, `process.command_line`, `process.parent_name`,
`process.parent_path`, `process.user`;
`network.protocol`, `network.source_ip`, `network.source_port`,
`network.destination_ip`, `network.destination_port`.

### 3b. `server/src/lib/ggrCompletion.js`

`completionsAt(source, offset) → { items, replaceStart, replaceEnd }`.

Contexts:
- top level → `version`, `rule`
- inside `Metadata` → `id`, `author`, `severity`, `confidence`, `mitre`
  (hide ones already present in that block)
- after `severity` → `info|low|medium|high|critical`; after `confidence` →
  `low|medium|high`; after `mitre` → `["T####"]`
- after `Match` / `Exclude` / `Next` → `file`, `process`, `network`
- inside a predicate block → attributes legal for that event class + `operation`
- after `operation = ` → that class's operations, quoted, plus the
  `["a" && "b"]` form (valid ONLY on `operation`)
- after `=` → `true`/`false` for bools, bare integers for ports, quoted
  strings otherwise
- inside `Action` → `alert`, `block`

### 3c. `server/src/components/GgrEditor.jsx`

- Popup positioned by measuring the caret with a hidden mirror div,
  adjusted for textarea scroll.
- Keys: `↑`/`↓` move, `Tab`/`Enter` insert, `Esc` dismiss.
  **Intercept `Enter` ONLY while the popup is open**, otherwise form
  submission breaks. Same care for `Tab` (don't break keyboard navigation).
- Close on blur, click-outside, and when the context yields no items.
- Insertion replaces exactly `replaceStart..replaceEnd`; caret lands after the
  inserted text, inside quotes where relevant.
- Swap `Rules.jsx:144`'s `<textarea>` for `<GgrEditor>`.

**Exit:** typing `p` → `process`; `.` after it → `name/path/command_line/
parent_name/parent_path/user`; `operation = "` → only that class's
operations; surrounding text never corrupted.

---

## PHASE 4 — Sign from the UI

**Confirmed scope: sign only.** No server-driven distribution to agents —
agents still get packs via the manual install in `docs/rule-packs.md`.

**Important context:** the server has ZERO signing code today. It only spawns
`ggrcheck` (`server/server/rules.js:13-15`). `ggrpack` is an offline CLI
(`agent/rules/ggrpack.c`) with `keygen` / `sign` / `verify`.

`ggrpack` CLI contract (`agent/rules/ggrpack.c:216-235`):
```sh
ggrpack keygen PRIVATE_KEY PUBLIC_KEY                       # 32-byte raw Ed25519, mode 0600, refuses overwrite
ggrpack sign SOURCE.ggr OUTPUT.ggp PRIVATE_KEY ID REVISION SIGNER YYYY-MM-DD
ggrpack verify PACK.ggp PUBLIC_KEY MINIMUM_REVISION         # exit 0 ok, 1 fail, 2 usage
```

### 4a. Key custody
On first start, if `GG_RULE_SIGNING_KEY` is unset, run `ggrpack keygen` into a
configured key dir: `0600`, owner-only, **never inside the web root**. Log the
public key. Add paths to `deploy/config/server.env.example`. Document backup
and rotation in `docs/rule-packs.md`.

### 4b. `POST /api/rules/sign` (admin, audited)
1. `combine()` the enabled library (existing helper).
2. Validate via `ggrcheck` (existing `validate()`).
3. Read last revision, increment — **never reuse or lower**.
4. `ggrpack sign <src> <out.ggp> <key> <identifier> <revision> <signer> <date>`
   in a temp dir.
5. `ggrpack verify` the result before accepting it.
6. Persist and audit `rules.sign`.

```sql
CREATE TABLE IF NOT EXISTS rule_packs (
  id INTEGER PRIMARY KEY,
  identifier  TEXT NOT NULL,
  revision    INTEGER NOT NULL,
  signer      TEXT NOT NULL,
  created     TEXT NOT NULL,       -- YYYY-MM-DD
  library_hash TEXT NOT NULL,      -- hash of the combined enabled source
  pack        BLOB NOT NULL,       -- the .ggp bytes
  created_at  INTEGER NOT NULL
);
```

### 4c. Read endpoints
`GET /api/rules/packs` (list), `GET /api/rules/packs/:id/download`
(`application/octet-stream`, `no-store`), `GET /api/rules/public.key`.

### 4d. UI
**Sign enabled (N)** button → pack card with identifier, revision, signer,
date, download link. If the enabled library's combined hash differs from the
pack's `library_hash`, show a "library changed since signing" warning.

### 4e. Tests (`server/server/rules.test.js`)
- non-admin → 403
- empty / all-disabled library → 409
- signed pack passes an external `ggrpack verify`
- consecutive signs increment revision
- invalid library → 400 and **no pack stored**
- audit row written

**Trust-model note:** this is the first time the signing private key leaves
the admin workstation (`docs/rule-packs.md` assumes it stays offline). Keep it
`0600`, outside the web root, never exposed by any endpoint, and document
rotation before shipping.

---

## PHASE 5 — Validation

- `make clean && make && make rule-tests`
- `cd server && npm test && npm run build`
- Manual Rules pass: grouped list, tune + reset one builtin, enable/disable
  survives restart, export compiles, autocomplete at each context, filename
  saved without the extension
- Sign → download → `ggrpack verify` round trip from a shell
- Benign-workload FP pass over the 12 shipped rules (the original motivation —
  current defaults fire FPs). Tune the offenders now that they're individually
  editable. Record in `notes/progress.md`.

---

## KNOWN RISKS

- **Splitting `default.ggr` touches 4 references that must move together** or
  `rule_parity_test` and the live suites fail (see 1b).
- **Seed-once vs upgrades:** a changed shipped rule must never silently
  overwrite user tuning. `shipped_hash` is what makes "update available"
  distinguishable from "user edited".
- **Popup keyboard handling:** intercepting `Enter`/`Tab` is where
  autocomplete breaks form submission and accessibility. Gate every
  interception on the popup actually being open.
- **Private key on the server** — see Phase 4 trust note.

## PRE-EXISTING ISSUES NOT YET FIXED

- `docs/rule-language.md` example IDs (`GGR-FILE-0005`, `GGR-PROC-0002`) no
  longer match `rules/default.ggr` — pre-existing drift, fix alongside 1b.
- `.gitignore:13` still lists `agent/rules/embedded_rules.c` (harmless).
- `server/README.md` and `docs/rule-packs.md` describe two different path
  layouts for the pack/key/revision (`/etc/gateguardian/rules.ggp` vs
  `/etc/gateguardian/rules/active.ggp`). Reconcile before documenting Phase 4.
