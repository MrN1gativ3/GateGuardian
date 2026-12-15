# Rules library, GGR autocomplete, and UI signing

**Goal:** Give the Rules page three capabilities: (1) show and tune the rules
that ship with GateGuardian alongside user-authored rules, (2) complete the
full GGR grammar while typing, (3) sign any rule set — including rules written
in the UI — from the dashboard without leaving the browser.

**Out of scope for this pass:** server-driven pack distribution to agents.
Agents still receive packs through the documented manual install in
`docs/rule-packs.md`. The signing work below stores packs and revisions in a
shape that a later deploy milestone can consume unchanged.

## Current state

- `rules/default.ggr` holds all 12 shipped detections in one file;
  `rules/examples/*.ggr` holds 4 more. Neither appears on the Rules page.
- The Rules page reads only the `custom_rules` SQLite table
  (`server/server/rules.js:49-52`), so shipped rules are invisible there.
- The editor is a plain `<textarea>` (`server/src/pages/Rules.jsx:144`).
- The filename field requires the caller to type `.ggr`
  (`server/src/pages/Rules.jsx:139`, enforced by `FILE_NAME` at
  `server/server/rules.js:10`).
- The server has **no signing code**. It only spawns `ggrcheck`
  (`server/server/rules.js:13-15`). `ggrpack` is an offline CLI
  (`agent/rules/ggrpack.c`) with `keygen` / `sign` / `verify`.
- `agent_state.desired_revision` / `desired_artifacts` exist and are polled by
  `agent/runner.py:579-589`, but nothing writes them outside a test.

## Phase 0 — Land the in-flight work

The working tree has ~51 modified and ~12 untracked files across six
different work streams, and several untracked files are load-bearing for
modified ones (`server/src/App.jsx` imports untracked `Rules.jsx` and
`Hunt.jsx`; `server/server/index.js` imports untracked `rules.js`). A partial
commit breaks the build.

- [ ] Run `make && make rule-tests`, `cd server && npm test && npm run build`
      and record the baseline before touching anything.
- [ ] Commit in coherent chunks: rule library + Rules UI, Hunt POC, MITRE
      propagation, ingest schema v2, collector performance/capture, explicit
      pack deployment, notes/docs.
- [ ] Fix the inconsistencies found during review:
  - `docs/threat-model.md:24` still claims "Embedded rules are part of the
    release" after `agent/rules/embedded_rules.h` was deleted.
  - `GG_RULE_IMAGE_VERSION` was bumped 1 → 2 with no compatibility note.
  - `agent/runner.py` files `rate_limited` under `LOSS_METRICS["hunt"]`, so an
    intentional Hunt rate cap makes agent health report `degraded`.
  - `test-hunt.sh` and `update-fedora.sh` require a bundle in `build/` that a
    fresh clone does not have.
  - `server/server/rules.test.js` never asserts the duplicate-rule-ID
    guarantee that `docs/superpowers/plans/2026-12-14-dashboard-rules.md`
    claims.

**Exit:** clean tree, green baseline, documented in `notes/progress.md`.

## Phase 1 — Shipped rules on the Rules page

**Layout:** split `rules/default.ggr` into one file per rule under
`rules/builtin/`, named `<RULE_ID>-<snake_name>.ggr`, e.g.
`rules/builtin/GGR-PROC-0001-memfd-execution.ggr`. One rule per file is what
makes individual tuning, per-rule enable/disable, and readable git diffs
possible.

- [ ] Create `rules/builtin/` with 12 files cut from `rules/default.ggr`.
      Keep `rules/default.ggr` as a generated concatenation **or** delete it
      and update its four references:
      `agent/rules/rule_parity_test.c:160`, `tests/ggrpack_cli.py:31,48`,
      `tests/unified_loader_live.py:60`, `docs/rule-language.md:12`.
      Recommendation: delete it and point the tests at `rules/builtin/*.ggr`,
      so there is exactly one copy of each rule.
- [ ] Add `server/server/rule-store.js` — the single read/write layer for rule
      files.
      - `GG_RULES_DIR` env var. Default `rules/` relative to the repo root in
        development; packaged installs point it at a writable data directory.
      - Seed-once: on first start, copy the shipped bundle (`rules/builtin`,
        `rules/examples`) from the read-only install prefix into
        `GG_RULES_DIR`. Never overwrite an existing file, so user tuning
        survives upgrades. New shipped files in a later release are added;
        changed ones are reported as "update available" rather than clobbered.
      - Read/write/`reset to shipped` per file, with the same `0600` and
        `O_NOFOLLOW` care the agent side uses.
- [ ] Replace `custom_rules` with a `rule_files` metadata table:
      `filename PRIMARY KEY, origin, enabled, shipped_hash, updated_at`.
      `origin` ∈ `builtin | example | custom`. The **source of truth moves to
      disk**; the table holds only what disk cannot — the enabled flag and the
      hash of the shipped original for reset detection.
- [ ] Rework `server/server/rules.js` on top of `rule-store.js`:
      - `GET /api/rules` returns every file with `origin`, `rule_ids`
        (parsed from `rule NAME {` blocks), `enabled`, `dirty` (source differs
        from `shipped_hash`).
      - `PATCH /api/rules/:id` writes through to disk inside a transaction.
      - `GET /api/rules/enabled.ggr` includes enabled builtin + example +
        custom entries.
      - `POST /api/rules/reset/:id` restores the shipped original.
- [ ] `server/src/pages/Rules.jsx`:
      - Group the list under **Built-in**, **Examples**, **Custom** headings
        with per-group counts.
      - Show parsed rule IDs and the dirty/reset affordance on builtin files.
      - Keep import/folder import; new files land in `custom`.

**Exit:** all 12 shipped + 4 example rules visible, individually editable,
individually disable-able, resettable, and the enabled export still compiles
through `ggrcheck`.

## Phase 2 — Filename without the extension

- [ ] Add `normalizeRuleName()` in the UI: trim, strip a trailing `.ggr`,
      validate the stem against `^[A-Za-z0-9][A-Za-z0-9._-]{0,123}$`, then
      append `.ggr`. Show the final name live next to the field
      (`my-rule` → `my-rule.ggr`).
- [ ] Apply it to the filename input, single-file import, folder import, and
      rename.
- [ ] Relax `validFile()` in `server/server/rules.js:10` to accept a bare stem
      and normalize server-side too, so the API is forgiving regardless of
      client.
- [ ] Keep the 512 KiB / 100-file limits and reject empty stems.

**Exit:** typing `my-rule` saves `my-rule.ggr`; typing `my-rule.ggr` does not
produce `my-rule.ggr.ggr`.

## Phase 3 — Full GGR grammar autocomplete

**Source of truth:** generate the completion schema from the C compiler so it
cannot drift from what `ggrcheck` actually accepts.

- [ ] `tools/gen_ggr_schema.py` — parse and emit `server/src/ggr-schema.json`:
  - Attributes, value types, and per-event-class availability from the
    `fields[]` table in `agent/rules/rule_schema.c:9-45` (`GG_SOURCE_MASK_*`
    decides whether `file.*` is legal inside a `Match network` block).
  - Operation enums per event class from `file_operations`,
    `process_operations`, `network_operations` in
    `agent/rules/rule_compile.c:339-349`.
  - Block keywords, Metadata fields, and severity/confidence/action value
    sets from `agent/rules/rule_parse.c:508-598`.
  - Grammar skeleton (`version`, `rule`, `Metadata`, `Match`, `Exclude`,
    `Next`, `Action`) from `docs/rule-language.md`.
- [ ] Commit the generated JSON and add a drift test that regenerates it and
      fails on any difference (`make` target + `npm test` entry).
- [ ] `server/src/lib/ggrCompletion.js` — tokenizer plus
      `completionsAt(source, offset) → { items, replaceStart, replaceEnd }`.
      Contexts to handle:
      - top level → `version`, `rule`
      - inside `Metadata` → `id`, `author`, `severity`, `confidence`, `mitre`
        (hide ones already present in the block)
      - after `severity` → `info|low|medium|high|critical`;
        after `confidence` → `low|medium|high`; after `mitre` → `["T####"]`
      - after `Match` / `Exclude` / `Next` → `file`, `process`, `network`
      - inside a predicate block → attributes legal for that event class,
        plus `operation`
      - after `operation = ` → that class's operations, quoted, with the
        `["a" && "b"]` form offered
      - after `=` → `true`/`false` for booleans, bare integers for ports,
        quoted strings otherwise
      - inside `Action` → `alert`, `block`
- [ ] `server/src/components/GgrEditor.jsx` — textarea plus a caret-tracked
      dropdown.
      - Position the popup by measuring the caret with a hidden mirror div
        (standard technique), adjusted for textarea scroll.
      - Keys: `↑`/`↓` move, `Tab`/`Enter` insert, `Esc` dismiss. Intercept
        `Enter` **only** while the popup is open so form submission still works
        otherwise.
      - Close on blur, on click outside, and when the context no longer
        produces items.
      - Insertion replaces exactly `replaceStart..replaceEnd` and leaves the
        caret after the inserted text, inside the quotes where relevant.
- [ ] Swap `Rules.jsx:144`'s bare `<textarea>` for `<GgrEditor>`.

**Exit:** typing `p` offers `process`; typing `.` after it offers
`name`, `path`, `command_line`, `parent_name`, `parent_path`, `user`;
`operation = "` offers only that class's operations; completion never
corrupts surrounding text.

## Phase 4 — Sign from the UI

- [ ] **Key custody.** On first start, if no `GG_RULE_SIGNING_KEY` is
      configured, generate one with `ggrpack keygen` into a configured key
      directory (`0600`, owner-only, never inside the web root). Log the
      public key and document backup/rotation in `docs/rule-packs.md`. Add
      both paths to `deploy/config/server.env.example`.
- [ ] **`POST /api/rules/sign`** (admin, audited):
      1. Combine the enabled library with the existing `combine()`.
      2. Validate through `ggrcheck` (existing `validate()`).
      3. Read the last revision, increment it (never reuse or lower).
      4. Spawn `ggrpack sign <src> <out.ggp> <key> <identifier> <revision>
         <signer> <date>` in a temp dir.
      5. Run `ggrpack verify` against the result before accepting it.
      6. Persist `rule_packs(identifier, revision, signer, created,
         library_hash, pack BLOB, created_at)` and audit `rules.sign`.
- [ ] **Read endpoints:** `GET /api/rules/packs` (list with revision,
      signer, date, library hash), `GET /api/rules/packs/:id/download`
      (`application/octet-stream`, `no-store`), `GET /api/rules/public.key`.
- [ ] **UI:** a **Sign enabled (N)** button producing a pack card showing
      identifier, revision, signer, date, and a download link. If the enabled
      library's combined hash no longer matches the signed pack's
      `library_hash`, show a "library changed since signing" warning.
- [ ] **Tests** in `server/server/rules.test.js`: role gate returns 403 for
      non-admin; signing an empty or all-disabled library returns 409; a
      signed pack passes an external `ggrpack verify`; revision increments on
      consecutive signs; an invalid library returns 400 and stores no pack;
      the audit row is written.

**Exit:** an admin can author a rule in the browser, enable it, press Sign,
download a `.ggp`, and have `ggrpack verify` accept it against the server's
public key.

## Phase 5 — Validation

- [ ] `make clean && make && make rule-tests` (includes `ggrpack-cli-test`).
- [ ] `cd server && npm test && npm run build`.
- [ ] Manual Rules-page pass: grouped list renders, one builtin rule tuned and
      reset, enable/disable persists across restart, export compiles,
      autocomplete exercised at each context above, filename saved without
      typing the extension.
- [ ] Sign → download → `ggrpack verify` round trip from a shell.
- [ ] Benign-workload FP pass over the 12 shipped rules; tune the offenders
      now that they are individually editable, and record results in
      `notes/progress.md`.

## Risks

- **Splitting `default.ggr` touches tests.** Four references must move
  together or `rule_parity_test` and the live suites fail.
- **Seed-once vs upgrades.** A changed shipped rule must not silently
  overwrite user tuning; the `shipped_hash` column is what makes "update
  available" distinguishable from "user edited".
- **Popup keyboard handling in a textarea.** Intercepting `Enter`/`Tab` is the
  main place autocomplete can break form submission or accessibility; gate
  every interception on the popup actually being open.
- **Private key on the server.** This is the first time the signing key
  leaves the admin's workstation. Keep it `0600` outside the web root, never
  expose it through any endpoint, and document rotation before the feature
  ships.
