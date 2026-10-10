# MiMo (OpenCode) worklog

**Purpose:** record of what the MiMo/OpenCode agent has worked on in this repo,
so Codex (and the owner) can independently verify it. This file is maintained by
MiMo and is updated at the end of **every** work session.

This file **is tracked and pushed** — the project went private on 2026-10-07,
so `notes/` (worklog, todo, progress) now lives on GitHub alongside the code.
Update it at the end of every work session and push, or Codex cannot see the
change.

## How to verify MiMo's claims

```sh
# 1. Sync state — main must match origin/main with a clean tree
git status -sb          # expect: clean, no ahead/behind
git log --oneline -8    # tip should be 233955a or newer

# 2. Server tests (17) — must be green
cd server && npm test   # expect: tests 17, pass 17, fail 0

# 3. Agent + rule tests
make rule-tests         # expect: 10 PASS, 0 FAIL

# 4. UI builds cleanly
cd server && npm run build

# 5. F5b stays fixed — helper 147 (bpf_d_path) must be 0 in raw_tp sections,
#    and 2 in lsm/bprm_check_security (LSM programs may call it)
for s in raw_tp/sched_process_exec lsm/bprm_check_security; do
  printf '%-32s %s\n' "$s" \
    "$(llvm-objdump -dr --section="$s" agent/bpf/process.bpf.o | grep -cE 'call 0x93([^0-9a-f]|$)')"
done

# 6. Clone-and-run is self-sufficient (proven 2026-10-07) — must exit 0 and
#    produce build/*.tar.gz; it installs node_modules itself when absent
git clone -q . /tmp/gg-verify && (cd /tmp/gg-verify && ./scripts/build-fedora.sh)
rm -rf /tmp/gg-verify

# 7. No secrets tracked. notes/ IS tracked on purpose — see 2026-10-07 entry
git ls-files | grep -E "node_modules|\.db$|^build/|^server/dist|\.env$"  # expect: no output
git ls-files notes/     # expect: 8 files

# 8. Run the dashboard locally
cd server && GG_ADMIN_PASSWORD='a-long-password' node server/index.js
```

---

## 2026-10-09 — Codex review of MiMo handoff

Reviewed the reported beta failures against the current source and fixed the
ones that were still present:

- **F1 fixed:** beta checksums contain a portable relative archive name and
  are verified during the build.
- **F2 fixed:** the Ubuntu OS release can no longer overwrite GateGuardian's
  version; release paths now consistently use `GG_VERSION`.
- **F3 fixed:** the beta archive was rebuilt from the reviewed source.
- **F5 documented:** the Ubuntu guide now explains how to enable BPF LSM while
  preserving the existing LSM list.
- **F6 fixed:** the file sensor uses the LSM-compatible `bpf_d_path` helper and
  no longer requires the Linux 6.12-only `bpf_path_d_path` kfunc. Fedora build
  and install checks for that kfunc were removed.
- **F7 fixed:** `uninstall-fedora.sh --check` runs without root and makes no
  changes.
- **Ubuntu health check added:** installation fails clearly when either service
  is inactive or restarted during startup instead of reporting false success.

Validation: agent build and all rule tests passed; the runner test passed; all
five server test files passed; the dashboard production build passed; shell
syntax and unprivileged Fedora uninstall checks passed; the rebuilt beta
checksum passed after moving both files to another directory.

Still open: a successful relative exec such as `cd /tmp && ./payload` reports
the lexical path `./payload`. Resolving it safely requires an LSM-to-exec
handoff keyed by process identity and live-kernel ordering tests. The high
telemetry counters from the Fedora stress run also need a repeatable workload
before tuning limits; neither issue was hidden by a speculative change.

---

## 2026-10-07 — Live Fedora install verified, then uninstalled (COMPLETE)

**Status: the install the owner ran at 23:46 on 2026-10-06 was healthy with
all three sensors loading — the "blocked: needs root" item is RESOLVED — and
the uninstall that followed has been verified complete. Only residue is 35
coredumps (1.2 MB) needing root; the cleanup command is below.**

Method note: `sudo -n true` → "a password is required", so nothing here used
root. Live status was read with `systemctl`/`journalctl` (readable
unprivileged) and the removal was confirmed the same way.

### Live results, captured before removal

Read-only access, no password needed:

| Check | Result |
|---|---|
| `NRestarts` | **0** over 56 minutes — the signal the worklog says to trust over `is-active` |
| Active since | 2026-10-06 23:46:21 IST, main PID 561557 + loader 561581 |
| BPF objects | all three loaded (`file.bpf.o`, `process.bpf.o`, `network.bpf.o`) |
| Rules | `GateGuardian rules: active=14 source=rules/default.ggr revision=0` |
| Sensors | process `policy=monitor-only`, file `attempts/checks`, network `IPv4/IPv6 connect, bind, accept` |
| Detections | `Detection totals: emitted=144 suppressed=10 evaluation_errors=0` |
| Journal | **zero** entries at `warning`/`err` priority since install |
| Installed size | `/opt/gateguardian` = 73M |

**This validates the F5b fix on a real kernel.** `process.bpf.o` is the object
that had `bpf_d_path` inlined into `raw_tp/sched_process_exec`; it loads and
stays loaded on Fedora 44 (kernel 7.2.7-200.fc44, BPF LSM on, SELinux
Enforcing) with no verifier rejection and no restart loop. All three sensors
report, unlike the Ubuntu beta run where only the network sensor loaded.

The two stop/start cycles inside 23:46:00–23:46:21 are the installer
restarting the unit, not crashes; `NRestarts=0` covers everything after the
final start.

### Telemetry observations for Codex (not defects, but worth a look)

From the 5-second totals printed while idle:

- `File telemetry totals: buffer_full=384794 capture_failures=134` — file
  events are being dropped under ring-buffer pressure on a desktop workload.
  Largest drop count in the run.
- `Network telemetry totals: capture_failures=5378 unsupported_family=5509` —
  over 5k events with an unsupported address family.
- `Detection totals: unavailable=32276786` and `sequence_evicted=59476` —
  both large; worth confirming these counters mean what the labels imply.
- `Enrichment: proc_attempts=4997 proc_loaded=849 proc_rejected=4148` — ~84%
  of process lookups rejected; normal for short-lived processes, but worth
  reading against `stale=1899`.

### New defect: `uninstall-fedora.sh --check` demands root

`deploy/install-fedora.sh --check` runs preflight **without** root (validated
2026-10-06), but `deploy/uninstall-fedora.sh --check` prints
`run this uninstaller with sudo` and exits before doing anything. Inconsistent
with its sibling and useless as a dry run. Trivial fix: honour `--check`
before the root gate. **Add to the F-list (F7).**

### Uninstall — owner must run it

`deploy/uninstall-fedora.sh` requires root at line 6, **before** it parses any
flag — hence the `--check` defect above. What it does, in order:
`systemctl disable --now` both units, delete the two unit files from
`/etc/systemd/system/`, delete `/usr/local/sbin/gateguardianctl`, run
`daemon-reload`, then `rm -rf /opt/gateguardian` (73M).

State found on this machine (measured, not assumed):

| Path | Present? | Removed by |
|---|---|---|
| `/opt/gateguardian` (73M) | yes | base run |
| `/etc/systemd/system/gateguardian-{agent,server}.service` | yes | base run |
| `/usr/local/sbin/gateguardianctl` | yes | base run |
| `/var/lib/gateguardian/server/` — **the live dashboard DB, mode 700, owner `gateguardian-server`** | yes | **`--purge` only** |
| `/var/lib/gateguardian/agent/` (root, mode 700) | yes | **`--purge` only** |
| `/etc/gateguardian` | absent | — |
| user `gateguardian-server` (uid 963, created by the installer) | yes | **`--purge` only** |

**Correction to an earlier draft of this entry:** the dashboard database is
*not* under `/opt/gateguardian/current/server/data/`. The installer relocates
it to `/var/lib/gateguardian/server/`, so a base run leaves the database and
the service account behind. Testing is over, so `--purge` is the right flag.

```sh
cd /home/mrn1gativ3/GateGuardian
sudo ./deploy/uninstall-fedora.sh --purge
```

Base run without `--purge` keeps `/var/lib/gateguardian` and the
`gateguardian-server` user — only choose that if the 56 minutes of alert data
is wanted for something.

Nothing was removed by MiMo.

### Uninstall verified complete — 2026-10-07 (owner ran `--purge`)

Checked after the owner executed the uninstaller:

| Check | Result |
|---|---|
| Units loaded | none (`systemctl list-units`) |
| Unit files registered | none; `LoadState=not-found` |
| `/etc/systemd/system/gateguardian-*.service` | removed |
| `/opt/gateguardian` (was 73M) | removed |
| `/usr/local/sbin/gateguardianctl` | removed |
| `/var/lib/gateguardian` | removed → **`--purge` was used** |
| user `gateguardian-server` (uid 963) | removed |
| `/etc/gateguardian` | absent (was never present) |
| Running processes | none |
| Port 3000 | free |
| Journal, last 1000 lines | 0 matches for "gateguardian" |
| BPF programs in kernel | 0 matching |

**Residue found: 35 coredumps (~1.2 MB)** in `/var/lib/systemd/coredump/`,
root-owned mode 640 so MiMo could not delete them — **cleared by the owner
later the same day, re-verified: zero `gateguardian`/`gg-file-event`/
`rule_*` dumps remain, only unrelated Discord and gnome ones.** What they
were:

- 3 from ad-hoc binaries compiled in `/tmp` on 2026-10-05 (04:48–04:56):
  `gateguardian-process-event-test`, `gateguardian-detection-test`,
  `gg-file-event`.
- 32 from repo test binaries on 2026-10-05/06: `rule_parse_test`,
  `rule_compile_test`, `rule_engine_test`, `rule_sequence_test`,
  `rule_pack_test`, `rule_parity_test`, `rule_files_test` — all **SIGABRT**,
  i.e. `assert()` firing while those tests were still failing during
  development.

Useful side-observation: the newest GateGuardian coredump is from
2026-10-06 17:01, and every test run since (23:xx on 10-06, 00:xx on 10-07)
produced **none** — the suites now abort only on real failure, so a passing
run leaves no dump. A fresh coredump therefore means a test actually failed.

Command that was run (it left the unrelated Discord/gnome dumps alone):

```sh
sudo rm -f /var/lib/systemd/coredump/core.gateguardian-* \
             /var/lib/systemd/coredump/core.gg-file-event-* \
             /var/lib/systemd/coredump/core.rule_*
```

**Re-checked after: all 35 gone.**

Also swept `/etc`, `/var`, `/opt`, `/usr/local`, `/run` for `*gateguardian*`
— only the two coredump paths matched. The repository at
`/home/mrn1gativ3/GateGuardian` is untouched, `main` in sync with
`origin/main`.

---

## 2026-10-07 — Published everything to GitHub + clone-and-run audit (COMPLETE)

**Status: `main` pushed and in sync at `233955a`. Proven from a throwaway
clone: `make all` and `./scripts/build-fedora.sh` both exit 0 (10 rule-test
PASS, 17/17 server tests, bundle produced).**

Owner's instructions: the project is going private, so the local record has to
live on GitHub — *"push the notes and todo files so I can keep everything on
GitHub"*, then *"is there anything we need to remove from gitignore so even if
I remove the project from my machine I can still clone the repo and run it
properly"*.

### 1. Notes and todo published — `7da9adb`

Removed the `notes/` rule (and its `never committed` comment) from
`.gitignore`, then pushed 6 accumulated commits (`eb92a84` … `7da9adb`).
Tracked in `notes/`: `mimo-worklog.md`, `todo.md`, `progress.md`,
`session-2026-10-05.md`, `rule-language-review-notes.md`, `README.md`, the
Rule Language Guide PDF and the workflow diagram (~1.3 MB of images).

**Secret scan before publishing** (the gate that decided it was safe):

| Check | Result |
|---|---|
| Private keys / certificates | none |
| GitHub, GitLab, npm tokens | none |
| AWS / cloud keys | none |
| Long hex blobs (possible keys) | none |
| Credentials | only documented test defaults |

The only credentials in `notes/` are `changeme`, `analyst123`, `password123`,
`beta-test-password-123` — test defaults for a local dev database and a
stopped VM; they do not appear anywhere else in the tree. **Safe while
private; rotate if the repo is ever made public.** Recorded in the commit
message so the requirement survives.

### 2. Clone-and-run audit — `233955a`

**The build was already self-sufficient — nothing needed un-ignoring to make
it build.** Verified by `git clone . /tmp/gg-final` and running the real
pipeline: `make all` exit 0, `./scripts/build-fedora.sh` exit 0, 10 rule-test
PASS, 17/17 server tests, `build/gateguardian-0.1.0-beta.1.tar.gz` +
`.sha256` produced. `scripts/build-fedora.sh:108` runs `npm ci` when
`server/node_modules` is absent, so a bare clone needs no manual step.

**What was genuinely broken was data loss, not the build.** The `tests/`
rule (`tests/` → `!tests/` → `tests/*` → three exceptions) ignored twelve
source files that would have been destroyed with this machine:

- **6 live sensor harnesses** — `file_sensor_live.py` (120 lines),
  `network_sensor_live.py` (117), `process_sensor_live.py` (211),
  `unified_loader_live.py` (162), `process_injection_live.py` (210),
  `process_memory_live.py` (208). These are the `sudo` scripts used to
  validate sensors on a host and are **not reproducible without rewriting**.
- **6 C unit tests** — `detection_test.c` (254), `enrichment_test.c` (139),
  `process_event_test.c` (156), `file_event_test.c` (75),
  `normalizer_test.c` (54), `network_event_test.c` (50): loader
  normalization, enrichment and detection paths.

None are wired into the `Makefile`, which is exactly why they never affected
the build and why nothing had noticed. All twelve are now tracked (`tests/`
holds 15 files).

The blanket `tools/` rule went too — its three scripts
(`embed_rule_source.py`, `agent_stress.py`, `build_rule_language_pdf.py`)
were *already* tracked (added before the rule), so only `__pycache__` was
meant to be ignored, and `__pycache__/` already covers both directories.
Note `tools/embed_rule_source.py` is **load-bearing**: `Makefile:34-35`
generates `agent/rules/embedded_rules.c` from it, so a clone without it
cannot build at all.

### What is deliberately still ignored

| Path | Why it must stay ignored |
|---|---|
| `server/data/*.db*` | local SQLite DB — password hashes, sessions, agent tokens. Recreated by seed/install |
| `server/node_modules/` | `npm ci` runs automatically in the build script |
| `server/dist/` | rebuilt by `npm run build` |
| `build/` | rebuilt by `scripts/build-fedora.sh` |
| `*.o`, loader/ggr binaries, `embedded_rules.c` | recompiled / regenerated |
| `.env`, `*.log`, `tests/__pycache__`, `tools/__pycache__` | local noise |

`server/.gitignore` scopes the DB/dist/node_modules rules;
`rules/custom/.gitignore` is a **separate, deliberate** choice — its README
says local `.ggr` rules are ignored "so they do not ... expose private rules".

### Open items handed to Codex

Check each entry's status — only unmarked items are untouched. Newest first.

1. ~~**Run the uninstall**~~ — **DONE 2026-10-07, verified complete.** Owner
   ran `--purge`; every path checked clean (units `LoadState=not-found`,
   `/opt/gateguardian` gone, `/var/lib/gateguardian` gone, service account
   gone, port 3000 free, 0 journal matches, 0 BPF programs in kernel). See
   the verification table in the "Live Fedora install verified" entry.
   Coredump residue (35 dumps, ~1.2 MB in `/var/lib/systemd/coredump/`)
   also **cleared 2026-10-07** — only unrelated Discord/gnome dumps remain.
   Rule of thumb for the future: a GateGuardian coredump means an `assert()`
   fired, i.e. a test really failed; passing runs since 2026-10-06 17:01
   produce none.
2. **F7** — `deploy/uninstall-fedora.sh --check` prints `run this
   uninstaller with sudo` and exits before the check runs, unlike
   `install-fedora.sh --check` which works unprivileged. Honour `--check`
   before the root gate.
3. ~~**Live Fedora install**~~ — **DONE 2026-10-07.** All three sensors load
   on Fedora 44 (kernel 7.2.7-200.fc44, SELinux Enforcing), 14 rules active,
   `NRestarts=0`, F5b validated against a real verifier. Kept for reference:
   the healthy line is `GateGuardian rules: active=14`, and `NRestarts` is the
   signal to trust over `is-active` (Ubuntu reported `active` through 721
   restarts).
4. **F1** — `scripts/build-beta.sh` writes an **absolute path** into the
   `.sha256` file, so the checksum is not portable.
5. **F2** — `deploy/install-ubuntu.sh` clobbers `VERSION` by sourcing
   `/etc/os-release` in the current shell; also health-check defects.
6. **F3** — recorded in the 2026-10-06 Ubuntu beta live test entry.
7. **F6** — `bpf_path_d_path` kfunc is absent before Linux 6.12
   (`agent/file.bpf.c`). Not a Fedora blocker, the kfunc is present here.
8. **Known gap left by the F5b fix** — `GG_FIELD_PROCESS_PATH` now reads the
   invocation name (`bprm->filename`), so `cd /tmp && ./payload` reports
   `./payload` and `TEMP_EXECUTION` misses it. Deliberately not papered over
   with a pid→path map: a stale pid reuse would report a *wrong* path, worse
   than none. Owner decided this was Codex's call (has root).
9. **Telemetry counters to sanity-check** — see the observations in the
   "Live Fedora install verified" entry: file `buffer_full=384794`, network
   `unsupported_family=5509`, detection `unavailable=32276786`,
   enrichment `proc_rejected=4148` of 4997 attempts.
10. **Optional, owner's call** — un-ignore `rules/custom/*.ggr` now that the
    repo is private, so locally authored detection rules survive a machine
    wipe. Not done: its README documents ignoring them as intentional.

---

## 2026-10-06 — Human-readable timestamps (COMPLETE)

**Status: monotonic counters render as readable time. server 17/17 (six new),
rule-tests 10/10, `npm run build` clean, bundle rebuilt.**

Owner's report: *"make the date and timestamp human readable it like this
301401776793204"* — that number was the raw `MONOTONIC_NS` field.

### What that number actually is

The sensors stamp every event with **CLOCK_MONOTONIC — nanoseconds since
boot**. The loader emits no wall clock at all (only `MONOTONIC_NS`,
`PROCESS_START_NS`, `SYSCALL_STARTED_NS`, `PARENT_START_NS`), so
`ingest.js` falls back to receipt time for `ts` and stores the counter verbatim
in `monotonic_ns`. The UI then printed it under a `Timestamp (ns)` label and
again as `· {ns} ns` on every timeline step — unreadable digits in two places,
and not a date in either.

Three raw renderings existed, all in `AlertDetail.jsx`:
`process_start_ns`, `monotonic_ns`, and the `TimelineStep` ns span. Every other
timestamp in the UI already went through `formatTime`/`timeAgo` (checked page
by page — `Overview`, `Alerts`, `Agents`, `AgentDetail`, `Admin` all fine).

### Approach — map monotonic onto wall clock, don't just prettify

`alert.ts` is the wall time of `alert.monotonic_ns`, so **any other monotonic
reading on the same alert maps to wall time by shifting its monotonic delta
onto `ts`**. That turns raw counters into real clock times:

| Field | Before | After |
|---|---|---|
| Process start | `301401776793204` | `Oct 6, 11:20:03 PM` |
| Timestamp | `301401776793204` | `Oct 6, 11:23:21 PM` + `Uptime at event: 3d 11h 43m 21.776s` |
| Timeline step | `· 301401776793204 ns` | `· 2.404s before match` (+ wall time) |
| fields table `*_NS` | `301401776793204` | `301401776793204 ns · 3d 11h 43m 21.776s after boot` |

**Honesty about precision:** the runner flushes in ~0.5 s batches
(`runner.py` blocking get with `timeout=0.5`), and `ts` is server receipt time
when the agent sends no wall value — so derived wall times are good to about a
second, never to the millisecond. `formatTime` already stops at whole seconds,
which is why the derived times go through it rather than a finer formatter.
The raw digits are deliberately kept in the fields table for correlation
against logs.

### The bug this change exists to avoid

A nanosecond counter passes `Number.MAX_SAFE_INTEGER` after **~104 days of
uptime**. Parsing `monotonic_ns` with `Number()` would silently round it and
misreport uptime by days — invisible in normal testing. Parsing goes through
**`BigInt`** first, then `Number()` only on the millisecond magnitude (safe to
centuries of uptime). A regression test pins this: `9999999999999999999` must
render `115740d 17h 46m 39.999s`, which the `Number()` path gets wrong by a
decimal place.

### Changes

**`server/src/api.js`** — `formatSinceBoot(ns)` (→ `3d 11h 43m 21.776s`, drops
unused leading units), `wallClockAt(alert, ns)` (→ wall ms, null on bad input),
`offsetFrom(alert, ns)` (→ `2.404s before match` / `after match` / `at match`,
sub-millisecond collapses to `at match` instead of noise).

**`server/src/pages/AlertDetail.jsx`**
- Detection: `Process started` (derived wall), `Event time`, `Uptime at event`.
  Replaces `Process start (ns)` and `Timestamp (ns)`.
- Timeline: each stage gets its own wall time via `wallClockAt` plus its
  distance from the match; `TimelineStep` takes `sub` instead of raw `ns`.
- `formatValue(key, value)` now takes the key and appends the human reading to
  any `*_NS` field — all four such keys the loader emits are CLOCK_MONOTONIC
  readings, so the interpretation is sound for each.
- `wallText()` falls back to "since boot" when there is no wall timestamp to
  anchor against, and to `—` when there is nothing at all.

**`server/server/time-format.test.js`** (new) — six tests: duration rendering,
the `MAX_SAFE_INTEGER` boundary, non-monotonic rejection, wall-clock mapping,
incomplete inputs, offset wording.

### Validation

- server **17/17** (11 previous + 6 new), `npm run build` clean.
- `scripts/build-fedora.sh` green — rule-tests 10/10, server 17/17.
- **Shipped tarball verified by extraction**: `server/dist` contains
  `Uptime at event`, `Process started`, `after boot`, `before match`,
  `COMMAND_LINE` and `Additional captured fields`; `deploy/` ships both
  installers; `.sha256` written (`d78fb3c8…`).
- Checked all other pages for raw numeric timestamps — none outside AlertDetail.

**Not verified:** pixels in a browser (no display here). The conversion logic
is unit-tested and the strings are confirmed present in the built bundle, but
the visual layout of the new fields has not been eyeballed.

### Commits

`fdbdb60` — **ahead 5, not pushed** (`eb92a84`, `f2822c0`, `cc140ba`,
`35cac91`, `fdbdb60`).

---

## 2026-10-06 — Information-rich alert dashboard (COMPLETE)

**Status: forensic fields flow sensor → alert → dashboard. `rule-tests` 10/10,
server **11/11** (one new), `npm run build` clean, bundle rebuilt.**

Owner's complaint: *"currently it just shows what file operation has been done
but there is no command line whatsoever"* — and they need enough context that
anyone triaging a false positive can see **what caused it and how to fix it**.

### Root cause — the data existed at every layer except the last two

| Layer | State before |
|---|---|
| eBPF sensor | captured argv into `event->args` ✅ |
| enrichment cache | built a 1025-byte `command_line` ✅ |
| rule engine | populated `GG_FIELD_PROCESS_COMMAND_LINE` ✅, and rules already matched on it |
| **`emit_rule_match`** | **printed only rule id, severity, source/operation/outcome, comm, TGID, evidence** ❌ |
| ingest | would have stored any `^[A-Z0-9_]+$` key into the `fields` blob ✅ |
| API | `GET /api/alerts/:id` already returned `fields` ✅, list did **not** select it ❌ |
| **UI** | **no command line anywhere; all fields hidden in a collapsed `<details>`** ❌ |

So nothing needed a schema change — two layers were dropping it.

### What changed

**`agent/loader/alerts.c`** — `emit_rule_match` now prints 22 forensic keys:
`COMMAND_LINE`, `ARGS_TRUNCATED`, `PROCESS_PATH`, `PROCESS_EXE`,
`PROCESS_EXE_NAME`, `PARENT_COMM`, `PARENT_PATH`, `USER`, `UID`, `GID`, `EUID`,
`FILE`, `FILE_DIR`, `FILE_NAME`, `FILE_OWNER`, `FILE_TYPE`, `FILE_MODE`,
`FILE_EXECUTABLE`, `LINK_TARGET`, `NETWORK_PROTOCOL`, `SRC_IP`, `SRC_PORT`,
`DST_IP`, `DST_PORT`, `INDICATOR`.

- `print_rule_string` now checks `type` — `set_path()` tags paths as
  `GG_VALUE_PATH` (same union member), but an integer reaching it would have
  printed as garbage.
- added `print_rule_integer` for ids, ports and mode.
- absent fields are **omitted**, not printed empty — a network alert carries no
  process noise.
- `ARGS_TRUNCATED` matters: an analyst must never read a cut command line as
  complete.

**`server/server/api.js`**
- list query now selects `fields` and derives a one-line **`preview`**
  (`COMMAND_LINE` → `FILE` → `DST_IP` → `PROCESS_PATH`), dropping the heavy
  blob from the response.
- **search reaches into `fields`**, so `?q=stage2` finds an alert by argument
  substring — previously it only matched rule/comm/host/operation.

**`server/src/pages/AlertDetail.jsx`**
- **Command line is now the first panel**, mono + selectable, with
  copy-to-clipboard and an explicit *truncated / complete* marker, and a
  specific "why it's absent" message when the event type carries no argv.
- conditional **Process**, **File**, **Network** panels that render only the
  fields an event actually has (file mode shown as octal, since the sensor
  emits decimal — `420` → `0644`).
- new **"Additional captured fields"** table listing every remaining key, so
  nothing is hidden behind the raw blob (raw record kept in `<details>`).

**`server/src/pages/Alerts.jsx`** — list previews the command line / file /
endpoint under the process name.

### Validation

- `make rule-tests` **10/10** — `alerts_test.c` now asserts the new keys and
  that unset fields (`NETWORK_PROTOCOL`, `PARENT_PATH`, `INDICATOR`) are
  **absent**; output buffer raised 1024 → 4096.
- server **11/11** — new `"forensic fields reach the dashboard"` ingests the
  exact keys `alerts.c` emits, then asserts the list `preview`, all 15 detail
  fields, and field search.
- `npm run build` clean (637 modules).
- `scripts/build-fedora.sh` green; **packaged artifacts verified out of the
  tarball**: all 22 keys present in `agent/loader`, and `server/dist` is the
  newly built bundle.

**Not verified:** actual rendering in a browser (no display here) and live eBPF
capture (needs root). The API payload the UI consumes is covered by test.

### Commits

`cc140ba` agent emit · `35cac91` dashboard render — **ahead 4, not pushed**

---

## 2026-10-06 — F5b fixed + Fedora build/install (COMPLETE, NOT live-tested)

**Status: F5b fixed and statically proven; `install-fedora.sh` +
`uninstall-fedora.sh` written and preflight-tested. Nothing was installed —
owner is running the install themselves.**

### 1. F5b fixed (`eb92a84`) — this was the hard blocker

Asked for a "proper build and install with detection engine and all" on
Fedora. Before writing an installer I checked whether the sensors would even
load, and they would not.

**Proof, obtained with no root** (a per-section scan of the built object):

```
llvm-objdump -h agent/bpf/process.bpf.o            # list program sections
llvm-objdump -dr --section=<sec> agent/bpf/process.bpf.o | grep -c "call 0x93"
```

`0x93` = 147 = `bpf_d_path`, id confirmed against `enum bpf_func_id` in
`/sys/kernel/btf/vmlinux` via `bpftool btf dump ... format c`.

| section | helper 147 before | after |
|---|---|---|
| `raw_tp/sched_process_exec` | **1** | **0** |
| 14 other raw_tp/tracepoint sections | 0 | 0 |
| `lsm/bprm_check_security` | 2 | 2 (legal, untouched) |

`bpf_d_path` is served by `tracing_prog_func_proto`, **not**
`raw_tp_prog_func_proto`, so the verifier rejects it for
`BPF_PROG_TYPE_RAW_TRACEPOINT` on *every* kernel — Fedora included. That is
why the Ubuntu test failed and why Fedora would have failed too.

**Why it took the whole agent down:** `loader.c` loads process first and does
`goto cleanup` if *any* sensor fails. One illegal helper call → loader exit 1 →
systemd restart loop → zero alerts, on both distros.

**The fix:** removed `capture_resolved_filename()` (its only caller was that
program) and call `capture_filename()` unconditionally — which reads
`bprm->filename` via `bpf_probe_read_kernel_str` and was *already* the fallback
branch. Helper 115 is still present in the section after the rebuild, proving
the filename path survived.

**Honest limitation to review:** `GG_FIELD_PROCESS_PATH` now comes from the
kernel invocation name rather than `bpf_d_path(mm->exe_file)`. Every default
rule still matches (verified against `rule_event.c:421` and the rule bodies),
but an exec via a *relative* path — `cd /tmp && ./payload` — reports
`./payload`, so `TEMP_EXECUTION` (`process.path = "/tmp/*"`) would miss it.
Closing that needs the resolved path produced somewhere legal, e.g. a map
written by the LSM program; **I deliberately did not**, because ordering
between `bprm_check_security` and `sched_process_exec` is not verified and a
stale entry for a reused pid would report a *wrong* path, which is worse than
no path. Codex can decide with root access.

### 2. Fedora install path (`f2822c0`)

- `deploy/install-fedora.sh` — users, `/opt/gateguardian/releases/$VERSION` +
  `current` symlink, `/etc/gateguardian`, enrollment token via `bootstrap.js`,
  systemd units, `gateguardianctl`, then **post-install verification**
- `deploy/uninstall-fedora.sh` — mirrors the Ubuntu one
- `scripts/build-fedora.sh` now ships both installers, so an extracted tarball
  installs itself

**Differences from `install-ubuntu.sh`, each tied to a known defect:**

| | |
|---|---|
| **F2 fixed** | `/etc/os-release` is read in a **subshell**; the Ubuntu installer sources it in the main shell, clobbering `VERSION`, and installs into `/opt/gateguardian/releases/24.04.5` |
| **sensor preflight** | checks BTF, `bpf` in the LSM list, **and the `bpf_path_d_path` kfunc** — each is load-bearing because the loader aborts on first failure |
| **lib check** | `ldconfig`, not `rpm` — `rpm -q nodejs`/`zlib` report *missing* on this host while `node`/`libz.so` are plainly present |
| **SELinux** | host is **Enforcing**; runs `restorecon -RF` and, if the agent fails, prints `ausearch -m avc` + the `setenforce 0/1` isolation steps |
| **health check** | uses `NRestarts`, not `is-active` — the Ubuntu log showed `active (running) 102ms ago` during a 721-restart loop |
| **`--check`** | full preflight with no root and no changes |

### 3. Validation (all without root)

- `sh -n` both scripts → OK
- `./deploy/install-fedora.sh --check` from **repo** → exit 0 (4 capability
  checks green, checksum verified, payload extracted)
- `--check` from an **extracted bundle** → exit 0 (exercises the self-install
  layout branch)
- `--check /tmp/does-not-exist.tar.gz` → exit 1, clear message
- no args as non-root → exit 1 (`run this installer with sudo`)
- `--bogus` → exit 2
- `make rule-tests` **10/10 PASS**, `server npm test` **10/10 PASS**
- rebuilt bundle: **scanned the packaged `process.bpf.o` straight out of the
  tarball** → helper 147 = 0 in every raw_tp/tracepoint section
- `scripts/build-fedora.sh` green; relative `.sha256` verifies

**NOT done:** no BPF program was ever loaded, no installer was run as root,
no service started. The verifier has never actually seen the fixed object.
`sudo` on this host requires a password, so the live test is the owner's to run.

### 4. How the owner starts it

```sh
./scripts/build-fedora.sh                    # build (green)
./deploy/install-fedora.sh --check           # optional: preflight, no root
sudo GG_ADMIN_PASSWORD='<12+ chars>' ./deploy/install-fedora.sh
gateguardianctl status                       # or: logs | follow | dashboard
```

Then trigger detection: exec something from `/tmp`, or have a shell connect
out, and watch `gateguardianctl follow` / the dashboard at
`http://127.0.0.1:3000`.

**If the agent does not stay up**, the installer prints the journal command
and the SELinux steps itself. Expected healthy line:
`GateGuardian rules: active=14`.

---

## 2026-10-06 — Dashboard credentials, alert-trigger attempt, VM teardown

### 1. Credentials — both verified live, not guessed

| Dashboard | User | Password | Result |
|---|---|---|---|
| Ubuntu VM (`http://127.0.0.1:8080` via tunnel) | `admin` | `beta-test-password-123` | HTTP 200 |
| Local Fedora (`cd server && npm start`) | `admin` | `changeme` | HTTP 200 |
| local | `analyst` | `analyst123` | HTTP 200 |
| local | `bob` | `password123` | HTTP 200 |

The local ones are **legacy seed credentials from before Codex's hardening** —
they still work only because `server/data/gateguardian.db` already contains the
users. Any *fresh* seed/install now requires `GG_ADMIN_PASSWORD` (≥12 chars) and
refuses to start without it, so `changeme` will not exist on a new setup.

### 2. Fixed: local server would not start (permission defect)

`server/data` had been created at mode `0755` *before* Codex's `db.js`
hardening, and `secureStoragePath()` now throws unconditionally on a wrong
directory mode (`repairMode` is `false` for directories, `true` for files):

```
Error: database directory must have mode 0700: .../server/data
```

- `chmod 700 server/data` → server started on `:3199`
- the DB file **auto-repaired 644 → 600** exactly as `secureStoragePath()`
  intends, confirming the file path of that function works
- **Suggestion for Codex:** the message names the mode but not the fix; adding
  `chmod 700 <dir>` to the error text would remove a dead end for a fresh clone.

### 3. Alert-trigger attempt on the VM — NOT completed (recorded, not hidden)

Owner asked to trigger rules so alerts show on the dashboard. **Did not
complete; no alerts were produced.** Analysis:

- **14 active rules**: 5× `GGR-PROC-*`, 6× `GGR-FILE-*`, 1× `GGR-NET-0001`,
  3× `GGR-CORR-*`
- Only the **network sensor** loads on Ubuntu 6.8 (F5b process, F6 file are
  both broken), so only **`GGR-NET-0001 SHELL_NETWORK_CONNECTION`** can fire —
  a shell (`bash`/`sh`/`dash`/`zsh`) doing a `connect`
- The 3 correlation rules need *two* sensor types, so they cannot fire either
- The agent is **still crash-looping: `NRestarts=721`** (process sensor fails →
  `loader` exits 1 → systemd restarts). `systemctl` misleadingly reports
  `active (running)` because the restart window resets the status.

**Stopped short of the one hack that would have worked** — pointing `GG_LOADER`
at a wrapper that strips `--file-object/--process-object` and forces
`--network-only` — because that would produce a dashboard whose alerts are real
but whose agent config is not what shipped. Owner should decide whether that is
an acceptable demo. Fixing F5b/F6 properly is Codex's area, and neither is
fixable by config: F5b needs `bpf_d_path` moved out of the `raw_tp` program
type, F6 needs a `bpf_d_path` fallback because the `bpf_path_d_path` kfunc does
not exist before Linux 6.12.

### 4. Test VM and dashboard stopped (owner request)

- Guest shutdown via `sudo shutdown -h now`, **QEMU exited cleanly** (no SIGTERM
  needed) → disk not corrupted, `/tmp/gg-vm/` retained for a future run
- SSH tunnel (PID 525290) killed by PID, not `pkill -f`
- **Ports 8080 / 3000 / 2222 all verified free**, no node server left running
- **Left untouched:** a second, unrelated libvirt VM `ubuntu24.04`
  (`/home/mrn1gativ3/kvm/ubuntu24.qcow2`, PID 516298) was also running — it is
  not the beta VM and was deliberately not stopped.

---

## 2026-10-06 — Fedora build script (COMPLETE)

**Status: `scripts/build-fedora.sh` created, runs green end-to-end. Build only —
no install/deploy, per owner instruction (owner will deploy).**

Standalone build script for local testing on Fedora, mirroring
`scripts/build-beta.sh` but distro-aware and without the packaging defects
found in today's Ubuntu run.

### What it does

1. **Preflight** — required commands (`make gcc clang bpftool python3 npm node
   tar sha256sum pkg-config`), Node ≥ 22, and `pkg-config` check for
   `libbpf libelf openssl libzstd zlib` with **Fedora dnf package names printed
   on failure** (`libbpf-devel elfutils-libelf-devel openssl-devel
   libzstd-devel zlib-devel clang llvm bpftool gcc make`).
2. **Host capability report** — kernel BTF, BPF LSM in the LSM list, and
   `bpf_path_d_path` kfunc presence. These are exactly the three things that
   blocked the Ubuntu test (F5/F6), so a local run now says up-front whether the
   sensors can attach instead of dying inside libbpf.
3. **Build + test** — `make all`, `make rule-tests`, `tests/agent_runner_test.py`,
   then `npm test` + `npm run build`.
4. **`ldd` check on `agent/loader`** — fails the build if a shared library is
   `not found` (the gap F1-adjacent finding noted: the installer never checks).
5. **Stage + package** — same layout as the Ubuntu bundle, plus production
   `node_modules` (`npm ci --omit=dev`), then `tar` + checksum.
6. **Prints "Next steps"** for a local run (dashboard via `npm start`, loader
   via `sudo ./agent/loader ...`).

### Intentional differences from `build-beta.sh`

- **Relative `.sha256` path.** Writes `sha256sum gateguardian-<ver>.tar.gz`
  from inside `build/`, then self-verifies. `build-beta.sh` still writes an
  absolute build-host path (defect **F1**) which fails on every other machine.
- **No Ubuntu installer/uninstaller in the bundle** — `install-ubuntu.sh` and
  `uninstall-ubuntu.sh` are Ubuntu-only; there is no `install-fedora.sh`, so the
  bundle ships `gateguardianctl`, config examples, and the systemd units only.
  (Owner will write/deploy the Fedora install path.)
- **Distro check is a warning, not a hard failure** (unlike the Ubuntu
  installer's `ID=ubuntu` gate).

### Validation

- `sh -n scripts/build-fedora.sh` → OK
- Ran full script twice → green both times:
  - capability report: `kernel BTF present`, `BPF LSM enabled`,
    `bpf_path_d_path kfunc present (file sensor OK)`
  - all rule tests `PASS`, runner test `PASS`, server **10/10**, `✓ built in 3.81s`
  - archive + `node_modules` (9236 entries) staged
- **Checksum portability proven:** copied archive+`.sha256` to `/tmp` (a
  different cwd) and `sha256sum -c` → `gateguardian-0.1.0-beta.1.tar.gz: OK`
- Bundle contains no Ubuntu installer; only untracked file is this script

### Fedora host note (relevant to F5/F6)

Fedora 44 / kernel 7.2.7 has **both** capabilities Ubuntu lacked, so the file
and process sensors should load here — i.e. the sensor defects F5b/F6 are
Ubuntu-target blockers, not necessarily Fedora blockers. Worth confirming by
running the loader locally (owner is deploying, so MiMo did not start it).

---

## 2026-10-06 — Ubuntu beta live test (COMPLETE — findings recorded)

**Status: test executed end-to-end. 6 defects found. 1 fixed by MiMo (mine),
5 belong to Codex's areas. Dashboard verified working; agent does NOT work.**

### Test setup (all under `/tmp/gg-vm/`, nothing committed)

- Ubuntu 24.04.5 cloud image, qemu + KVM, kernel `6.8.0-142-generic`
- cloud-init installed Node **v24.21.0** + `libbpf1/libelf1/libssl3/libzstd1`
- Boot flags added to grub: `lsm=...,apparmor,bpf` (see F5 — required)
- Archive `build/gateguardian-0.1.0-beta.1.tar.gz` copied in and installed

### END-TO-END RESULT

| Stage | Result |
|---|---|
| Installer preflight | ❌ fails (F5: BPF LSM not enabled by default) |
| Install + systemd units | ⚠️ runs, but installs to wrong dir (F2) |
| **Dashboard (server)** | ✅ **WORKS** after F4 fix — login, agent registered, ingest 200 |
| **Network sensor** | ✅ **WORKS** — telemetry + `ACCEPT` events flowing |
| Rules engine | ✅ **WORKS** — `active=14 source=rules/default.ggr` |
| **File sensor** | ❌ **FAILS** (F6) |
| **Process sensor** | ❌ **FAILS** (F5b) — loader exits 1 → agent crash-loops |
| Alerts | ⚠️ 0 — no detection possible while sensors down |

---

### F1 — `.sha256` contains an absolute build-host path  → **Codex** (`scripts/build-beta.sh`)

`sha256sum "$ARCHIVE" > "$ARCHIVE.sha256"` records
`/home/mrn1gativ3/GateGuardian/build/...`. On any other machine
`sha256sum -c` fails, and because `install-ubuntu.sh` runs it with `set -eu`
the install aborts at line 52 **before doing anything**.

```
sha256sum: /home/mrn1gativ3/GateGuardian/build/...tar.gz: No such file or directory
FAILED open or read
```
Fix: emit a relative filename (`cd "$BUILD" && sha256sum "$(basename …)"`).

### F2 — `VERSION` clobbered by `/etc/os-release`  → **Codex** (`deploy/install-ubuntu.sh`)

Line 10 sets `VERSION=$(cat VERSION)` → `0.1.0-beta.1`. Line 17 then does
`. /etc/os-release`, which also defines `VERSION` on Ubuntu:
```
+ VERSION=0.1.0-beta.1
+ . /etc/os-release
+ VERSION=24.04.5 LTS (Noble Numbat)
```
Consequences proven by `sh -x`:
- Installed to `/opt/gateguardian/releases/24.04.5 LTS (Noble Numbat)` (spaces!)
- Printed `GateGuardian 24.04.5 LTS (Noble Numbat) is installed.`
- In the shipped (older) variant `PAYLOAD` became
  `…/gateguardian-24.04.5 LTS (Noble Numbat)` → **`invalid GateGuardian bundle`, exit 1**

Fix: source os-release in a subshell / use a distinct var (`GG_VERSION`).
Verified the **current repo copy still has this bug** (not just the stale archive).

### F3 — Shipped archive was stale  → **Codex / process**

Archive built `17:19`; `deploy/install-ubuntu.sh` edited `19:41`. The bundle's
installer differed from the repo (md5 `1aa7d02a…` vs `9c38dd49…`), so testing
the archive tested old code. Rebuild before any beta cut.

### F4 — Server silently exits when launched via the release symlink  → **MiMo — FIXED**

`server/server/index.js` line 189:
```js
const isMain = process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1];
```
systemd runs `/opt/gateguardian/current/.../index.js`, but `current` is a symlink,
so `import.meta.url` resolves to `/opt/gateguardian/releases/…/index.js`. Strings
never match → `start()` never runs → **exit 0, no log, nothing listening**.

Proof (in the VM):
- via symlink → `exit=0`, empty log, port not listening
- via real path → `Server listening at http://127.0.0.1:3002`

**Fix:** compare `realpathSync()` of both paths (`isEntryFor()`), exported for tests.
Added regression test `entry point is detected through a release symlink`.
After deploying the fix in the VM: `active`, **port 3000 LISTENING**, and
`POST /api/v1/ingest/health` → 200.

*This is exactly what target testing is for — MiMo had only ever run it from a real path.*

### F5 — BPF LSM not enabled on stock Ubuntu  → **Codex** (`install-ubuntu.sh` / docs)

Preflight requires `bpf` in `/sys/kernel/security/lsm`, but Ubuntu 24.04 ships
`CONFIG_LSM="landlock,lockdown,yama,integrity,apparmor"` — **no `bpf`**.
The installer therefore fails on a *default* Ubuntu install:
```
BPF LSM is not enabled; ensure the kernel LSM list includes bpf
```
`docs/beta-ubuntu.md` says the kernel must "provide BPF LSM support" but never
tells you to add `lsm=…,bpf` to the cmdline. Fix: document the grub change (or
have `gateguardianctl` detect and instruct). Verified working after adding
`lsm=lockdown,capability,landlock,yama,integrity,apparmor,bpf`.

#### F5b — `process.bpf.o` fails verification on *any* kernel  → **Codex** (`agent/bpf/process.bpf.c`)

```
unknown func bpf_d_path#147
libbpf: prog 'trace_process_exec': failed to load: -22
Cannot load /opt/gateguardian/current/agent/process.bpf.o   → loader EXIT=1
```
`capture_resolved_filename()` (line 240) calls `bpf_d_path` and is
`__always_inline`, called **only** from `trace_process_exec` =
`SEC("raw_tp/sched_process_exec")`. `bpf_d_path` is allowed for LSM/TRACING
program types only — **not `raw_tp`**. (The other two call sites, lines 566/638,
sit inside `SEC("lsm/bprm_check_security")` and are fine.)

Introduced in `6703a7f` — the code contains **no `bpf_d_path` at all** before it.
Loader load order is process → network → file (`loader.c:639,644,648`), so the
process failure aborts startup and file never loads.
Fix: move exec-path resolution into an LSM program, or drop `bpf_d_path` from the
`raw_tp` path. Needs confirmation on Fedora (requires root, unavailable to MiMo).

### F6 — `file.bpf.o` needs Linux 6.12+; Ubuntu 24.04 has 6.8  → **Codex** (`agent/bpf/file.bpf.c`)

```
kfunc 'bpf_path_d_path' is referenced but wasn't resolved
libbpf: prog 'file_open': failed to load: -22
```
The source says so itself:
```c
/* Requires Linux 6.12+ and BPF LSM. */
extern int bpf_path_d_path(const struct path *path, char *buffer, size_t buf__sz) __ksym;
```
Confirmed: `bpf_path_d_path` **PRESENT** in Fedora 7.2.7 BTF, **ABSENT** in Ubuntu
6.8 BTF. Verified with `./loader --file-only`.
Fix: fall back to `bpf_d_path` (helper 147) when the kfunc is unavailable, or gate
the sensor on kernel version. **The installer/kernel check never checks this** —
it only checks BTF + `lsm`. This is a hard blocker for the stated Ubuntu target.

---

### Other observations (not defects)

- cloud-init `packages:` install failed in my harness (apt race during boot);
  the libs were present regardless. Test-harness issue, not a project bug.
- `gateguardianctl version` correctly printed `0.1.0-beta.1` even while F2 broke
  the install path (it reads `/opt/gateguardian/current/VERSION`).
- Agent **did** reach the dashboard: `host_id`, `hostname=ggbeta`,
  `agent_version=0.1.0-beta.1`, `rule_version=ggr-v1` all visible — so
  `runner.py` → ingest works even though the loader dies.

### Validation for this session

- `cd server && npm test` → **10/10 pass** (was 9; +1 regression test for F4)
- `npm run build` → `✓ built in 3.87s`
- F4 fix verified live in the VM: unit `active`, port 3000 listening, ingest 200

### Open items for Codex

F1, F2, F3 (packaging/installer), F5+F5b (BPF LSM docs + `raw_tp` helper misuse),
F6 (kernel-6.12 kfunc with no fallback). None of these are dashboard-code issues.

### Hypotheses from test setup — resolved

1. **Loader's dynamic deps never checked by the installer** — partially a non-issue:
   Ubuntu 24.04 already provides `libbpf1`, `libelf1t64`, `libssl3t64`, `libzstd1`
   (verified present even though my cloud-init `packages:` step failed).
   `install-ubuntu.sh` still performs **no** dependency check, so a minimal/other
   Ubuntu release could reach `loader: error while loading shared libraries`
   with no diagnostic. Low priority, worth a `ldd` preflight eventually.
2. **Node 22 vs 24 `node:sqlite` differences** — resolved: cloud-init installed
   Node **v24.21.0**, matching what the dashboard was developed against. Server
   behaved correctly (login, ingest, static serving all fine). Untested on Node 22.

---

## 2026-10-06 — Committed and pushed the dashboard + beta milestone

**Status: complete and pushed. `origin/main` = `69ef73a`.**

### Commits authored by MiMo

| Hash | Subject |
|---|---|
| `6703a7f` | Add process execution blocking and rule pack tooling |
| `376e1fc` | Add central server dashboard and alert ingest API |
| `a26574b` | Package Ubuntu beta with installer and services |
| `69ef73a` | Stop tracking Python bytecode cache |

> Note: `6703a7f` is a rebased version of an earlier local commit
> (`d424999` → rebased onto the divergent remote `76e80ef`). The remote had a
> duplicate detection-engine commit plus 3 committed `.pyc` files; MiMo rebased
> (fast-forward, **no force-push**) and untracked the junk.

### What MiMo built (the central-server dashboard)

Zero-native-dep stack: **Fastify 5 + `node:sqlite` (built-in) + scrypt
passwords + cookie sessions + React/Vite/Tailwind**. Single machine, accepts
agents from many machines.

Server (`server/server/`, 12 files — `api.js`, `auth.js`, `db.js`, `ingest.js`,
`index.js`, `seed.js`, `bootstrap.js`, `demo-heartbeat.js` + 4 test suites):

- **Ingest API** — `POST /api/v1/ingest/{health,alerts}`, Bearer token auth
  (`tokenid.secret`), accepts JSON *and* raw loader `KEY=[value]` lines
  (text/plain), identity via query params for text/plain.
- **Dedup** keyed on event identity (host|boot_id|monotonic_ns|rule|process_start),
  not raw text, so re-serialized retries dedupe.
- **Nanosecond timestamps** (`monotonic_ns`, `process_start_ns`) stored as TEXT —
  they exceed `Number.MAX_SAFE_INTEGER`.
- **RBAC** ranks viewer(1) < analyst(2) < admin(3); audit log on privileged ops.
- Custom `transaction(db, fn)` helper (`node:sqlite` has no `.transaction()`).
- SPA static serving with fallback + path-traversal protection.

UI (`server/src/`, 13 files): `App.jsx` (sidebar shell + auth-guarded routes),
`auth.jsx`, `api.js`, `index.css` (Tailwind v4 theme + severity colors),
`components/ui.jsx`, and 6 pages — `Login`, `Overview`, `Alerts`,
`AlertDetail`, `Agents`, `AgentDetail`, `Admin`.

**UI issues found and fixed during screenshot review:**
- Demo agents all showed "offline" → added `server/server/demo-heartbeat.js`
  (+ `npm run demo:heartbeat`) to refresh seeded `demo-*` hosts.
- Volume chart had gaps on quiet hours → now uses 24 dense hourly buckets.
- Chart panel dead space → `items-start` on the grid.
- **Logo squished vertically** (PNG is 720×900 but forced into a square box) →
  added `object-contain` in `App.jsx` (sidebar) and `pages/Login.jsx`.

### Codex's changes MiMo reviewed and validated

Codex modified **MiMo's server files**. MiMo verified rather than assumed:

- `ingest.js` now requires `boot_id` + stable `event_id` → rejected batches get
  a `rejected` counter; tested raw-line ingest with/without `boot_id`.
- Added **token→host binding**: a token first seen on `h1` cannot post as `h2`.
- `GG_ADMIN_PASSWORD` is now **required** for first startup (min 12 chars) —
  the old `admin/changeme` default is gone. Confirmed by booting a fresh DB:
  `{"msg":"GG_ADMIN_PASSWORD is required for first startup"}`.
- `seed.js` also requires `GG_ADMIN_PASSWORD` / `GG_ANALYST_PASSWORD` (≥12).
- Login rate-limiting replaced with a model that cannot lock out valid users;
  `GG_TRUSTED_PROXIES` added.
- `db.js` no longer `chmod`s shared system directories.
- `deploy/install-ubuntu.sh` requires interactive `GG_ADMIN_PASSWORD`.

MiMo's earlier "default creds are admin/changeme" guidance is now **stale** for
fresh installs — credentials are set at install/seed time.

### Validation performed by MiMo

- `cd server && npm test` → **9/9 pass** (after Codex's changes, re-run by MiMo)
- `npm run build` → clean (`✓ built`)
- `python3 tests/agent_runner_test.py` → `PASS: local agent runner batches health and alerts`
- `python3 -m py_compile agent/runner.py` → OK
- `sh -n` on all 4 shell scripts → OK
- Fresh-DB bootstrap + login + ingest (with/without `boot_id`) + dashboard
  reads + UI `200` — all exercised end-to-end on port 3112.
- Screenshot review of all 6 pages via Playwright (`/tmp/ggshots/`).
- Nothing private tracked; `notes/`, `*.db`, `node_modules/`, `build/` excluded.

### Known gaps MiMo did NOT address (open in todo.md)

- Rule view/publish/rollback UI — unchecked in `notes/todo.md`
- Incident grouping — unchecked
- Webhooks / SIEM export — unchecked
- 130 open items vs 41 checked in `notes/todo.md` overall
