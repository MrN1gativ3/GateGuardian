# Fleet Foundation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Give GateGuardian agents durable, authenticated, versioned delivery plus enrollment, inventory, and desired/reported state.

**Architecture:** Extend the existing Python runner and Fastify server rather than introducing another daemon. The agent persists outbound envelopes in SQLite and uploads ordered batches; the server validates and deduplicates them in one transaction. Enrollment upgrades the current one-time bearer bootstrap into per-agent mutual TLS, while SQLite remains the evaluation database and a PostgreSQL adapter becomes the production store.

**Tech Stack:** Python 3 standard library, SQLite, Node.js, Fastify, node:test, node:sqlite, PostgreSQL, OpenSSL CLI for X.509 provisioning.

**Spec:** `docs/superpowers/specs/2026-10-10-fleet-edr-roadmap-design.md`

## Global Constraints

- Target one self-hosted organization with up to 1,000 agents.
- Agents make outbound HTTPS connections and expose no inbound management port.
- Private agent keys never leave the endpoint.
- Preserve local detection and enforcement when the server is unavailable.
- Keep root privileges limited to sensor loading and enforcement where practical.
- Fedora and Ubuntu are the initial supported distributions.
- Keep TLS CA, rule, response, and package signing keys separate.
- Use no new dependency where the standard library or an installed dependency suffices.

## Review Focus

- A process crash between server acknowledgement and local deletion must cause a harmless duplicate, never event loss; Task 2 tests replay.
- A batch that mixes host, boot, or non-contiguous sequence identity must be rejected without partial acknowledgement; Task 2 tests atomic rejection.
- A reused, expired, or raced enrollment token must issue at most one certificate; Task 4 tests transactional consumption.
- An agent must retain its active desired state when a download, signature, or activation fails; Task 3 tests reported failure without revision advance.
- Queue pressure must preserve alerts and health transitions before ordinary events and report every drop; Task 1 tests priority eviction.

---

### Task 1: Versioned durable agent queue

**Files:**
- Modify: `agent/runner.py`
- Modify: `tests/agent_runner_test.py`

**Interfaces:**
- Produces: `AlertOutbox.append(lines, boot_id, record_class="alert") -> tuple[int, list[str]]`, `AlertOutbox.batch(limit) -> list[QueuedRecord]`, and version-1 batch JSON from `Reporter`.
- Consumes: existing loader alert lines and clock mapping.

- [ ] **Step 1: Write the failing queue tests**

Add assertions that appended rows receive stable event IDs and monotonically increasing sequence numbers across reopen, that a batch exposes schema version `1`, batch identity, first/last sequence, and that overflow removes lower-priority event records before alerts.

- [ ] **Step 2: Verify the new tests fail**

Run: `python3 tests/agent_runner_test.py`

Expected: FAIL because the current queue stores only `id`, `line`, and `boot_id` and returns no envelope identity.

- [ ] **Step 3: Migrate and implement the minimal queue format**

Keep the existing SQLite file and migrate rows in place. Store stable `event_id`, integer `sequence`, `record_class`, payload, and boot identity. Generate IDs once with `uuid.uuid4()`. Build batches deterministically from stored rows; never regenerate identity during retry.

- [ ] **Step 4: Upload versioned batches and acknowledge only the returned sequence**

POST `/api/v1/ingest/batches` with `schema_version`, `batch_id`, agent/boot identity, first/last sequence, and record envelopes. Delete through `acknowledged_sequence` only after a valid response. Retain compatibility only for legacy rows already on disk.

- [ ] **Step 5: Verify the runner suite passes**

Run: `python3 tests/agent_runner_test.py`

Expected: `PASS: runner persistence, retries, startup failure, and repeated restarts`

- [ ] **Step 6: Commit**

```bash
git add agent/runner.py tests/agent_runner_test.py
git commit -m "Add versioned durable agent batches"
```

### Task 2: Atomic server batch ingestion

**Files:**
- Modify: `server/server/db.js`
- Modify: `server/server/ingest.js`
- Modify: `server/server/ingest.test.js`

**Interfaces:**
- Consumes: Task 1 version-1 batch JSON.
- Produces: `POST /api/v1/ingest/batches -> { ok, acknowledged_sequence, accepted, duplicates }` and stable event/batch uniqueness.

- [ ] **Step 1: Write failing ingestion tests**

Test valid acknowledgement, exact replay, partial replay after a lost response, mixed identity, a sequence gap, unsupported schema, oversized count, malformed record, and transaction rollback. Assert rejected batches write no records and never advance acknowledgement.

- [ ] **Step 2: Verify the tests fail**

Run: `cd server && node --test server/ingest.test.js`

Expected: FAIL with route not found for `/api/v1/ingest/batches`.

- [ ] **Step 3: Add batch/event storage and validation**

Add `event_batches`, `agent_events`, and per-agent/per-boot acknowledgement state. Validate version `1`, maximum 1,000 records, a four-MiB request limit, stable identities, contiguous ordered sequence, and matching host/boot values before starting the insert transaction.

- [ ] **Step 4: Commit atomically and return durable acknowledgement**

Use uniqueness on agent/event ID and agent/boot/sequence. Exact retry reports duplicates and the same acknowledgement. A batch ID reused with different content returns `409`.

- [ ] **Step 5: Keep legacy endpoints during migration**

Route the existing alert endpoint through the same normalization/storage behavior where possible; do not break installed beta agents while the new runner rolls out.

- [ ] **Step 6: Verify server ingestion and complete server tests**

Run: `cd server && npm test`

Expected: all Node tests pass.

- [ ] **Step 7: Commit**

```bash
git add server/server/db.js server/server/ingest.js server/server/ingest.test.js
git commit -m "Ingest agent batches atomically"
```

### Task 3: Desired and reported state

**Files:**
- Modify: `server/server/db.js`
- Modify: `server/server/ingest.js`
- Modify: `server/server/ingest.test.js`
- Modify: `agent/runner.py`
- Modify: `tests/agent_runner_test.py`

**Interfaces:**
- Produces: `GET /api/v1/agent/desired-state`, `POST /api/v1/agent/reported-state`, and persisted desired/reported revisions.
- Consumes: existing signed rule pack paths and runner health information.

- [ ] **Step 1: Write failing API and runner tests**

Assert an agent can fetch only its desired state, report applied/failed status, and cannot advance its applied revision after a failed artifact verification. Assert a stale desired revision cannot replace a newer active revision.

- [ ] **Step 2: Verify both suites fail for missing routes/polling**

Run: `cd server && node --test server/ingest.test.js && cd .. && python3 tests/agent_runner_test.py`

Expected: FAIL on missing desired/reported behavior.

- [ ] **Step 3: Add desired/reported persistence and authenticated routes**

Store a monotonically increasing desired revision and JSON references for rule, configuration, response, and update artifacts. Store reported revision, status, error, and report time independently.

- [ ] **Step 4: Poll and report from the runner**

Poll after successful authentication at a bounded interval. For this milestone, recognize state and report it; apply only existing signed rule-pack configuration. Reject missing or invalid signed material while preserving the current pack.

- [ ] **Step 5: Verify the focused and complete suites pass**

Run: `cd server && npm test && cd .. && python3 tests/agent_runner_test.py`

Expected: all server tests and runner tests pass.

- [ ] **Step 6: Commit**

```bash
git add server/server/db.js server/server/ingest.js server/server/ingest.test.js agent/runner.py tests/agent_runner_test.py
git commit -m "Track agent desired and reported state"
```

### Task 4: One-use enrollment and per-agent certificates

**Files:**
- Create: `server/server/enrollment.js`
- Create: `server/server/enrollment.test.js`
- Create: `agent/enroll.py`
- Create: `tests/agent_enroll_test.py`
- Modify: `server/server/db.js`
- Modify: `server/server/index.js`
- Modify: `server/server/api.js`
- Modify: `agent/runner.py`
- Modify: `deploy/config/agent.env.example`
- Modify: `deploy/config/server.env.example`

**Interfaces:**
- Produces: administrator-created short-lived enrollment tokens, `POST /api/v1/enroll`, endpoint key/CSR generation, issued client certificate, certificate-authenticated agent requests.
- Consumes: Task 2/3 agent-bound endpoints.

- [ ] **Step 1: Write failing enrollment tests**

Test token expiry, one-use consumption, concurrent reuse, CSR validation, certificate-to-agent binding, revoked certificate rejection, and private key mode `0600`. Use a temporary CA and OpenSSL in tests.

- [ ] **Step 2: Verify tests fail for missing enrollment implementation**

Run: `cd server && node --test server/enrollment.test.js && cd .. && python3 tests/agent_enroll_test.py`

Expected: FAIL because enrollment routes and CLI do not exist.

- [ ] **Step 3: Add enrollment records and administrator API**

Store only token hashes, expiry, consumption time, creator, and optional group. Consume a token and create/bind the agent inside one immediate transaction.

- [ ] **Step 4: Issue a bounded client certificate**

Validate a PEM CSR, sign it through an argument-only OpenSSL subprocess using the dedicated CA, assign the agent ID as certificate identity, and store serial/fingerprint/expiry. Never accept caller-selected shell fragments or private keys.

- [ ] **Step 5: Add the enrollment CLI and TLS transport**

Generate an endpoint key and CSR locally, enroll once, write key/certificate/CA with restrictive modes, and configure `urllib` with the resulting TLS context. Keep bearer bootstrap disabled after successful enrollment.

- [ ] **Step 6: Require certificate identity on agent routes**

Accept bearer authentication only for the documented beta migration window; production mode requires the verified client certificate fingerprint to match the bound agent. Add server TLS configuration and fail startup when production TLS material is incomplete.

- [ ] **Step 7: Run all agent/server tests**

Run: `cd server && npm test && cd .. && python3 tests/agent_enroll_test.py && python3 tests/agent_runner_test.py`

Expected: all tests pass.

- [ ] **Step 8: Commit**

```bash
git add server/server/enrollment.js server/server/enrollment.test.js server/server/db.js server/server/index.js server/server/api.js agent/enroll.py agent/runner.py tests/agent_enroll_test.py tests/agent_runner_test.py deploy/config/agent.env.example deploy/config/server.env.example
git commit -m "Enroll agents with mutual TLS identities"
```

### Task 5: Production PostgreSQL storage

**Files:**
- Create: `server/server/store.js`
- Create: `server/server/store.test.js`
- Create: `server/server/migrations/001-fleet-foundation.sql`
- Modify: `server/server/db.js`
- Modify: `server/server/index.js`
- Modify: `server/package.json`
- Modify: `server/package-lock.json`
- Modify: `deploy/config/server.env.example`

**Interfaces:**
- Produces: a storage interface used by enrollment, ingest, state, inventory, and audit operations with SQLite evaluation and PostgreSQL production implementations.
- Consumes: schemas and transactions introduced in Tasks 2–4.

- [ ] **Step 1: Write failing storage contract tests**

Run the same enrollment-consumption, batch-replay, state-update, and audit assertions against SQLite and a test PostgreSQL URL when supplied. The PostgreSQL suite must fail closed when production mode lacks `GG_DATABASE_URL`.

- [ ] **Step 2: Verify the storage contract fails before the adapter exists**

Run: `cd server && node --test server/store.test.js`

Expected: FAIL because `store.js` does not exist.

- [ ] **Step 3: Define the narrow store interface and migrate existing callers**

Expose only transactions and domain operations required by current routes. Keep `node:sqlite` for evaluation. Add the PostgreSQL driver and migration for production; do not add an ORM.

- [ ] **Step 4: Verify storage and complete server suites**

Run: `cd server && npm test`

Expected: all SQLite tests pass; PostgreSQL contract tests pass when their explicit test URL is present and otherwise report a skip.

- [ ] **Step 5: Commit**

```bash
git add server/server/store.js server/server/store.test.js server/server/migrations/001-fleet-foundation.sql server/server/db.js server/server/index.js server/package.json server/package-lock.json deploy/config/server.env.example
git commit -m "Add production PostgreSQL storage"
```

### Task 6: Fleet foundation packaging and end-to-end verification

**Files:**
- Modify: `deploy/install-fedora.sh`
- Modify: `deploy/install-ubuntu.sh`
- Modify: `deploy/systemd/gateguardian-agent.service`
- Modify: `deploy/systemd/gateguardian-server.service`
- Modify: `scripts/build-beta.sh`
- Modify: `tests/install_ubuntu_test.sh`
- Create: `tests/fleet_foundation_live.py`
- Modify: `README.md`
- Modify: `notes/todo.md`
- Modify: `notes/progress.md`

**Interfaces:**
- Consumes: all prior fleet-foundation interfaces.
- Produces: installable enrollment/configuration flow and one end-to-end beta test.

- [ ] **Step 1: Write failing packaging and end-to-end tests**

Assert installed paths stay under `/opt/gateguardian`, `/etc/gateguardian`, and `/var/lib/gateguardian`; secret modes are restrictive; an enrolled test agent survives a server outage, replays once, receives desired state, and reports convergence.

- [ ] **Step 2: Verify tests fail on missing fleet installation behavior**

Run: `bash tests/install_ubuntu_test.sh && python3 tests/fleet_foundation_live.py`

Expected: FAIL on enrollment/fleet assertions.

- [ ] **Step 3: Update installers, units, build, and concise documentation**

Install the enrollment CLI and CA material, keep the agent runtime in `/opt/gateguardian`, and expose only the required environment paths. Update README completion lists and project notes without adding operational detail to the README.

- [ ] **Step 4: Run the complete non-root beta verification**

Run: `make test && python3 tests/agent_runner_test.py && bash tests/install_ubuntu_test.sh && cd server && npm test && npm run build && cd .. && ./scripts/build-beta.sh`

Expected: every command exits zero; the existing Vite chunk-size warning is informational.

- [ ] **Step 5: Run live verification on a supported host**

Run: `sudo python3 tests/fleet_foundation_live.py`

Expected: PASS for enrollment, outage queueing, deduplicated replay, desired/reported convergence, and clean shutdown.

- [ ] **Step 6: Commit**

```bash
git add deploy scripts/build-beta.sh tests README.md notes
git commit -m "Package the fleet foundation beta"
```
