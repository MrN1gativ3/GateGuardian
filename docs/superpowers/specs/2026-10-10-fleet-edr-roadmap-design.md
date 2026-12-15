# GateGuardian Fleet EDR Roadmap Design

**Date:** 2026-10-10  
**Status:** Approved conversational design  
**Target:** Self-hosted, single-organization deployment for up to 1,000 agents

## Purpose

GateGuardian will grow from a working Linux endpoint beta into a centrally managed EDR. An administrator must be able to enroll agents, distribute signed policy, observe health and alerts, investigate incidents, run controlled response actions, and deploy agent updates. Endpoints must continue detecting and enforcing policy during temporary server or network failures.

This design preserves the current eBPF sensors, GGR rule language, signed rule packs, local CLI, local alert dashboard, and beta installer. It adds fleet management around those components rather than replacing them.

## Scope and constraints

- The first production deployment supports one self-hosted organization and up to 1,000 enrolled Linux agents.
- Fedora and Ubuntu are the first supported distributions.
- Agents initiate every server connection over outbound HTTPS. An agent exposes no inbound management port.
- The root boundary stays small: sensor loading and kernel enforcement may run as root; transport and presentation run without root where practical.
- Raw kernel identifiers may be used internally for correlation but are not exposed in GGR.
- The existing GGR syntax remains the public detection language for endpoint and server evaluation.
- PostgreSQL is required for production. SQLite supports evaluation deployments and the durable endpoint queue.
- A message broker, multi-tenancy, and automatic remediation playbooks are deferred until measured requirements justify them.

## Architecture

The server is a modular monolith with separate background worker processes. The HTTP service owns authentication, enrollment, fleet management, rules, incidents, deployments, and the dashboard API. Workers use the same domain model and PostgreSQL database for ingestion, correlation, retention, reports, and deployment coordination. This keeps deployment simple while preserving boundaries that can be separated later if load demands it.

Production data lives in PostgreSQL. Object storage holds signed agent packages, archived telemetry, and large exports. An evaluation adapter may use SQLite but does not promise clustering or high availability.

Each endpoint keeps a bounded SQLite delivery queue. The existing agent runner receives normalized events and alerts from the unified loader, writes outbound records durably, uploads batches, and deletes them only after an explicit server acknowledgement. Detection and kernel enforcement do not depend on server availability.

## Trust boundaries and identity

### Enrollment

An administrator creates a short-lived, single-use enrollment token scoped to an optional agent group. The installing agent generates its own private key locally and sends a certificate signing request with the token. The server consumes the token and issues a unique client certificate. Private keys never leave the endpoint.

An enrolled agent authenticates with mutual TLS. The server records certificate identity, issuance, expiry, revocation, and last use. Re-enrollment and certificate rotation require an authenticated workflow and produce audit records. Revoked agents cannot upload data or obtain desired state.

### Signing keys

TLS certificate authority keys, rule-signing keys, response-command keys, and package-signing keys are separate. Compromise of one key therefore does not authorize every operation. Agents contain only the public keys needed to verify server artifacts.

Signed rules, configurations, response commands, and packages include a stable identifier, revision, digest, issue time, and signer. Revisions move forward. An administrator may authorize a rollback, which is represented as a new desired-state revision and recorded in the audit log.

### Human access

Dashboard and API sessions use the existing server authentication system. Roles are:

- **Viewer:** read fleet health, alerts, incidents, rules, and deployments.
- **Analyst:** viewer permissions plus incident handling and approved non-destructive response.
- **Administrator:** enrollment, users, policy publication, deployments, destructive response, and rollback.

Every administrative mutation records the actor, action, target, time, request identity, and result. Secrets and private key material are never written to audit details.

## Agent/server protocol

### Event envelope

All uploaded records use a versioned envelope containing:

- schema version;
- agent identity;
- boot identity;
- event identity;
- event time and receive time;
- monotonic sequence within the boot;
- record class and normalized payload;
- active rule/configuration revision.

An event identity is stable across retries. A batch has its own stable identity, first and last sequence, record count, and encoded byte size. The server validates certificate ownership, schema version, limits, ordering, and record structure before committing a batch. Acknowledgement states the highest durably committed sequence. Re-uploading an acknowledged event is safe and does not create another alert.

### Queue and backpressure

The agent writes a record to SQLite before treating it as queued for delivery. Upload uses bounded batches and bounded exponential retry with jitter. Queue size has configurable byte and age limits. When pressure rises, the agent preserves alerts, enforcement results, health transitions, and audit-relevant records before ordinary telemetry. Dropped telemetry is counted and reported; it is never silently discarded.

Server overload returns a retryable response without acknowledging uncommitted data. Invalid records are rejected with a stable error code and do not cause endless retries. Authentication and signature failures place the agent in degraded state and require certificate or configuration repair.

### Desired and reported state

Agents poll an authenticated desired-state endpoint; no inbound agent port is required. Desired state references signed rule packs, configuration profiles, response commands, and update assignments. The agent verifies each artifact before applying it and reports the installed revision, status, error, and relevant health data. Server views show desired and reported state separately so an administrator can identify drift.

## Server data model

The production schema contains these domain records:

- agents, groups, certificates, enrollment tokens, and health snapshots;
- event batches, normalized events, alerts, and alert evidence;
- incidents, incident-alert links, assignments, notes, and status history;
- GGR sources, compiled signed rule packs, configuration profiles, and revisions;
- response commands, approvals, execution attempts, results, and expiry;
- packages, deployment plans, waves, assignments, and rollout results;
- users, roles, sessions, and immutable audit records;
- retention policies, archive jobs, and export jobs.

Events and alerts use stable uniqueness constraints for retry deduplication. High-volume tables are indexed by agent and time and may be time-partitioned in PostgreSQL without changing API behavior. Large package bytes and archived event bodies live in object storage; PostgreSQL keeps their digest, size, location, and metadata.

Retention removes expired raw telemetry in bounded jobs. Alerts, incidents, response history, deployment history, and audit records use longer configurable retention. A deletion job records aggregate counts and failures. Backup and restore procedures cover PostgreSQL, object metadata, signing configuration, and required secrets.

## Detection and correlation

Endpoint GGR evaluation provides immediate standalone and cross-sensor detection. The server reuses the compiled rule representation for detections requiring longer history or fleet context. A rule declares whether it is eligible for endpoint evaluation, server evaluation, or both; the compiler rejects a block action that cannot be enforced before the operation.

Server correlation stores only the bounded state required by active rules. Alerts preserve rule ID and revision, MITRE mapping, severity, confidence, contributing event identities, agent identity, and timestamps. Rule updates do not rewrite historical alerts.

Future sensor coverage includes DNS, container and namespace context, advanced fileless execution, persistence, and credential-access behavior. New telemetry fields are added only when a supported detection cannot be expressed with existing GGR attributes.

## Incident workflow

Alerts may be grouped into an incident manually or by a deterministic server rule. An incident has severity, status, assignee, first/last activity, linked agents, linked alerts, notes, evidence, and history. Supported statuses are open, investigating, contained, resolved, and closed.

The dashboard provides fleet overview, agent inventory and detail, alert and incident queues, rule versions, deployments, health, and audit history. The endpoint-local dashboard remains deliberately smaller: current health, recent malicious alerts, rule/update status, and relevant errors. The CLI continues to expose health, errors, detections, and recent alerts for recovery when no browser is available.

## Response actions

The response system supports kill process, block executable, block network destination, quarantine file, and isolate host. Each command is signed and contains a command identity, target agent, action, parameters, issuer, issue time, expiry, and authorization evidence.

Commands are idempotent. The agent reports accepted, running, succeeded, failed, expired, or rejected with a bounded diagnostic. Destructive actions require administrator authorization. Isolation retains the minimum communication path required for GateGuardian control and recovery. Every action has a defined recovery operation; quarantine and isolation cannot be one-way state changes.

Kernel blocking remains pre-operation enforcement. If required policy cannot be read, blocking fails open and the agent reports degraded enforcement. This avoids making a broken policy path an accidental host outage. Deployments may configure stricter behavior only after a separately reviewed design.

## Deployment and updates

Administrators assign signed packages and configuration profiles to groups. A deployment contains ordered waves, health gates, maximum failure thresholds, and pause state. Workers activate one wave at a time. A failed health gate pauses subsequent waves and reports the affected agents.

The agent downloads to a staging location, verifies signature and digest, checks compatibility, installs atomically where the platform permits, restarts, and reports the result. Failed startup or health validation triggers rollback to the previous package. Package scripts install GateGuardian beneath `/opt/gateguardian`, place configuration in `/etc/gateguardian`, store mutable state in `/var/lib/gateguardian`, and use systemd units.

Fedora and Ubuntu packages receive build, clean-install, upgrade, rollback, uninstall, reboot, and supported-kernel tests. Other distributions enter support only after equivalent packaging and eBPF compatibility checks exist.

## Failure handling

- Network or server loss leaves records queued while local detection and enforcement continue.
- Duplicate uploads are committed once through batch and event uniqueness.
- Invalid uploads receive permanent error codes and are quarantined locally for diagnosis.
- Expired or invalid desired-state artifacts are rejected without replacing the active known-good state.
- A failed rule/configuration activation preserves the previous revision and reports drift.
- A failed deployment pauses its wave; it does not advance automatically.
- A detached or replaced BPF link terminates the collector so systemd restarts the sensor set and health reports the precise failure.
- Queue overflow follows priority preservation rules and reports dropped counts.
- Background jobs use leases and idempotent state transitions so worker restart is safe.

## Delivery milestones

### 1. Fleet foundation

Implement the event envelope, durable queue, batch acknowledgement, enrollment, mutual TLS, inventory, heartbeat, and desired/reported state.

### 2. Central detection

Add server GGR evaluation, signed rule publication and distribution, revisions, rollback, alert evidence, and MITRE mapping.

### 3. Incident workflow

Add alert grouping, incident lifecycle, assignment, notes, evidence, searching, filtering, audit history, and export. Completion of milestones 1 through 3 produces the first fleet beta.

### 4. Response

Add signed expiring commands, authorization, idempotent endpoint execution, result reporting, recovery controls, and the supported response actions. This produces the remote-response beta.

### 5. Fleet deployment

Add groups, staged waves, health gates, pause/retry/rollback, package distribution, and configuration profiles.

### 6. Coverage and production hardening

Add prioritized DNS/container/fileless/persistence/credential coverage, retention, rate limits, backup and restore tests, operational metrics, audit protection, and Fedora/Ubuntu compatibility matrices.

Each milestone is independently deployable and receives its own implementation plan. Work proceeds in milestone order because later milestones depend on agent identity, delivery, and desired state.

## Verification

Every milestone must include focused unit tests and end-to-end integration coverage. Security-sensitive changes use failure-first tests before implementation.

Required suites include:

- enrollment token reuse, certificate identity, rotation, expiry, and revocation;
- queue crash recovery, ordering, acknowledgement, retry, deduplication, and pressure behavior;
- rule signature, revision, invalid artifact, activation failure, and rollback behavior;
- alert evidence and endpoint/server correlation consistency;
- response authorization, expiry, idempotence, recovery, and audit behavior;
- deployment wave gates, interruption, rollback, and mixed-version behavior;
- PostgreSQL migration, backup, and restore tests;
- clean install, upgrade, rollback, reboot, and uninstall tests on Fedora and Ubuntu;
- root live tests for each eBPF capture or enforcement path.

Load tests must exercise 1,000 connected agents with realistic batch and heartbeat rates, server restart, temporary network loss, and a controlled event burst. Acceptance requires bounded endpoint disk growth, no acknowledged event loss, stable deduplication, and recovery without manual database repair.

## Acceptance criteria

The roadmap is complete when an administrator can securely enroll and manage 1,000 agents; publish and verify signed GGR policy; receive deduplicated events and alerts through outages; investigate auditable incidents; issue recoverable signed response actions; deploy staged signed updates with rollback; and operate supported Fedora and Ubuntu agents with documented backup, restore, retention, and health procedures.


## Batch delivery compatibility

Version 2 batches use the durable outbox sequence. It increases across boots
and can skip values when the bounded queue evicts records. A batch contains
records from one boot, in increasing order. The acknowledgement identifies
the last record in that batch and covers only the submitted records. Older
version 1 agents keep their original contiguous-batch behavior. Upgrade the
server before upgrading agents.
