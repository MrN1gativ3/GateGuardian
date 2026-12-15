# GateGuardian project to-do

Updated: 2026-10-10

## Current rule-engine milestone

- [x] Replace the original expression syntax with the minimal GGR V1 blocks:
  `Metadata`, `Match`, `Exclude`, ordered `Next`, and `Action`.
- [x] Verify public fields, event classes, value types, operations, usernames,
  IPs, ports, wildcard limits, rule IDs, MITRE syntax, and action compatibility.
- [x] Compile verified rules into a pointer-free bounded runtime image.
- [x] Evaluate standalone file, process, and network rules with automatic AND,
  same-field list OR, exclusions, evidence, and bounded alert suppression.
- [x] Evaluate mandatory ordered `Next` chains using private stable process/file
  identity while keeping PID, inode, and other kernel details out of rule text.
- [x] Evaluate unordered `operation = ["a" && "b"]` sets for the same private
  object/context with bounded state and expiry.
- [x] Make enriched process name, path, command line, and user context available
  to file and network rules.
- [x] Sign and verify bounded rule packs with Ed25519/SHA-256 and seal compiled
  images in read-only, write/grow/shrink sealed memory.
- [x] Replace the old hardcoded detector with compiled default GGR rules and add
  standalone plus cross-sensor example rule files.
- [x] Add `rules/custom/` for private GGR sources deployed through signed packs.
- [x] Capture TCP/UDP protocol from the resolved kernel socket so
  `network.protocol` predicates are operational without guessing from ports.
- [x] Compile standalone process-exec `block` rules into bounded kernel policy
  maps, publish them atomically, and freeze the active maps against userspace writes.
- [x] Run the root-only GGR process-block live test and verify denied execution,
  alert output, counters, and normal executable behavior before expanding policy.
- [x] Load signed packs with a trusted endpoint public key, persist monotonic
  revision state, and provide an offline key-generation/sign/verify workflow.
- [ ] Add live atomic rule-pack replacement from the server without restarting
  the agent; retain the current pack if validation or sensor activation fails.
  **Deferred after design review:** keep offline signing and startup activation
  for the beta; revisit after the loader enforcement program can be replaced
  without a sensor coverage gap.
- [x] Add the `ggrcheck` compiler/validator CLI and regenerate the PDF guide from
  the new `docs/rule-language.md` reference.
- [x] Run the updated root-only network and unified live suites after the GGR V1
  change. Re-run the longer stress suite before the beta release.

## Detection and correlation

- [x] Add default file rules for service, cron, SSH key, preload, and temporary
  executable activity while keeping file telemetry labelled as attempts/checks.
- [x] Add process rules for memory-backed execution, temporary execution,
  suspicious download commands, and process injection.
- [x] Add a network rule using process context and current connect telemetry.
- [x] Add file → process and process → network `Next` chains with mandatory
  ordered-stage semantics and bounded private correlation state.
- [x] Preserve matched condition locations and stage timestamps in alert evidence.
- [ ] Expand and tune the initial rule set against benign server/desktop workloads.
- [x] Test correlation behavior when a required sensor event is dropped; later
  stages cannot skip or borrow the missing stage, and valid chains still work.

## Rule language

- [x] Define the final GGR V1 grammar, block structure, keywords, types,
  operations, validation rules, invalid examples, and V2 deferrals.
- [x] Limit public rule fields to stable detection concepts for file, process,
  and network events; explicitly reject PID, TGID, PPID, inode, descriptors,
  kernel pointers, raw addresses, and event outcome.
- [x] Support automatic AND across different attributes and OR through value
  lists. Reject repeated attributes to keep authoring unambiguous.
- [x] Support case-sensitive anchored `*` wildcards without regex or `?`.
- [x] Support simple exclusions and mandatory ordered `Next` chains without
  variables, public correlation IDs, or user-defined time windows.
- [x] Support `&&` only for operation lists and reject it on scalar attributes.
- [x] Require author, severity, confidence, rule ID, and MITRE metadata; keep
  metadata out of match evaluation.
- [x] Publish at least six file, process, network, and multi-event rule examples
  in `docs/rule-language.md`.
- [ ] Validate MITRE technique existence against a pinned bundled ATT&CK catalog;
  V1 currently validates canonical ID syntax.
- [ ] Add counts, thresholds, optional/branching stages, regex, reusable sets,
  and richer protocol metadata only after measured demand; these are V2 work.

## Sensor coverage

- [ ] Decide which file operations need completed syscall outcomes; current file
  LSM events represent attempts/checks.
- [ ] Expand network visibility beyond bind/connect/accept where needed, including
  packet and DNS telemetry.
- [ ] Define supported kernel versions, distributions, and required BPF features.

## Reliability and performance

- [x] Build a repeatable stress test for event rate, startup bursts, large file
  records, concurrent processes/threads, network calls, and slow output. Report
  generated/received events, buffer loss, CPU, RSS, and throughput.
- [ ] Run the same workload with all sensors enabled and on a 2 GiB memory limit;
  keep core detection and collection enabled and record any overload losses.
- [ ] Set initial resource goals: steady-state agent RSS below 100 MiB and CPU
  below 5% of one core on an idle server; publish measured results before
  tightening either target.
- [ ] Keep state and queues bounded. Under overload, expose drops and preserve
  collector responsiveness; never silently turn off a sensor or rule.
- [ ] Reduce hot-path cost based on measurements, starting with batched output
  and buffering rather than weakening event capture or detection.
- [ ] Re-run the baseline after batching non-terminal output; measure how much
  CPU it saves and whether event volume or losses change.
- [ ] Tune process identity and detection state lifetime/capacity for bursty
  process churn; preserve cross-sensor correlation without unbounded state.
- [ ] Test delayed file/process/network sequences under sustained process churn
  to determine whether the current cache evictions lose expected correlations.
- [x] Add a bounded local disk queue so agents can retain events through server
  outages and replay them after reconnect; use event IDs to deduplicate retries.
- [x] Make overload, cache eviction, partial capture, and queued-alert loss
  visible to operators through component health counters.
- [x] Persist each matched alert before returning to the loader loop so abrupt
  shutdown cannot strand alerts in a temporary memory queue.
- [x] Test collector recovery from sensor startup failures and repeated start/stop.

## Trust and identity

- [x] Write down the threat model, intended detection scope, and known sensor
  blind spots.
- [x] Attach stable host ID and boot ID to events; define wall-clock mapping and
  clock-quality handling for monotonic event timestamps.
- [ ] Monitor agent health and tampering, including collector shutdown, sensor
  detach, unexpected rule/config changes, and sustained event loss.
  - [x] Report changes or loss of the running agent, loader, sensor objects,
    configuration, signed rule pack, and public key through agent health.
  - [x] Inventory attached BPF links so sensor detachment is distinguishable
    from ordinary collector shutdown or an offline agent.
  - [ ] Run the root unified live suite and confirm periodic link identity
    queries remain healthy on the target Fedora kernel.
- [ ] Add cgroup/container and PID namespace identity to relevant events.
- [ ] Version event schemas and rules; define compatibility and migration rules.
- [ ] Decide whether executable hashes or reputation data are needed and how to
  collect them without blocking or overloading the event path.

## Detection quality

- [ ] Validate rules against benign desktop/server workloads and attack-like
  test cases; track false positives and missed cases.
- [ ] Preserve the matched fields and event sequence so each alert explains why
  it fired. Keep observations distinct from confirmed malicious activity.

## Response, storage, and operations

- [ ] Keep monitor-only behavior as the default and make response actions
  explicit, auditable, and tied to a matched rule.
- [ ] Evaluate broader response actions only after their safety and failure
  behavior can be tested; provide recovery from incorrect actions and record
  action results as telemetry.
- [ ] Add durable event storage, retention controls, and alert search/timelines.
- [x] Package the Ubuntu beta with startup checks, root-only configuration,
  versioned `/opt/gateguardian` releases, systemd services, and safe removal.
- [ ] Run the installer preflight, service lifecycle, and live sensor suites on
  an Ubuntu target. **Deferred until an Ubuntu machine is available.**
- [ ] Roll out agent binary upgrades in stages, check agent health, and support
  pausing or rolling back a failed release.
- [x] Add the initial local `gateguardianctl` CLI for service health, versions,
  operational logs, errors, restart, and dashboard location.
- [x] Package the existing browser dashboard in local-agent mode for the beta,
  with:
  - agent health: sensor status, uptime, CPU/memory, event rate, and drops
  - alert details: matched rule, evidence, related events, and timeline
  - alert filters for time, process, and file/network sources
  - active rule/config versions, agent version, and update status
  - alert triage, notes, roles, and audit history
- [ ] Add alert export and full related raw-event timelines to the local dashboard.
- [ ] Secure rule and policy updates; restrict access to stored telemetry and
  review collection of sensitive fields such as command arguments.
- [ ] Add fleet deployment and centralized rule/policy management after the
  local collector and update path are reliable.

## Central server and fleet administration checklist

### Fleet deployment and enrollment

- [ ] Maintain an inventory of hosts with groups, tags, distribution, kernel,
  architecture, environment, owner, agent version, and deployment status.
- [ ] Let an administrator select many hosts or groups and start one controlled
  deployment job with a reviewed agent version and configuration.
- [ ] Run a compatibility preflight for package type, kernel/BPF support, disk,
  memory, privileges, Secure Boot, SELinux/AppArmor, and existing installation.
- [ ] Prefer generated RPM/DEB repository instructions and integrations with
  Ansible or existing configuration-management tools for initial installation.
  Do not keep unrestricted host SSH keys in the main server database.
- [ ] If direct remote installation is supported, isolate it in a deployment
  worker using short-lived scoped credentials from a secret manager, strict
  host-key verification, command allowlists, and complete audit records.
- [ ] Generate one-time, short-lived enrollment tokens tied to the intended
  fleet/group; exchange each token for a unique agent certificate and identity.
- [ ] Make deployment idempotent: already-correct hosts succeed without being
  reinstalled, while partial failures can be retried safely.
- [ ] Limit parallel deployments, use canary and staged waves, expose progress
  per host, and allow pause, resume, cancel, retry, and rollback.
- [ ] Report installation, enrollment, startup, sensor, and health-check results
  separately so an administrator can identify the exact failed stage.
- [ ] Support proxy, offline, and disconnected-network deployment using signed
  packages, rule packs, and enrollment bundles with explicit expiration.

### Agent identity and communication

- [x] Add the initial bounded health/alert ingest API, duplicate alert handling,
  per-token first-host binding, timing-safe token checks, and host ID validation.
- [x] Make the initial dashboard admin password explicit, bind locally by
  default, and support secure session cookies for TLS deployments.
- [ ] Define agent enrollment, certificate rotation, mutual authentication,
  authorization, expiration, revocation, and safe re-enrollment.
- [ ] Attach stable host and boot identities to every connection and event;
  detect cloned identities and unexpected host-key changes.
- [ ] Extend ingest with certificate-based agent identity, acknowledgements,
  ordering, reconnect behavior, and backpressure.
- [ ] Use bounded agent/server queues with acknowledgement and event IDs so
  reconnects do not silently lose or duplicate alerts.
- [ ] Rate-limit abusive or malfunctioning agents without hiding the resulting
  loss from administrators.

### Fleet control and updates

- [ ] Publish signed rules, policy, configuration, and agent versions to hosts or
  groups with versions, approvals, staged rollout, acknowledgement, and rollback.
- [ ] Show desired versus reported state and identify offline, outdated,
  unhealthy, noncompliant, or partially upgraded agents.
- [ ] Prevent unauthorized downgrades and rule rollback while retaining an
  audited emergency rollback path.
- [ ] Schedule deployments and updates in maintenance windows with concurrency,
  bandwidth, failure-rate, and automatic-pause limits.
- [ ] Preserve the last known-good agent, configuration, and rule pack until the
  new version passes local health checks.

### Monitoring, alerts, and investigation

- [ ] Store and query activity by host, process, file, network endpoint, rule,
  time, and alert; define retention, archival, and deletion controls.
- [ ] Provide fleet health views for last contact, sensor state, CPU/RSS, event
  rate, buffer loss, queue depth, rule version, and agent version.
- [ ] Group related alerts into incidents while preserving original events,
  sequence evidence, capture errors, and agent/server timestamps.
- [ ] Support alert assignment, status, notes, severity changes, true/false
  positive feedback, exports, and webhook/SIEM integrations.
- [ ] Distinguish no activity from an offline, stopped, detached, overloaded, or
  tampered agent.

### Administration and server operations

- [ ] Add role-based access for viewer, analyst, deployment operator, rule
  publisher, and administrator roles; support least-privilege custom roles.
- [ ] Require stronger approval for fleet-wide deployments, enforcement policy,
  trust-key changes, destructive retention changes, and emergency actions.
- [ ] Keep immutable audit records for logins, deployments, enrollment,
  revocation, rules, policy, configuration, response actions, and exports.
- [ ] Encrypt sensitive data in transit and at rest; keep signing keys and
  deployment secrets outside ordinary application storage.
- [ ] Back up events, rules, configuration, inventory, certificates, and audit
  records; protect backups and regularly test restoration.
- [ ] Define server upgrades, schema migration, high availability, disaster
  recovery, monitoring, capacity limits, and safe degraded behavior.

## Documentation

- [x] Document GGR V1 grammar, fields, matching, validation, and sample rules in
  `docs/rule-language.md` and generate the matching private PDF review guide.
- [ ] Write an architecture overview covering the agent, sensors, event flow,
  detection/correlation engine, local interfaces, and central server.
- [x] Document the first Ubuntu beta requirements, dependencies, build,
  installation, configuration, version rollback layout, and removal.
- [ ] Document file, process, and network event fields and their semantics,
  including attempts versus completed operations and capture-error behavior.
- [ ] Publish the rule-language reference after kernel rule-block activation is
  implemented and its compatibility behavior is documented.
- [ ] Add operator guides for health checks, resource limits, logs, alerts,
  troubleshooting, data retention, and recovery.
- [ ] Document the threat model, security boundaries, permissions, privacy
  considerations, known limitations, and expected resource usage.
- [ ] Add a concise contributor guide for repository layout, coding standards,
  tests, stress tests, and submitting changes.

## Dashboard

- [x] Build a browser-based dashboard served by the central server; keep the
  initial server, storage, and UI deployment simple enough to run on one machine.
- [x] Show searchable alerts and their matched sequence evidence.
- [x] Show agent inventory and health, including last contact, sensor status, and
  reported event loss.
- [ ] Let authorized users view, validate, publish, and roll back rules and
  configuration; show which rule version each agent is running.
- [x] Add alert triage, analyst notes, and true/false-positive feedback.
- [ ] Add incident grouping for related alerts.
- [x] Add initial viewer/analyst/admin access and audit history.
- [ ] Send selected alerts to external tools through webhooks or a standard log
  export format.

## Post-core release and Linux distribution checklist

Start this section after the signed rule system, generic loader integration,
default rules, local operations, and beta reliability milestones are complete.

### Compatibility matrix

- [ ] Choose and publish the initially supported distributions and release
  versions: Fedora/RHEL-family, Ubuntu/Debian-family, and SUSE-family first;
  add rolling distributions only after the stable targets pass consistently.
- [ ] Define the supported kernel and BPF feature matrix, including BTF, CO-RE,
  BPF LSM, ring buffers, lockdown, Secure Boot, and required capabilities.
- [ ] Test x86_64 first and add arm64 after all event layouts, packaging, and
  resource limits pass on real or virtual arm64 systems.
- [x] Detect unsupported kernels or missing features in the Ubuntu and Fedora
  installer preflights before sensor loading and report actionable errors.
- [ ] Validate host, container, cgroup, and PID-namespace identity behavior on
  distributions that configure them differently.

### Packaging and service lifecycle

- [ ] Produce signed RPM and DEB packages with consistent paths, permissions,
  system users/groups, configuration ownership, and systemd service behavior.
- [ ] Add clean install, upgrade, downgrade, rollback, repair, and uninstall
  tests; upgrades must preserve approved rules and local queued telemetry.
- [ ] Package distribution-specific SELinux policy where required and provide
  an AppArmor profile for distributions that use it.
- [ ] Support offline installation and updates without downloading dependencies
  or rule material during agent startup.
- [ ] Define configuration precedence and migration so package upgrades cannot
  silently weaken enforcement, logging, trust keys, or resource limits.

### Automated release testing

- [ ] Run build, unit, live sensor, service, package, upgrade, and removal tests
  in a clean VM matrix for every supported distribution and kernel family.
- [ ] Run idle, normal-server, desktop, startup-burst, and overload benchmarks
  on low-memory and multi-core machines; publish CPU, RSS, BPF-map memory, loss,
  queue, and detection-latency results.
- [ ] Test suspend/resume, reboot, clock changes, disk-full conditions, server
  outages, network changes, sensor reloads, and abrupt agent termination.
- [ ] Maintain attack-like and benign regression corpora that produce the same
  rule results across supported distributions.

### Release security and support

- [ ] Sign agent binaries, packages, repositories, and rule packs with separate
  protected release keys; document rotation, revocation, and recovery.
- [ ] Generate an SBOM, record reproducible build inputs, scan dependencies, and
  publish checksums and release provenance.
- [ ] Define a version compatibility policy for agents, servers, event schemas,
  configuration, rule packs, and stored alerts.
- [ ] Add staged rollouts with health gates, pause, rollback, and detection of
  agents that fail or remain on vulnerable versions.
- [ ] Publish per-distribution installation, troubleshooting, known-limitations,
  and support-lifecycle documentation before declaring general availability.

## Post-beta capability backlog

Begin these features after the first agent beta is stable. Prioritize measured
detection value and operator need instead of adding every feature at once.

### High-value agent features

- [ ] Build a bounded process ancestry and activity graph connecting execution,
  files, memory, network activity, containers, and process relationships.
- [ ] Add script/interpreter visibility for shell `-c`, Bash, Python, Perl,
  Node, and executed script identities without collecting unnecessary content.
- [ ] Expand fileless coverage for memfd, `/proc/*/fd`, deleted executables,
  anonymous executable memory, and shared-memory payloads.
- [ ] Add library-loading visibility for preload injection, deleted libraries,
  and libraries loaded from writable or temporary locations.
- [ ] Detect persistence through systemd, cron, SSH keys, shell profiles,
  autostart locations, `ld.so.preload`, and kernel modules.
- [ ] Add executable and library hashing outside the kernel hot path with a
  bounded cache and explicit incomplete-hash telemetry.
- [ ] Add DNS and Unix-socket visibility linked to stable process identity.
- [ ] Add container, namespace, cgroup, pod, and image identity to events.
- [ ] Inventory eBPF programs and report unknown programs, sensor detachment,
  protected-map changes, and other agent-tampering indicators.

### Detection quality

- [ ] Map reviewed rules and alerts to MITRE ATT&CK techniques.
- [ ] Support signed, versioned threat-intelligence indicators for hashes,
  domains, addresses, filenames, and certificates with expiry and provenance.
- [ ] Add behavioral chains for downloads, permission changes, execution,
  persistence, injection, credential access, and outbound connections.
- [ ] Detect living-off-the-land and reverse-shell behavior through process,
  terminal, pipe, file, and network relationships instead of tool names alone.
- [ ] Add carefully measured rarity signals for executables, parents,
  destinations, and persistence paths without making them malware verdicts.
- [ ] Support expiring rule exceptions scoped to host groups, users, paths,
  containers, and signed policy versions.

### Response and enforcement

- [ ] Kill a verified process through `pidfd` and stable process-start identity.
- [ ] Isolate processes or services through cgroups and provide a tested restore
  path for incorrect isolation.
- [ ] Add kernel-enforceable policies for future execution, connection, and
  selected file operations; reject rules that require unavailable hook data.
- [ ] Add reversible file quarantine and persistence removal with complete
  action-result telemetry.
- [ ] Support monitor, shadow, prompt, enforce, and emergency-only modes with
  staged rollout and automatic rollback thresholds.
- [ ] Add response playbooks with ordered actions, authorization, timeouts,
  failure handling, and rollback steps.

### Investigation and evidence

- [ ] Capture a bounded evidence bundle for high-confidence alerts containing
  process ancestry, arguments, executable identity/hash, related file, memory,
  library, network, and relevant `/proc` metadata.
- [ ] Build searchable per-process and per-incident timelines across sensors.
- [ ] Preserve exact matched fields, sequence steps, unavailable fields,
  capture errors, rule version, and policy version for every alert.
- [ ] Export selected alerts and incidents as structured JSON and supported
  SIEM formats with privacy controls.
- [ ] Add analyst assignment, comments, classification, and false-positive
  feedback for controlled rule tuning.

### Rule development and rollout

- [ ] Add `rulec test` event-fixture replay and a simulator showing matched,
  failed, and unavailable conditions plus sequence progress.
- [ ] Report estimated rule cost, required sensors, fields, and capabilities
  before a pack can be signed or deployed.
- [ ] Compare candidate and active rule packs against the same benign and
  attack-like regression corpus.
- [ ] Support shadow evaluation and canary deployment before fleet-wide rule or
  enforcement activation.
- [ ] Report rule coverage gaps caused by missing sensors, kernel features,
  capture errors, overload, or unsupported fields.

### Reliability and privacy

- [ ] Add bounded encrypted local storage for server outages with replay,
  acknowledgement, retention, and deduplication.
- [ ] Add field-level redaction and collection controls for arguments, paths,
  user identity, and other sensitive telemetry.
- [ ] Add retention profiles by event type, severity, host group, and regulatory
  requirement with audited deletion.
- [ ] Recover individual sensors safely while reporting reduced coverage and
  preserving the last known-good configuration.
- [ ] Add watchdog health events for sensor detachment, queue saturation, disk
  pressure, rule failures, response failures, and update problems.
- [ ] Provide measured low-memory, desktop, server, and high-throughput resource
  profiles without silently disabling core sensors or detection.

## 2026-12-15 — Correlation, rule rollout, and Fedora fleet

- [x] Exercise all nine ordered file, process, and network stage pairs, including
  file predicates on the actor's command line. Relate file stages on stable file
  identity across different actors.
- [x] Exercise an ordered file, process, and network chain and verify that an
  unrelated event or missing stage cannot complete it.
- [ ] Verify the pair matrix and three-sensor chains on live Fedora telemetry.
  File birth identity can be absent on a creation attempt. Verify which real
  events supply each private join key before claiming live coverage.
- [ ] Rerun the 30-second, four-worker test. Require a known alert per sensor,
  zero measured losses, and dashboard receipt. Show capture, delivery, and
  loss counters separately. Tune based on measured bottlenecks.
- [ ] Add a local, alert-only draft runner. Report matches and unavailable
  fields without changing live policy or enabling any block action.
- [ ] Add optional AI-assisted GGR drafting. Use the existing compiler and
  draft runner. Give the assistant no signing key, admin session, or publish
  access. Keep draft test data local unless the administrator opts to share it.
- [ ] Wire the admin's Enable and Deploy actions to validate and sign the
  selected GGR policy, then publish a revision for selected
  agents or groups. Keep the key server-side and preserve the active policy
  on verification or activation failure. Show pending, active, or failed per
  agent from actual acknowledgements. AI drafts stay in test mode until the
  admin chooses Deploy.
- [ ] Use the Fedora dashboard as the fleet server. Enroll two VMs through
  a private lab network with separate machine identities and one-use tokens.
  Verify both appear independently and that a deployment to one leaves the
  other's active revision unchanged.
- [ ] Test container targets separately. Establish what the host sensor can
  attribute to each container and what requires a VM for an independent
  kernel and sensor test.
- [x] Add an admin-only Hunt proof of concept for recent endpoint events and
  same-process links, an agent-only Fedora installer, and a local alert viewer.
- [ ] Verify Hunt and the local viewer across two live Fedora endpoints. Add
  retention and verified executable hashes before expanding telemetry use.
