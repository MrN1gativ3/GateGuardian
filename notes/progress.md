# GateGuardian progress

Keep updates in this file. Append a dated entry after each work session with
changes, validation, and remaining work. Keep entries short; distinguish tested
results from pending checks.

## 2026-10-05 — File sensor and collector

- Reviewed the file pipeline against the target EDR architecture; kept separate
  file/process sensors and buffers for development.
- Preserved previous BPF LSM decisions, initialized event records, and added
  inode/device metadata, dedicated ownership fields, and rename flags.
- Expanded paths to 4096 bytes; retained events with capture-error flags and
  added buffer-full/capture-failure counters.
- Added truncate monitoring and mkdir decoding. Output now identifies attempts
  and permission checks, includes timestamps, and handles unchanged ownership.
- Simplified loader attachment/cleanup, checked record sizes and polling errors,
  added signal handling, and supported launch from both root and agent/loader.
- Added decoder and live operation checks; documented requirements and usage.
- Fixed collector self-monitoring and interruptible shutdown after the live
  check timed out and killed the monitor.

Validation: build and decoder checks pass. Owner confirmed loader startup;
initial live check loaded the sensor but timed out during shutdown.

Pending: rerun live check after the shutdown fix; confirm all 13 operation types,
long paths, rename exchange, ownership values, and loss counters.

## 2026-10-05 — Live file check passed; buffer tuning

- Owner's live check passed all 13 operation types, long paths, rename exchange,
  and unchanged ownership; observed 432 test-process events.
- Counters reported 637 buffer-full drops and one capture failure. The capture
  failure is expected for the unavailable hard-link source path.
- Increased the file ring buffer from 256 KiB to 4 MiB to accommodate the larger
  records and bursts.

Validation: functional live coverage passed; rebuilt after buffer adjustment.
Pending: rerun the live check to measure drops with the larger buffer. Process
sensor review is next; file capture reliability remains open until this check.

## 2026-10-05 — File check after buffer increase

- Owner's rerun passed all functional checks; observed 433 test-process events.
- With the 4 MiB buffer, counters reported 382 buffer-full drops and one expected
  hard-link source-path capture failure (previous run: 637 drops).
- Functional coverage is verified. Capture remains lossy in this workload;
  counters cover all monitored processes, not only the test process.

Pending: measure event rate and collector output throughput before further
buffer changes. Process sensor review can proceed with this limitation tracked.

## 2026-10-05 — Process sensor review

- Reviewed process sensor, shared record, and loader; no process code changed.
- Exec currently records syscall entry rather than success and misses execveat.
- Fork records omit names and use zero placeholders for child credentials/TGID.
- Exit decoding exists but no exit sensor emits records.
- Records need initialization and capture/loss reporting; loader needs bounded
  decoding, timestamps, complete cleanup, signal handling, and flexible paths.

Next: implement accurate fork/exec/exit telemetry and focused decoder/live checks.
Keep raw thread IDs distinct from process TGIDs and avoid assigning the parent's
credentials to the child as if directly observed.

## 2026-10-05 — Process lifecycle implementation

- Implemented fork/clone, successful exec (execve/execveat), and task exit using
  raw scheduler tracepoints with CO-RE reads.
- Captured actual child credentials, parent names/IDs, creator IDs, effective
  credentials, pre-exec thread ID, and decoded exit code/signal.
- Initialized records, expanded executable names, and added capture/loss counters.
- Updated process loader with bounded decoding, timestamps, flexible object
  paths, signal handling, polling checks, and complete attachment cleanup.
- Added decoder and live lifecycle checks; documented event meaning.

Validation: full build and both decoder checks pass; live test syntax checked.
Pending: owner runs process live check (sudo password required here). It covers
fork, successful execve/execveat, failed exec exclusion, exit code/signal,
changed credentials, and thread lifecycle. File throughput limitation remains open.

## 2026-10-05 — Readability and log safety

- Added focused comments explaining hooks, shared fields, BPF argument handling,
  record initialization, capture failures, and loader resource ownership.
- Used descriptive event/helper names, fixed indentation, and expanded dense
  loader branches with actionable startup error messages.
- Shared bounded text output escapes control characters and log delimiters;
  collectors now report output failures through the polling error path.
- Added malicious-name checks to both decoder tests and tracked the shared
  output header in Makefile dependencies.

Validation: build and both decoder checks pass with loader warnings treated as
errors. Process live validation and file throughput follow-up remain pending.

## 2026-10-05 — Process metadata and lifecycle checks

- Made task, parent, creator, and credential reads independent so one failed
  field does not prevent capture of other available metadata.
- Read fixed-size command names directly; loader output remains bounded/escaped.
- Strengthened live checks for fork/exec/exit ordering, single successful exec,
  executable name, pre-exec PID, and thread exit metadata.

Validation: process sensor rebuilt, decoder passed, and live test syntax checked.
Pending: run `sudo python3 tests/process_sensor_live.py` to verify kernel loading
and actual lifecycle records before adding further process telemetry.

## 2026-10-05 — Process lifecycle verified live

- Owner's live check passed fork, execve, execveat, failed-exec exclusion,
  exit code, signal termination, credentials, and thread lifecycle checks.
- Process counters reported buffer_full=0 and capture_failures=0.

Status: basic process lifecycle milestone verified in the tested environment.
Next: bounded command-line argument capture for successful exec events.
File-event throughput remains an open follow-up; process results do not resolve it.

## 2026-10-05 — Execution context and fileless indicators

- Added bounded command-line capture after successful exec: NUL-separated
  arguments retain empty values and spaces; truncation/partial values are explicit.
- Added loaded executable inode/device, filesystem type, link count, and basename.
  Script invocation name remains distinct from the loaded interpreter identity.
- Reported anonymous memory-filesystem and unlinked executable indicators; memfd
  basename is a hint, not a standalone malware verdict. Blocking is not enabled.
- Extended decoder/live tests with argument boundaries, truncation, malicious
  text, benign memfd execution, and execution through an unlinked file descriptor.

Validation: full build and both decoder tests pass. New benign workloads run
successfully without loading BPF. Live sensor validation still requires owner sudo.
Next: run the expanded process live check, then build/test an explicit blocking
policy for selected memory-backed execution using a pre-exec enforcement hook.

## 2026-10-05 — Execution context verified; optional blocking implemented

- Owner's expanded process check passed lifecycle, argument boundaries/truncation,
  memfd execution, and unlinked executable checks with zero drops/capture failures.
- Added an explicit `--block-memory-exec` policy using pre-exec BPF LSM checks:
  deny zero-link tmpfs/hugetlbfs executables; monitor-only remains the default.
- Preserved earlier denials and enforcement when event reservation fails. Counted
  policy denials and metadata failures; metadata failures deliberately fail open.
- Added denial records and tests for the actual policy decision, monitoring mode,
  normal linked execution, and misleading memfd-looking linked filenames.

Validation: build and decoder/decision tests pass; live script syntax checked.
Pending: run both live process modes, including the optional system-wide policy.
Scope: this is one execution restriction, not comprehensive malware prevention.
File-event throughput follow-up remains open.

## 2026-10-05 — Optional execution blocking verified live

- Owner's monitoring-mode check passed all lifecycle/context checks;
  policy_blocked=0, confirming the default did not enforce the policy.
- Blocking-mode check passed: memfd execution was denied before successful exec,
  while normal linked executables continued to run. policy_blocked=2.
- Both modes reported buffer_full=0, capture_failures=0, policy_read_failures=0.

Status: process lifecycle, execution context, and the optional anonymous-memory
execution policy are verified in the tested environment. This does not establish
coverage of all fileless attacks.
Next: process-injection telemetry (ptrace and process_vm_writev), with explicit
attempt/outcome semantics and benign live tests. File throughput remains open.

## 2026-10-05 — Process-access telemetry implemented

- Added ptrace/process_vm_writev entry/exit pairing with per-thread snapshots.
  Completed records include caller, requested target PID/TID, timestamps,
  request/counts/flags, raw result, and actual bytes written where applicable.
- Added tracking-failure/unmatched-exit counters and cleanup on task exit;
  missing entries do not produce fabricated target metadata.
- Extended decoder tests and added a benign live check covering attach/write/
  detach, failed calls, and concurrent thread correlation using an owned child.
- Documented namespace/partial-write semantics. No payload capture or additional
  blocking policy; these operations alone are not malware verdicts.

Validation: build and decoder tests pass. The owned-child workload passed outside
sandbox restrictions (10 verified syscall outcomes); BPF live validation pending.
Next: owner runs `sudo python3 tests/process_injection_live.py`, then reruns the
process lifecycle checks to confirm no regression. File throughput remains open.

## 2026-10-05 — Process-access telemetry verified live

- Owner's process-access check passed ptrace attach/write/detach, cross-process
  writes, failed calls, and concurrent thread correlation.
- Lifecycle/context regression checks passed in monitoring and blocking modes.
- Every run reported zero buffer drops, capture failures, policy read failures,
  syscall tracking failures, and unmatched exits.
- Monitoring reported policy_blocked=0; blocking reported policy_blocked=2.

Status: current process-access telemetry and execution-policy regression checks
verified in the tested environment. No process-injection blocking rule added.
Next: executable-memory telemetry for mmap/mprotect, with clear mapping versus
permission-change semantics and benign live checks. File throughput remains open.

## 2026-10-05 — Executable-memory telemetry implemented

- Added native mmap/mprotect/pkey_mprotect entry/exit pairing, including request
  address/length/protection, outcomes, mmap flags/fd/offset, and protection keys.
- Captured personality at entry; requested EXEC/WX indicators are distinct from
  effective permissions, actual execution, and malware verdicts.
- Used 120-byte memory records on the existing process ring to avoid carrying
  large empty execution fields for frequent mapping calls.
- Added bounded decoder checks and an owned-page live test; lifecycle checks now
  distinguish lifecycle records from intervening memory events.

Validation: full build and decoder checks pass; benign memory workload verified
16 syscall outcomes without BPF. Live memory telemetry/regressions pending.
Next: owner runs memory, process-access, and both process lifecycle live modes.
Limits: native syscall coverage; no VMA history/munmap tracking or memory blocking.
File throughput follow-up remains open.

## 2026-10-05 — Memory test wrapper mismatch fixed

- Owner's process-access and both lifecycle/policy regressions passed with zero
  drop/capture/tracking/unmatched-exit counters; blocking recorded two denials.
- Memory live check failed on expected MPROTECT matching. Local glibc disassembly
  confirmed pkey_mprotect with key -1 calls mprotect, creating a duplicate
  protection request and never exercising the expected pkey syscall.
- Changed the test to call the actual pkey_mprotect syscall; its native number is
  derived from installed headers. Added match counts and sensor diagnostics.

Validation: corrected owned-page workload passes all 16 expected outcomes;
script syntax and diff checks pass. Sensor code unchanged for this fix.
Pending: rerun only `sudo python3 tests/process_memory_live.py` for live validation.

## 2026-10-05 — Executable-memory telemetry verified live

- Owner's corrected live check passed mmap, mprotect, pkey_mprotect, executable/
  writable-executable requests, failures, and concurrent thread correlation.
- All reported counters were zero: buffer drops, capture failures, policy denials,
  policy read failures, syscall tracking failures, and unmatched exits.

Status: current native executable-memory telemetry verified in the tested
environment, alongside the previously passing process-access/lifecycle checks.
Next: detection/correlation rules that combine process, execution, memory, and
process-access events; isolated indicators remain observations, not malware verdicts.
Limits remain: no VMA history/munmap tracking, compatibility-ABI validation, or
comprehensive fileless coverage. File-event throughput follow-up remains open.

## 2026-10-05 — Unified loader and initial detection rules

- One loader now runs file and process sensors, with shared polling, signals,
  failure rollback, and separate telemetry totals. Removed duplicate file loader
  source; retained small file decoder. Isolated modes and explicit object paths
  remain available; live checks now use the unified executable.
- Added six bounded userspace observation rules, process birth identity to avoid
  PID reuse, munmap evidence invalidation, cooldowns and capacity counters.
- Updated build/documentation and added a combined file/process live check.

Validation: build, both decoder checks, detection checks and Python syntax pass.
Pending: owner runs `sudo python3 tests/unified_loader_live.py` and existing live
regressions after rebuilding. Privileged BPF loading unavailable in this session.
Limits: correlation is best effort, not complete VMA history/malware coverage;
event loss and untracked mremap may affect evidence. File throughput remains open.

## 2026-10-05 — Initial network sensor

- Added bounded IPv4/IPv6 telemetry for completed native bind, connect, accept,
  and accept4 calls. Records include process birth identity, endpoint role,
  address/port, descriptors, results, and errno; Unix sockets are skipped/countable.
- Integrated the third BPF object, decoder, statistics, `--network-only`, and
  `--network-object` into the unified collector with shared cleanup and polling.
- Added safe decoder coverage and a loopback-only live test for success/refusal.

Validation: full build, decoder check, Python syntax, CLI parsing, and diff checks
pass. Pending: owner runs `sudo python3 tests/network_sensor_live.py` and
`sudo python3 tests/unified_loader_live.py`; privileged BPF loading is unavailable
in this session. Limits: no packets/DNS, listen/close, protocol identity,
compatibility ABI, async-connect completion, network detection, or blocking yet.

## 2026-10-05 — Network live-test connect semantics fixed

- The first live run observed no successful CONNECT because Python's timeout
  helper can use a nonblocking syscall that correctly reports EINPROGRESS.
- Changed loopback success cases to blocking connect calls and added observed
  record details to failures. Sensor behavior and event semantics are unchanged.

Validation: Python syntax and nonprivileged checks pass. Pending: rerun the
network live check with sudo.

## 2026-10-05 — Network sensor verified live

- Owner confirmed the corrected loopback check passes after using a completed
  blocking connect rather than an asynchronous EINPROGRESS result.
- Network bind/connect/accept telemetry is now live-verified alongside its
  decoder, counters, IPv4/IPv6 representation, and unified-loader integration.

Next: introduce one normalized userspace event schema and enrichment boundary,
then route file, process, and network records through it before expanding rules.

## 2026-10-05 — Common event normalization

- Added one bounded common envelope for file, process lifecycle/memory, and
  network records: source, outcome, timing, process identity, user, operation,
  result, and capture quality. Raw operation-specific evidence stays intact.
- All decoded records now expose consistent SOURCE and OUTCOME fields. File
  events gained group-leader birth time so later enrichment is safe across PID reuse.
- Added direct outcome/validation coverage without introducing storage or a
  generic payload union.

Validation: all BPF objects and the unified loader build; normalizer plus file,
process, and network decoder checks pass; Python syntax and diff checks pass.
Pending: rerun file and unified live checks because the file record layout changed.
Next: a bounded process identity/ancestry cache for file and network enrichment.

## 2026-10-05 — Process identity and ancestry enrichment

- Owner confirmed the normalized file and unified collector paths work live.
- Added a 256-entry collector-owned cache keyed by TGID and process birth time.
  It tracks executable identity and real-parent identity from process telemetry;
  fork inherits known context and successful exec replaces it.
- File, process-memory, and network records now state ENRICHED=0/1 and include
  safe executable/parent fields on a hit. Future identities, reused PIDs, blocked
  exec attempts, worker thread names, stale events, and capacity are handled.
- Added cache counters and direct tests; the unified live check now requires an
  executed child connection to receive process enrichment.

Validation: build and all nonprivileged normalizer/enrichment/decoder checks
pass. Pending: rerun process lifecycle tests and the unified live check because
the process record layout gained parent birth identity.
Next: route normalized/enriched evidence into cross-sensor detection rules.

## 2026-10-05 — Enrichment verified; capacity gaps addressed

- Owner's lifecycle and unified live checks passed. Process and network loss,
  capture, policy, and syscall-pairing counters were zero; enrichment produced
  147 hits with no evictions, stale events, or truncation.
- The same run exposed 1,207 dropped file records and eight detection mapping
  evictions. Increased the file burst buffer from 4 MiB to 16 MiB and recent
  writable-mapping observations per process from four to sixteen.

Validation: rebuild and nonprivileged checks pass. Pending: rerun the unified
live check and inspect both counters before adding cross-sensor rules. Sustained
file-event throughput still requires a compact/variable record design later.

## 2026-10-05 — Initial cross-sensor detection

- Owner's capacity rerun passed with zero file/process/network loss, capture,
  tracking, correlation-eviction, and stale-enrichment counters. Two skipped
  Unix-domain socket families were counted as designed.
- Added high-severity observation rules for anonymous memory execution followed
  by an IP connect attempt and executable-memory activity followed by an IP
  connect attempt from the exact same process lifetime within 30 seconds.
- Failed/refused connects remain evidence of intent. Rules reject malformed
  identity, future evidence, expired evidence, PID reuse, and non-IP endpoints;
  existing cooldown and capacity accounting apply.
- Centralized alert formatting and extended the unified live check with benign,
  loopback-only workloads for both cross-sensor sequences.

Validation: build, pure detection boundaries, decoders, Python syntax, and diff
checks pass. Pending: owner reruns `sudo python3 tests/unified_loader_live.py`.
No new blocking behavior was added.

## 2026-10-05 — Cross-sensor detection verified live

- Owner's unified live check produced both intended cross-sensor alerts and
  passed enrichment and clean shutdown. Six alerts were emitted; five repeated
  observations were suppressed by the configured cooldown.
- File, process, network, correlation, and enrichment loss/error/eviction/stale
  counters were zero. No network families were skipped in this run.
- Enrichment recorded 609 hits and 14,826 misses. The successful targeted child
  proves exact live enrichment; most misses are expected events from processes
  that existed before collector startup and therefore had no lifecycle record.

Follow-up: see the later lazy identity bootstrap entry; its root live check is
still pending.

## 2026-10-05 — Lazy identity bootstrap

- Added bounded, on-demand identity loading for processes that existed before
  collector startup. A pidfd pins the live process while `/proc` birth time,
  command, executable path, device, and inode are read and checked twice.
- Proc snapshots are labeled separately and only apply to later events; normal
  lifecycle/exec records remain authoritative. Attempts, loads, and rejected
  snapshots are visible in enrichment totals.
- Extended the unified live check to require proc-sourced enrichment for its
  already-running test process.

Validation: loader build and nonprivileged enrichment/file/process/network
decoder checks pass. Pending: owner reruns the unified live check as root.
Next: complete the root unified live check, then add normalized,
high-confidence file detection rules.

## 2026-10-05 — Project plan recorded

- Updated the GitHub README capability list for completed process/network sensor
  coverage, normalization, enrichment, detection, alerting, and limited response.
- Added a session handoff note and a project to-do list for broader file,
  process, network, and cross-sensor detection plus a readable, expressive rule
  language. The root live check for `/proc` bootstrap remains pending.

## 2026-10-05 — Broader EDR roadmap added

- Expanded the to-do list with sensor coverage, load/reliability testing,
  detection quality, safe response, event storage, packaging, security/privacy,
  supported-kernel targets, and later fleet management.
- Kept the existing detection/correlation and rule-language work as the main
  implementation track.

## 2026-10-05 — Trust and identity gaps recorded

- Added threat-model boundaries, agent health/tamper monitoring, container and
  namespace identity, schema/rule versioning, and executable reputation choices
  to the project to-do list.

## 2026-10-05 — Server and dashboard roadmap added

- Expanded the project plan beyond the endpoint agent with a central server for
  enrollment, secure telemetry ingest, storage, querying, and signed/versioned
  rule distribution.
- Added dashboard work for alerts, activity timelines, agent health, rule
  management, analyst triage, access control, and audit history.

## 2026-10-05 — Dashboard direction chosen

- Chose a browser-based dashboard connected to the central server, with the
  first deployment keeping server, storage, and UI together on one machine.

## 2026-10-05 — Local agent CLI included

- Added a local CLI to the endpoint plan for inspecting agent/sensor health,
  recent detections, operational logs, and errors with appropriate permissions.

## 2026-10-05 — Delivery and operations follow-ups added

- Added bounded offline event buffering and replay, tested server backups,
  staged agent binary upgrades with rollback, and external alert integrations
  to the project to-do list.

## 2026-10-05 — Cross-host event identity added

- Added stable host/boot identity and monotonic-to-wall-clock handling to the
  to-do list so server timelines can correlate events across hosts and reboots.

## 2026-10-05 — Agent load testing started

- Added a repeatable local workload generator for file operations, process
  executions, and loopback connections with configurable duration and workers.
- It launches the unified loader and reports output volume, buffer/loss
  counters, peak userspace RSS, and average CPU. Kernel BPF map memory is not
  included in RSS and still needs separate measurement under a 2 GiB limit.
- Python compilation and CLI help pass. A privileged live stress run remains
  pending.

## 2026-10-05 — Initial agent load baseline

- A 10-second run produced 17,194 file transactions, 21,901 process executions,
  and 13,069 loopback connections. The collector wrote about 1.02 million
  records at 67.7% of one CPU core and peaked at 46.3 MiB userspace RSS.
- Ring-buffer-full counters stayed at zero. Detection and enrichment state
  each evicted over 20,000 entries under rapid process churn; this needs a
  workload-window review before changing bounded cache sizes.
- Buffered stdout when redirected to a file or pipe; terminal output stays
  line-buffered. Build passed. Re-run the privileged stress test to measure
  the change; reported RSS excludes kernel BPF map memory.

## 2026-10-05 — Higher-rate agent stress run

- A 30-second, four-worker run produced 3,094,280 output records (about
  103,000/s), 77,503 process executions, 31,446 file transactions, and 19,872
  loopback connections. Peak userspace RSS stayed at 46.3 MiB; CPU averaged
  63.4% of one core.
- All sensor ring-buffer-full counters remained zero. Network reported one
  capture failure and three unmatched exits. Detection/enrichment each evicted
  roughly 78,000 process states during high process churn.
- This differs from the earlier two-worker, ten-second run, so it is not a
  controlled before/after comparison. The stress tool now reports output rate
  and CPU time per record for better comparisons. The 2 GiB constrained run and
  delayed cross-sensor correlation test remain open.

## 2026-10-05 — Local agent dashboard planned

- Added a lightweight local dashboard to the project to-do list for recent
  alerts, potentially malicious activity, agent/sensor health, and update
  status. It is separate from the central server dashboard.
- Expanded the scope to include sensor/resource/loss health, alert evidence and
  related-event timelines, activity filters, active rule/config versions, and
  alert export.

## 2026-10-05 — Documentation roadmap added

- Added documentation work for architecture, installation and lifecycle,
  event semantics, the rule language, operations, security boundaries,
  resource expectations, and contributor workflows.

## 2026-10-05 — File detection milestone implemented

- Added bounded file detections for executable file changes, persistence-path
  changes, and chmod attempts requesting executable permissions.
- Added file-change to executable correlation by inode/device with a 30-second
  window, including evidence timestamps and attempt semantics in alerts. The
  correlation works when file and process ring buffers deliver records out of
  timestamp order.
- Kept file alert cooldown state separate from process correlation state and
  exposed file/file-process eviction counters for resource and coverage checks.
- Loader build, all userspace C tests, Python compilation, and diff checks pass.
  The unified root live test now checks the new alerts and remains pending.

## 2026-10-05 — File correlation live-test investigation

- The first root live failure exposed an alert-identity ambiguity when file and
  exec records arrive in different ring-buffer order.
- Correlation alerts now include explicit file-writer and executor TGID plus
  process-start identities, independent of delivery order. Targeted red/green
  regression tests and the userspace suite pass.
- A second root run showed no correlation alert at all despite observing the
  staged file write. Compact live diagnostics now report the file and exec
  inode/device identities plus detector eviction totals.
- The next diagnostic run isolated the mismatch: file telemetry reported device
  52 while process exec reported 51539607604 for the same inode. The process BPF
  program was reading the kernel's 32-bit `dev_t` directly into a 64-bit field,
  which also copied the adjacent superblock byte into the upper bits.
- Process executable capture now reads into a native `dev_t` and widens it by
  assignment. The root unified live test passes, confirming `/proc` bootstrap,
  file alerts, file-change-to-exec correlation, existing cross-sensor alerts,
  and clean shutdown.

## 2026-10-05 — Rule engine design and implementation handoff

- Completed the reviewed version-one language design in
  `docs/rule-language.md`: typed file/process/network fields, semantic objects,
  standalone and cross-sensor sequences, bounded wildcards, three-valued
  missing-field behavior, author/dates, linting, and fixed cooldown behavior.
- Completed the native implementation plan in `docs/rule-engine-plan.md`,
  covering the generic engine, signed packs, hardcoded-detector removal,
  Rulebook, private PDF guide, validation, and stress checks.
- Next action: approve the saved plan, then start Task 1 in order. Preserve the
  existing uncommitted sensor and detector work.
- Later external gates are approval to install `libsodium-devel` and an
  off-repository production Ed25519 signing workflow. Never commit a private
  signing key. PDF target: `notes/GateGuardian-Rule-Creation-Guide.pdf`.

## 2026-10-05 — Rule engine implementation status

- Completed the rule parser, semantic verifier/compiler, pointer-free compiled
  image, and typed adapters for file, process, memory, and network events.
- Completed standalone evaluation with three-valued missing-field behavior,
  bounded wildcard and IP/CIDR matching, match evidence, and cooldown state.
- Added the first bounded sequence-correlation runtime test. Its reverse-delivery
  case currently fails at the intended red stage because the engine still skips
  sequence rules.
- Next: implement bounded out-of-order sequence state, then signed/sealed rule
  packs, default-rule parity, hardcoded-detector removal, loader integration,
  command-line tooling, final documentation, and live/stress validation.

## 2026-10-05 — Bounded sequence runtime implemented

- Added cross-sensor sequence evaluation that correlates by event timestamp and
  stable semantic objects even when ring buffers deliver steps in reverse order.
- State is fixed at 2,048 candidates globally and 128 per rule. Join searches
  are capped, and expiry, eviction, and search-limit losses have visible totals.
- Rules may reference only earlier-step semantic objects through positive
  equality joins; scalar and unstable correlations are rejected at compile time.
- Focused normal and Address/UndefinedBehavior Sanitizer tests pass for reverse
  delivery, mismatched identity, expired windows, duplicate evidence, sequence
  timestamps, and per-rule eviction. Broader scenario fixtures remain open.
- Follow-up coverage confirms that one observation cannot satisfy multiple
  same-sensor steps, process-ID reuse is separated by process-start identity,
  missing objects do not join, and cooldown does not stop sequence progress.
- Added memory-execute to process-write coverage, global-capacity eviction, and
  full retained condition indexes/source locations for sequence explanations.
  Future-time validation remains assigned to loader integration so the event
  hot path does not perform a clock syscall for every observation.

## 2026-10-05 — Post-core distribution checklist added

- Added the work required after the core milestones to ship GateGuardian across
  multiple Linux distributions: compatibility and kernel matrices, RPM/DEB
  packaging, systemd lifecycle, SELinux/AppArmor, VM release tests, resource
  benchmarks, signed releases, upgrades/rollback, SBOMs, and support policy.
- Stable Fedora/RHEL, Ubuntu/Debian, and SUSE families are the initial targets;
  rolling distributions and arm64 follow after the first matrix is reliable.

## 2026-10-05 — Central fleet administration checklist expanded

- Defined the server/admin responsibilities for inventory, compatibility
  preflight, bulk deployment, enrollment, staged rollout, rollback, desired
  state, fleet health, telemetry ingest, investigation, RBAC, audit, and backup.
- Initial installation should prefer signed packages plus Ansible or existing
  configuration management. Any optional direct remote installer must use an
  isolated worker and short-lived scoped credentials instead of permanent
  unrestricted SSH keys in the main server database.

## 2026-10-05 — Post-beta capability backlog added

- Added future agent visibility, behavioral detection, safe response,
  investigation, rule-development, reliability, and privacy work to the project
  to-do. These remain behind the signed-rule, loader-integration, default-rule,
  operations, and beta-stability milestones.
- Marked the agent-visibility group explicitly as high-value agent features and
  separated library-loading visibility into its own trackable item.

## 2026-10-05 — GateGuardian workflow diagram added

- Added `notes/GateGuardian-workflow-handdrawn.png`, a hand-drawn overview of
  kernel sensors, ring buffers, local collection and detection, alerts and
  response, secure rule updates, telemetry ingest, and fleet administration.

## 2026-10-05 — Signed rule-pack core implemented

- Added a bounded, fixed-width `.ggp` envelope with SHA-256 source hashes and
  Ed25519 signatures verified through the installed OpenSSL 3 provider.
- Verification rejects mutations, wrong signers, truncation, unsafe file modes,
  non-regular descriptors, invalid manifests, unsupported language versions,
  and revision rollback before returning source bytes.
- Compiled pointer-free images are copied into sealed memory and mapped
  read-only; unsealed, malformed, shared-writable, growable, or shrinkable
  images are rejected. Production trust-key provisioning, persistent rollback
  state, and atomic loader activation remain pending.

## 2026-10-05 — Rule-driven detector integrated

- Added 12 default rules covering the former file, process, memory, network,
  and cross-sensor detections, plus validated examples for each rule category.
- Added parity fixtures for all rule identifiers, cooldown, capture errors,
  denied file correlation, address-space reset, and exact memory containment.
- Routed every sensor through one generic runtime, sealed its compiled image,
  added generic alerts with source hash/revision and evidence, and removed the
  hardcoded detector.
- Added `rules/custom/`: a local `active.ggr` is selected at build time and
  embedded into the agent; otherwise `rules/default.ggr` is used. Runtime
  signed-pack activation and rollback remain the next milestone.
- Clean build and normal rule tests pass. Clang Address/UndefinedBehavior
  Sanitizer tests pass with leak detection disabled because the sandbox runs
  under ptrace. The automated root live attempt could not run because sudo
  requires the owner's password; owner-run validation remains pending.

## 2026-10-06 — GGR V1 language and engine redesign

- Replaced the previous expression syntax with the small block-based GGR format:
  `Metadata`, `Match`, `Exclude`, ordered `Next`, and `Action`.
- Added strict field/type/operation validation, automatic AND, list OR, bounded
  `*` wildcards, same-context operation sets, exclusions, and private cross-sensor
  correlation without exposing kernel identifiers to rule authors.
- Added process context to file and network evaluation, migrated the default and
  example rules, and published the complete language reference with 24 examples.
- Removed redundant `network.direction`; operation already expresses direction.
  Added TCP/UDP capture from the resolved kernel socket. Dynamic kernel
  activation for `block` rules remains the next response milestone.
- Added `ggrcheck` so rule authors can compile and validate rule files without
  starting the privileged agent; the default pack and all documented rule sets
  pass it.
- Root live validation passed for TCP protocol capture and the unified
  file/process/network loader with 14 active rules. All sensor loss, tracking,
  policy-read, evaluation-error, and correlation-eviction counters were zero.

## 2026-10-06 — First GGR kernel blocking profile

- Added strict compilation for standalone process `exec` block rules using
  process name, path, and user with exact or prefix matching.
- Compiled accepted rules into bounded process-exec policy records and loaded
  them into the LSM hook before atomically publishing the active count.
- Frozen the active rule, count, scratch, and mode maps against userspace writes.
  Normal builds and rule tests pass; root-only live enforcement verification is pending.

## 2026-10-06 — Signed pack startup and rollback state

- Added offline Ed25519 key generation, rule validation, pack signing, and pack
  verification through `ggrpack`; private keys are not needed by the agent.
- Added loader startup from a signed pack, strict trusted-key file checks, and
  atomic monotonic revision persistence after successful sensor activation.
- Invalid signatures, insecure files, compile failures, and revision rollback
  now stop signed-pack startup without silently selecting embedded rules.

## 2026-10-06 — Central ingest security review

- Bound each enrollment token to its first agent host, used timing-safe token
  comparison, and rejected malformed host identities before database writes.
- Removed the default administrator password, changed the default bind address
  to localhost, and added secure-cookie configuration for TLS deployments.
- Added server tests for host impersonation, startup credentials, and cookie
  security; both the server test suite and dashboard production build pass.

## 2026-10-06 — Blocking and server hardening follow-up

- Matched process block rules against the resolved executable path and kept
  relative, symlink, script, and descriptor execution under the same identity.
- Serialized rollback-state commits and made `ggrpack` failure cleanup preserve
  existing key and pack files.
- Prevented fresh enrollment tokens from claiming existing hosts, required a
  stable alert identity, protected SQLite files, and throttled failed logins.
- Agent rule tests, server tests, dashboard build, and the strict UI audit pass.
  The expanded root-only execution-block test remains owner-run.

## 2026-10-06 — Ubuntu beta package

- Added the `0.1.0-beta.1` build artifact with versioned installation under
  `/opt/gateguardian`, configuration in `/etc`, and state in `/var/lib`.
- Added systemd services, an alert/health forwarding runner, root-only local
  configuration, an operator CLI, and install/uninstall scripts.
- The agent service uses alert-only loader output by default to avoid processing
  and journaling every raw event while detection still evaluates all events.
- Packaged the local dashboard for alert review, agent health, triage, roles,
  and audit history. Ubuntu target-kernel live tests remain required.

## 2026-10-09 — Beta portability and durable alert delivery

- Fixed portable archive checksums, Ubuntu release-version handling and service
  verification, Fedora uninstall preflight, and the file sensor's Ubuntu 6.8
  compatibility; rebuilt and verified the beta archive.
- Added a root-private, bounded SQLite alert outbox. The agent retries queued
  alerts after server outages, removes them only after acknowledgement, and
  reports oldest-record eviction through its existing drop telemetry.
- Added persistence, retry, acknowledgement, and capacity tests. Agent, rule,
  server, dashboard, packaging, and portable checksum validation pass.
- Preserved the originating boot ID with every queued batch so replay after a
  reboot keeps event identity and deduplication correct. Added component-level
  loss and coverage counters plus outbox depth to the agent detail dashboard.
- Removed the temporary in-memory alert queue. Each matched alert now commits
  to the bounded outbox before collection continues, closing the abrupt-stop
  loss window without adding a dependency.
- Added correlation regression coverage for a missing mandatory `Next` stage,
  unrelated process/network activity, and successful completion after an
  incomplete chain. No engine correction was required.
- Added an unprivileged, read-only Ubuntu installer preflight covering host BPF
  capabilities, runtime commands and libraries, Node.js, archive integrity, and
  payload layout. The beta build now runs its argument/root-gate regression test.
- Ubuntu target-machine validation is explicitly deferred until suitable
  hardware or a VM is available; Fedora and kernel-independent work can continue.

## 2026-10-09 — GGR process blocking verified live

- Fixed verifier-safe resolved-path matching for signed process-exec block rules.
- Kept blocked target paths authoritative during userspace enrichment so the
  enforced GGR rule also emits its alert.
- Root live validation denied absolute, relative, symlink, descriptor, and
  shebang execution. Five policy blocks completed with zero capture or policy
  read failures; normal executable behavior remained available.

## 2026-10-10 — Alert identity and event time

- Added the originating boot ID, mapped wall-clock time, and clock-sampling
  uncertainty to alerts before they enter the persistent outbox.
- The server now rejects alert records whose embedded boot ID disagrees with
  the authenticated batch and preserves the timing metadata for investigation.

## 2026-10-10 — Beta threat model

- Documented the beta trust boundaries, attacker model, current enforcement,
  failure behavior, known blind spots, and safe malware-testing requirements.
- Kept unresolved production controls visible in the project TODO.

## 2026-10-10 — Agent integrity health

- Added periodic SHA-256 checks for the running agent, loader, sensor objects,
  configuration, signed rule pack, and rule public key.
- Integrity changes and unreadable files now appear as a degraded component in
  the existing agent health view.

## 2026-10-10 — BPF sensor integrity

- The loader now records every attached BPF link and program identity and
  verifies them during its existing five-second statistics interval.
- A detached or replaced link produces a sensor-specific diagnostic, exits the
  collector for full systemd recovery, and reaches server health before restart.

## 2026-10-10 — Collector restart regression

- Added a non-root integration check covering a failed loader startup followed
  by two clean runner starts against the same durable alert outbox.
- Verified health and alert delivery recover after failure, repeated shutdown
  leaves the outbox empty, and loader failures remain visible through exit codes.

## 2026-12-15 — Correlation and fleet work

- Added a file identity join so ordered file stages can match the same file
  across different writers. Added coverage for all nine ordered file, process,
  and network pairs, including a file-stage process command-line predicate and
  rejection of an unrelated event. The existing three-sensor chain remains.
- The stress harness now requires known alerts from all three sensors while
  measuring loss. The local probe pack compiled and verified. The earlier
  Fedora live network and signed file-write checks passed, but the mixed load
  run still dropped events. The collector optimizations need a fresh live run.
- Confirmed the dashboard rule library, signed pack tools, durable alert
  delivery, and certificate enrollment are in the checkout. Automatic rule
  signing and targeted activation, draft evaluation, AI authoring, and
  multi-agent Fedora lab setup remain open.

## 2026-12-15 — Fedora desktop load baseline

- Ran a 30.3-second mixed workload on the installed Fedora 45 service with
  four workers per sensor (23,745 file transactions, 55,443 executions,
  16,890 loopback connections). The agent remained running.
- During the measurement, counters increased by 657,501 file ring drops,
  843,077 process ring drops, 15,808 network ring drops, and 76,653 correlation
  evictions. Capture failures and unmatched exits did not increase.
- The installed service averaged 99.9% of one CPU core. Peak sampled systemd
  service memory was 60.2 MiB. The checkout configures 44 MiB of ring capacity
  separately (32 file, 8 process, 4 network). Do not treat the service sample as
  a complete accounting of kernel BPF memory.
- Built and passed the current checkout's rule tests. Its loader differs from
  the installed build. Root authentication blocked the matched probe load test
  for the rebuilt sensors. Zero drops and dashboard alert receipt are open.

## 2026-12-15 — Rebuilt collector on Fedora desktop

- The 30-second, four-worker run processed 21,779 file transactions, 50,237
  executions, and 16,341 loopback connections. All three sensor rings reported
  zero drops and zero capture failures. The missing-probe check reported no
  failures. Dashboard delivery was not tested by this harness.
- The strict run failed on 3 unmatched network exits and 97,793 correlation
  evictions. Collector CPU was 73.7% of one core and peak sampled RSS was
  96.8 MiB, excluding BPF maps. These measure the standalone loader, so do not
  directly compare RSS with the earlier systemd service memory sample.
- Fixed the load report to show fractional output rates and omit the misleading
  CPU-per-record ratio in alert-only mode. Next measure correlation pressure by
  rule and separate network attach/shutdown losses from steady-state losses.

## 2026-12-15 — Per-rule correlation pressure on Fedora

- The second 30-second, four-worker run again reported zero ring drops and
  zero capture failures, with all three probe alerts present. Loader CPU was
  71.2% of one core and peak sampled RSS was 96.8 MiB, excluding BPF maps.
- The strict check still failed on three unmatched network exits and 89,991
  correlation evictions: 59,152 for GGR-CORR-0001, 15,420 for GGR-CORR-0002,
  and 15,419 for GGR-CORR-0003. Split the diagnostic by stage and emit it once
  at shutdown. The equal totals for the two network-ending rules are
  consistent with pressure from their shared connect stage, but the run did
  not yet distinguish the stages.

## 2026-12-15 — Explicit rule deployment

- Removed automatic rule loading from the agent build. Sensors still collect
  without a pack, and GGR alerts require an explicitly deployed signed policy.
- Removed generic executable chmod and proc-fd execution alerts from the
  reference bundle after routine linker and systemd activity triggered them.
- Deployed on Fedora 45. Both services were active with zero restarts, all
  three sensors loaded, and startup reported `active=0 source=none revision=0`.
- Mixed-load tests can include a chosen ruleset alongside their alert probes.
  The post-deployment mixed-load run is pending.

## 2026-12-16 — Fleet Hunt proof of concept

- Added opt-in fleet telemetry and an admin-only Hunt view for path, process,
  and IP searches. Related events are scoped to the same process and boot.
- Added an agent-only Fedora installer, a local alert summary launcher, and
  a two-machine quickstart. Live deployment is pending.
- Fedora bundle build and automated tests passed, including admin access
  control and same-process links across synthetic records from two hosts.

## 2026-12-16 — Rules library

- Split the shipped rules into 12 files and added them alongside four examples
  and custom rules in the dashboard. Editable sources live on disk.
- Verified legacy migration across a server restart, editing and resetting
  shipped rules, and validation of the enabled export.
- Agent build, rule tests, server tests, and dashboard build passed.
  Live deployment remains pending.

## 2026-12-16 — Rule editor and dashboard signing

- Added filename normalization and contextual GGR suggestions using the
  compiler's field and operation tables.
- Added admin-only pack signing, verification, revision history, audit logging,
  and downloads. Endpoints still use manual signed-pack installation.
- Verified signing against the standalone verifier. Browser and live Fedora
  validation remain pending.
