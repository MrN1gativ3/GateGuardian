# GateGuardian beta threat model

Date: 2026-10-10  
Status: Ubuntu local beta

## Purpose and boundary

GateGuardian observes file, process, memory, and network activity on a Linux
host, evaluates signed GGR rules, blocks the supported process-execution cases,
and sends alerts and health data to its server. The beta helps an operator
detect and investigate suspicious activity. It is not a complete malware
prevention boundary.

The protected system is the Linux host after GateGuardian has started and its
eBPF programs have attached. The current beta assumes the kernel, boot chain,
root-owned GateGuardian files, and rule-signing key are trustworthy.

## Assets and trust boundaries

| Asset | Protection and trust assumption |
| --- | --- |
| eBPF programs, links, and policy maps | Loaded by the root agent. The kernel verifier and BPF LSM enforce their behavior. |
| Agent and loader | Installed under `/opt/gateguardian`; their integrity depends on root-owned installation files and the host OS. |
| Rules | A signed pack is the only source of GGR rules; without one the collector runs with zero active rules. A pack requires a trusted Ed25519 public key, a valid signature, secure ownership and permissions, and a nondecreasing revision. |
| Signing key | Kept offline from endpoints. Anyone holding it can publish trusted rules. |
| Configuration and public key | Stored under `/etc/gateguardian` and trusted because they are root-owned. |
| Queue and revision state | Stored under `/var/lib/gateguardian`. The alert queue is bounded and mode `0600`; revision state prevents ordinary rule rollback. |
| Agent token | Authorizes one agent identity to the server. It must remain root-readable only and must be protected by TLS when traffic leaves localhost. |
| Server database and dashboard | Trusted to preserve alerts, health, users, sessions, and audit history. Localhost binding is the beta default. |

Data crosses four important boundaries: kernel to root loader, loader to agent
runner, agent to server, and browser to server. Kernel events and rule files
are untrusted inputs and are parsed with fixed limits. Agent/server and
browser/server traffic rely on authentication; confidentiality on a network
requires TLS supplied by the deployment.

## Attacker model

The beta is designed to observe an unprivileged or service-account attacker
who executes programs, modifies files, injects into processes, creates
executable memory, or opens network connections. It also aims to retain alerts
during a temporary server outage and expose event loss or degraded sensors.

A fully privileged attacker may stop services, detach BPF links, replace the
installed binaries or configuration, delete local state, read the agent token,
or modify the running kernel. Runtime file and BPF-link changes are now checked
periodically while the agent remains alive, but a privileged attacker can also
kill or alter that monitor. GateGuardian therefore cannot guarantee an alert
after root or kernel compromise.

## Current security guarantees

- Signed packs are verified before activation. Invalid signatures, unsafe file
  permissions, malformed packs, and rule rollback make startup fail.
- Compiled rule images are sealed against userspace writes after loading.
- GGR process rules can block standalone `exec` operations using the process
  name, executable path, and user fields supported by the kernel hook.
- Anonymous or unlinked memory-file execution can be blocked through a separate
  opt-in policy. Missing metadata fails open and increments a health counter.
- Existing LSM denials are preserved; GateGuardian never changes another LSM's
  denial into an allow decision.
- File and network rules alert only. Cross-sensor `Next` rules detect after the
  observed sequence and do not retroactively prevent its earlier stages.
- Alerts enter a bounded disk queue before collection continues. Server retries
  are deduplicated using host, boot, and event identity.
- Queue eviction, ring-buffer loss, capture failures, policy-read failures, and
  detection-state pressure are reported through health counters.
- The loader verifies its BPF link and attached-program identities every five
  seconds. A missing or replaced link produces a specific health diagnostic,
  stops the collector, and lets systemd restore the complete sensor set.

Monitor-only behavior remains the default. A rule containing `block` is
accepted only when its complete match can be evaluated by the supported kernel
process-exec policy. Unsupported block rules are rejected during compilation.

## Failure behavior

| Failure | Current behavior |
| --- | --- |
| Sensor or loader startup fails | The agent exits and systemd may restart it; no protection exists until attachment succeeds. |
| Signed pack validation or activation fails | Startup fails and the pack revision is not committed. |
| Required blocking metadata is unavailable | The operation is allowed and the policy-read failure counter increases. |
| Ring buffer or bounded state is full | Events or correlation state may be lost; counters report the loss. |
| Server is unavailable | Alerts remain in the bounded local queue and replay after reconnect. Oldest alerts are evicted when its configured limit is reached. |
| Agent or server is stopped | Collection or delivery stops. The dashboard eventually reports the agent offline if the server remains available. |
| BPF link disappears or changes | The loader reports the affected sensor and link, exits nonzero, and relies on systemd restart to reattach all sensors. |
| Host clock changes | Kernel ordering still uses monotonic time. Each queued alert carries its mapped wall time and sampling uncertainty; external clock accuracy is not guaranteed. |

## Known blind spots

- File LSM records represent attempts or security checks, not completed syscall
  outcomes. A file alert alone does not prove the operation succeeded.
- Network coverage currently includes IPv4/IPv6 bind, connect, and accept.
  Packet contents, DNS, Unix sockets, and complete flow telemetry are absent.
- Process command lines and paths may be truncated or unavailable; alerts expose
  capture state rather than inventing missing values.
- Activity before sensor attachment, in unsupported kernel paths, or lost under
  overload cannot be reconstructed.
- Container, cgroup, and PID-namespace identity is not yet attached to events.
- There is no general file blocking, network blocking, quarantine, host
  isolation, or safe automated process-kill response in this beta.
- Root compromise, kernel compromise, boot-chain compromise, and offline disk
  modification can bypass or disable the agent.
- Agent tokens do not provide mutual TLS or hardware-backed endpoint identity.
  A stolen token and host identity can impersonate that endpoint until revoked.
- Detection depends on the installed rules. Unknown behavior, weak rules, and
  false negatives remain possible; an alert is evidence, not proof of malware.

## Beta malware testing requirements

Run malware only in a dedicated VM with a snapshot and an isolated or
controlled network. Do not use a workstation, production server, shared host,
or network containing credentials and valuable data. Confirm BPF LSM support,
run the root-only live sensor and blocking suites on the target kernel, verify
the dashboard heartbeat, and keep enforcement limited to rules already tested
against normal executables.

After each test, record sensor health, queue loss, capture failures, matched
evidence, and whether the expected operation was observed or blocked. Restore
the VM snapshot when the sample may have gained persistence or root access.

## Work required before a production claim

The project TODO tracks the remaining controls. The most important security
work is independent protection of the tamper monitor, mutual endpoint
authentication, TLS deployment guidance, event-schema compatibility, broader
response safety, resource-limit testing, supported-kernel documentation, and
validation against benign and attack-like workloads.
