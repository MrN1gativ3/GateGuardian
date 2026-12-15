# GateGuardian Rule Language V1 Design

**Author:** GateGuardian Project  
**Created:** 2026-10-06  
**Modified:** 2026-10-06  
**Status:** V1 implementation reference  
**Canonical extension:** `.ggr`

Validate one or more rule files before activation:

```text
agent/rules/ggrcheck rules/builtin/*.ggr rules/examples/file.ggr
```

## Goal

GGR is a small detection language for Linux file, process, and network activity. Rules describe useful security behavior while GateGuardian keeps kernel identifiers, sensor layouts, correlation keys, and retention policy internal.

## Decisions

- A rule has exactly one `Metadata`, one `Match`, zero or more `Exclude`, zero or more ordered `Next`, and one `Action` block.
- Different attributes in a block are AND. A value list is OR.
- Repeated attributes are invalid; authors use a list instead.
- `*` is the only wildcard in V1. Matching is case-sensitive and covers the whole value. `*` matches zero or more characters, including `/` in path values.
- Wildcard IP values use four IPv4 octets. Each octet is `0` to `255` or `*`,
  for example `10.10.10.*`. Exact IPv6 values are supported.
- `operation = ["a" && "b"]` is valid only for `operation`. It requires all listed operations for the same internal object/context in any order. Retention is bounded by the agent, not rule syntax.
- Multiple `Exclude` blocks are OR groups. Fields inside one exclusion are AND. An unavailable field cannot satisfy an exclusion.
- `Next` blocks are mandatory ordered stages. All must match. The agent uses bounded internal state and stable private identities to relate stages.
- `alert` and `block` are independent actions. Blocking is valid only where a synchronous kernel enforcement hook can decide the final operation. The compiler rejects unsupported blocking rather than claiming a completed operation was blocked.
- Metadata never changes matching.
- Unknown or unavailable event fields do not match.

## Grammar

```ebnf
pack          = "version", "1", ";", rule, { rule } ;
rule          = "rule", identifier, "{",
                metadata, match, { exclude | next }, action,
                "}" ;
metadata      = "Metadata", "{",
                "id", string, ";",
                "author", string, ";",
                "severity", severity, ";",
                "confidence", confidence, ";",
                "mitre", string_list, ";",
                "}" ;
match         = "Match", event_class, predicate_block ;
exclude       = "Exclude", event_class, predicate_block ;
next          = "Next", event_class, predicate_block ;
predicate_block = "{", predicate, { predicate }, "}" ;
predicate     = attribute, "=", value, ";" ;
value         = scalar | list | operation_all_list ;
list          = "[", scalar, { ",", scalar }, "]" ;
operation_all_list = "[", string, "&&", string,
                     { "&&", string }, "]" ;
action        = "Action", "{", action_name, ";",
                [ action_name, ";" ], "}" ;
event_class   = "file" | "process" | "network" ;
severity      = "info" | "low" | "medium" | "high" | "critical" ;
confidence    = "low" | "medium" | "high" ;
action_name   = "alert" | "block" ;
scalar        = string | integer | boolean ;
string_list   = "[", string, { ",", string }, "]" ;
boolean       = "true" | "false" ;
```

Comments begin with `#` and continue to the end of the line. Keywords and values are case-sensitive. Rule names contain ASCII letters, digits, and underscores, and cannot begin with a digit.

## Keywords

`version`, `rule`, `Metadata`, `Match`, `Exclude`, `Next`, `Action`, `file`, `process`, `network`, `id`, `author`, `severity`, `confidence`, `mitre`, `operation`, `alert`, `block`, `true`, and `false`.

## Public attributes

### File

| Attribute | Type | Meaning |
|---|---|---|
| `file.name` | string | Basename of the affected file |
| `file.path` | path | Full observed path of the affected file |
| `file.owner` | string | Username owning the affected file when reliably available |
| `file.executable` | boolean | Whether the observed mode is executable |
| `process.name` | string | Name of the responsible process |
| `process.path` | path | Executable path of the responsible process |
| `process.command_line` | string | Command line of the responsible process |
| `process.user` | string | Username running the responsible process |
| `operation` | enum | File operation |

### Process

| Attribute | Type | Meaning |
|---|---|---|
| `process.name` | string | Executable basename |
| `process.path` | path | Full executable path |
| `process.command_line` | string | Command line with argument boundaries rendered as spaces |
| `process.parent_name` | string | Parent executable basename |
| `process.parent_path` | path | Parent executable path |
| `process.user` | string | Username running the process |
| `operation` | enum | Process operation |

### Network

| Attribute | Type | Meaning |
|---|---|---|
| `network.protocol` | enum | `tcp` or `udp` |
| `network.source_ip` | ip | Local IP for bind, remote peer IP for accept |
| `network.source_port` | integer | Local port for bind, remote peer port for accept |
| `network.destination_ip` | ip | Remote IP for connect |
| `network.destination_port` | integer | Remote port for connect |
| `process.name` | string | Name of the responsible process |
| `process.path` | path | Executable path of the responsible process |
| `process.command_line` | string | Command line of the responsible process |
| `process.user` | string | Username running the responsible process |
| `operation` | enum | Network operation |

Direction is expressed by `operation`: `connect` is outbound, while `bind` and `accept` describe inbound socket activity. Source and destination fields are operation-specific and unavailable when the sensor did not observe that endpoint role.

## Operations

- File: `open`, `read`, `write`, `create`, `delete`, `rename`, `link`, `symlink`, `mkdir`, `rmdir`, `chmod`, `chown`, `truncate`.
- Process: `fork`, `exec`, `exit`, `ptrace`, `process_vm_write`, `mmap`, `mprotect`, `pkey_mprotect`, `munmap`.
- Network: `connect`, `bind`, `accept`.

## Matching and correlation

```ggr
Match process {
    process.name = ["bash", "sh"];
    process.command_line = "*curl*";
    operation = "exec";
}
```

The name list is OR. The command line and operation are AND with it. Duplicate fields are rejected.

```ggr
operation = ["create" && "write"];
```

This is an unordered, same-context operation set. It cannot be used on any other attribute. Duplicate operations and mixed comma/`&&` lists are invalid.

`Next` means ordered behavior: `Match A`, then related `Next B`, then related `Next C`. GateGuardian may internally use a process birth identity, file identity, process lineage, socket ownership, or event context. These identifiers are never public. State has agent-defined time and capacity limits; eviction is reported as telemetry.

## Exclusions

```ggr
Exclude file {
    process.name = "systemctl";
    file.path = "/etc/systemd/system/*";
}
```

Both predicates must match to suppress the rule. A second `Exclude` block is another alternative suppression group. Exclusions may target a stage's event class and are evaluated against that stage's event.

## Actions

```ggr
Action {
    alert;
    block;
}
```

At least one unique action is required. `alert` emits a detection after the final stage. `block` requests that a synchronous kernel policy hook deny the operation.

The first enforcement profile is deliberately narrow: a standalone `Match process` rule with `operation = "exec"`, no `Next` or `Exclude` blocks, and optional `process.name`, `process.path`, and `process.user` predicates. Kernel strings may use exact matching or one trailing `*` for prefix matching. The compiler rejects every other blocking shape until its kernel backend exists.

Execution blocking compares `process.path` and `process.name` with the kernel-resolved executable path, so relative paths, symlink aliases, scripts, and descriptor-based execution cannot change the identity used by the rule. If that identity cannot be read for a path-dependent deny rule, enforcement fails closed and records a policy read failure.

The compiler converts supported block rules into a bounded policy table. The
loader writes every rule before atomically publishing the active count to the
process exec LSM hook. Rules outside this profile fail compilation and cannot be
presented as active policy. After activation, the loader freezes the kernel
policy maps against further userspace writes.

## Metadata and MITRE

All five metadata fields are required. `id` starts with `GGR-`, contains one or
more uppercase letter/digit segments, and ends with at least four digits, such
as `GGR-FILE-0001` or `GGR-EXAMPLE-NET-0001`. IDs must be unique in a pack.
`author` must be non-empty UTF-8. MITRE entries must match `T` followed by four
digits with an optional three-digit sub-technique, for example `T1059.004`. The
V1 compiler validates this canonical syntax. Catalog existence checks require a
versioned bundled ATT&CK catalog and remain pending. MITRE metadata does not
enter the predicate tree.

User fields use Linux account names. At activation, a locally known name is
normalized to its UID. A valid name absent from that host produces a warning and
cannot match there until the rule is recompiled after the account exists.

## Types and validation

The public types are string, integer, boolean, path, IP, enum, and homogeneous list. The compiler rejects:

- unknown blocks, attributes, operations, actions, enum values, and malformed MITRE IDs;
- attributes outside their allowed event class;
- empty lists, mixed-type lists, duplicate list values, and duplicate attributes;
- wildcards on integers or booleans;
- invalid IPs, ports outside `1..65535`, and invalid usernames;
- `&&` outside `operation`, fewer than two `&&` operations, or mixed `,` and `&&`;
- missing required blocks or metadata, duplicate IDs/names, `Next` before `Match`, and blocks after `Action`;
- `block` outside the supported standalone process-exec profile;
- command-line, parent, non-prefix wildcard, exclusion, or `Next` predicates in a blocking rule.

## Examples

The examples use alert-only actions unless a supported enforcement hook is explicitly required.

### Six file rules

```ggr
version 1;
rule SYSTEMD_UNIT_CHANGE {
 Metadata { id "GGR-FILE-0001"; author "GateGuardian"; severity high; confidence high; mitre ["T1543.002"]; }
 Match file { file.name = "*.service"; file.path = "/etc/systemd/system/*"; operation = ["create", "write", "rename"]; }
 Exclude file { process.name = "systemctl"; }
 Action { alert; }
}
rule SSH_AUTHORIZED_KEYS_CHANGE {
 Metadata { id "GGR-FILE-0002"; author "GateGuardian"; severity high; confidence high; mitre ["T1098.004"]; }
 Match file { file.name = "authorized_keys"; file.path = "/home/*/.ssh/*"; operation = ["create", "write"]; }
 Action { alert; }
}
rule LD_PRELOAD_CHANGE {
 Metadata { id "GGR-FILE-0003"; author "GateGuardian"; severity critical; confidence high; mitre ["T1574.006"]; }
 Match file { file.path = "/etc/ld.so.preload"; operation = ["create", "write", "rename"]; }
 Action { alert; }
}
rule CRON_PERSISTENCE {
 Metadata { id "GGR-FILE-0004"; author "GateGuardian"; severity high; confidence high; mitre ["T1053.003"]; }
 Match file { file.path = ["/etc/crontab", "/etc/cron.d/*"]; operation = ["create", "write", "rename"]; }
 Action { alert; }
}
rule SUSPICIOUS_TMP_EXECUTABLE {
 Metadata { id "GGR-FILE-0005"; author "GateGuardian"; severity medium; confidence medium; mitre ["T1204.002"]; }
 Match file { file.path = ["/tmp/*", "/dev/shm/*"]; file.executable = true; operation = ["create", "chmod"]; }
 Action { alert; }
}
rule SHELL_PROFILE_CHANGE {
 Metadata { id "GGR-FILE-0006"; author "GateGuardian"; severity medium; confidence medium; mitre ["T1546.004"]; }
 Match file { file.name = [".bashrc", ".profile", ".zshrc"]; operation = ["create", "write"]; }
 Action { alert; }
}
```

### Six process rules

```ggr
version 1;
rule SHELL_DOWNLOAD_EXEC {
 Metadata { id "GGR-PROC-0001"; author "GateGuardian"; severity high; confidence high; mitre ["T1059.004", "T1105"]; }
 Match process { process.name = ["bash", "sh"]; process.command_line = "*curl*"; operation = "exec"; }
 Action { alert; }
}
rule TMP_EXECUTION {
 Metadata { id "GGR-PROC-0002"; author "GateGuardian"; severity high; confidence medium; mitre ["T1204.002"]; }
 Match process { process.path = ["/tmp/*", "/dev/shm/*"]; operation = "exec"; }
 Action { alert; }
}
rule NETCAT_SHELL {
 Metadata { id "GGR-PROC-0003"; author "GateGuardian"; severity critical; confidence high; mitre ["T1059.004"]; }
 Match process { process.name = ["nc", "ncat", "netcat"]; process.command_line = "*-e*"; operation = "exec"; }
 Action { alert; }
}
rule PYTHON_DOWNLOAD {
 Metadata { id "GGR-PROC-0004"; author "GateGuardian"; severity high; confidence medium; mitre ["T1059.006", "T1105"]; }
 Match process { process.name = ["python", "python3"]; process.command_line = "*urlopen*"; operation = "exec"; }
 Action { alert; }
}
rule SHELL_FROM_WEB_USER {
 Metadata { id "GGR-PROC-0005"; author "GateGuardian"; severity high; confidence medium; mitre ["T1059.004"]; }
 Match process { process.name = ["bash", "sh"]; process.user = ["www-data", "apache", "nginx"]; operation = "exec"; }
 Action { alert; }
}
rule SUSPICIOUS_PTRACE {
 Metadata { id "GGR-PROC-0006"; author "GateGuardian"; severity high; confidence medium; mitre ["T1055"]; }
 Match process { process.name = ["gdb", "strace"]; operation = "ptrace"; }
 Action { alert; }
}
```

### Six network rules

```ggr
version 1;
rule SHELL_OUTBOUND_CONNECTION {
 Metadata { id "GGR-NET-0001"; author "GateGuardian"; severity high; confidence high; mitre ["T1059.004", "T1071"]; }
 Match network { process.name = ["bash", "sh"]; network.protocol = "tcp"; operation = "connect"; }
 Action { alert; }
}
rule SUSPICIOUS_ADMIN_PORT {
 Metadata { id "GGR-NET-0002"; author "GateGuardian"; severity medium; confidence medium; mitre ["T1021"]; }
 Match network { network.destination_port = [22, 3389, 5900]; operation = "connect"; }
 Action { alert; }
}
rule DNS_TOOL_CONNECTION {
 Metadata { id "GGR-NET-0003"; author "GateGuardian"; severity medium; confidence medium; mitre ["T1071.004"]; }
 Match network { process.name = ["dig", "nslookup"]; network.destination_port = 53; operation = "connect"; }
 Action { alert; }
}
rule TEMP_BINARY_NETWORK {
 Metadata { id "GGR-NET-0004"; author "GateGuardian"; severity high; confidence high; mitre ["T1071"]; }
 Match network { process.path = ["/tmp/*", "/dev/shm/*"]; operation = "connect"; }
 Action { alert; }
}
rule PUBLIC_BIND {
 Metadata { id "GGR-NET-0005"; author "GateGuardian"; severity medium; confidence medium; mitre ["T1043"]; }
 Match network { network.source_ip = ["0.0.0.0", "::"]; operation = "bind"; }
 Action { alert; }
}
rule SHELL_HIGH_PORT {
 Metadata { id "GGR-NET-0006"; author "GateGuardian"; severity high; confidence medium; mitre ["T1571"]; }
 Match network { process.name = ["bash", "sh"]; network.destination_port = [4444, 5555, 8081]; operation = "connect"; }
 Action { alert; }
}
```

### Six multi-event rules

```ggr
version 1;
rule TEMP_CREATE_EXEC_CONNECT {
 Metadata { id "GGR-CORR-0001"; author "GateGuardian"; severity critical; confidence high; mitre ["T1105", "T1204.002", "T1071"]; }
 Match file { file.path = "/tmp/*"; operation = "create"; }
 Next process { process.path = "/tmp/*"; operation = "exec"; }
 Next network { operation = "connect"; }
 Action { alert; }
}
rule SYSTEMCTL_THEN_SERVICE_WRITE {
 Metadata { id "GGR-CORR-0002"; author "GateGuardian"; severity high; confidence high; mitre ["T1543.002"]; }
 Match process { process.name = "systemctl"; operation = "exec"; }
 Next file { file.name = "*.service"; operation = "write"; }
 Action { alert; }
}
rule DOWNLOAD_THEN_EXEC {
 Metadata { id "GGR-CORR-0003"; author "GateGuardian"; severity high; confidence high; mitre ["T1105", "T1204.002"]; }
 Match network { process.name = ["curl", "wget"]; operation = "connect"; }
 Next file { file.path = ["/tmp/*", "/dev/shm/*"]; operation = "write"; }
 Next process { process.path = ["/tmp/*", "/dev/shm/*"]; operation = "exec"; }
 Action { alert; }
}
rule PROFILE_WRITE_THEN_SHELL {
 Metadata { id "GGR-CORR-0004"; author "GateGuardian"; severity high; confidence medium; mitre ["T1546.004", "T1059.004"]; }
 Match file { file.name = [".bashrc", ".profile", ".zshrc"]; operation = "write"; }
 Next process { process.name = ["bash", "sh", "zsh"]; operation = "exec"; }
 Action { alert; }
}
rule PROCESS_ACCESS_THEN_CONNECT {
 Metadata { id "GGR-CORR-0005"; author "GateGuardian"; severity critical; confidence medium; mitre ["T1055", "T1071"]; }
 Match process { operation = "ptrace"; }
 Next network { operation = "connect"; }
 Action { alert; }
}
rule SCRIPT_WRITE_EXEC_CONNECT {
 Metadata { id "GGR-CORR-0006"; author "GateGuardian"; severity critical; confidence high; mitre ["T1059", "T1071"]; }
 Match file { file.name = "*.sh"; operation = ["create" && "write"]; }
 Next process { process.name = ["bash", "sh"]; operation = "exec"; }
 Next network { operation = "connect"; }
 Action { alert; }
}
```

## Invalid examples

```ggr
network.destination_port = "*.com";       # integer required
file.owner = 443;                          # username required
file.name = ["a" && "b"];                # && is operation-only
operation = ["create", "write" && "read"]; # mixed list operators
process.pid = 1;                           # field is private
event.outcome = "success";                 # field is not public
network.destination_ip = "999.1.1.1";     # invalid IP
network.destination_port = 70000;          # invalid port
```

## Explicitly excluded from V1

`pid`, `tgid`, `ppid`, inode and device identifiers, file descriptors, socket descriptors, kernel pointers, namespace IDs, process start times, raw executable identifiers, `old_path`, `new_path`, symlink targets, file extension/hidden/directory/mode/type shortcuts, `event.outcome`, success/failure/attempt/blocked predicates, semantic internal/external/loopback network flags, regex, variables, user-defined correlation keys, and user-defined time windows.

## Deferred to V2

- Regex and richer wildcard operators, only with measured rule demand.
- Optional and branching behavioral stages.
- Counts, thresholds, aggregation, absence rules, and rate detection.
- Explicit reusable value sets and rule imports.
- DNS, TLS, HTTP, container, namespace, and package metadata.
- Rule-level correlation windows and tuning controls.
- Platform catalog pinning and migration helpers for future language versions.
- MITRE technique existence checks against a pinned, bundled ATT&CK catalog.
