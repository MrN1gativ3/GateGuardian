# GateGuardian Ubuntu beta

This beta is intended for a dedicated Ubuntu test machine or VM. It runs the
file, process, and network sensors, evaluates GGR rules, forwards alerts and
health locally, and serves the dashboard on `127.0.0.1:3000`.

## Requirements

- Ubuntu with a kernel that provides BTF, ring buffers, and BPF LSM support
- x86_64 (the first beta target)
- Clang/LLVM, GCC, make, libbpf, libelf, zlib, OpenSSL development files
- Python 3
- Node.js 22 or newer and npm
- systemd

Install build dependencies on Ubuntu:

```sh
sudo apt update
sudo apt install -y build-essential clang llvm libbpf-dev libelf-dev \
  zlib1g-dev libssl-dev bpftool python3 nodejs npm
node --version  # must be v22 or newer
```

Confirm that BPF LSM is active:

```sh
cat /sys/kernel/security/lsm
```

If that list does not contain `bpf`, edit `/etc/default/grub` and append `bpf`
to the existing ordered LSM list in `GRUB_CMDLINE_LINUX_DEFAULT`. Preserve the
LSMs already enabled. For a standard Ubuntu installation, the added kernel
argument commonly looks like:

```text
lsm=landlock,lockdown,yama,integrity,apparmor,bpf
```

Then apply the bootloader change and reboot:

```sh
sudo update-grub
sudo reboot
```

After rebooting, run `cat /sys/kernel/security/lsm` again and confirm that it
contains `bpf` before installing GateGuardian.

## Build and install

```sh
./scripts/build-beta.sh
./deploy/install-ubuntu.sh --check
sudo ./deploy/install-ubuntu.sh
```

`--check` runs without root and does not modify the machine. It verifies the
Ubuntu release, architecture, kernel BTF and BPF LSM support, required commands
and loader libraries, Node.js version, archive checksum, and bundle layout.

For a non-interactive install, provide the initial password without writing it
to a project file:

```sh
sudo GG_ADMIN_PASSWORD='a-long-test-password' ./deploy/install-ubuntu.sh
```

Open `http://127.0.0.1:3000` and sign in as `admin`. The installer creates a
unique local agent token, stores it in the root-only agent configuration, and
starts both services.

Useful commands:

```sh
sudo gateguardianctl status
sudo gateguardianctl logs
sudo gateguardianctl follow
sudo gateguardianctl restart
```

Configuration is under `/etc/gateguardian`. Runtime data is under
`/var/lib/gateguardian`. Versioned application files are under
`/opt/gateguardian/releases`; `current` selects the active release.

The agent keeps up to 4,096 unsent alerts in
`/var/lib/gateguardian/agent/alerts.db` and replays them after the local server
recovers. Change `GG_QUEUE_MAX_ALERTS` in `agent.env` if testing requires a
different disk bound; discarded oldest records are reported as drops. The
agent detail page shows queue depth and cumulative file, process, network,
detection, and enrichment counters. Matched alerts are written to the outbox
before collection continues, so an abrupt agent stop does not leave them only
in memory.

Configure all three signed-pack settings in `agent.env` to activate a policy.
Without a pack the agent collects telemetry with zero active GGR rules. After
changing configuration, restart the agent:

```sh
sudo systemctl restart gateguardian-agent
```

## Remove or reset

```sh
sudo ./deploy/uninstall-ubuntu.sh          # preserve configuration and data
sudo ./deploy/uninstall-ubuntu.sh --purge  # remove everything
```

## Test boundary

Read the [beta threat model](threat-model.md) before running malware.

Use an isolated VM and keep a snapshot. This beta has verified telemetry,
rule evaluation, process-exec blocking, signed packs, rollback protection,
local alert ingest, and dashboard viewing. Only the initial process-exec rule
profile and anonymous-memory execution policy enforce blocks. File and network
rules currently alert without blocking. The root-only live suites should be run
on the target kernel before malware testing.
