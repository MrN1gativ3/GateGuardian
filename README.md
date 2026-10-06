<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/logo_mark_dark.png">
  <source media="(prefers-color-scheme: light)" srcset="assets/logo_mark_light.png">
  <img src="assets/logo_mark_light.png" alt="GateGuardian shield logo" width="260">
</picture>

# GateGuardian

[![YouTube](https://img.shields.io/badge/YouTube-@mrn1gativ3-FF0000?style=for-the-badge&logo=youtube&logoColor=white)](https://www.youtube.com/@mrn1gativ3)
[![Twitch](https://img.shields.io/badge/Twitch-n1gativ3-9146FF?style=for-the-badge&logo=twitch&logoColor=white)](https://www.twitch.tv/n1gativ3)

</div>

GateGuardian is a Linux Endpoint Detection and Response (EDR) project built using eBPF and libbpf.
The project is focused on collecting low-level Linux system telemetry and using that telemetry to detect suspicious and malicious behavior.

## 📺 Follow the Development

I stream the development of GateGuardian live — come watch the code being written, ask questions, and help shape the project.

- YouTube: https://www.youtube.com/@mrn1gativ3
- Twitch: https://www.twitch.tv/n1gativ3

## Status & Planned

🚧 Status: Under active development.

GateGuardian is currently focused on building the core telemetry and event collection layer. Detection, correlation, and response capabilities are being developed incrementally.

**Current state:**

- eBPF-based sensor
- libbpf loader
- Ring buffer event transport
- Process monitoring  **✅Done**
  - fork, exec, exit, credentials, and thread lifecycle
  - executable-memory and process-access activity
  - optional anonymous-memory execution blocking
- File monitoring  **✅Done**
  - open, read, write, create, delete, rename
  - hard link, symbolic link
  - mkdir / rmdir, chmod / chown
- Network monitoring  **✅Core complete**
  - IPv4 / IPv6 bind, connect, and accept
  - TCP / UDP protocol
- Unified collector and event normalization  **✅Done**
- Process identity enrichment  **✅Core complete**
- Detection engine  **✅Done**
  - file, process, and network detection
  - exclusions and operation matching
- Correlation engine  **✅Done**
  - ordered cross-sensor detection
  - bounded correlation state
- GGR rule language  **✅Core complete**
  - rule validation and compilation
  - 14 default detection rules
  - signed rule packs and rollback protection
- Alerting  **✅Done**
- Response  **⏳Limited**
  - optional anonymous-memory execution policy
  - GGR process execution blocking
- Central server and dashboard  **🚧Early prototype**
  - agent health and alert ingest
  - fleet and alert views
- Ubuntu local beta  **🚧Ready for target testing**
  - build, install, configuration, service, and removal scripts
  - local alert forwarding and dashboard

**Planned:**

- Syscall monitoring
- Network traffic and DNS visibility
- Broader detection coverage
- General response actions
- Process tree
- Event storage
- Single-node deployment
- Multi-node deployment
- Centralized management

## Build & Run

🚧 **Coming soon.** Build and run instructions will be added once GateGuardian reaches a stage where it can actually be used end to end — until then, treat this repository as a work in progress rather than something you can deploy.

## License

Released under the [GNU General Public License v2.0](LICENSE).
