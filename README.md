# GateGuardian 
GateGuardian is a Linux Endpoint Detection and Response (EDR) project built using eBPF and libbpf.
The project is focused on collecting low-level Linux system telemetry and using that telemetry to detect suspicious and malicious behavior.

🚧 Status: Under active development 

GateGuardian is currently focused on building the core telemetry and event collection layer. Detection, correlation, and response capabilities are being developed incrementally.

- eBPF-based sensor
- libbpf loader
- Ring buffer event transport
- Process monitoring — **⏳in progress**
- File monitoring — **✅Done**
  - open
  - read
  - write
  - create
  - delete
  - rename
  - hard link
  - symbolic link
  - mkdir / rmdir
  - chmod / chown

## Planned

- Syscall monitoring
- Network monitoring
- Event correlation
- Detection engine
- Rule engine
- Alerting
- Blocking / response
- Process tree
- Event storage
- Single-node deployment
- Multi-node deployment
- Centralized management

## Status

GateGuardian is under active development and is **not production-ready**.lopment and is not production-ready.
