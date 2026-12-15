#!/usr/bin/env python3
"""Run with sudo: verify both sensors in one collector and clean shutdown."""
import os
from pathlib import Path
import re
import signal
import shutil
import socket
import subprocess
import tempfile
import time

from process_memory_live import exercise_memory

from builtin_rules import builtin_source

ROOT = Path(__file__).resolve().parents[1]
FIELD = re.compile(r"([A-Z_]+)=\[([^]]*)\]")


def compact_records(records, child_pid, staged_path):
    selected = []
    for line in records:
        values = dict(FIELD.findall(line))
        if (values.get("TGID") == str(child_pid) or
                values.get("PATH") == str(staged_path) or
                values.get("FILE") == str(staged_path)):
            selected.append((line.split(" ", 1)[0], {
                key: values[key] for key in (
                    "MONOTONIC_NS", "TGID", "PROCESS_START_NS", "CAPTURE_ERRORS",
                    "PRIOR_LSM_RET", "INODE", "DEV", "EXE_INODE", "EXE_DEV", "FILE",
                ) if key in values
            }))
    return selected


def memory_exec_network_child(host, port):
    pid = os.fork()
    if pid == 0:
        try:
            fd = os.memfd_create("gateguardian-cross-sensor",
                                 os.MFD_CLOEXEC | getattr(os, "MFD_EXEC", 0x10))
            with open("/bin/bash", "rb") as source:
                with os.fdopen(os.dup(fd), "wb") as target:
                    shutil.copyfileobj(source, target)
            command = f"sleep 0.2; : > /dev/tcp/{host}/{port}"
            os.execve(fd, ["memfd-bash", "-c", command], os.environ)
        except BaseException:
            os._exit(99)
    return pid


def main():
    if os.geteuid() != 0:
        raise SystemExit("Run this check with sudo")
    with tempfile.TemporaryDirectory(prefix="gateguardian-unified-") as directory:
        directory = Path(directory)
        with (directory / "events").open("w+") as events, (directory / "stats").open("w+") as stats:
            pack, key, public_key = (directory / name for name in ("test.ggp", "key", "public"))
            tool = ROOT / "agent/rules/ggrpack"
            source = directory / "builtin.ggr"
            source.write_text(builtin_source(), encoding="utf-8")
            subprocess.run([tool, "keygen", key, public_key], check=True)
            subprocess.run([tool, "sign", source, pack, key,
                            "unified-test", "1", "GateGuardian", time.strftime("%Y-%m-%d")],
                           check=True)
            monitor = subprocess.Popen([ROOT / "agent/loader/loader",
                                        "--rule-pack", pack, "--rule-public-key", public_key,
                                        "--rule-revision-state", directory / "revision"],
                                       cwd=ROOT, stdout=events, stderr=stats)
            try:
                deadline = time.monotonic() + 10
                while True:
                    stats.seek(0)
                    diagnostics = stats.read()
                    if ("GateGuardian file monitor:" in diagnostics and
                            "GateGuardian process monitor:" in diagnostics and
                            "GateGuardian network monitor:" in diagnostics):
                        break
                    if monitor.poll() is not None or time.monotonic() >= deadline:
                        raise RuntimeError(f"Collector did not start: {diagnostics}")
                    time.sleep(0.05)
                target = directory / "sample"
                target.write_text("owned test file\n")
                # The first miss creates a proc snapshot. Generate later work
                # after the collector can establish its safe time boundary.
                time.sleep(0.1)
                target.read_text()
                target.unlink()
                staged_executable = directory / "staged-executable"
                shutil.copyfile("/usr/bin/true", staged_executable)
                staged_executable.chmod(0o755)
                child = subprocess.Popen([str(staged_executable)])
                assert child.wait(timeout=5) == 0

                # Explicit executable-memory activity followed by a connection.
                exercise_memory()
                memory_server = socket.socket()
                memory_server.bind(("127.0.0.1", 0))
                memory_server.listen(1)
                memory_server.settimeout(5)
                memory_client = socket.socket()
                memory_client.connect(memory_server.getsockname())
                memory_accepted, _ = memory_server.accept()
                memory_accepted.close()
                memory_client.close()
                memory_server.close()

                # Anonymous memory-backed exec followed by a connection.
                server = socket.socket()
                server.bind(("127.0.0.1", 0))
                server.listen(1)
                server.settimeout(5)
                host, port = server.getsockname()
                network_child_pid = memory_exec_network_child(host, port)
                accepted, _ = server.accept()
                accepted.close()
                server.close()
                _, network_status = os.waitpid(network_child_pid, 0)
                assert network_status == 0, f"Memory-exec network child failed: {network_status}"
                # Keep the loader alive through its five-second BPF link audit.
                time.sleep(5.2)
            finally:
                if monitor.poll() is None:
                    monitor.send_signal(signal.SIGTERM)
                    try:
                        monitor.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        monitor.kill()
                        monitor.wait()
                stats.seek(0)
                diagnostics = stats.read()
            assert monitor.returncode == 0, diagnostics
            events.seek(0)
            records = events.read().splitlines()
            assert any(line.startswith("OPEN ") and f"TGID=[{os.getpid()}]" in line
                       and str(target) in line for line in records), "Missing file event"
            assert any(line.startswith("EXEC ") and f"TGID=[{child.pid}]" in line
                       for line in records), "Missing process event"
            assert any(line.startswith("CHMOD ATTEMPT ") and
                       f"TGID=[{os.getpid()}]" in line and str(staged_executable) in line
                       for line in records), "Missing staged executable chmod telemetry"
            file_exec_alerts = [line for line in records
                                if line.startswith("ALERT RULE=[FILE_CHANGE_THEN_EXEC]")]
            staged_records = compact_records(records, child.pid, staged_executable)
            assert any(f"TGID=[{child.pid}]" in line and
                       "SEQUENCE_STEPS=[2]" in line
                       for line in file_exec_alerts), (
                           "Missing file-change/exec correlation alert\n"
                           f"Correlation alerts: {file_exec_alerts}\n"
                           f"Staged executable records: {staged_records}\n"
                           f"Diagnostics: {diagnostics}"
                       )
            assert any(line.startswith("CONNECT ") and f"TGID=[{network_child_pid}]" in line
                       for line in records), "Missing network event"
            assert any(line.startswith("CONNECT ") and f"TGID=[{network_child_pid}]" in line and
                       "ENRICHED=[1]" in line and "PROCESS_EXE_NAME=[" in line
                       for line in records), "Missing process-enriched network event"
            assert any(f"TGID=[{os.getpid()}]" in line and "ENRICHED=[1]" in line and
                       "ENRICHMENT_SOURCE=[proc]" in line and "PROCESS_EXE=[" in line
                       for line in records), "Missing proc-bootstrap enrichment"
            assert any(line.startswith("ALERT RULE=[MEMORY_EXEC_THEN_NETWORK]") and
                       f"TGID=[{network_child_pid}]" in line and
                       "SEQUENCE_STEPS=[2]" in line
                       for line in records), "Missing anonymous-exec/network alert"
            assert "File telemetry totals:" in diagnostics, diagnostics
            assert "Process telemetry totals:" in diagnostics, diagnostics
            assert "Network telemetry totals:" in diagnostics, diagnostics
            assert "Sensor integrity failure:" not in diagnostics, diagnostics
            print("PASS: unified sensors, proc bootstrap, cross-sensor alerts, and clean shutdown")
            print(diagnostics.strip())


if __name__ == "__main__":
    main()
