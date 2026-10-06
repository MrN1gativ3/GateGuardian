#!/usr/bin/env python3
"""Run the eBPF loader and send alerts/health to a GateGuardian server."""

from __future__ import annotations

import json
import os
import queue
import re
import selectors
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path


ALERT_PREFIXES = ("ALERT ", "RULE_MATCH ")
STAT_VALUE = re.compile(r"\b(buffer_full|capture_failures|tracking_failures|"
                        r"syscall_tracking_failures|unmatched_exits|"
                        r"syscall_unmatched_exits)=(\d+)")


def required(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise ValueError(f"{name} is required")
    return value


def boot_id() -> str:
    return Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip()


def loader_command() -> list[str]:
    command = [os.environ.get("GG_LOADER", "/opt/gateguardian/agent/loader")]
    if os.environ.get("GG_RAW_EVENTS", "0") != "1":
        command.append("--alerts-only")
    for option, variable, default in [
        ("--file-object", "GG_FILE_OBJECT", "/opt/gateguardian/agent/file.bpf.o"),
        ("--process-object", "GG_PROCESS_OBJECT", "/opt/gateguardian/agent/process.bpf.o"),
        ("--network-object", "GG_NETWORK_OBJECT", "/opt/gateguardian/agent/network.bpf.o"),
    ]:
        command.extend([option, os.environ.get(variable, default)])
    if os.environ.get("GG_BLOCK_MEMORY_EXEC", "0") == "1":
        command.append("--block-memory-exec")
    pack = os.environ.get("GG_RULE_PACK", "").strip()
    key = os.environ.get("GG_RULE_PUBLIC_KEY", "").strip()
    state = os.environ.get("GG_RULE_REVISION_STATE", "").strip()
    if any((pack, key, state)):
        if not all((pack, key, state)):
            raise ValueError("GG_RULE_PACK, GG_RULE_PUBLIC_KEY, and GG_RULE_REVISION_STATE must be set together")
        command.extend(["--rule-pack", pack, "--rule-public-key", key,
                        "--rule-revision-state", state])
    return command


class Reporter:
    def __init__(self, server: str, token: str, host_id: str, hostname: str,
                 boot: str, loader: subprocess.Popen[str]):
        self.server = server.rstrip("/")
        self.token = token
        self.host_id = host_id
        self.hostname = hostname
        self.boot = boot
        self.loader = loader
        self.alerts: queue.Queue[str] = queue.Queue(maxsize=4096)
        self.stop = threading.Event()
        self.started = time.monotonic()
        self.last_cpu_at = self.started
        self.last_cpu_ticks: int | None = None
        self.output_records = 0
        self.dropped_alerts = 0
        self.sensor_drops: dict[str, int] = {}
        self.last_error = ""
        self.lock = threading.Lock()

    def resources(self) -> tuple[float, int]:
        ticks = 0
        rss = 0
        for pid in (os.getpid(), self.loader.pid):
            try:
                fields = Path(f"/proc/{pid}/stat").read_text().split()
                ticks += int(fields[13]) + int(fields[14])
                for line in Path(f"/proc/{pid}/status").read_text().splitlines():
                    if line.startswith("VmRSS:"):
                        rss += int(line.split()[1]) * 1024
                        break
            except (OSError, ValueError, IndexError):
                continue
        now = time.monotonic()
        cpu = 0.0
        if self.last_cpu_ticks is not None and now > self.last_cpu_at:
            cpu = ((ticks - self.last_cpu_ticks) / os.sysconf("SC_CLK_TCK") /
                   (now - self.last_cpu_at) * 100)
        self.last_cpu_ticks = ticks
        self.last_cpu_at = now
        return round(max(cpu, 0.0), 2), rss

    def post(self, path: str, payload: dict) -> None:
        request = urllib.request.Request(
            f"{self.server}{path}",
            data=json.dumps(payload, separators=(",", ":")).encode(),
            headers={"Authorization": f"Bearer {self.token}",
                     "Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(request, timeout=4) as response:
            if response.status != 200:
                raise RuntimeError(f"server returned HTTP {response.status}")

    def enqueue(self, line: str) -> None:
        try:
            self.alerts.put_nowait(line)
        except queue.Full:
            with self.lock:
                self.dropped_alerts += 1
                self.last_error = "local alert queue full"

    def observe_diagnostic(self, line: str) -> None:
        sensor = next((name for name in ("File", "Process", "Network")
                       if line.startswith(f"{name} telemetry totals:")), None)
        if not sensor:
            return
        total = sum(int(match.group(2)) for match in STAT_VALUE.finditer(line))
        with self.lock:
            self.sensor_drops[sensor.lower()] = total

    def health(self) -> dict:
        cpu, rss = self.resources()
        with self.lock:
            drops = sum(self.sensor_drops.values()) + self.dropped_alerts
            error = self.last_error
            sensors = [
                {"name": name, "status": "degraded" if value else "ok", "drops": value}
                for name, value in sorted(self.sensor_drops.items())
            ]
        if not sensors:
            sensors = [{"name": name, "status": "starting", "drops": 0}
                       for name in ("file", "network", "process")]
        return {
            "host_id": self.host_id,
            "hostname": self.hostname,
            "boot_id": self.boot,
            "agent_version": "0.1.0-beta.1",
            "rule_version": "ggr-v1",
            "uptime_s": int(time.monotonic() - self.started),
            "cpu_pct": cpu,
            "mem_rss_bytes": rss,
            "event_rate": round(self.output_records / max(time.monotonic() - self.started, 1), 2),
            "drops_total": drops,
            "sensors": sensors,
            "last_error": error,
        }

    def run(self) -> None:
        pending: list[str] = []
        next_health = 0.0
        while not self.stop.is_set() or pending or not self.alerts.empty():
            try:
                pending.append(self.alerts.get(timeout=0.5))
                while len(pending) < 100:
                    pending.append(self.alerts.get_nowait())
            except queue.Empty:
                pass
            now = time.monotonic()
            if now >= next_health:
                try:
                    self.post("/api/v1/ingest/health", self.health())
                    with self.lock:
                        if self.last_error.startswith("server:"):
                            self.last_error = ""
                except Exception as error:  # keep the collector alive while local server recovers
                    with self.lock:
                        self.last_error = f"server: {error}"[:1024]
                next_health = now + 10
            if pending:
                try:
                    self.post("/api/v1/ingest/alerts", {
                        "host_id": self.host_id, "hostname": self.hostname,
                        "boot_id": self.boot, "alerts": pending.copy(),
                    })
                    pending.clear()
                except Exception as error:
                    with self.lock:
                        self.last_error = f"server: {error}"[:1024]
                    if len(pending) > 4096:
                        del pending[:-4096]
                    self.stop.wait(2)


def main() -> int:
    try:
        server = required("GG_SERVER")
        token = required("GG_AGENT_TOKEN")
        host_id = os.environ.get("GG_HOST_ID", "").strip() or Path("/etc/machine-id").read_text().strip()
        command = loader_command()
    except (OSError, ValueError) as error:
        print(f"GateGuardian agent configuration error: {error}", file=sys.stderr)
        return 2

    process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               text=True, bufsize=1)
    reporter = Reporter(server, token, host_id, socket.gethostname(), boot_id(), process)
    sender = threading.Thread(target=reporter.run, name="gateguardian-reporter", daemon=True)
    sender.start()

    def stop(_signum: int, _frame: object) -> None:
        reporter.stop.set()
        if process.poll() is None:
            process.terminate()

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    selector = selectors.DefaultSelector()
    assert process.stdout and process.stderr
    selector.register(process.stdout, selectors.EVENT_READ, "stdout")
    selector.register(process.stderr, selectors.EVENT_READ, "stderr")
    while selector.get_map():
        for key, _ in selector.select(timeout=1):
            line = key.fileobj.readline()
            if not line:
                selector.unregister(key.fileobj)
                continue
            line = line.rstrip("\n")
            if key.data == "stdout":
                reporter.output_records += 1
                if line.startswith(ALERT_PREFIXES):
                    reporter.enqueue(line)
            else:
                print(line, file=sys.stderr, flush=True)
                reporter.observe_diagnostic(line)
        if process.poll() is not None and not selector.get_map():
            break
    result = process.wait()
    reporter.stop.set()
    sender.join(timeout=6)
    return result


if __name__ == "__main__":
    raise SystemExit(main())
