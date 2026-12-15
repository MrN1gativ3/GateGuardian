#!/usr/bin/env python3
"""Run the eBPF loader and send alerts/health to a GateGuardian server."""

from __future__ import annotations

import hashlib
import json
import os
import re
import selectors
import signal
import socket
import sqlite3
import ssl
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
import uuid
from collections import deque
from pathlib import Path
from typing import NamedTuple


ALERT_PREFIXES = ("ALERT ", "RULE_MATCH ")
HUNT_OPERATIONS = {
    "EXEC", "CREATE", "WRITE_CHECK", "DELETE", "RENAME", "CHMOD",
    "CONNECT", "ACCEPT", "BIND",
}
HUNT_LIMIT_PER_OPERATION = 2
HUNT_STORAGE_PATH = re.compile(
    r" (?:PATH|NEW_PATH)=\[/var/lib/gateguardian/(?:agent|server)(?:/|\])"
)
MONOTONIC_NS = re.compile(r"\bMONOTONIC_NS=\[(\d+)\]")
STAT_VALUE = re.compile(r"\b([a-z_]+)=(\d+)")
STAT_PREFIXES = {
    "File telemetry totals:": "file",
    "Process telemetry totals:": "process",
    "Network telemetry totals:": "network",
    "Detection totals:": "detection",
    "Enrichment totals:": "enrichment",
}
LOSS_METRICS = {
    "file": {"buffer_full", "capture_failures"},
    "process": {"buffer_full", "capture_failures", "policy_read_failures",
                "syscall_tracking_failures", "syscall_unmatched_exits"},
    "network": {"buffer_full", "capture_failures", "tracking_failures",
                "unmatched_exits"},
    "detection": {"evaluation_errors", "sequence_evicted", "search_limited"},
    # Hunt has no loss metrics. Its rate_limited counter is deliberate
    # throttling of an opt-in search, so it stays visible in the metrics but
    # must not mark the component degraded.
}


def add_clock_context(line: str, boot: str) -> str:
    """Map a kernel monotonic timestamp to wall time before queueing it."""
    match = MONOTONIC_NS.search(line)
    if not match:
        return line
    before = time.monotonic_ns()
    wall = time.time_ns()
    after = time.monotonic_ns()
    anchor = (before + after) // 2
    wall_ms = (wall + int(match.group(1)) - anchor) // 1_000_000
    return (f"{line} WALL_MS=[{wall_ms}] BOOT_ID=[{boot}] "
            f"CLOCK_UNCERTAINTY_NS=[{after - before}]")


def hunt_telemetry_candidate(line: str) -> bool:
    # Shipping SQLite writes would create more SQLite writes at both ends.
    return (line.partition(" ")[0] in HUNT_OPERATIONS and
            HUNT_STORAGE_PATH.search(line) is None)


def publish_local_alert(path: Path, summary: deque[str], line: str) -> None:
    fields = dict(re.findall(r" (RULE_ID|SEVERITY)=\[([A-Za-z0-9_.-]{1,80})\]", line))
    summary.appendleft(time.strftime("%Y-%m-%d %H:%M:%S") +
                       f"  {fields.get('SEVERITY', 'unknown')}  {fields.get('RULE_ID', 'rule match')}")
    temporary = path.with_suffix(".tmp")
    temporary.write_text("\n".join(summary) + "\n", encoding="utf-8")
    temporary.chmod(0o644)
    temporary.replace(path)


def required(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise ValueError(f"{name} is required")
    return value


def boot_id() -> str:
    return Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip()


def agent_ssl_context(env: dict[str, str] = os.environ) -> ssl.SSLContext | None:
    certificate = str(env.get("GG_AGENT_CERT", "")).strip()
    key = str(env.get("GG_AGENT_KEY", "")).strip()
    ca = str(env.get("GG_SERVER_CA", "")).strip()
    configured = sum(bool(value) for value in (certificate, key, ca))
    if not configured:
        return None
    if configured != 3:
        raise ValueError(
            "GG_AGENT_CERT, GG_AGENT_KEY, and GG_SERVER_CA must be set together"
        )
    context = ssl.create_default_context(cafile=ca)
    context.load_cert_chain(certificate, key)
    return context


def loader_command() -> list[str]:
    command = [os.environ.get("GG_LOADER", "/opt/gateguardian/agent/loader")]
    sensors = os.environ.get("GG_SENSORS", "all").strip()
    if sensors == "process-network":
        command.append("--process-network-only")
    elif sensors != "all":
        raise ValueError("GG_SENSORS must be all or process-network")
    if os.environ.get("GG_RAW_EVENTS", "0") != "1" and os.environ.get("GG_HUNT_TELEMETRY") != "1":
        command.append("--alerts-only")
    for option, variable, default in [
        ("--file-object", "GG_FILE_OBJECT", "/opt/gateguardian/agent/file.bpf.o"),
        ("--process-object", "GG_PROCESS_OBJECT", "/opt/gateguardian/agent/process.bpf.o"),
        ("--network-object", "GG_NETWORK_OBJECT", "/opt/gateguardian/agent/network.bpf.o"),
    ]:
        if option == "--file-object" and sensors == "process-network":
            continue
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


def integrity_targets(command: list[str]) -> dict[str, Path]:
    targets = {"runner": Path(__file__).resolve(), "loader": Path(command[0])}
    options = {
        "--file-object": "file_sensor",
        "--process-object": "process_sensor",
        "--network-object": "network_sensor",
        "--rule-pack": "rule_pack",
        "--rule-public-key": "rule_public_key",
    }
    for index, value in enumerate(command[:-1]):
        if value in options:
            targets[options[value]] = Path(command[index + 1])
    config = os.environ.get("GG_CONFIG_PATH", "").strip()
    if config:
        targets["config"] = Path(config)
    return targets


class IntegrityMonitor:
    """Detect changes to the files that define the running agent."""

    def __init__(self, targets: dict[str, Path]):
        self.targets = targets
        self.baseline = {name: self._digest(path) for name, path in targets.items()}

    @staticmethod
    def _digest(path: Path) -> str | None:
        try:
            digest = hashlib.sha256()
            with path.open("rb") as source:
                for chunk in iter(lambda: source.read(1024 * 1024), b""):
                    digest.update(chunk)
            return digest.hexdigest()
        except OSError:
            return None

    def health(self) -> dict:
        metrics = {"watched": len(self.targets), "changed": 0, "unreadable": 0}
        for name, path in self.targets.items():
            current = self._digest(path)
            if current is None:
                metrics["unreadable"] += 1
                metrics[f"unreadable_{name}"] = 1
            elif self.baseline[name] is None or current != self.baseline[name]:
                metrics["changed"] += 1
                metrics[f"changed_{name}"] = 1
        degraded = metrics["changed"] + metrics["unreadable"]
        return {"name": "integrity", "status": "degraded" if degraded else "ok",
                "drops": 0, "metrics": metrics}


class QueuedRecord(NamedTuple):
    sequence: int
    event_id: str
    line: str
    boot_id: str
    record_class: str


class AlertOutbox:
    """Bounded disk queue; rows leave only after the server accepts them."""

    def __init__(self, path: str | Path, max_records: int):
        if max_records < 1:
            raise ValueError("GG_QUEUE_MAX_ALERTS must be a positive integer")
        self.max_records = max_records
        self.path = str(path)
        self.lock = threading.Lock()
        if self.path != ":memory:":
            target = Path(self.path)
            target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.db = sqlite3.connect(self.path, timeout=2, check_same_thread=False)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS alerts ("
            "id INTEGER PRIMARY KEY AUTOINCREMENT, line TEXT NOT NULL, "
            "boot_id TEXT NOT NULL DEFAULT '', event_id TEXT NOT NULL DEFAULT '', "
            "sequence INTEGER NOT NULL DEFAULT 0, "
            "record_class TEXT NOT NULL DEFAULT 'alert')"
        )
        columns = {row[1] for row in self.db.execute("PRAGMA table_info(alerts)")}
        if "boot_id" not in columns:
            self.db.execute("ALTER TABLE alerts ADD COLUMN boot_id TEXT NOT NULL DEFAULT ''")
        if "event_id" not in columns:
            self.db.execute("ALTER TABLE alerts ADD COLUMN event_id TEXT NOT NULL DEFAULT ''")
        if "sequence" not in columns:
            self.db.execute("ALTER TABLE alerts ADD COLUMN sequence INTEGER NOT NULL DEFAULT 0")
        if "record_class" not in columns:
            self.db.execute(
                "ALTER TABLE alerts ADD COLUMN record_class TEXT NOT NULL DEFAULT 'alert'"
            )
        for row_id, in self.db.execute(
            "SELECT id FROM alerts WHERE event_id = '' OR sequence = 0 ORDER BY id"
        ).fetchall():
            self.db.execute(
                "UPDATE alerts SET event_id = ?, sequence = ? WHERE id = ?",
                (str(uuid.uuid4()), row_id, row_id),
            )
        self.db.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_alerts_event_id ON alerts(event_id)"
        )
        self.db.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_alerts_sequence ON alerts(sequence)"
        )
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS queue_state ("
            "key TEXT PRIMARY KEY, value INTEGER NOT NULL)"
        )
        next_sequence = self.db.execute(
            "SELECT COALESCE(MAX(sequence), 0) + 1 FROM alerts"
        ).fetchone()[0]
        self.db.execute(
            "INSERT OR IGNORE INTO queue_state (key, value) VALUES ('next_sequence', ?)",
            (next_sequence,),
        )
        self.db.commit()
        if self.path != ":memory:":
            os.chmod(self.path, 0o600)

    def append(self, lines: list[str], boot_id: str,
               record_class: str = "alert") -> tuple[int, list[str]]:
        if not lines:
            return 0, []
        if record_class not in {"alert", "event", "health"}:
            raise ValueError("invalid record class")
        event_ids = [str(uuid.uuid4()) for _ in lines]
        with self.lock, self.db:
            sequence = self.db.execute(
                "SELECT value FROM queue_state WHERE key = 'next_sequence'"
            ).fetchone()[0]
            for event_id, line in zip(event_ids, lines):
                self.db.execute(
                    "INSERT INTO alerts "
                    "(line, boot_id, event_id, sequence, record_class) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (line, boot_id, event_id, sequence, record_class),
                )
                sequence += 1
            self.db.execute(
                "UPDATE queue_state SET value = ? WHERE key = 'next_sequence'",
                (sequence,),
            )
            count = self.db.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
            evicted = max(count - self.max_records, 0)
            if evicted:
                self.db.execute(
                    "DELETE FROM alerts WHERE id IN "
                    "(SELECT id FROM alerts "
                    "ORDER BY CASE record_class WHEN 'alert' THEN 1 ELSE 0 END, sequence "
                    "LIMIT ?)", (evicted,)
                )
        return evicted, event_ids

    def batch(self, limit: int) -> list[QueuedRecord]:
        with self.lock:
            first = self.db.execute(
                "SELECT boot_id FROM alerts ORDER BY id LIMIT 1"
            ).fetchone()
            if not first:
                return []
            rows = self.db.execute(
                "SELECT sequence, event_id, line, boot_id, record_class "
                "FROM alerts WHERE boot_id = ? "
                "ORDER BY id LIMIT ?", (first[0], limit)
            ).fetchall()
            return [QueuedRecord(*row) for row in rows]

    def acknowledge_batch(self, records: list[QueuedRecord]) -> None:
        with self.lock, self.db:
            self.db.executemany(
                "DELETE FROM alerts WHERE event_id = ?",
                ((record.event_id,) for record in records),
            )

    def count(self) -> int:
        with self.lock:
            return self.db.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]

    def state_value(self, key: str, default: int) -> int:
        with self.lock:
            row = self.db.execute(
                "SELECT value FROM queue_state WHERE key = ?", (key,)
            ).fetchone()
            return int(row[0]) if row else default

    def set_state_value(self, key: str, value: int) -> None:
        with self.lock, self.db:
            self.db.execute(
                "INSERT INTO queue_state (key, value) VALUES (?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (key, value),
            )

    def close(self) -> None:
        with self.lock:
            self.db.close()


class Reporter:
    def __init__(self, server: str, token: str, host_id: str, hostname: str,
                 boot: str, loader: subprocess.Popen[str],
                 outbox_path: str | Path = ":memory:", outbox_max: int = 4096,
                 integrity: IntegrityMonitor | None = None,
                 ssl_context: ssl.SSLContext | None = None):
        self.server = server.rstrip("/")
        self.token = token
        self.host_id = host_id
        self.hostname = hostname
        self.boot = boot
        self.loader = loader
        self.outbox = AlertOutbox(outbox_path, outbox_max)
        self.integrity = integrity
        self.file_enabled = os.environ.get("GG_SENSORS", "all").strip() != "process-network"
        self.ssl_context = ssl_context
        self.stop = threading.Event()
        self.started = time.monotonic()
        self.last_cpu_at = self.started
        self.last_cpu_ticks: int | None = None
        self.output_records = 0
        self.dropped_alerts = 0
        self.pack_revision = 0
        self.pack_hash = ""
        self.collector_exit: int | None = None
        self.component_metrics: dict[str, dict[str, int]] = {}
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

    def post(self, path: str, payload: dict) -> dict:
        headers = {"Content-Type": "application/json"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        request = urllib.request.Request(
            f"{self.server}{path}",
            data=json.dumps(payload, separators=(",", ":")).encode(),
            headers=headers,
            method="POST",
        )
        with urllib.request.urlopen(
            request, timeout=4, context=self.ssl_context
        ) as response:
            if response.status != 200:
                raise RuntimeError(f"server returned HTTP {response.status}")
            body = response.read()
            return json.loads(body) if body else {}

    def get(self, path: str) -> dict:
        headers = {"Authorization": f"Bearer {self.token}"} if self.token else {}
        request = urllib.request.Request(
            f"{self.server}{path}",
            headers=headers,
            method="GET",
        )
        with urllib.request.urlopen(
            request, timeout=4, context=self.ssl_context
        ) as response:
            if response.status != 200:
                raise RuntimeError(f"server returned HTTP {response.status}")
            return json.loads(response.read())

    def apply_desired_state(self, desired: dict) -> dict | None:
        applied = self.outbox.state_value("applied_revision", 0)
        if desired.get("schema_version") != 1:
            raise ValueError("unsupported desired-state schema")
        revision = desired.get("revision")
        if not isinstance(revision, int) or revision < 0:
            raise ValueError("invalid desired-state revision")
        if revision <= applied:
            return None
        artifacts = desired.get("artifacts", {})
        if not isinstance(artifacts, dict):
            raise ValueError("invalid desired-state artifacts")
        error = ""
        unsupported = set(artifacts) - {"rule_pack"}
        if unsupported:
            error = "unsupported desired-state artifact"
        elif "rule_pack" in artifacts:
            rule_pack = artifacts["rule_pack"]
            path = Path(str(rule_pack.get("path", ""))) if isinstance(rule_pack, dict) else Path()
            if not path.is_file():
                error = "rule pack is unavailable"
            else:
                public_key = Path(str(rule_pack.get("public_key", "")))
                minimum = rule_pack.get("minimum_revision", revision)
                active_pack = Path(os.environ.get("GG_RULE_PACK", ""))
                active_key = Path(os.environ.get("GG_RULE_PUBLIC_KEY", ""))
                if path != active_pack or public_key != active_key or not public_key.is_file():
                    error = "rule pack is not active"
                else:
                    verifier = os.environ.get(
                        "GG_GGRPACK", "/opt/gateguardian/current/agent/ggrpack"
                    )
                    try:
                        verified = subprocess.run(
                            [verifier, "verify", str(path), str(public_key), str(minimum)],
                            text=True, capture_output=True, timeout=10,
                        )
                        if verified.returncode:
                            error = "rule pack signature is invalid"
                    except (OSError, subprocess.TimeoutExpired):
                        error = "rule pack verification failed"
        if error:
            return {
                "desired_revision": revision, "applied_revision": applied,
                "status": "failed", "error": error,
            }
        self.outbox.set_state_value("applied_revision", revision)
        return {
            "desired_revision": revision, "applied_revision": revision,
            "status": "applied", "error": "",
        }

    def enqueue(self, line: str, record_class: str = "alert") -> None:
        try:
            evicted, _ = self.outbox.append(
                [add_clock_context(line, self.boot)], self.boot, record_class
            )
            with self.lock:
                if evicted:
                    self.dropped_alerts += evicted
                    self.last_error = "local alert outbox full"
        except sqlite3.Error as error:
            with self.lock:
                self.dropped_alerts += 1
                self.last_error = f"outbox: {error}"[:1024]

    def observe_diagnostic(self, line: str) -> None:
        policy = re.fullmatch(r"GateGuardian active policy: revision=(\d+) hash=([0-9a-f]{64})?", line)
        if policy:
            with self.lock:
                self.pack_revision = int(policy[1])
                self.pack_hash = policy[2] or ""
            return
        if line.startswith("Sensor integrity failure:"):
            with self.lock:
                self.last_error = line[:1024]
            return
        component = next((name for prefix, name in STAT_PREFIXES.items()
                          if line.startswith(prefix)), None)
        if not component:
            return
        metrics = {match.group(1): int(match.group(2))
                   for match in STAT_VALUE.finditer(line)}
        with self.lock:
            self.component_metrics[component] = metrics

    def observe_collector_exit(self, status: int) -> None:
        with self.lock:
            self.collector_exit = status
            suffix = f"collector exited with status {status}"
            self.last_error = (f"{self.last_error}; {suffix}" if
                               self.last_error.startswith("Sensor integrity failure:")
                               else suffix)[:1024]

    def health(self) -> dict:
        cpu, rss = self.resources()
        queued = self.outbox.count()
        with self.lock:
            revision, pack_hash = self.pack_revision, self.pack_hash
            error = self.last_error
            dropped_alerts = self.dropped_alerts
            collector_exit = self.collector_exit
            components = []
            for name, metrics in sorted(self.component_metrics.items()):
                loss = sum(metrics.get(key, 0) for key in LOSS_METRICS.get(name, ()))
                components.append({
                    "name": name,
                    "status": "degraded" if loss else "ok",
                    "drops": loss,
                    "metrics": metrics.copy(),
                })
        reported = {item["name"] for item in components}
        for name in ("file", "network", "process"):
            if name not in reported:
                disabled = name == "file" and not self.file_enabled
                components.append({"name": name, "status": "disabled" if disabled else "starting",
                                   "drops": 0, "metrics": {}})
        components.append({
            "name": "outbox",
            "status": "degraded" if dropped_alerts else "ok",
            "drops": dropped_alerts,
            "queued": queued,
            "metrics": {},
        })
        if self.integrity:
            components.append(self.integrity.health())
        components.append({
            "name": "collector",
            "status": "failed" if collector_exit is not None else "ok",
            "drops": 0,
            "metrics": ({"exit_code": collector_exit}
                        if collector_exit is not None else {}),
        })
        drops = sum(item["drops"] for item in components)
        return {
            "host_id": self.host_id,
            "hostname": self.hostname,
            "boot_id": self.boot,
            "agent_version": "0.1.0-beta.1",
            "rule_version": "ggr-v1",
            "pack_revision": revision,
            "pack_hash": pack_hash,
            "uptime_s": int(time.monotonic() - self.started),
            "cpu_pct": cpu,
            "mem_rss_bytes": rss,
            "event_rate": round(self.output_records / max(time.monotonic() - self.started, 1), 2),
            "drops_total": drops,
            "sensors": components,
            "last_error": error,
        }

    def run(self) -> None:
        next_health = 0.0
        next_state = 0.0
        while not self.stop.is_set() or self.outbox.count():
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
            if now >= next_state:
                try:
                    report = self.apply_desired_state(
                        self.get("/api/v1/agent/desired-state")
                    )
                    if report:
                        self.post("/api/v1/agent/reported-state", report)
                except Exception as error:
                    with self.lock:
                        self.last_error = f"desired state: {error}"[:1024]
                next_state = now + 30
            pending = self.outbox.batch(100)
            if pending:
                try:
                    batch_id = hashlib.sha256(
                        ("v2|" + "|".join(record.event_id for record in pending)).encode()
                    ).hexdigest()
                    payload = {
                        "schema_version": 2,
                        "batch_id": batch_id,
                        "host_id": self.host_id, "hostname": self.hostname,
                        "boot_id": pending[0].boot_id or self.boot,
                        "first_sequence": pending[0].sequence,
                        "last_sequence": pending[-1].sequence,
                        "records": [{
                            "event_id": record.event_id,
                            "sequence": record.sequence,
                            "record_class": record.record_class,
                            "payload": record.line,
                        } for record in pending],
                    }
                    result = self.post("/api/v1/ingest/batches", payload)
                    acknowledged = result.get("acknowledged_sequence")
                    if type(acknowledged) is not int or acknowledged != pending[-1].sequence:
                        raise RuntimeError("server returned invalid acknowledgement")
                    self.outbox.acknowledge_batch(pending)
                except Exception as error:
                    with self.lock:
                        self.last_error = f"server: {error}"[:1024]
                    if self.stop.wait(2):
                        break
            else:
                self.stop.wait(0.5)


def main() -> int:
    try:
        server = required("GG_SERVER")
        ssl_context = agent_ssl_context()
        token = os.environ.get("GG_AGENT_TOKEN", "").strip()
        if not token and ssl_context is None:
            raise ValueError("GG_AGENT_TOKEN or an agent TLS identity is required")
        host_id = os.environ.get("GG_HOST_ID", "").strip() or Path("/etc/machine-id").read_text().strip()
        outbox_path = (os.environ.get("GG_QUEUE_PATH", "").strip() or
                       "/var/lib/gateguardian/agent/alerts.db")
        outbox_max = int(os.environ.get("GG_QUEUE_MAX_ALERTS", "4096"))
        command = loader_command()
    except (OSError, ValueError) as error:
        print(f"GateGuardian agent configuration error: {error}", file=sys.stderr)
        return 2

    process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               bufsize=0)
    reporter = Reporter(server, token, host_id, socket.gethostname(), boot_id(), process,
                        outbox_path, outbox_max,
                        IntegrityMonitor(integrity_targets(command)), ssl_context)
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
    hunt_enabled = os.environ.get("GG_HUNT_TELEMETRY") == "1"
    runner_tgid = f" TGID=[{os.getpid()}]"
    hunt_second = 0
    hunt_counts: dict[str, int] = {}
    local_path = os.environ.get("GG_LOCAL_ALERTS")
    local_alerts: deque[str] = deque(maxlen=20)
    buffers = {"stdout": b"", "stderr": b""}
    while selector.get_map():
        for key, _ in selector.select(timeout=1):
            chunk = os.read(key.fd, 65536)
            lines = (buffers[key.data] + chunk).split(b"\n")
            buffers[key.data] = lines.pop()
            if not chunk:
                selector.unregister(key.fileobj)
                if buffers[key.data]:
                    lines.append(buffers[key.data])
            for raw_line in lines:
                line = raw_line.decode("utf-8", errors="replace")
                if key.data == "stdout":
                    reporter.output_records += 1
                    if line.startswith(ALERT_PREFIXES):
                        reporter.enqueue(line)
                        if local_path:
                            try:
                                publish_local_alert(Path(local_path), local_alerts, line)
                            except OSError as error:
                                print(f"Cannot write local alert summary: {error}", file=sys.stderr)
                                local_path = None
                    elif (hunt_enabled and runner_tgid not in line and
                          hunt_telemetry_candidate(line)):
                        second = int(time.monotonic())
                        if second != hunt_second:
                            hunt_second = second
                            hunt_counts.clear()
                        operation = line.partition(" ")[0]
                        count = hunt_counts.get(operation, 0)
                        if count < HUNT_LIMIT_PER_OPERATION:
                            reporter.enqueue(line, "event")
                            hunt_counts[operation] = count + 1
                        else:
                            with reporter.lock:
                                metrics = reporter.component_metrics.setdefault("hunt", {})
                                metrics["rate_limited"] = metrics.get("rate_limited", 0) + 1
                else:
                    print(line, file=sys.stderr, flush=True)
                    reporter.observe_diagnostic(line)
    result = process.wait()
    if result:
        reporter.observe_collector_exit(result)
        try:
            reporter.post("/api/v1/ingest/health", reporter.health())
        except Exception as error:
            print(f"Cannot report collector failure: {error}", file=sys.stderr)
    reporter.stop.set()
    sender.join(timeout=6)
    if not sender.is_alive():
        reporter.outbox.close()
    return result


if __name__ == "__main__":
    raise SystemExit(main())
