#!/usr/bin/env python3
import importlib.util
from pathlib import Path
import threading
import time
import tempfile
import sqlite3
from types import SimpleNamespace
import os


ROOT = Path(__file__).resolve().parents[1]


def main() -> None:
    spec = importlib.util.spec_from_file_location("gateguardian_runner", ROOT / "agent/runner.py")
    assert spec and spec.loader
    runner = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(runner)

    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "alerts.db"
        outbox = runner.AlertOutbox(path, max_records=3)
        assert outbox.append(["one", "two"], "boot-old") == 0
        outbox.close()

        outbox = runner.AlertOutbox(path, max_records=3)
        assert [(line, boot) for _, line, boot in outbox.batch(10)] == [
            ("one", "boot-old"), ("two", "boot-old")
        ]
        outbox.ack_through(outbox.batch(10)[-1][0])
        assert outbox.append(["three", "four", "five", "six"], "boot-new") == 1
        assert [line for _, line, _ in outbox.batch(10)] == ["four", "five", "six"]
        outbox.close()

        legacy_path = Path(directory) / "legacy.db"
        legacy = sqlite3.connect(legacy_path)
        legacy.execute("CREATE TABLE alerts (id INTEGER PRIMARY KEY, line TEXT NOT NULL)")
        legacy.execute("INSERT INTO alerts (line) VALUES ('legacy-alert')")
        legacy.commit()
        legacy.close()
        migrated = runner.AlertOutbox(legacy_path, max_records=3)
        assert migrated.batch(1)[0][1:] == ("legacy-alert", "")
        migrated.close()

    reports: list[tuple[str, dict]] = []
    reporter = runner.Reporter(
        "http://127.0.0.1:3000", "test.token", "runner-test-host",
        "test-hostname", "test-boot", SimpleNamespace(pid=os.getpid()),
    )
    reporter.observe_diagnostic(
        "File telemetry totals: buffer_full=2 capture_failures=1"
    )
    reporter.observe_diagnostic(
        "Detection totals: emitted=4 suppressed=2 skipped=9 unavailable=100 "
        "evaluation_errors=0 sequence_expired=1 sequence_invalidated=0 "
        "sequence_evicted=3 search_limited=0"
    )
    reporter.outbox.append(["queued"], "boot-old")
    health = reporter.health()
    components = {item["name"]: item for item in health["sensors"]}
    assert components["file"]["drops"] == 3
    assert components["file"]["metrics"]["buffer_full"] == 2
    assert components["detection"]["drops"] == 3
    assert components["detection"]["metrics"]["unavailable"] == 100
    assert components["outbox"]["queued"] == 1
    reporter.outbox.ack_through(reporter.outbox.batch(1)[0][0])
    reporter.outbox.append([
        "ALERT RULE=[OLD] RULE_ID=[GGR-OLD-1] SEVERITY=[high] "
        "MONOTONIC_NS=[122] SOURCE=[process] OPERATION=[exec]"
    ], "boot-old")

    alert_attempts = 0

    def post(path, payload):
        nonlocal alert_attempts
        if path.endswith("/alerts"):
            alert_attempts += 1
            if alert_attempts == 1:
                raise OSError("server unavailable")
        reports.append((path, payload))

    reporter.post = post
    reporter.enqueue(
        "ALERT RULE=[TEST] RULE_ID=[GGR-TEST-1] SEVERITY=[high] "
        "MONOTONIC_NS=[123] SOURCE=[process] OPERATION=[exec]"
    )
    # enqueue() must return only after the alert is durable.
    assert reporter.outbox.count() == 2
    thread = threading.Thread(target=reporter.run)
    thread.start()
    deadline = time.monotonic() + 3
    while time.monotonic() < deadline:
        paths = {path for path, _ in reports}
        alert_reports = [body for path, body in reports if path.endswith("/alerts")]
        if "/api/v1/ingest/health" in paths and len(alert_reports) >= 2:
            break
        time.sleep(0.02)
    reporter.stop.set()
    thread.join(timeout=3)
    assert not thread.is_alive()
    alerts = [body for path, body in reports if path.endswith("/alerts")]
    assert alerts[0]["host_id"] == "runner-test-host"
    assert alerts[0]["boot_id"] == "boot-old"
    assert alerts[1]["boot_id"] == "test-boot"
    assert alerts[1]["alerts"][0].startswith("ALERT ")
    assert alert_attempts == 3
    assert reporter.outbox.count() == 0
    reporter.outbox.close()
    print("PASS: local agent runner persists, retries, and bounds queued alerts")


if __name__ == "__main__":
    main()
