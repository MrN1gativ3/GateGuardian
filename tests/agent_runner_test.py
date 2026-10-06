#!/usr/bin/env python3
import importlib.util
from pathlib import Path
import threading
import time
from types import SimpleNamespace
import os


ROOT = Path(__file__).resolve().parents[1]


def main() -> None:
    spec = importlib.util.spec_from_file_location("gateguardian_runner", ROOT / "agent/runner.py")
    assert spec and spec.loader
    runner = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(runner)

    reports: list[tuple[str, dict]] = []
    reporter = runner.Reporter(
        "http://127.0.0.1:3000", "test.token", "runner-test-host",
        "test-hostname", "test-boot", SimpleNamespace(pid=os.getpid()),
    )
    reporter.post = lambda path, payload: reports.append((path, payload))
    thread = threading.Thread(target=reporter.run)
    thread.start()
    reporter.enqueue(
        "ALERT RULE=[TEST] RULE_ID=[GGR-TEST-1] SEVERITY=[high] "
        "MONOTONIC_NS=[123] SOURCE=[process] OPERATION=[exec]"
    )
    deadline = time.monotonic() + 3
    while time.monotonic() < deadline:
        paths = {path for path, _ in reports}
        if {"/api/v1/ingest/health", "/api/v1/ingest/alerts"} <= paths:
            break
        time.sleep(0.02)
    reporter.stop.set()
    thread.join(timeout=3)
    assert not thread.is_alive()
    alerts = next(body for path, body in reports if path.endswith("/alerts"))
    assert alerts["host_id"] == "runner-test-host"
    assert alerts["boot_id"] == "test-boot"
    assert alerts["alerts"][0].startswith("ALERT ")
    print("PASS: local agent runner batches health and alerts")


if __name__ == "__main__":
    main()
