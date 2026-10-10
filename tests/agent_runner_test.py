#!/usr/bin/env python3
import importlib.util
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import subprocess
import sys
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

    original_monotonic_ns = runner.time.monotonic_ns
    original_time_ns = runner.time.time_ns
    samples = iter((1_000_000_000, 1_000_002_000))
    runner.time.monotonic_ns = lambda: next(samples)
    runner.time.time_ns = lambda: 1_700_000_000_000_000_000
    stamped = runner.add_clock_context(
        "ALERT RULE_ID=[GGR-TEST] MONOTONIC_NS=[900000000]", "boot-test"
    )
    runner.time.monotonic_ns = original_monotonic_ns
    runner.time.time_ns = original_time_ns
    assert "WALL_MS=[1699999999899]" in stamped
    assert "BOOT_ID=[boot-test]" in stamped
    assert "CLOCK_UNCERTAINTY_NS=[2000]" in stamped
    assert runner.add_clock_context("ALERT RULE_ID=[GGR-TEST]", "boot-test").endswith(
        "RULE_ID=[GGR-TEST]"
    )

    with tempfile.TemporaryDirectory() as directory:
        watched = Path(directory) / "agent.env"
        watched.write_text("GG_BLOCK_MEMORY_EXEC=0\n", encoding="utf-8")
        integrity = runner.IntegrityMonitor({"config": watched})
        assert integrity.health()["status"] == "ok"
        watched.write_text("GG_BLOCK_MEMORY_EXEC=1\n", encoding="utf-8")
        changed = integrity.health()
        assert changed["status"] == "degraded"
        assert changed["metrics"]["changed_config"] == 1
        watched.unlink()
        unreadable = integrity.health()
        assert unreadable["metrics"]["unreadable_config"] == 1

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
    assert "BOOT_ID=[test-boot]" in alerts[1]["alerts"][0]
    assert "WALL_MS=[" in alerts[1]["alerts"][0]
    assert "CLOCK_UNCERTAINTY_NS=[" in alerts[1]["alerts"][0]
    assert alert_attempts == 3
    assert reporter.outbox.count() == 0
    reporter.outbox.close()

    received: list[tuple[str, dict]] = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            size = int(self.headers.get("Content-Length", "0"))
            received.append((self.path, json.loads(self.rfile.read(size))))
            self.send_response(200)
            self.end_headers()

        def log_message(self, _format, *_args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server_thread = threading.Thread(target=server.serve_forever)
    server_thread.start()
    try:
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            fake_loader = directory / "fake-loader.py"
            fake_loader.write_text(
                "#!/usr/bin/env python3\n"
                "import os,sys\n"
                "if os.environ.get('GG_FAKE_FAIL') == '1':\n"
                " print('sensor startup failed', file=sys.stderr, flush=True)\n"
                " print('Sensor integrity failure: sensor=process link=0', "
                "file=sys.stderr, flush=True)\n"
                " raise SystemExit(7)\n"
                "print('ALERT RULE=[RESTART] RULE_ID=[GGR-TEST-2] "
                "SEVERITY=[high] MONOTONIC_NS=[1] SOURCE=[process] "
                "OPERATION=[exec]', flush=True)\n"
                "print('Process telemetry totals: buffer_full=0 capture_failures=0', "
                "file=sys.stderr, flush=True)\n",
                encoding="utf-8",
            )
            fake_loader.chmod(0o755)
            environment = os.environ.copy()
            environment.update({
                "GG_SERVER": f"http://127.0.0.1:{server.server_port}",
                "GG_AGENT_TOKEN": "test.token",
                "GG_HOST_ID": "restart-test-host",
                "GG_LOADER": str(fake_loader),
                "GG_QUEUE_PATH": str(directory / "restart-alerts.db"),
            })
            failed_environment = environment | {"GG_FAKE_FAIL": "1"}
            failed = subprocess.run(
                [sys.executable, ROOT / "agent/runner.py"], env=failed_environment,
                text=True, capture_output=True, timeout=10,
            )
            assert failed.returncode == 7
            assert "sensor startup failed" in failed.stderr
            failed_health = [payload for path, payload in received
                             if path == "/api/v1/ingest/health" and
                             payload.get("last_error", "").startswith(
                                 "Sensor integrity failure: sensor=process link=0")]
            assert failed_health, "collector failure was not reported before restart"
            collector = next(item for item in failed_health[-1]["sensors"]
                             if item["name"] == "collector")
            assert collector["status"] == "failed"
            assert collector["metrics"]["exit_code"] == 7

            for _ in range(2):
                completed = subprocess.run(
                    [sys.executable, ROOT / "agent/runner.py"], env=environment,
                    text=True, capture_output=True, timeout=10,
                )
                assert completed.returncode == 0, completed.stderr

            alerts = [payload for path, payload in received
                      if path == "/api/v1/ingest/alerts"]
            assert len(alerts) == 2
            assert all(payload["alerts"][0].startswith("ALERT ")
                       for payload in alerts)
            recovered = runner.AlertOutbox(environment["GG_QUEUE_PATH"], 4096)
            assert recovered.count() == 0
            recovered.close()
    finally:
        server.shutdown()
        server.server_close()
        server_thread.join()
    print("PASS: runner persistence, retries, startup failure, and repeated restarts")


if __name__ == "__main__":
    main()
