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
from collections import deque


ROOT = Path(__file__).resolve().parents[1]


def main() -> None:
    spec = importlib.util.spec_from_file_location("gateguardian_runner", ROOT / "agent/runner.py")
    assert spec and spec.loader
    runner = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(runner)

    from unittest.mock import patch
    with patch.dict(os.environ, {"GG_SENSORS": "process-network"}, clear=True):
        command = runner.loader_command()
        assert "--process-network-only" in command
        assert "--file-object" not in command
        assert "--process-object" in command and "--network-object" in command
    with patch.dict(os.environ, {"GG_SENSORS": "all"}, clear=True):
        assert "--file-object" in runner.loader_command()
        assert "--alerts-only" in runner.loader_command()
    with patch.dict(os.environ, {"GG_HUNT_TELEMETRY": "1"}, clear=True):
        assert "--alerts-only" not in runner.loader_command()
    assert not runner.hunt_telemetry_candidate(
        "WRITE_CHECK ATTEMPT PATH=[/var/lib/gateguardian/server/gateguardian.db-wal]"
    )
    assert not runner.hunt_telemetry_candidate(
        "RENAME ATTEMPT PATH=[/var/tmp/file] NEW_PATH=[/var/lib/gateguardian/agent]"
    )
    assert runner.hunt_telemetry_candidate(
        "WRITE_CHECK ATTEMPT PATH=[/var/tmp/gateguardian-hunt-demo.txt]"
    )
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "alerts.txt"
        recent = deque(maxlen=20)
        for index in range(21):
            runner.publish_local_alert(
                path, recent, f"ALERT RULE_ID=[GGR-{index:02d}] SEVERITY=[high] FILE=[/private/path]"
            )
        lines = path.read_text().splitlines()
        assert len(lines) == 20
        assert lines[0].endswith("high  GGR-20")
        assert lines[-1].endswith("high  GGR-01")
        assert "/private/path" not in path.read_text()
    with patch.dict(os.environ, {"GG_SENSORS": "typo"}, clear=True):
        try:
            runner.loader_command()
        except ValueError as error:
            assert "GG_SENSORS" in str(error)
        else:
            raise AssertionError("unknown sensor selection accepted")

    assert runner.agent_ssl_context({}) is None
    try:
        runner.agent_ssl_context({"GG_AGENT_CERT": "/missing/cert"})
        raise AssertionError("partial TLS configuration was accepted")
    except ValueError as error:
        assert "GG_AGENT_CERT" in str(error)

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
        evicted, original_ids = outbox.append(["one", "two"], "boot-old", "event")
        assert evicted == 0
        assert len(set(original_ids)) == 2
        assert outbox.append(["important"], "boot-old")[0] == 0
        outbox.close()

        outbox = runner.AlertOutbox(path, max_records=3)
        before = outbox.batch(10)
        assert [record.event_id for record in before[:2]] == original_ids
        assert [record.sequence for record in before] == [1, 2, 3]
        evicted, later_ids = outbox.append(["new-alert"], "boot-old")
        assert evicted == 1
        after = outbox.batch(10)
        assert [record.line for record in after] == ["two", "important", "new-alert"]
        assert [record.sequence for record in after] == [2, 3, 4]
        assert after[-1].event_id == later_ids[0]
        assert [record.record_class for record in after] == ["event", "alert", "alert"]
        outbox.acknowledge_batch([after[0], after[-1]])
        assert [record.line for record in outbox.batch(10)] == ["important"]
        outbox.close()

        legacy_path = Path(directory) / "legacy.db"
        legacy = sqlite3.connect(legacy_path)
        legacy.execute("CREATE TABLE alerts (id INTEGER PRIMARY KEY, line TEXT NOT NULL)")
        legacy.execute("INSERT INTO alerts (line) VALUES ('legacy-alert')")
        legacy.commit()
        legacy.close()
        migrated = runner.AlertOutbox(legacy_path, max_records=3)
        legacy_record = migrated.batch(1)[0]
        assert legacy_record.line == "legacy-alert"
        assert legacy_record.boot_id == ""
        assert legacy_record.event_id
        assert legacy_record.sequence == 1
        migrated.close()

        state_path = Path(directory) / "state.db"
        state_outbox = runner.AlertOutbox(state_path, max_records=3)
        assert state_outbox.state_value("applied_revision", 0) == 0
        state_outbox.set_state_value("applied_revision", 5)
        state_outbox.close()
        state_outbox = runner.AlertOutbox(state_path, max_records=3)
        assert state_outbox.state_value("applied_revision", 0) == 5
        state_reporter = runner.Reporter(
            "http://127.0.0.1:3000", "test.token", "state-host",
            "state-host", "state-boot", SimpleNamespace(pid=os.getpid()),
            outbox_path=state_path,
        )
        assert state_reporter.apply_desired_state({
            "schema_version": 1, "revision": 4, "artifacts": {},
        }) is None
        failed_state = state_reporter.apply_desired_state({
            "schema_version": 1, "revision": 6,
            "artifacts": {"rule_pack": {"path": "/missing/rules.ggp"}},
        })
        assert failed_state == {
            "desired_revision": 6, "applied_revision": 5,
            "status": "failed", "error": "rule pack is unavailable",
        }
        assert state_reporter.outbox.state_value("applied_revision", 0) == 5
        applied_state = state_reporter.apply_desired_state({
            "schema_version": 1, "revision": 6, "artifacts": {},
        })
        assert applied_state == {
            "desired_revision": 6, "applied_revision": 6,
            "status": "applied", "error": "",
        }
        assert state_reporter.outbox.state_value("applied_revision", 0) == 6
        pack = Path(directory) / "rules.ggp"
        public_key = Path(directory) / "rules.pub"
        pack.write_bytes(b"signed-pack-placeholder")
        public_key.write_bytes(b"public-key-placeholder")
        old_pack = os.environ.get("GG_RULE_PACK")
        old_key = os.environ.get("GG_RULE_PUBLIC_KEY")
        old_verifier = os.environ.get("GG_GGRPACK")
        os.environ.update({
            "GG_RULE_PACK": str(pack), "GG_RULE_PUBLIC_KEY": str(public_key),
            "GG_GGRPACK": str(Path(directory) / "missing-ggrpack"),
        })
        try:
            verification_failure = state_reporter.apply_desired_state({
                "schema_version": 1, "revision": 7,
                "artifacts": {"rule_pack": {
                    "path": str(pack), "public_key": str(public_key),
                    "minimum_revision": 7,
                }},
            })
        finally:
            for name, value in (("GG_RULE_PACK", old_pack),
                                ("GG_RULE_PUBLIC_KEY", old_key),
                                ("GG_GGRPACK", old_verifier)):
                if value is None:
                    os.environ.pop(name, None)
                else:
                    os.environ[name] = value
        assert verification_failure == {
            "desired_revision": 7, "applied_revision": 6,
            "status": "failed", "error": "rule pack verification failed",
        }
        assert state_reporter.outbox.state_value("applied_revision", 0) == 6
        state_reporter.outbox.close()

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
    reporter.outbox.acknowledge_batch(reporter.outbox.batch(1))
    reporter.outbox.append([
        "ALERT RULE=[OLD] RULE_ID=[GGR-OLD-1] SEVERITY=[high] "
        "MONOTONIC_NS=[122] SOURCE=[process] OPERATION=[exec]"
    ], "boot-old")

    alert_attempts = 0

    def post(path, payload):
        nonlocal alert_attempts
        if path.endswith("/batches"):
            alert_attempts += 1
            if alert_attempts == 1:
                raise OSError("server unavailable")
        reports.append((path, payload))
        if path.endswith("/batches"):
            return {"acknowledged_sequence": payload["last_sequence"]}
        return {"ok": True}

    reporter.post = post
    reporter.get = lambda path: {
        "schema_version": 1, "revision": 7, "artifacts": {},
    }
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
        alert_reports = [body for path, body in reports if path.endswith("/batches")]
        if "/api/v1/ingest/health" in paths and len(alert_reports) >= 2:
            break
        time.sleep(0.02)
    reporter.stop.set()
    thread.join(timeout=3)
    assert not thread.is_alive()
    alerts = [body for path, body in reports if path.endswith("/batches")]
    assert alerts[0]["host_id"] == "runner-test-host"
    assert alerts[0]["boot_id"] == "boot-old"
    assert alerts[1]["boot_id"] == "test-boot"
    assert alerts[1]["schema_version"] == 2
    assert alerts[1]["batch_id"]
    assert alerts[1]["first_sequence"] == alerts[1]["last_sequence"]
    assert alerts[1]["records"][0]["record_class"] == "alert"
    assert alerts[1]["records"][0]["payload"].startswith("ALERT ")
    assert "BOOT_ID=[test-boot]" in alerts[1]["records"][0]["payload"]
    assert "WALL_MS=[" in alerts[1]["records"][0]["payload"]
    assert "CLOCK_UNCERTAINTY_NS=[" in alerts[1]["records"][0]["payload"]
    assert alert_attempts == 3
    reported = [body for path, body in reports
                if path == "/api/v1/agent/reported-state"]
    assert reported and reported[-1]["applied_revision"] == 7
    assert reporter.outbox.count() == 0
    reporter.outbox.close()

    received: list[tuple[str, dict]] = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            size = int(self.headers.get("Content-Length", "0"))
            payload = json.loads(self.rfile.read(size))
            received.append((self.path, payload))
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            response = {"ok": True}
            if self.path == "/api/v1/ingest/batches":
                response["acknowledged_sequence"] = payload["last_sequence"]
            self.wfile.write(json.dumps(response).encode())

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
                      if path == "/api/v1/ingest/batches"]
            assert len(alerts) == 2
            assert all(payload["records"][0]["payload"].startswith("ALERT ")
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
