#!/usr/bin/env python3
"""Run from the repository root: sudo python3 tests/file_sensor_live.py.

Loads a separate monitor, performs isolated operations, and checks its output.
"""
import ctypes
import os
from pathlib import Path
import signal
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
EXPECTED = {"CREATE", "OPEN", "READ_CHECK", "WRITE_CHECK", "RENAME", "LINK",
            "SYMLINK", "CHMOD", "CHOWN", "MKDIR", "RMDIR", "DELETE", "TRUNCATE"}


def main():
    if os.geteuid() != 0:
        raise SystemExit("Run with sudo to load the BPF LSM sensor.")
    with tempfile.TemporaryDirectory(prefix="gateguardian-live-") as tmp:
        base = Path(tmp)
        source = base / "smoke.ggr"
        source.write_text(f"""version 1;
rule FILE_WRITE_SMOKE {{
    Metadata {{ id "GGR-TEST-0001"; author "GateGuardian"; severity low; confidence high; mitre []; }}
    Match file {{ operation = "write"; file.path = "{base / 'original'}"; }}
    Action {{ alert; }}
}}
""", encoding="utf-8")
        tool = ROOT / "agent/rules/ggrpack"
        key, public_key, pack = (base / name for name in ("private", "public", "smoke.ggp"))
        subprocess.run([tool, "keygen", key, public_key], check=True)
        subprocess.run([tool, "sign", source, pack, key, "file-smoke", "1",
                        "GateGuardian", "2026-12-14"], check=True)
        with (base / "events.log").open("w+") as events, (base / "sensor.log").open("w+") as diagnostics:
            monitor = subprocess.Popen(
                [ROOT / "agent/loader/loader", "--file-only", "--file-object", ROOT / "agent/bpf/file.bpf.o",
                 "--rule-pack", pack, "--rule-public-key", public_key,
                 "--rule-revision-state", base / "revision"],
                stdout=events, stderr=diagnostics)
            shutdown_timeout = False
            try:
                deadline = time.monotonic() + 15
                while time.monotonic() < deadline:
                    diagnostics.seek(0)
                    if "GateGuardian file monitor:" in diagnostics.read():
                        break
                    if monitor.poll() is not None:
                        raise RuntimeError("Sensor failed to start")
                    time.sleep(0.1)
                else:
                    raise RuntimeError("Sensor startup timed out")

                path = base / "original"
                with path.open("wb") as f:
                    f.write(b"GateGuardian live check\n")
                with path.open("rb") as f:
                    assert f.read() == b"GateGuardian live check\n"
                renamed = base / "renamed"
                path.rename(renamed)
                hard = base / "hard-link"
                os.link(renamed, hard)
                symlink = base / "symlink"
                os.symlink("renamed", symlink)
                os.chmod(renamed, 0o640)
                os.chown(renamed, -1, os.getgid())
                os.truncate(renamed, 4)
                directory = base / "directory"
                directory.mkdir()
                directory.rmdir()

                # A pathname longer than the original 256-byte buffer.
                deep = base
                for i in range(5):
                    deep = deep / (str(i) + "d" * 60)
                    deep.mkdir()
                long_file = deep / "long-path-file"
                long_file.write_bytes(b"long path")

                # Exercise rename exchange and ensure its flag survives decoding.
                exchange = base / "exchange"
                exchange.write_bytes(b"exchange")
                libc = ctypes.CDLL(None, use_errno=True)
                renameat2 = libc.renameat2
                renameat2.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
                renameat2.restype = ctypes.c_int
                if renameat2(-100, os.fsencode(renamed), -100, os.fsencode(exchange), 2):
                    raise OSError(ctypes.get_errno(), "renameat2(RENAME_EXCHANGE)")

                # A modest burst: report losses, rather than assuming loss-free capture.
                for i in range(100):
                    burst = base / f"burst-{i}"
                    burst.write_bytes(b"burst")
                    burst.unlink()
                hard.unlink()
                symlink.unlink()
                renamed.unlink()
                exchange.unlink()
                time.sleep(1)
            finally:
                if monitor.poll() is None:
                    monitor.send_signal(signal.SIGTERM)
                    try:
                        monitor.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        shutdown_timeout = True
                        monitor.kill()
                        monitor.wait()
                diagnostics.seek(0)
                diagnostic_text = diagnostics.read()
                if monitor.returncode:
                    print(diagnostic_text)
            if shutdown_timeout:
                raise RuntimeError("Monitor did not stop within 10 seconds after SIGTERM; test killed it")
            if monitor.returncode:
                raise RuntimeError(f"Sensor exited with {monitor.returncode}")
            events.seek(0)
            records = []
            matched = False
            for line in events:
                if f" PID=[{os.getpid()}] " in line and str(base) in line:
                    records.append(line)
                if (line.startswith("ALERT ") and "RULE_ID=[GGR-TEST-0001]" in line
                        and f"TGID=[{os.getpid()}]" in line
                        and f" FILE=[{base / 'original'}]" in line):
                    matched = True
            assert matched, "Signed file.path write rule did not alert"
            seen = {line.split()[0] for line in records}
            missing = EXPECTED - seen
            assert not missing, f"Missing operation events: {sorted(missing)}"
            for operation in ("READ_CHECK", "WRITE_CHECK"):
                assert any(
                    line.startswith(operation + " ") and f"PATH=[{path}]" in line
                    and "CAPTURE_ERRORS=[0]" in line for line in records
                ), f"{operation} did not capture the full path"
            assert any(f"PATH=[{long_file}]" in line and "CAPTURE_ERRORS=[0]" in line for line in records), "Long-path capture failed"
            assert any("RENAME_FLAGS=[0x2]" in line for line in records), "Rename exchange flags missing"
            assert any("NEW_UID=[unchanged]" in line for line in records), "Chown unchanged UID missing"
            stats = [line for line in diagnostic_text.splitlines() if line.startswith("File telemetry totals:")]
            assert stats, "Missing loss statistics"
            print("PASS: 13 file operations, full paths, and a signed file write alert")
            print(f"Observed {len(records)} test-process events")
            print(stats[-1])


if __name__ == "__main__":
    main()
