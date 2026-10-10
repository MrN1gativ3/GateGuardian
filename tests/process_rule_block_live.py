#!/usr/bin/env python3
"""Run with sudo; verify a signed GGR rule denies exec before it runs."""
import errno
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time


ROOT = Path(__file__).resolve().parents[1]


def read_diagnostics(stream) -> str:
    """Read without changing the file offset shared with the loader child."""
    size = os.fstat(stream.fileno()).st_size
    return os.pread(stream.fileno(), size, 0).decode("utf-8", errors="replace")


def main() -> None:
    if os.geteuid() != 0:
        raise SystemExit("Run with sudo to load the process policy.")
    with tempfile.TemporaryDirectory(prefix="gateguardian-block-") as directory:
        directory = Path(directory)
        executable = directory / "blocked-executable"
        relative_executable = directory / "relative-executable"
        symlink_target = directory / "symlink-target"
        symlink_path = directory / "symlink-alias"
        fd_executable = directory / "fd-executable"
        script = directory / "blocked-script"
        source = directory / "block.ggr"
        private_key = directory / "private.key"
        public_key = directory / "public.key"
        pack = directory / "block.ggp"
        revision = directory / "revision"
        events_path = directory / "events"
        diagnostics_path = directory / "diagnostics"
        for target in [executable, relative_executable, symlink_target, fd_executable]:
            shutil.copyfile("/bin/true", target)
            target.chmod(0o755)
        symlink_path.symlink_to(symlink_target)
        script.write_text("#!/bin/sh\nexit 0\n", encoding="ascii")
        script.chmod(0o755)
        blocked_paths = [executable, relative_executable, symlink_target, fd_executable, script]
        source.write_text(
            "version 1;\n" + "\n".join(
                f'''rule BLOCK_TEST_EXEC_{index} {{
 Metadata {{ id "GGR-TEST-{index:04d}"; author "GateGuardian"; severity high; confidence high; mitre []; }}
 Match process {{ process.path = "{path}"; operation = "exec"; }}
 Action {{ alert; block; }}
}}'''
                for index, path in enumerate(blocked_paths, 1)
            ) + "\n",
            encoding="utf-8",
        )
        tool = ROOT / "agent/rules/ggrpack"
        subprocess.run([tool, "keygen", private_key, public_key], check=True)
        subprocess.run(
            [tool, "sign", source, pack, private_key, "block-test", "1",
             "GateGuardian", "2026-10-06"],
            check=True,
        )
        with events_path.open("w+") as events, diagnostics_path.open("w+") as diagnostics:
            monitor = subprocess.Popen(
                [
                    ROOT / "agent/loader/loader",
                    "--process-only",
                    "--process-object", ROOT / "agent/bpf/process.bpf.o",
                    "--rule-pack", pack,
                    "--rule-public-key", public_key,
                    "--rule-revision-state", revision,
                ],
                stdout=events,
                stderr=diagnostics,
            )
            try:
                deadline = time.monotonic() + 15
                while time.monotonic() < deadline:
                    diagnostic_text = read_diagnostics(diagnostics)
                    if "ggr_rules=5" in diagnostic_text:
                        break
                    if monitor.poll() is not None:
                        raise RuntimeError(
                            f"Process policy failed to start (exit {monitor.returncode})\n"
                            f"{diagnostic_text[-65536:]}"
                        )
                    time.sleep(0.1)
                else:
                    raise RuntimeError(
                        "Process policy startup timed out\n" +
                        read_diagnostics(diagnostics)[-65536:]
                    )
                for command, options in [
                    ([executable], {}),
                    (["./relative-executable"], {"cwd": directory}),
                    ([symlink_path], {}),
                    ([script], {}),
                ]:
                    try:
                        subprocess.run(command, check=True, **options)
                    except PermissionError as error:
                        assert error.errno == errno.EPERM
                    else:
                        raise AssertionError(f"Matching executable was not denied: {command}")

                fd = os.open(fd_executable, os.O_RDONLY)
                try:
                    child = subprocess.run(
                        [sys.executable, "-c",
                         "import errno,os,sys\n"
                         "try: os.execve(int(sys.argv[1]), ['fd-executable'], os.environ)\n"
                         "except OSError as e: sys.exit(73 if e.errno == errno.EPERM else 74)",
                         str(fd)],
                        pass_fds=(fd,),
                    )
                    assert child.returncode == 73, "exec by file descriptor was not denied"
                finally:
                    os.close(fd)
                assert subprocess.run(["/bin/true"]).returncode == 0
                time.sleep(0.5)
            finally:
                if monitor.poll() is None:
                    monitor.send_signal(signal.SIGTERM)
                    try:
                        monitor.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        monitor.kill()
                        monitor.wait()
            diagnostic_text = read_diagnostics(diagnostics)
            assert monitor.returncode == 0, diagnostic_text
            events.seek(0)
            records = events.read().splitlines()
        for path in blocked_paths:
            assert any(line.startswith("EXEC_BLOCKED ") and
                       f"FILE=[{path}]" in line for line in records), path
        assert any(line.startswith("ALERT RULE=[BLOCK_TEST_EXEC_") for line in records)
        stats = [line for line in diagnostic_text.splitlines()
                 if line.startswith("Process telemetry totals:")]
        assert stats and int(re.search(r"policy_blocked=(\d+)", stats[-1]).group(1)) >= 1
        assert revision.read_text(encoding="ascii") == "1\n"
        print("PASS: signed GGR rules denied absolute, relative, symlink, exec-fd, and shebang execution")
        print(stats[-1])


if __name__ == "__main__":
    main()
