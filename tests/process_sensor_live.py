#!/usr/bin/env python3
"""Run with sudo; loads a monitor and checks isolated child task lifecycles."""
import argparse
import ctypes
import errno
import os
from pathlib import Path
import re
import signal
import shutil
import subprocess
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[1]


def child(mode, block_memory_exec=False, linked_path=None):
    pid = os.fork()
    if pid == 0:
        try:
            if mode == "failed":
                try:
                    os.execv("/gateguardian-nonexistent-executable", ["missing"])
                except FileNotFoundError:
                    os._exit(42)
            if mode == "signal":
                os.kill(os.getpid(), signal.SIGTERM)
            if mode == "credentials":
                os.setgid(65534)
                os.setuid(65534)
            if mode == "execveat":
                libc = ctypes.CDLL(None, use_errno=True)
                fn = libc.execveat
                fn.argtypes = [ctypes.c_int, ctypes.c_char_p,
                               ctypes.POINTER(ctypes.c_char_p), ctypes.POINTER(ctypes.c_char_p), ctypes.c_int]
                fn.restype = ctypes.c_int
                argv = (ctypes.c_char_p * 2)(b"true", None)
                env = (ctypes.c_char_p * 1)(None)
                fn(-100, b"/bin/true", argv, env, 0)
                os._exit(99)
            if mode == "memfd":
                # Copy a known benign executable to an executable memfd.
                fd = os.memfd_create("gateguardian-test", os.MFD_CLOEXEC | getattr(os, "MFD_EXEC", 0x10))
                with open("/bin/true", "rb") as source:
                    with os.fdopen(os.dup(fd), "wb") as target:
                        shutil.copyfileobj(source, target)
                os.execve(fd, ["memfd-test"], os.environ)
            if mode == "unlinked":
                # Keep a read-only fd after removing the directory entry.
                with tempfile.TemporaryDirectory(prefix="gateguardian-unlinked-") as tmp:
                    path = Path(tmp) / "benign-executable"
                    shutil.copyfile("/bin/true", path)
                    path.chmod(0o755)
                    fd = os.open(path, os.O_RDONLY)
                    path.unlink()
                    # Remove the now-empty directory before exec replaces Python.
                    os.rmdir(tmp)
                    os.execve(fd, ["unlinked-test"], os.environ)
            if mode == "name-spoof":
                os.execv(linked_path, ["linked-test"])
            if mode == "arguments":
                os.execv("/bin/true", ["argv-test", "", "two words", "line\n\033]"])
            if mode == "long-arguments":
                os.execv("/bin/true", ["long-argv-test", "x" * 2048])
            if mode == "exec":
                os.execv("/bin/sh", ["sh", "-c", "exit 7"])
            os.execv("/bin/true", ["true"])
        except PermissionError as error:
            if block_memory_exec and mode in ("memfd", "unlinked") and error.errno == errno.EPERM:
                os._exit(77)  # Expected only when our explicit policy denies exec.
            os._exit(99)
        except BaseException:
            os._exit(99)
    _, status = os.waitpid(pid, 0)
    expected = {"failed": 42 << 8, "signal": signal.SIGTERM, "exec": 7 << 8}.get(mode, 0)
    if block_memory_exec and mode == "memfd":
        expected = 77 << 8
    if block_memory_exec and mode == "unlinked":
        # /tmp may be tmpfs or a disk filesystem; the observed identity decides.
        assert status in (0, 77 << 8), f"{mode} child failed: status={status}"
    else:
        assert status == expected, f"{mode} child failed: status={status}"
    return pid, status


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--block-memory-exec", action="store_true",
                        help="temporarily enable the system-wide execution policy during this check")
    options = parser.parse_args()
    if os.geteuid() != 0:
        raise SystemExit("Run with sudo to load the process sensor.")
    with tempfile.TemporaryDirectory(prefix="gateguardian-process-") as tmp:
        with (Path(tmp) / "events").open("w+") as events, (Path(tmp) / "diagnostics").open("w+") as diagnostics:
            command = [str(ROOT / "agent/loader/loader"), "--process-only", "--process-object", str(ROOT / "agent/bpf/process.bpf.o")]
            if options.block_memory_exec:
                command.append("--block-memory-exec")
            monitor = subprocess.Popen(command, stdout=events, stderr=diagnostics)
            try:
                deadline = time.monotonic() + 15
                while time.monotonic() < deadline:
                    diagnostics.seek(0)
                    if "GateGuardian process monitor:" in diagnostics.read():
                        break
                    if monitor.poll() is not None:
                        raise RuntimeError("Process sensor failed to start")
                    time.sleep(0.1)
                else:
                    raise RuntimeError("Process sensor startup timed out")
                # A memfd-looking basename must not override actual link count.
                linked_path = Path(tmp) / "memfd:linked-test"
                shutil.copyfile("/bin/true", linked_path)
                linked_path.chmod(0o755)
                outcomes = {mode: child(mode, options.block_memory_exec, str(linked_path)) for mode in ("exec", "execveat", "failed", "signal", "credentials",
                                                        "arguments", "long-arguments", "memfd", "unlinked", "name-spoof")}
                children = {mode: outcome[0] for mode, outcome in outcomes.items()}
                statuses = {mode: outcome[1] for mode, outcome in outcomes.items()}
                tids = []
                thread = threading.Thread(target=lambda: tids.append(threading.get_native_id()))
                thread.start()
                thread.join()
                time.sleep(1)
            finally:
                if monitor.poll() is None:
                    monitor.send_signal(signal.SIGTERM)
                    try:
                        monitor.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        monitor.kill()
                        monitor.wait()
                        print("Monitor shutdown timed out; test killed it")
                diagnostics.seek(0)
                diagnostic_text = diagnostics.read()
                if monitor.returncode:
                    print(diagnostic_text)
            assert monitor.returncode == 0, f"Monitor exited with {monitor.returncode}"
            events.seek(0)
            records = events.read().splitlines()
            def get(pid, kind):
                return [line for line in records if line.startswith(kind + " ") and f" PID=[{pid}] " in line]
            for mode, pid in children.items():
                forks = get(pid, "FORK")
                exits = get(pid, "EXIT")
                assert forks and exits, f"Missing fork/exit for {mode}"
                assert any(f"CREATOR_TGID=[{os.getpid()}]" in r and f"TGID=[{pid}]" in r and "CAPTURE_ERRORS=[0]" in r for r in forks), f"Incorrect fork metadata: {mode}"
                assert any("CAPTURE_ERRORS=[0]" in r for r in exits), f"Exit metadata failure: {mode}"
                execs = get(pid, "EXEC")
                if mode in ("failed", "signal"):
                    assert not execs, f"Unexpected successful exec: {mode}"
                elif options.block_memory_exec and mode in ("memfd", "unlinked") and statuses[mode] == 77 << 8:
                    assert not execs, f"Denied executable ran: {mode}"
                    blocked = get(pid, "EXEC_BLOCKED")
                    assert len(blocked) == 1 and "POLICY_RET=[-1]" in blocked[0], f"Missing policy denial: {mode}"
                    assert "CAPTURE_ERRORS=[0]" in blocked[0], f"Blocked identity capture failed: {mode}"
                    lifecycle = [r.split()[0] for r in records if f" PID=[{pid}] " in r
                                 and r.split()[0] in ("FORK", "EXEC", "EXEC_BLOCKED", "EXIT")]
                    assert lifecycle == ["FORK", "EXEC_BLOCKED", "EXIT"], f"Incorrect blocked lifecycle: {lifecycle}"
                else:
                    assert not get(pid, "EXEC_BLOCKED"), f"Unexpected denial: {mode}"
                    assert len(execs) == 1, f"Expected one successful exec for {mode}, got {len(execs)}"
                    assert "CAPTURE_ERRORS=[0]" in execs[0], f"Exec metadata failure: {mode}"
                    assert f"OLD_PID=[{pid}]" in execs[0], f"Incorrect pre-exec PID: {mode}"
                    assert "FILE=[]" not in execs[0], f"Missing executable name: {mode}"
                    lifecycle = [r.split()[0] for r in records if f" PID=[{pid}] " in r
                                 and r.split()[0] in ("FORK", "EXEC", "EXEC_BLOCKED", "EXIT")]
                    assert lifecycle == ["FORK", "EXEC", "EXIT"], f"Incorrect lifecycle order: {mode}: {lifecycle}"
            assert any("EXIT_CODE=[7]" in r for r in get(children["exec"], "EXIT"))
            assert any("EXIT_CODE=[42]" in r for r in get(children["failed"], "EXIT"))
            assert any("EXIT_SIGNAL=[15]" in r for r in get(children["signal"], "EXIT"))
            linked = get(children["name-spoof"], "EXEC")[0]
            assert "EXE_NAME=[memfd:linked-test]" in linked, "Linked executable identity missing"
            assert "EXE_NLINK=[1]" in linked, "Linked executable misclassified"
            assert "INDICATOR=[anonymous-memory-exec]" not in linked, "Name spoof caused a false indicator"
            arguments = get(children["arguments"], "EXEC")[0]
            assert "ARGC=[4]" in arguments, "Incorrect argument count"
            assert "ARGV0=[argv-test] ARGV1=[] ARGV2=[two words]" in arguments, "Argument boundaries lost"
            assert "ARGV3=[line\\x0a\\x1b\\x5d]" in arguments, "Control characters not escaped"
            long_arguments = get(children["long-arguments"], "EXEC")[0]
            assert "ARGS_TRUNCATED=[1]" in long_arguments and "ARGV_PARTIAL=[" in long_arguments, "Truncation not reported"
            memfd_kind = "EXEC_BLOCKED" if options.block_memory_exec else "EXEC"
            assert "INDICATOR=[anonymous-memory-exec]" in get(children["memfd"], memfd_kind)[0], "Memfd execution not identified"
            assert "EXE_NAME=[memfd:gateguardian-test]" in get(children["memfd"], memfd_kind)[0], "Missing actual memfd identity"
            for mode in ("memfd", "unlinked"):
                denied = options.block_memory_exec and statuses[mode] == 77 << 8
                record = get(children[mode], "EXEC_BLOCKED" if denied else "EXEC")[0]
                assert "EXE_NLINK=[0]" in record, f"Unlinked identity missing: {mode}"
                assert "EXE_INODE=[0]" not in record, f"Inode missing: {mode}"
                assert "INDICATOR=[" in record, f"Execution indicator missing: {mode}"
            assert any("UID=[65534]" in r and "EUID=[65534]" in r and "GID=[65534]" in r for r in get(children["credentials"], "EXEC"))
            assert any(f"TGID=[{os.getpid()}]" in r for r in get(tids[0], "FORK")), "Thread creation missing or wrong TGID"
            thread_exits = get(tids[0], "EXIT")
            assert any(f"TGID=[{os.getpid()}]" in r and "CAPTURE_ERRORS=[0]" in r for r in thread_exits), "Thread exit missing or wrong metadata"
            assert not get(tids[0], "EXEC"), "Unexpected thread exec"
            stats = [r for r in diagnostic_text.splitlines() if r.startswith("Process telemetry totals:")]
            assert stats, "Missing statistics"
            assert re.search(r"buffer_full=0(?:\s|$)", stats[-1]), f"Events dropped: {stats[-1]}"
            assert re.search(r"policy_read_failures=0(?:\s|$)", stats[-1]), f"Policy reads failed: {stats[-1]}"
            blocked_count = int(re.search(r"policy_blocked=(\d+)", stats[-1]).group(1))
            if options.block_memory_exec:
                assert blocked_count >= 1, "Policy did not count the memfd denial"
                print("PASS: policy denied memfd before execution; normal executables still ran")
            else:
                assert blocked_count == 0, "Monitoring mode unexpectedly enforced a policy"
            print("PASS: lifecycle, execveat, failed exec, credentials, threads, argument boundaries/truncation, memfd, unlinked executable")
            print(stats[-1])


if __name__ == "__main__":
    main()
