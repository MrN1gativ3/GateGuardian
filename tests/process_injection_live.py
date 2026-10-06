#!/usr/bin/env python3
"""Verify process-access telemetry using only owned child processes and data buffers.

Run: sudo python3 tests/process_injection_live.py
"""
import argparse
import ctypes
import errno
import os
from pathlib import Path
import re
import signal
import subprocess
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[1]
INVALID_PID = 2147483647
PTRACE_POKEDATA = 5
PTRACE_ATTACH = 16
PTRACE_DETACH = 17


class IOVec(ctypes.Structure):
    _fields_ = [("base", ctypes.c_void_p), ("length", ctypes.c_size_t)]


def exercise_process_access():
    """Return expected syscall records; the child confirms its data was changed."""
    libc = ctypes.CDLL(None, use_errno=True)
    libc.ptrace.argtypes = [ctypes.c_uint, ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p]
    libc.ptrace.restype = ctypes.c_long
    libc.process_vm_writev.argtypes = [ctypes.c_int, ctypes.POINTER(IOVec), ctypes.c_ulong,
                                      ctypes.POINTER(IOVec), ctypes.c_ulong, ctypes.c_ulong]
    libc.process_vm_writev.restype = ctypes.c_ssize_t

    # The child gets a private copy of these scalar data buffers after fork.
    # No executable memory, arbitrary third-party target, or payload is involved.
    target = (ctypes.c_ulong * 3)(0, 0, 0)
    command_read, command_write = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(command_write)
        try:
            if os.read(command_read, 1) != b"v":
                os._exit(90)
            os._exit(0 if list(target) == [33, 44, 55] else 91)
        finally:
            os._exit(92)

    os.close(command_read)
    expected = []
    reaped = False

    def ptrace(request, target_pid, address=0, value=0, expected_ret=0):
        ctypes.set_errno(0)
        result = libc.ptrace(request, target_pid, ctypes.c_void_p(address), ctypes.c_void_p(value))
        actual = -ctypes.get_errno() if result == -1 else result
        assert actual == expected_ret, f"ptrace request {request}: got {actual}, expected {expected_ret}"
        expected.append((threading.get_native_id(), "PTRACE", target_pid, actual, request, 0))

    def write(target_pid, index, value, flags=0, address=None, expected_ret=None):
        source = ctypes.c_ulong(value)
        local = IOVec(ctypes.addressof(source), ctypes.sizeof(source))
        remote_address = ctypes.addressof(target) + index * ctypes.sizeof(source) if address is None else address
        remote = IOVec(remote_address, ctypes.sizeof(source))
        ctypes.set_errno(0)
        result = libc.process_vm_writev(target_pid, ctypes.byref(local), 1, ctypes.byref(remote), 1, flags)
        actual = -ctypes.get_errno() if result == -1 else result
        wanted = ctypes.sizeof(source) if expected_ret is None else expected_ret
        assert actual == wanted, f"process_vm_writev: got {actual}, expected {wanted}"
        expected.append((threading.get_native_id(), "PROCESS_VM_WRITEV", target_pid, actual, 0, flags))

    try:
        write(pid, 0, 11)
        write(INVALID_PID, 0, 11, expected_ret=-errno.ESRCH)
        write(pid, 0, 11, address=0, expected_ret=-errno.EFAULT)
        write(pid, 0, 11, flags=1, expected_ret=-errno.EINVAL)
        ptrace(PTRACE_ATTACH, INVALID_PID, expected_ret=-errno.ESRCH)

        # Concurrent callers use distinct TIDs but share one TGID and target.
        # Hold both workers until they exist, avoiding accidental TID reuse.
        errors = []
        barrier = threading.Barrier(3)

        def worker(index, value):
            try:
                barrier.wait(timeout=5)
                write(pid, index, value)
            except BaseException as error:
                errors.append(error)

        workers = [threading.Thread(target=worker, args=(1, 44)),
                   threading.Thread(target=worker, args=(2, 55))]
        for thread in workers:
            thread.start()
        barrier.wait(timeout=5)
        for thread in workers:
            thread.join(timeout=5)
            assert not thread.is_alive(), "Writer thread timed out"
        assert not errors, f"Concurrent write failed: {errors}"

        # Attach/stop the child, change one scalar, and resume it through detach.
        ptrace(PTRACE_ATTACH, pid)
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            waited, status = os.waitpid(pid, os.WNOHANG | os.WUNTRACED)
            if waited:
                assert os.WIFSTOPPED(status), f"Child did not stop: {status}"
                break
            time.sleep(0.01)
        else:
            raise AssertionError("ptrace attach stop timed out")
        ptrace(PTRACE_POKEDATA, pid, ctypes.addressof(target), 33)
        ptrace(PTRACE_DETACH, pid)
        os.write(command_write, b"v")
        waited, status = os.waitpid(pid, 0)
        reaped = True
        assert waited == pid and status == 0, f"Child data verification failed: {status}"
        return expected
    finally:
        os.close(command_write)
        if not reaped:
            # Always release the owned child, including when a ptrace check fails.
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            os.waitpid(pid, 0)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workload-only", action="store_true",
                        help="exercise owned child buffers without loading BPF")
    options = parser.parse_args()
    if options.workload_only:
        calls = exercise_process_access()
        print(f"PASS: benign workload verified {len(calls)} syscall outcomes without loading BPF")
        return
    if os.geteuid() != 0:
        raise SystemExit("Run with sudo to load the process sensor.")
    with tempfile.TemporaryDirectory(prefix="gateguardian-process-access-") as tmp:
        with (Path(tmp) / "events").open("w+") as events, (Path(tmp) / "diagnostics").open("w+") as diagnostics:
            monitor = subprocess.Popen([str(ROOT / "agent/loader/loader"), "--process-only", "--process-object", str(ROOT / "agent/bpf/process.bpf.o")],
                                       stdout=events, stderr=diagnostics)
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
                expected = exercise_process_access()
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
            records = []
            for line in events:
                kind = line.split()[0]
                if kind in ("PTRACE", "PROCESS_VM_WRITEV"):
                    fields = dict(re.findall(r"([A-Z_]+)=\[([^\]]*)\]", line))
                    records.append((kind, fields))
            for tid, kind, target_pid, result, request, flags in expected:
                matches = [fields for record_kind, fields in records if record_kind == kind
                           and int(fields["PID"]) == tid
                           and int(fields["TARGET_PID_ARG"]) == target_pid
                           and int(fields["SYSCALL_RET"]) == result
                           and (kind != "PTRACE" or int(fields["PTRACE_REQUEST"]) == request)
                           and (kind != "PROCESS_VM_WRITEV" or int(fields["SYSCALL_FLAGS"], 16) == flags)]
                assert len(matches) == 1, f"Missing/duplicate event: {(tid, kind, target_pid, result, request, flags)}"
                fields = matches[0]
                assert int(fields["TGID"]) == os.getpid(), "Incorrect caller process"
                assert fields["PHASE"] == "completed" and fields["CAPTURE_ERRORS"] == "0"
                assert 0 < int(fields["SYSCALL_STARTED_NS"]) <= int(fields["MONOTONIC_NS"])
                assert fields["RESULT"] == ("error" if result < 0 else "success")
                if result < 0:
                    assert int(fields["ERRNO"]) == -result
                elif kind == "PROCESS_VM_WRITEV":
                    assert int(fields["BYTES_WRITTEN"]) == result
                if kind == "PROCESS_VM_WRITEV":
                    assert fields["LOCAL_IOV_COUNT"] == fields["REMOTE_IOV_COUNT"] == "1"
            stats = [r for r in diagnostic_text.splitlines() if r.startswith("Process telemetry totals:")]
            assert stats, "Missing statistics"
            for name in ("buffer_full", "capture_failures", "syscall_tracking_failures"):
                assert re.search(rf"{name}=0(?:\s|$)", stats[-1]), stats[-1]
            print("PASS: ptrace attach/write/detach, cross-process writes, failures, concurrent thread correlation")
            print(stats[-1])


if __name__ == "__main__":
    main()
