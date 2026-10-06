#!/usr/bin/env python3
"""Verify mmap/mprotect/pkey_mprotect telemetry on owned pages; no code is executed."""
import argparse
import ctypes
import errno
import mmap
import os
from pathlib import Path
import re
import signal
import subprocess
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[1]


def exercise_memory():
    libc = ctypes.CDLL(None, use_errno=True)
    libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_int,
                         ctypes.c_int, ctypes.c_long]
    libc.mmap.restype = ctypes.c_void_p
    libc.mprotect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
    libc.mprotect.restype = ctypes.c_int
    # glibc redirects pkey_mprotect(..., -1) to mprotect. Call the actual syscall
    # so the test exercises the PKEY_MPROTECT tracepoints. Derive its native
    # number from installed headers instead of hard-coding an architecture ABI.
    syscall_macro = subprocess.run(
        ["cc", "-E", "-P", "-include", "sys/syscall.h", "-"],
        input="SYS_pkey_mprotect\n", text=True, capture_output=True, check=True)
    pkey_syscall_number = int(syscall_macro.stdout.strip().splitlines()[-1])
    libc.syscall.restype = ctypes.c_long
    libc.munmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
    libc.munmap.restype = ctypes.c_int
    page = mmap.PAGESIZE
    rw = mmap.PROT_READ | mmap.PROT_WRITE
    rx = mmap.PROT_READ | mmap.PROT_EXEC
    rwx = rw | mmap.PROT_EXEC
    anonymous = mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS
    expected = []
    allocations = []

    def allocate(length, prot, flags=anonymous, fd=-1, expected_error=0):
        ctypes.set_errno(0)
        address = libc.mmap(None, length, prot, flags, fd, 0)
        failed = address == ctypes.c_void_p(-1).value
        result = -ctypes.get_errno() if failed else address
        if expected_error:
            assert failed and result == -expected_error, f"mmap got {result}, expected {-expected_error}"
        else:
            assert not failed and address is not None, f"mmap failed: errno={ctypes.get_errno()}"
            allocations.append((address, length))
        expected.append(dict(kind="MMAP", tid=threading.get_native_id(), address=0,
                             length=length, prot=prot, result=result, flags=flags, fd=fd))
        return address

    def protect(address, length, prot, pkey=None, expected_error=0):
        ctypes.set_errno(0)
        if pkey is None:
            result = libc.mprotect(address, length, prot)
            kind = "MPROTECT"
        else:
            result = libc.syscall(ctypes.c_long(pkey_syscall_number), ctypes.c_void_p(address),
                                  ctypes.c_size_t(length), ctypes.c_ulong(prot), ctypes.c_int(pkey))
            kind = "PKEY_MPROTECT"
        actual = -ctypes.get_errno() if result == -1 else result
        assert actual == -expected_error, f"{kind} got {actual}, expected {-expected_error}"
        expected.append(dict(kind=kind, tid=threading.get_native_id(), address=address,
                             length=length, prot=prot, result=actual, pkey=pkey))

    try:
        address = allocate(3 * page, rw)
        # Only scalar bytes are touched; executable permissions never imply a jump.
        ctypes.memset(address, 0, page)
        protect(address, 3 * page, rx)
        protect(address, 3 * page, rwx)
        protect(address, 3 * page, rw)
        protect(address, 3 * page, rx, pkey=-1)
        protect(address, 3 * page, rx, pkey=-2, expected_error=errno.EINVAL)
        protect(address + 1, page, rx, expected_error=errno.EINVAL)
        allocate(0, rx, expected_error=errno.EINVAL)
        allocate(page, rx, mmap.MAP_PRIVATE, -1, expected_error=errno.EBADF)
        allocate(page, rx)
        allocate(2 * page, rwx)
        with open("/bin/true", "rb") as source:
            allocate(page, rx, mmap.MAP_PRIVATE, source.fileno())

        barrier = threading.Barrier(3)
        errors = []

        def worker(pages):
            try:
                barrier.wait(timeout=5)
                buffer = allocate(pages * page, rw)
                protect(buffer, pages * page, rx)
            except BaseException as error:
                errors.append(error)

        threads = [threading.Thread(target=worker, args=(4,)),
                   threading.Thread(target=worker, args=(5,))]
        for thread in threads:
            thread.start()
        barrier.wait(timeout=5)
        for thread in threads:
            thread.join(timeout=5)
            assert not thread.is_alive(), "Memory worker timed out"
        assert not errors, f"Concurrent workload failed: {errors}"
        return expected
    finally:
        for address, length in allocations:
            libc.munmap(address, length)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workload-only", action="store_true",
                        help="check owned pages without loading BPF")
    options = parser.parse_args()
    if options.workload_only:
        expected = exercise_memory()
        print(f"PASS: benign memory workload verified {len(expected)} syscall outcomes")
        return
    if os.geteuid() != 0:
        raise SystemExit("Run with sudo to load the process sensor.")
    with tempfile.TemporaryDirectory(prefix="gateguardian-memory-") as tmp:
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
                expected = exercise_memory()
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
                if kind in ("MMAP", "MPROTECT", "PKEY_MPROTECT"):
                    records.append((kind, dict(re.findall(r"([A-Z_]+)=\[([^\]]*)\]", line))))
            for call in expected:
                matches = [fields for kind, fields in records if kind == call["kind"]
                           and int(fields["PID"]) == call["tid"]
                           and int(fields["ADDRESS_ARG"], 16) == call["address"]
                           and int(fields["LENGTH_ARG"]) == call["length"]
                           and int(fields["PROT_ARG"], 16) == call["prot"]
                           and int(fields["SYSCALL_RET"]) == call["result"]
                           and (kind != "PKEY_MPROTECT" or int(fields["PKEY_ARG"]) == call["pkey"])]
                assert len(matches) == 1, (
                    f"Expected one memory event, found {len(matches)}: {call}; "
                    f"matched={matches}; sensor={diagnostic_text}")
                fields = matches[0]
                assert int(fields["TGID"]) == os.getpid() and fields["CAPTURE_ERRORS"] == "0"
                assert fields["PHASE"] == "completed"
                assert 0 < int(fields["SYSCALL_STARTED_NS"]) <= int(fields["MONOTONIC_NS"])
                assert fields["REQUESTED_EXEC"] == str(int(bool(call["prot"] & mmap.PROT_EXEC)))
                wx = (call["prot"] & 6) == 6
                assert fields["REQUESTED_WX"] == str(int(wx))
                if call["result"] < 0:
                    assert fields["RESULT"] == "error" and int(fields["ERRNO"]) == -call["result"]
                    assert "INDICATOR" not in fields, "Failed request was labelled as a successful change"
                    assert "MAPPED_ADDR" not in fields
                else:
                    assert fields["RESULT"] == "success"
                    if wx:
                        assert fields["INDICATOR"] == "requested-writable-executable-memory"
                    elif call["prot"] & mmap.PROT_EXEC:
                        assert fields["INDICATOR"] == "requested-executable-memory"
                    else:
                        assert "INDICATOR" not in fields
                if call["kind"] == "MMAP":
                    assert int(fields["MMAP_FLAGS"], 16) == call["flags"]
                    assert int(fields["FD_ARG"]) == call["fd"] and fields["OFFSET_ARG"] == "0"
                    assert fields["FD_IGNORED"] == str(int(bool(call["flags"] & mmap.MAP_ANONYMOUS)))
                    if call["result"] >= 0:
                        assert int(fields["MAPPED_ADDR"], 16) == call["result"]
            stats = [r for r in diagnostic_text.splitlines() if r.startswith("Process telemetry totals:")]
            assert stats, "Missing statistics"
            for name in ("buffer_full", "capture_failures", "syscall_tracking_failures"):
                assert re.search(rf"{name}=0(?:\s|$)", stats[-1]), stats[-1]
            print("PASS: mmap, mprotect, pkey_mprotect, executable/WX requests, failures, concurrent threads")
            print(stats[-1])


if __name__ == "__main__":
    main()
