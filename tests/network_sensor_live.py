#!/usr/bin/env python3
"""Run with sudo; verify completed loopback network events without external traffic."""
import ctypes
import os
from pathlib import Path
import re
import signal
import socket
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
FIELD = re.compile(r"([A-Z_]+)=\[([^]]*)\]")


def fields(line):
    return dict(FIELD.findall(line))


def main():
    if os.geteuid() != 0:
        raise SystemExit("Run this check with sudo")
    with tempfile.TemporaryDirectory(prefix="gateguardian-network-") as directory:
        directory = Path(directory)
        with (directory / "events").open("w+") as events, (directory / "stats").open("w+") as stats:
            monitor = subprocess.Popen([
                str(ROOT / "agent/loader/loader"), "--network-only",
                "--network-object", str(ROOT / "agent/bpf/network.bpf.o"),
            ], cwd=ROOT, stdout=events, stderr=stats)
            try:
                deadline = time.monotonic() + 10
                while True:
                    stats.seek(0)
                    diagnostics = stats.read()
                    if "GateGuardian network monitor:" in diagnostics:
                        break
                    if monitor.poll() is not None or time.monotonic() >= deadline:
                        raise RuntimeError(f"Network sensor did not start: {diagnostics}")
                    time.sleep(0.05)

                server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                server.bind(("127.0.0.1", 0))
                server.listen(1)
                port = server.getsockname()[1]
                client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                client.connect(("127.0.0.1", port))
                accepted, _ = server.accept()
                accepted.close()
                client.close()
                with socket.create_connection(("127.0.0.1", port)):
                    libc = ctypes.CDLL(None, use_errno=True)
                    accepted_without_address = libc.accept(server.fileno(), None, None)
                    if accepted_without_address < 0:
                        raise OSError(ctypes.get_errno(), "accept without peer address")
                    os.close(accepted_without_address)
                server.close()

                ipv6_port = None
                if socket.has_ipv6:
                    try:
                        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as server6:
                            server6.bind(("::1", 0))
                            server6.listen(1)
                            ipv6_port = server6.getsockname()[1]
                            with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as client6:
                                client6.connect(("::1", ipv6_port))
                                accepted6, _ = server6.accept()
                                accepted6.close()
                    except OSError:
                        ipv6_port = None

                unused = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                unused.bind(("127.0.0.1", 0))
                refused_port = unused.getsockname()[1]
                unused.close()
                refused = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                try:
                    refused.connect(("127.0.0.1", refused_port))
                except ConnectionRefusedError:
                    pass
                else:
                    raise AssertionError("Expected the unused loopback port to refuse the connection")
                finally:
                    refused.close()
                time.sleep(0.5)
            finally:
                if monitor.poll() is None:
                    monitor.send_signal(signal.SIGTERM)
                    try:
                        monitor.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        monitor.kill()
                        monitor.wait()
                stats.seek(0)
                diagnostics = stats.read()
            assert monitor.returncode == 0, diagnostics
            events.seek(0)
            records = [(line.split(" ", 1)[0], fields(line)) for line in events.read().splitlines()]
            own = [(kind, value) for kind, value in records if value.get("TGID") == str(os.getpid())]
            assert any(kind == "BIND" and value.get("RESULT") == "success" and
                       value.get("ADDRESS") == "127.0.0.1" and value.get("PORT") == "0"
                       for kind, value in own), "Missing successful IPv4 bind"
            assert any(kind == "CONNECT" and value.get("RESULT") == "success" and
                       value.get("PROTOCOL") == "tcp" and
                       value.get("PORT") == str(port) for kind, value in own), \
                   f"Missing blocking connect; observed own records: {own}"
            assert any(kind == "ACCEPT" and value.get("RESULT") == "success" and
                       "ACCEPTED_FD" in value for kind, value in own), "Missing accept"
            assert any(kind == "ACCEPT" and value.get("RESULT") == "success" and
                       value.get("ACCEPTED_FD") == str(accepted_without_address) and
                       value.get("ADDRESS") == "unavailable" and
                       value.get("CAPTURE_ERRORS") == "8" and value.get("PROTOCOL") == "tcp"
                       for kind, value in own), "Addressless accept incorrectly lost metadata"
            if ipv6_port is not None:
                assert any(kind == "CONNECT" and value.get("RESULT") == "success" and
                           value.get("FAMILY") == "IPv6" and value.get("ADDRESS") == "::1" and
                           value.get("PORT") == str(ipv6_port) for kind, value in own), \
                       f"Missing IPv6 connect; observed own records: {own}"
            assert any(kind == "CONNECT" and value.get("RESULT") == "error" and
                       value.get("PORT") == str(refused_port) for kind, value in own), "Missing refused connect"
            assert all(int(value["PROCESS_START_NS"]) > 0 for _, value in own), "Missing process identity"
            assert "Network telemetry totals:" in diagnostics, diagnostics
            print("PASS: IPv4 bind, connect, accept, TCP protocol, refusal, identity, and clean shutdown")
            print(diagnostics.strip())


if __name__ == "__main__":
    main()
