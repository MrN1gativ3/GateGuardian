#!/usr/bin/env python3
"""Generate local file, process, and loopback-network load for the agent.

Run after ``make`` with root privileges, for example:
    sudo python3 tools/agent_stress.py --seconds 30 --workers 4

Only synthetic local activity is generated; no external network is used.
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import signal
import socket
import subprocess
import tempfile
import threading
import time


ROOT = Path(__file__).resolve().parents[1]
COUNTER_PREFIXES = (
    "File telemetry totals:", "Process telemetry totals:",
    "Detection totals:", "Network telemetry totals:", "Enrichment totals:",
)


def file_worker(directory, deadline):
    count = 0
    path = directory / "event"
    renamed = directory / "renamed"
    while time.monotonic() < deadline:
        path.write_bytes(b"GateGuardian synthetic file event\n")
        path.read_bytes()
        path.rename(renamed)
        renamed.unlink()
        count += 1
    return count


def process_worker(deadline):
    count = 0
    while time.monotonic() < deadline:
        subprocess.run(("/usr/bin/true",), check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        count += 1
    return count


def network_worker(deadline):
    count = 0
    while time.monotonic() < deadline:
        with socket.socket() as server:
            server.bind(("127.0.0.1", 0))
            server.listen(1)
            with socket.socket() as client:
                client.connect(server.getsockname())
                connection, _ = server.accept()
                connection.close()
        count += 1
    return count


def sample_agent(pid, stop, samples):
    while not stop.is_set():
        try:
            with open(f"/proc/{pid}/status") as status:
                rss_kib = next(int(line.split()[1]) for line in status
                               if line.startswith("VmRSS:"))
            stat = Path(f"/proc/{pid}/stat").read_text()
            fields = stat[stat.rfind(")") + 2:].split()
            cpu_ticks = int(fields[11]) + int(fields[12])
            samples.append((time.monotonic(), rss_kib, cpu_ticks))
        except (FileNotFoundError, StopIteration, ValueError):
            break
        stop.wait(0.2)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seconds", type=float, default=10)
    parser.add_argument("--workers", type=int, default=2,
                        help="concurrent workers per event type")
    parser.add_argument("--loader", type=Path, default=ROOT / "agent/loader/loader")
    args = parser.parse_args()
    if os.geteuid() != 0:
        parser.error("run with sudo so the eBPF sensors can load")
    if args.seconds <= 0 or args.workers < 1:
        parser.error("seconds and workers must be positive")
    if not args.loader.is_file():
        parser.error(f"loader not found: {args.loader}; run make first")

    with tempfile.TemporaryDirectory(prefix="gateguardian-stress-") as temp:
        temp = Path(temp)
        events_path, stats_path = temp / "events", temp / "stats"
        with events_path.open("w+") as events, stats_path.open("w+") as stats:
            monitor = subprocess.Popen((str(args.loader),), cwd=ROOT,
                                       stdout=events, stderr=stats)
            samples = []
            stop_sampling = threading.Event()
            sampler = None
            try:
                deadline = time.monotonic() + 10
                while time.monotonic() < deadline:
                    stats.flush()
                    stats.seek(0)
                    startup = stats.read()
                    if all(f"GateGuardian {name} monitor:" in startup
                           for name in ("file", "process", "network")):
                        break
                    if monitor.poll() is not None:
                        raise RuntimeError(f"Agent exited during startup:\n{startup}")
                    time.sleep(0.05)
                else:
                    raise TimeoutError("Agent did not start all three sensors")

                sampler = threading.Thread(target=sample_agent,
                                           args=(monitor.pid, stop_sampling, samples),
                                           daemon=True)
                sampler.start()
                start = time.monotonic()
                end = start + args.seconds
                with ThreadPoolExecutor(max_workers=args.workers * 3) as pool:
                    futures = []
                    for worker in range(args.workers):
                        directory = temp / f"files-{worker}"
                        directory.mkdir()
                        futures.append(pool.submit(file_worker, directory, end))
                        futures.append(pool.submit(process_worker, end))
                        futures.append(pool.submit(network_worker, end))
                    counts = [future.result() for future in futures]
                elapsed = time.monotonic() - start
            finally:
                if monitor.poll() is None:
                    monitor.send_signal(signal.SIGTERM)
                    try:
                        monitor.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        monitor.kill()
                        monitor.wait()
                stop_sampling.set()
                if sampler:
                    sampler.join(timeout=1)
                stats.flush()
                stats.seek(0)
                diagnostics = stats.read()
            if monitor.returncode:
                raise RuntimeError(f"Agent exited with {monitor.returncode}:\n{diagnostics}")
            lines = diagnostics.splitlines()
            last_counters = {
                prefix: next((line for line in reversed(lines)
                              if line.startswith(prefix)), None)
                for prefix in COUNTER_PREFIXES
            }
            diagnostics = "\n".join(
                [line for line in lines if not line.startswith(COUNTER_PREFIXES)] +
                [line for line in last_counters.values() if line is not None]
            )
            events.flush()
            events.seek(0)
            event_count = sum(1 for _ in events)

        file_ops, process_ops, network_ops = (sum(counts[i::3]) for i in range(3))
        print(f"Workload seconds: {elapsed:.1f}")
        print(f"File transactions: {file_ops} (create/read/rename/delete each)")
        print(f"Process executions: {process_ops}")
        print(f"Loopback connections: {network_ops}")
        print(f"Agent output records: {event_count}")
        print(f"Agent output rate: {event_count / elapsed:.0f} records/s")
        if samples:
            peak_rss_mib = max(sample[1] for sample in samples) / 1024
            cpu_seconds = (samples[-1][2] - samples[0][2]) / os.sysconf("SC_CLK_TCK")
            sample_seconds = samples[-1][0] - samples[0][0]
            cpu_percent = 100 * cpu_seconds / sample_seconds if sample_seconds else 0
            print(f"Agent peak RSS: {peak_rss_mib:.1f} MiB (excludes kernel BPF map memory)")
            print(f"Agent average CPU: {cpu_percent:.1f}% of one core")
            if event_count:
                print(f"Agent CPU per record: {cpu_seconds * 1_000_000 / event_count:.2f} us")
        print(diagnostics.strip())


if __name__ == "__main__":
    main()
