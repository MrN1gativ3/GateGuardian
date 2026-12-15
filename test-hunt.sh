#!/bin/sh
set -eu

if [ "${1:-}" != "--probe-only" ]; then
  root=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
  if ! cmp -s "$root/agent/runner.py" /opt/gateguardian/current/agent/runner.py ||
     ! cmp -s "$root/agent/loader/loader" /opt/gateguardian/current/agent/loader; then
    sh "$root/update-fedora.sh"
  fi
  sudo sh -eu -c '
    config=/etc/gateguardian/agent.env
    test -f "$config"
    if grep -q "^[[:space:]]*GG_HUNT_TELEMETRY[[:space:]]*=" "$config"; then
      sed -i "s/^[[:space:]]*GG_HUNT_TELEMETRY[[:space:]]*=.*/GG_HUNT_TELEMETRY=1/" "$config"
    else
      printf "\nGG_HUNT_TELEMETRY=1\n" >> "$config"
    fi
    systemctl restart gateguardian-agent.service
    systemctl is-active --quiet gateguardian-agent.service
  '
  sleep 6
  systemctl is-active --quiet gateguardian-agent.service
fi

marker=$(python3 - <<'PY'
import socket
import tempfile
import time
from pathlib import Path

with tempfile.TemporaryDirectory(prefix="gateguardian-hunt-", dir="/var/tmp") as directory:
    marker = Path(directory).name
    path = Path(directory) / f"{marker}.txt"
    path.write_text("GateGuardian Hunt test\n", encoding="utf-8")
    renamed = path.with_name(f"{marker}-renamed.txt")
    path.rename(renamed)
    assert renamed.read_text(encoding="utf-8") == "GateGuardian Hunt test\n"
    # Give the probe several chances to land under the per-second upload cap.
    for _ in range(5):
        time.sleep(1.1)
        renamed.write_text("GateGuardian Hunt test\n", encoding="utf-8")
        renamed.chmod(0o600)
    with socket.socket() as listener:
        listener.settimeout(2)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        with socket.create_connection(listener.getsockname(), timeout=2) as client:
            peer, _ = listener.accept()
            with peer:
                client.sendall(b"G")
                assert peer.recv(1) == b"G"
    print(marker)
PY
)
printf 'Local probe passed. Hunt search: %s\n' "$marker"
if [ "${1:-}" != "--probe-only" ]; then
  sudo python3 - "$marker" <<'PY'
import sqlite3
import sys
import time

with sqlite3.connect("file:/var/lib/gateguardian/server/gateguardian.db?mode=ro", uri=True) as db:
    for _ in range(15):
        row = db.execute(
            "SELECT 1 FROM (SELECT payload FROM agent_events WHERE record_class = 'event' "
            "ORDER BY id DESC LIMIT 5000) WHERE instr(payload, ?) > 0 LIMIT 1",
            (sys.argv[1],),
        ).fetchone()
        if row:
            print("PASS: the local server stored a matching event in the Hunt search window.")
            break
        time.sleep(1)
    else:
        prior = db.execute(
            "SELECT 1 FROM agent_events WHERE record_class = 'event' "
            "AND instr(payload, ?) > 0 LIMIT 1", (sys.argv[1],),
        ).fetchone()
        if prior:
            sys.exit("FAIL: the marker arrived but is outside Hunt's newest 5,000 records.")
        print("Recent stored operations:")
        for operation, count in db.execute(
            "SELECT substr(payload, 1, instr(payload, ' ') - 1), count(*) "
            "FROM (SELECT payload FROM agent_events WHERE record_class = 'event' "
            "AND received_at >= ? ORDER BY id DESC LIMIT 5000) "
            "GROUP BY 1 ORDER BY 2 DESC", (int(time.time() * 1000) - 30000,),
        ):
            print(f"  {operation}: {count}")
        sys.exit("FAIL: the local server did not store the marker.")
PY
fi
