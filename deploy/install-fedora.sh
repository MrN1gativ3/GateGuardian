#!/bin/sh
# Install GateGuardian on Fedora.
#
#   ./scripts/build-fedora.sh          # build the bundle first
#   sudo ./deploy/install-fedora.sh    # then install it
#
# Pass a bundle path as the only argument to install something other than
# build/gateguardian-$VERSION.tar.gz. Use --check to run the preflight without
# root and without changing anything.

set -eu

CHECK_ONLY=0
FRESH_TEST=0
BUNDLE_ARG=""
for arg in "$@"; do
  case "$arg" in
    --check) CHECK_ONLY=1 ;;
    --fresh-test) FRESH_TEST=1 ;;
    -*) echo "unknown option: $arg" >&2; exit 2 ;;
    *)
      [ -z "$BUNDLE_ARG" ] || { echo "Provide one bundle path" >&2; exit 2; }
      BUNDLE_ARG=$arg ;;
  esac
done

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
VERSION=$(cat "$ROOT/VERSION")
BUILD="$ROOT/build"
BUNDLE=${BUNDLE_ARG:-"$BUILD/gateguardian-$VERSION.tar.gz"}

fail() { printf 'error: %s\n' "$*" >&2; exit 1; }
note() { printf '%s\n' "$*"; }

if [ "$CHECK_ONLY" -eq 0 ] && [ "$(id -u)" -ne 0 ]; then
  fail "run this installer with sudo (or --check to preflight only)"
fi

# --- preflight --------------------------------------------------------------
#
# NOTE: /etc/os-release is read in a subshell on purpose. Sourcing it in this
# shell would overwrite VERSION (os-release defines VERSION too), which is how
# the Ubuntu installer ended up installing into /opt/gateguardian/releases/24.04.5.

OS_ID=""; OS_NAME=""; OS_VERSION_ID=""
if [ -r /etc/os-release ]; then
  OS_ID=$(. /etc/os-release && printf '%s' "${ID:-}")
  OS_NAME=$(. /etc/os-release && printf '%s' "${PRETTY_NAME:-}")
  OS_VERSION_ID=$(. /etc/os-release && printf '%s' "${VERSION_ID:-}")
fi

case "$OS_ID" in
  fedora) ;;
  "") fail "cannot identify this Linux distribution" ;;
  *) fail "this installer targets Fedora (found ${OS_NAME:-$OS_ID})" ;;
esac
[ "$(uname -m)" = "x86_64" ] || fail "this build supports x86_64 only (found $(uname -m))"

for command in node python3 tar systemctl runuser ldconfig; do
  command -v "$command" >/dev/null || fail "missing required command: $command"
done

NODE_MAJOR=$(node -p 'Number(process.versions.node.split(".")[0])')
[ "$NODE_MAJOR" -ge 22 ] ||
  fail "Node.js 22 or newer is required for the built-in SQLite driver (found $(node --version))"

# Shared libraries the loader links against. Checked through ldconfig rather
# than rpm, because node and zlib arrive under varying package names.
missing_libs=""
for lib in libbpf.so libelf.so libcrypto.so libzstd.so libz.so; do
  ldconfig -p 2>/dev/null | grep -q "[[:space:]]$lib" || missing_libs="$missing_libs $lib"
done
[ -z "$missing_libs" ] || {
  echo "error: missing runtime libraries:$missing_libs" >&2
  echo "       sudo dnf install libbpf elfutils-libelf openssl-libs libzstd zlib" >&2
  exit 1
}

# --- sensor capability checks ----------------------------------------------
#
# The loader loads process, then network, then file, and aborts if ANY of them
# fails, so each of these is load-bearing for the detection engine as a whole.

capability_fail=0

if [ -r /sys/kernel/btf/vmlinux ]; then
  note "  kernel BTF            present"
else
  note "  kernel BTF            MISSING  (/sys/kernel/btf/vmlinux)"
  capability_fail=1
fi

if [ -r /sys/kernel/security/lsm ] && grep -qw bpf /sys/kernel/security/lsm; then
  note "  BPF LSM               enabled   (process + file sensors)"
elif [ -r /sys/kernel/security/lsm ]; then
  note "  BPF LSM               NOT in LSM list: $(cat /sys/kernel/security/lsm)"
  note "                          add 'bpf' to the lsm= kernel parameter"
  capability_fail=1
else
  note "  BPF LSM               unreadable (/sys/kernel/security/lsm)"
  capability_fail=1
fi

SELINUX_STATE=$(getenforce 2>/dev/null || echo Disabled)
case "$SELINUX_STATE" in
  Enforcing)
    note "  SELinux                Enforcing (installer runs restorecon; failures are"
    note "                           checked after start -- see below)"
    ;;
  *) note "  SELinux                $SELINUX_STATE" ;;
esac

if [ "$capability_fail" -ne 0 ]; then
  fail "this kernel cannot host the GateGuardian sensors (see above)"
fi

# --- payload ----------------------------------------------------------------
#
# Two supported layouts:
#   1. this script sitting inside an extracted bundle, next to agent/ and server/
#   2. a repo checkout, which installs build/gateguardian-$VERSION.tar.gz
# In a repo checkout agent/loader is a directory; in a bundle it is the binary,
# which is what distinguishes the two.

TMP=""
cleanup() {
  if [ -n "$TMP" ]; then rm -rf "$TMP"; fi
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

verify_payload() {
  [ -x "$1/agent/loader" ] || fail "invalid bundle: no agent loader"
  [ -f "$1/server/server/index.js" ] || fail "invalid bundle: no server"
  [ -f "$1/deploy/config/agent.env.example" ] || fail "invalid bundle: no agent config"
  [ -f "$1/deploy/systemd/gateguardian-agent.service" ] || fail "invalid bundle: no systemd units"
}

if [ -f "$ROOT/agent/loader" ] && [ -f "$ROOT/server/server/index.js" ]; then
  PAYLOAD=$ROOT
  verify_payload "$PAYLOAD"
else
  [ -f "$BUNDLE" ] || fail "bundle not found: $BUNDLE
       build it first: ./scripts/build-fedora.sh"
  if [ -f "$BUNDLE.sha256" ]; then
    (cd "$(dirname "$BUNDLE")" && sha256sum -c "$(basename "$BUNDLE").sha256") ||
      fail "bundle checksum mismatch; rebuild with scripts/build-fedora.sh"
  fi
  TMP=$(mktemp -d)
  tar -xzf "$BUNDLE" -C "$TMP"
  PAYLOAD="$TMP/gateguardian-$VERSION"
  verify_payload "$PAYLOAD"
fi

if [ "$CHECK_ONLY" -eq 1 ]; then
  note ""
  note "Payload OK: $PAYLOAD"
  note "Preflight passed on $OS_NAME, kernel $(uname -r), Node $(node --version)."
  note "Install with: sudo $0${BUNDLE_ARG:+ $BUNDLE_ARG}"
  exit 0
fi

# --- users and directories --------------------------------------------------

if ! id gateguardian-server >/dev/null 2>&1; then
  useradd --system --home /var/lib/gateguardian/server --shell /usr/sbin/nologin gateguardian-server
fi
install -d -m 0755 /opt/gateguardian/releases
if [ "$FRESH_TEST" -eq 1 ]; then
  systemctl stop gateguardian-agent.service gateguardian-server.service
  if ! python3 - <<'PY'
import sqlite3
from pathlib import Path


def configured_path(config, key, default):
    path = Path(config)
    value = default
    if path.exists():
        for line in path.read_text().splitlines():
            name, separator, setting = line.partition("=")
            if separator and name.strip() == key:
                value = setting.strip().strip('"\'') or default
    path = Path(value)
    if not path.is_absolute():
        raise ValueError(f"{key} must be an absolute path for --fresh-test")
    return path


def clear(path, statements):
    if not path.exists():
        return
    with sqlite3.connect(path.as_uri() + "?mode=rw", uri=True) as db:
        db.execute("PRAGMA foreign_keys=ON")
        for statement in statements:
            if statement == "DELETE FROM alert_repeat_receipts" and not db.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='alert_repeat_receipts'"
            ).fetchone():
                continue
            db.execute(statement)
        db.commit()


queue = configured_path("/etc/gateguardian/agent.env", "GG_QUEUE_PATH",
                        "/var/lib/gateguardian/agent/alerts.db")
database = configured_path("/etc/gateguardian/server.env", "GG_DB",
                           "/var/lib/gateguardian/server/gateguardian.db")
clear(queue, ["DELETE FROM alerts"])
clear(database, [
    "DELETE FROM alerts",
    "DELETE FROM agent_events",
    "DELETE FROM alert_repeat_receipts",
    "DELETE FROM event_batches",
    "UPDATE agents SET uptime_s=0, cpu_pct=0, mem_rss_bytes=0, event_rate=0, "
    "drops_total=0, sensors='[]', last_error=''",
])
PY
  then
    systemctl start gateguardian-server.service gateguardian-agent.service
    fail "test telemetry reset failed"
  fi
  note "Cleared local test telemetry, alerts, and pending uploads."
else
  systemctl stop gateguardian-agent.service gateguardian-server.service 2>/dev/null || true
fi
rm -rf "/opt/gateguardian/releases/$VERSION"
cp -a "$PAYLOAD" "/opt/gateguardian/releases/$VERSION"
ln -sfn "/opt/gateguardian/releases/$VERSION" /opt/gateguardian/current
install -d -m 0750 /etc/gateguardian /etc/gateguardian/rules
install -d -o gateguardian-server -g gateguardian-server -m 0700 /var/lib/gateguardian/server
install -d -o root -g root -m 0700 /var/lib/gateguardian/agent

if command -v restorecon >/dev/null 2>&1; then
  restorecon -RF /opt/gateguardian /var/lib/gateguardian /etc/gateguardian 2>/dev/null || true
fi

# --- configuration and enrollment token -------------------------------------

if [ ! -f /etc/gateguardian/server.env ]; then
  install -m 0600 "$PAYLOAD/deploy/config/server.env.example" /etc/gateguardian/server.env
fi

DB=/var/lib/gateguardian/server/gateguardian.db
if [ ! -f /etc/gateguardian/agent.env ]; then
  ADMIN_PASSWORD=${GG_ADMIN_PASSWORD:-}
  if [ ! -f "$DB" ] && [ -z "$ADMIN_PASSWORD" ]; then
    [ -t 0 ] || fail "set GG_ADMIN_PASSWORD for non-interactive installation"
    printf 'Choose the local dashboard admin password (12+ characters): '
    stty -echo
    IFS= read -r ADMIN_PASSWORD
    stty echo
    printf '\n'
  fi
  TOKEN=$(runuser -u gateguardian-server -- env \
    GG_DB="$DB" GG_ADMIN_USER="${GG_ADMIN_USER:-admin}" \
    GG_ADMIN_PASSWORD="$ADMIN_PASSWORD" \
    /usr/bin/node /opt/gateguardian/current/server/server/bootstrap.js)
  [ -n "$TOKEN" ] || fail "agent token creation failed"
  sed "s|replace-with-enrollment-token|$TOKEN|" \
    "$PAYLOAD/deploy/config/agent.env.example" > /etc/gateguardian/agent.env
  chmod 0600 /etc/gateguardian/agent.env
fi

# --- services ---------------------------------------------------------------

install -m 0644 "$PAYLOAD/deploy/systemd/gateguardian-server.service" /etc/systemd/system/
install -m 0644 "$PAYLOAD/deploy/systemd/gateguardian-agent.service" /etc/systemd/system/
install -m 0755 "$PAYLOAD/deploy/gateguardianctl" /usr/local/sbin/gateguardianctl
systemctl daemon-reload
systemctl enable --now gateguardian-server.service
systemctl enable --now gateguardian-agent.service

# --- post-install verification ---------------------------------------------
#
# systemctl reports "active (running)" during a restart window even when the
# service is crash-looping, so a successful enable says nothing about the
# sensors actually loading. Check the restart counter instead, and point at the
# verifier log when it climbs.

note ""
note "Waiting for the agent to settle..."
sleep 6

SERVER_STATE=$(systemctl is-active gateguardian-server.service 2>/dev/null || true)
AGENT_STATE=$(systemctl is-active gateguardian-agent.service 2>/dev/null || true)
AGENT_RESTARTS=$(systemctl show gateguardian-agent.service -p NRestarts --value 2>/dev/null || echo 0)
SERVER_RESTARTS=$(systemctl show gateguardian-server.service -p NRestarts --value 2>/dev/null || echo 0)

note "  gateguardian-server: $SERVER_STATE (restarts: $SERVER_RESTARTS)"
note "  gateguardian-agent:  $AGENT_STATE (restarts: $AGENT_RESTARTS)"

FAILED=0
if [ "${SERVER_RESTARTS:-0}" != "0" ] || [ "$SERVER_STATE" != "active" ]; then
  FAILED=1
  echo "" >&2
  echo "The dashboard service is not healthy. Inspect it with:" >&2
  echo "  sudo journalctl -u gateguardian-server -n 50 --no-pager" >&2
fi

if [ "${AGENT_RESTARTS:-0}" != "0" ] || [ "$AGENT_STATE" != "active" ]; then
  FAILED=1
  echo "" >&2
  echo "The sensor agent is not staying up. The loader aborts if any sensor fails" >&2
  echo "to load, so inspect which one:" >&2
  echo "  sudo journalctl -u gateguardian-agent -n 80 --no-pager" >&2
  echo "Look for 'unknown func' (verifier rejection) or 'Permission denied'." >&2
  if [ "$SELINUX_STATE" = "Enforcing" ]; then
    echo "" >&2
    echo "SELinux is Enforcing. To tell an SELinux denial apart from a real fault:" >&2
    echo "  sudo ausearch -m avc -ts recent" >&2
    echo "  sudo setenforce 0 && sudo systemctl restart gateguardian-agent   # then retest" >&2
    echo "  sudo setenforce 1                                                 # restore" >&2
  fi
fi

note ""
note "GateGuardian $VERSION installed on $OS_NAME."
note "  Dashboard: http://127.0.0.1:3000  (user: ${GG_ADMIN_USER:-admin})"
note "  Status:    sudo gateguardianctl status"
note "  Logs:      sudo gateguardianctl logs"
note "  Alerts:    sudo gateguardianctl follow"

if [ "$FAILED" -ne 0 ]; then
  fail "installed, but verification failed -- see the messages above"
fi
note "  Verification: both services stable, sensors loaded."
