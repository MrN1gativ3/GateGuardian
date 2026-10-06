#!/bin/sh
set -eu

if [ "$(id -u)" -ne 0 ]; then
  echo "run this installer with sudo" >&2
  exit 1
fi

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
VERSION=$(cat "$ROOT/VERSION")
BUNDLE=${1:-"$ROOT/build/gateguardian-$VERSION.tar.gz"}

if [ ! -r /etc/os-release ]; then
  echo "cannot identify this Linux distribution" >&2
  exit 1
fi
. /etc/os-release
case "${ID:-}" in
  ubuntu) ;;
  *) echo "GateGuardian beta currently supports Ubuntu only (found ${ID:-unknown})" >&2; exit 1 ;;
esac
[ "$(uname -m)" = "x86_64" ] || { echo "this beta supports x86_64 only" >&2; exit 1; }
[ -r /sys/kernel/btf/vmlinux ] || {
  echo "kernel BTF is unavailable at /sys/kernel/btf/vmlinux" >&2
  exit 1
}
if [ ! -r /sys/kernel/security/lsm ] || ! grep -qw bpf /sys/kernel/security/lsm; then
  echo "BPF LSM is not enabled; ensure the kernel LSM list includes bpf" >&2
  exit 1
fi

for command in node python3 tar systemctl runuser; do
  command -v "$command" >/dev/null || { echo "missing required command: $command" >&2; exit 1; }
done
NODE_MAJOR=$(node -p 'Number(process.versions.node.split(".")[0])')
if [ "$NODE_MAJOR" -lt 22 ]; then
  echo "Node.js 22 or newer is required for the built-in SQLite driver" >&2
  exit 1
fi

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT HUP INT TERM
if [ -f "$ROOT/agent/loader" ] && [ -d "$ROOT/server/node_modules" ]; then
  PAYLOAD=$ROOT
else
  if [ ! -f "$BUNDLE" ]; then
    echo "bundle not found: $BUNDLE" >&2
    echo "run scripts/build-beta.sh first" >&2
    exit 1
  fi
  if [ -f "$BUNDLE.sha256" ]; then
    (cd "$(dirname "$BUNDLE")" && sha256sum -c "$(basename "$BUNDLE.sha256")")
  fi
  tar -xzf "$BUNDLE" -C "$TMP"
  PAYLOAD="$TMP/gateguardian-$VERSION"
fi
[ -x "$PAYLOAD/agent/loader" ] || { echo "invalid GateGuardian bundle" >&2; exit 1; }

if ! id gateguardian-server >/dev/null 2>&1; then
  useradd --system --home /var/lib/gateguardian/server --shell /usr/sbin/nologin gateguardian-server
fi
install -d -m 0755 /opt/gateguardian/releases
systemctl stop gateguardian-agent.service gateguardian-server.service 2>/dev/null || true
rm -rf "/opt/gateguardian/releases/$VERSION"
cp -a "$PAYLOAD" "/opt/gateguardian/releases/$VERSION"
ln -sfn "/opt/gateguardian/releases/$VERSION" /opt/gateguardian/current
install -d -m 0750 /etc/gateguardian /etc/gateguardian/rules
install -d -o gateguardian-server -g gateguardian-server -m 0700 /var/lib/gateguardian/server
install -d -o root -g root -m 0700 /var/lib/gateguardian/agent

if [ ! -f /etc/gateguardian/server.env ]; then
  install -m 0600 "$PAYLOAD/deploy/config/server.env.example" /etc/gateguardian/server.env
fi

DB=/var/lib/gateguardian/server/gateguardian.db
if [ ! -f /etc/gateguardian/agent.env ]; then
  ADMIN_PASSWORD=${GG_ADMIN_PASSWORD:-}
  if [ ! -f "$DB" ] && [ -z "$ADMIN_PASSWORD" ]; then
    [ -t 0 ] || { echo "set GG_ADMIN_PASSWORD for non-interactive installation" >&2; exit 1; }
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
  [ -n "$TOKEN" ] || { echo "agent token creation failed" >&2; exit 1; }
  sed "s|replace-with-enrollment-token|$TOKEN|" \
    "$PAYLOAD/deploy/config/agent.env.example" > /etc/gateguardian/agent.env
  chmod 0600 /etc/gateguardian/agent.env
fi

install -m 0644 "$PAYLOAD/deploy/systemd/gateguardian-server.service" /etc/systemd/system/
install -m 0644 "$PAYLOAD/deploy/systemd/gateguardian-agent.service" /etc/systemd/system/
install -m 0755 "$PAYLOAD/deploy/gateguardianctl" /usr/local/sbin/gateguardianctl
systemctl daemon-reload
systemctl enable --now gateguardian-server.service
systemctl enable --now gateguardian-agent.service

echo "GateGuardian $VERSION is installed."
echo "Dashboard: http://127.0.0.1:3000 (user: ${GG_ADMIN_USER:-admin})"
echo "Status: sudo gateguardianctl status"
echo "Logs:   sudo gateguardianctl logs"
