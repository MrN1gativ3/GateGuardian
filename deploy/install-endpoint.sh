#!/bin/sh
set -eu

PAYLOAD=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
[ "$(id -u)" -eq 0 ] || { echo "Run with sudo." >&2; exit 1; }
[ -f "$PAYLOAD/agent/loader" ] || { echo "Run from an extracted Fedora bundle." >&2; exit 1; }
case "${1:-}" in
  *[!A-Za-z0-9._:/\[\]-]*) echo "Invalid server URL." >&2; exit 2 ;;
  https://?*|http://127.0.0.1:*) ;;
  *) echo "Supply an HTTPS server URL or an explicit local tunnel URL." >&2; exit 2 ;;
esac
if [ -e /etc/gateguardian/agent.env ] || [ -e /opt/gateguardian/current ]; then
  echo "An installation already exists. Preserve its identity and configuration when upgrading." >&2
  exit 1
fi
token=$(systemd-ask-password "GateGuardian endpoint token")
case "$token" in
  ''|*[!A-Za-z0-9_.-]*) echo "Invalid endpoint token." >&2; exit 2 ;;
esac

install -d -m 0755 /opt/gateguardian/current/agent
install -d -m 0750 /etc/gateguardian
install -d -m 0700 /var/lib/gateguardian/agent
install -m 0755 "$PAYLOAD/agent/loader" "$PAYLOAD/agent/runner.py" /opt/gateguardian/current/agent/
install -m 0644 "$PAYLOAD"/agent/*.bpf.o /opt/gateguardian/current/agent/
install -m 0644 "$PAYLOAD/deploy/systemd/gateguardian-agent.service" /etc/systemd/system/
install -m 0755 "$PAYLOAD/deploy/gateguardian-alerts" /usr/local/bin/
install -D -m 0644 "$PAYLOAD/deploy/gateguardian-alerts.desktop" /usr/local/share/applications/gateguardian-alerts.desktop
(
  umask 077
  printf 'GG_SERVER="%s"\nGG_AGENT_TOKEN=%s\n' "$1" "$token"
  sed '/^GG_SERVER=/d; /^GG_AGENT_TOKEN=/d' "$PAYLOAD/deploy/config/agent.env.example"
) > /etc/gateguardian/agent.env
if command -v restorecon >/dev/null 2>&1; then
  restorecon -R /opt/gateguardian /etc/gateguardian /var/lib/gateguardian
fi
systemctl daemon-reload
systemctl enable --now gateguardian-agent.service
systemctl is-active gateguardian-agent.service
