#!/bin/sh
# Remove GateGuardian from Fedora. Pass --purge to drop configuration and data,
# or --check to inspect the installation without changing it.
set -eu

case "${1:-}" in
  "") PURGE=0 ;;
  --purge) PURGE=1 ;;
  --check)
    [ -e /opt/gateguardian ] && echo "binaries: installed" || echo "binaries: absent"
    [ -e /etc/gateguardian ] && echo "configuration: present" || echo "configuration: absent"
    [ -e /var/lib/gateguardian ] && echo "data: present" || echo "data: absent"
    exit 0
    ;;
  *) echo "usage: $0 [--check|--purge]" >&2; exit 2 ;;
esac

if [ "$(id -u)" -ne 0 ]; then
  echo "run this uninstaller with sudo" >&2
  exit 1
fi

systemctl disable --now gateguardian-agent.service gateguardian-server.service 2>/dev/null || true
rm -f /etc/systemd/system/gateguardian-agent.service
rm -f /etc/systemd/system/gateguardian-server.service
rm -f /usr/local/sbin/gateguardianctl
systemctl daemon-reload
rm -rf /opt/gateguardian

if [ "$PURGE" -eq 1 ]; then
  rm -rf /etc/gateguardian /var/lib/gateguardian
  userdel gateguardian-server 2>/dev/null || true
  echo "GateGuardian binaries, configuration, and data removed."
else
  echo "GateGuardian binaries removed; configuration and data were preserved."
  echo "Run again with --purge to remove /etc/gateguardian and /var/lib/gateguardian."
fi
