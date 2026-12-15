#!/bin/sh
set -eu

cd "$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
bundle="build/gateguardian-$(cat VERSION).tar.gz"
if [ ! -f "$bundle" ]; then
  printf 'error: %s is missing.\n' "$bundle" >&2
  printf 'Build it first: ./scripts/build-fedora.sh\n' >&2
  exit 1
fi
sudo ./deploy/install-fedora.sh "$bundle"
invocation=$(systemctl show gateguardian-agent.service -p InvocationID --value)
sudo journalctl "_SYSTEMD_INVOCATION_ID=$invocation" --no-pager -o cat |
  grep -E 'GateGuardian (rules:|.* monitor:)'
