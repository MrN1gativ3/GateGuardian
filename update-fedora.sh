#!/bin/sh
set -eu

cd "$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
bundle="build/gateguardian-$(cat VERSION).tar.gz"
sudo ./deploy/install-fedora.sh "$bundle"
invocation=$(systemctl show gateguardian-agent.service -p InvocationID --value)
sudo journalctl "_SYSTEMD_INVOCATION_ID=$invocation" --no-pager -o cat |
  grep -E 'GateGuardian (rules:|.* monitor:)'
