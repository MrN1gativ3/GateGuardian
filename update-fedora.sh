#!/bin/sh
set -eu

case "${1:-}" in
  "") ;;
  --fresh-test) ;;
  *) printf 'Usage: %s [--fresh-test]\n' "$0" >&2; exit 2 ;;
esac

cd "$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
bundle="build/gateguardian-$(cat VERSION).tar.gz"
if [ ! -f "$bundle" ]; then
  printf 'error: %s is missing.\n' "$bundle" >&2
  printf 'Build it first: ./scripts/build-fedora.sh\n' >&2
  exit 1
fi
if [ "${1:-}" = "--fresh-test" ]; then
  sudo ./deploy/install-fedora.sh --fresh-test "$bundle"
else
  sudo ./deploy/install-fedora.sh "$bundle"
fi
installed_dashboard=/opt/gateguardian/current/server/dist/index.html
if ! tar -xOzf "$bundle" "gateguardian-$(cat VERSION)/server/dist/index.html" |
    cmp -s - "$installed_dashboard"; then
  printf 'error: installed dashboard does not match %s\n' "$bundle" >&2
  exit 1
fi
asset=$(sed -n 's/.*src="\(\/assets\/[^"]*\.js\)".*/\1/p' "$installed_dashboard")
printf 'Installed dashboard asset: %s\n' "$asset"
invocation=$(systemctl show gateguardian-agent.service -p InvocationID --value)
sudo journalctl "_SYSTEMD_INVOCATION_ID=$invocation" --no-pager -o cat |
  grep -E 'GateGuardian (rules:|.* monitor:)'
