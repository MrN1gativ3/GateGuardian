#!/bin/sh
# Common entry point for a checkout or an extracted release.
set -eu

directory=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
case "${1:-}" in
  -h|--help)
    printf '%s\n' 'Usage: install.sh [--check] [bundle.tar.gz]' \
      '       install.sh --endpoint https://agent-ingest.example.org'
    exit 0 ;;
  --endpoint)
    if [ "$#" -ne 2 ]; then
      printf '%s\n' 'Usage: install.sh --endpoint SERVER_URL' >&2
      exit 2
    fi
    [ -x "$directory/install-endpoint.sh" ] || {
      printf '%s\n' 'Use the extracted Fedora bundle for an endpoint install.' >&2
      exit 1
    }
    exec "$directory/install-endpoint.sh" "$2" ;;
esac

distribution=$(. /etc/os-release && printf '%s' "${ID:-}")
case "$distribution" in
  fedora|ubuntu)
    installer="$directory/install-$distribution.sh"
    if [ -x "$installer" ]; then
      exec "$installer" "$@"
    fi
    printf 'Obtain the GateGuardian release bundle for %s.\n' "$distribution" >&2 ;;
  *) printf 'Unsupported distribution: %s\n' "$distribution" >&2 ;;
esac
exit 1
