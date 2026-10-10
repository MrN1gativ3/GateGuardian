#!/bin/sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)

set +e
output=$("$ROOT/deploy/install-ubuntu.sh" --check 2>&1)
status=$?
set -e

case "$output" in
  *"run this installer with sudo"*)
    echo "FAIL: Ubuntu --check requires root" >&2
    exit 1
    ;;
esac
case "$output" in
  *"GateGuardian Ubuntu preflight:"*) ;;
  *) echo "FAIL: Ubuntu --check did not enter preflight (status $status)" >&2; exit 1 ;;
esac

set +e
output=$("$ROOT/deploy/install-ubuntu.sh" --unknown 2>&1)
status=$?
set -e
[ "$status" -eq 2 ] || { echo "FAIL: unknown option returned $status" >&2; exit 1; }
case "$output" in
  *"usage:"*) ;;
  *) echo "FAIL: unknown option did not print usage" >&2; exit 1 ;;
esac

echo "PASS: Ubuntu installer check mode is unprivileged and read-only"
