#!/bin/sh
set -eu

cd "$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
make -j4 all
exec sudo python3 tools/agent_stress.py --alerts-only --seconds 30 --workers 4 --require-zero-drops "$@"
