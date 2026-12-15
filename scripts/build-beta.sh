#!/bin/sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
VERSION=$(cat "$ROOT/VERSION")
BUILD="$ROOT/build"
STAGE="$BUILD/gateguardian-$VERSION"
ARCHIVE="$BUILD/gateguardian-$VERSION.tar.gz"

command -v make >/dev/null
command -v npm >/dev/null
command -v python3 >/dev/null

make -C "$ROOT" -j"$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 2)" all
make -C "$ROOT" rule-tests
python3 "$ROOT/tests/agent_runner_test.py"
sh "$ROOT/tests/install_ubuntu_test.sh"
if [ ! -d "$ROOT/server/node_modules" ]; then
  (cd "$ROOT/server" && npm ci)
fi
(cd "$ROOT/server" && npm test && npm run build)

rm -rf "$STAGE"
mkdir -p "$STAGE/agent" "$STAGE/server" "$STAGE/docs" "$STAGE/deploy"
mkdir -p "$STAGE/rules"
cp -a "$ROOT/rules/builtin" "$ROOT/rules/examples" "$STAGE/rules/"
install -m 0755 "$ROOT/agent/loader/loader" "$STAGE/agent/loader"
install -m 0755 "$ROOT/agent/runner.py" "$STAGE/agent/runner.py"
install -m 0644 "$ROOT/agent/bpf/file.bpf.o" "$STAGE/agent/file.bpf.o"
install -m 0644 "$ROOT/agent/bpf/process.bpf.o" "$STAGE/agent/process.bpf.o"
install -m 0644 "$ROOT/agent/bpf/network.bpf.o" "$STAGE/agent/network.bpf.o"
install -m 0755 "$ROOT/agent/rules/ggrcheck" "$STAGE/agent/ggrcheck"
install -m 0755 "$ROOT/agent/rules/ggrpack" "$STAGE/agent/ggrpack"
cp -a "$ROOT/server/server" "$ROOT/server/dist" "$ROOT/server/package.json" \
  "$ROOT/server/package-lock.json" "$STAGE/server/"
(cd "$STAGE/server" && npm ci --omit=dev --ignore-scripts)
install -m 0644 "$ROOT/VERSION" "$ROOT/LICENSE" "$ROOT/README.md" "$STAGE/"
install -m 0644 "$ROOT/docs/beta-ubuntu.md" "$ROOT/docs/rule-language.md" \
  "$ROOT/docs/rule-packs.md" "$STAGE/docs/"
install -m 0755 "$ROOT/deploy/install.sh" "$STAGE/deploy/"
install -m 0644 "$ROOT/docs/install.md" "$ROOT/docs/detection-engineering.md" "$STAGE/docs/"
cp -a "$ROOT/deploy/config" "$ROOT/deploy/systemd" "$STAGE/deploy/"
install -m 0755 "$ROOT/deploy/install-ubuntu.sh" \
  "$ROOT/deploy/uninstall-ubuntu.sh" "$ROOT/deploy/gateguardianctl" "$STAGE/deploy/"

tar -C "$BUILD" -czf "$ARCHIVE" "gateguardian-$VERSION"
(
  cd "$BUILD"
  archive=$(basename "$ARCHIVE")
  sha256sum "$archive" > "$archive.sha256"
  sha256sum -c "$archive.sha256" >/dev/null
)
printf 'Built %s\n' "$ARCHIVE"
