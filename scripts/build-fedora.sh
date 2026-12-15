#!/bin/sh
# Build the GateGuardian bundle on Fedora.
#
# Compiles the eBPF sensors and rule tools, runs the whole test suite, builds
# the dashboard, and stages a relocatable archive under build/.
#
# Nothing is installed, enabled, or started — deployment is a separate manual
# step. To test locally after this script finishes, see "Next steps" in its
# final output.
#
#   ./scripts/build-fedora.sh

set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
VERSION=$(cat "$ROOT/VERSION")
BUILD="$ROOT/build"
STAGE="$BUILD/gateguardian-$VERSION"
ARCHIVE="$BUILD/gateguardian-$VERSION.tar.gz"
JOBS=$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 2)

fail() { printf 'error: %s\n' "$*" >&2; exit 1; }
note() { printf '%s\n' "$*"; }

# --- preflight --------------------------------------------------------------

for command in make gcc clang bpftool python3 npm node tar sha256sum pkg-config; do
  command -v "$command" >/dev/null ||
    fail "missing required command: $command"
done

NODE_MAJOR=$(node -p 'Number(process.versions.node.split(".")[0])')
if [ "$NODE_MAJOR" -lt 22 ]; then
  fail "Node.js 22 or newer is required for the built-in SQLite driver (found $(node --version))"
fi

# Headers the BPF sensors and rule tools link against, mapped to Fedora package
# names so a failure names exactly what to install.
missing=""
for pkg in libbpf libelf openssl libzstd zlib; do
  pkg-config --exists "$pkg" || missing="$missing $pkg"
done
if [ -n "$missing" ]; then
  {
    printf 'error: missing build headers:%s\n' "$missing"
    printf '\nInstall the Fedora development packages:\n'
    printf '  sudo dnf install libbpf-devel elfutils-libelf-devel openssl-devel \\\n'
    printf '                  libzstd-devel zlib-devel clang llvm bpftool gcc make\n'
  } >&2
  exit 1
fi

if ! grep -q '^ID=fedora$' /etc/os-release 2>/dev/null; then
  note "warning: this is not Fedora ($(grep '^PRETTY_NAME=' /etc/os-release 2>/dev/null | cut -d= -f2- || echo unknown));"
  note "         continuing, but the bundle targets Fedora"
fi

# --- host capability report -------------------------------------------------
#
# Reports what the sensors will be able to do on THIS machine, so a local test
# does not fail later with a cryptic libbpf error. Without "bpf" in the LSM
# list the BPF LSM programs cannot attach.

note "Host capability report:"
if [ -r /sys/kernel/btf/vmlinux ]; then
  note "  kernel BTF            present"
else
  note "  kernel BTF            MISSING  (required: /sys/kernel/btf/vmlinux)"
fi

if [ -r /sys/kernel/security/lsm ] && grep -qw bpf /sys/kernel/security/lsm; then
  note "  BPF LSM               enabled"
elif [ -r /sys/kernel/security/lsm ]; then
  note "  BPF LSM               NOT in LSM list ($(cat /sys/kernel/security/lsm))"
  note "                        sensors cannot attach; boot with lsm=...,bpf"
else
  note "  BPF LSM               unreadable (/sys/kernel/security/lsm)"
fi

note ""

# --- build the agent --------------------------------------------------------

note "Building agent and rule tools..."
make -C "$ROOT" -j"$JOBS" all
make -C "$ROOT" rule-tests
python3 "$ROOT/tests/agent_runner_test.py"

# The loader links against libbpf/libelf/libcrypto/libzstd. Catch an
# unresolvable dependency here rather than at service start.
if command -v ldd >/dev/null; then
  if ldd "$ROOT/agent/loader/loader" 2>/dev/null | grep 'not found' >/dev/null; then
    ldd "$ROOT/agent/loader/loader" | grep 'not found' >&2
    fail "agent/loader has unresolved shared libraries (see above)"
  fi
fi

# --- build the dashboard ----------------------------------------------------

note "Building dashboard..."
if [ ! -d "$ROOT/server/node_modules" ]; then
  (cd "$ROOT/server" && npm ci)
fi
(cd "$ROOT/server" && npm test && npm run build)

# --- stage and package ------------------------------------------------------

note "Staging bundle..."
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
install -m 0644 "$ROOT/VERSION" "$ROOT/LICENSE" "$ROOT/README.md" "$STAGE/"
install -m 0644 "$ROOT/docs/rule-language.md" "$ROOT/docs/rule-packs.md" \
  "$STAGE/docs/"
install -m 0644 "$ROOT/docs/fleet-quickstart.md" "$STAGE/docs/"
install -m 0755 "$ROOT/deploy/install.sh" "$STAGE/deploy/"
install -m 0644 "$ROOT/docs/install.md" "$ROOT/docs/detection-engineering.md" "$STAGE/docs/"
cp -a "$ROOT/deploy/config" "$ROOT/deploy/systemd" "$STAGE/deploy/"
install -m 0755 "$ROOT/deploy/gateguardianctl" "$STAGE/deploy/"
install -m 0755 "$ROOT/deploy/install-endpoint.sh" "$ROOT/deploy/gateguardian-alerts" "$STAGE/deploy/"
install -m 0644 "$ROOT/deploy/gateguardian-alerts.desktop" "$STAGE/deploy/"
# Ship the installers so the extracted bundle is self-installing:
#   tar -xzf gateguardian-$VERSION.tar.gz && sudo ./gateguardian-$VERSION/deploy/install-fedora.sh
install -m 0755 "$ROOT/deploy/install-fedora.sh" "$ROOT/deploy/uninstall-fedora.sh" \
  "$STAGE/deploy/"

# Production node_modules for the archive; kept out of the repo tree.
(cd "$STAGE/server" && npm ci --omit=dev --ignore-scripts)

note "Packaging..."
tar -C "$BUILD" -czf "$ARCHIVE" "gateguardian-$VERSION"

# Record a RELATIVE path so `sha256sum -c` passes on any other machine — an
# absolute path here only ever resolves on the build host.
(
  cd "$BUILD"
  archive=$(basename "$ARCHIVE")
  sha256sum "$archive" > "$archive.sha256"
  sha256sum -c "$archive.sha256" >/dev/null
)

note ""
note "Built $ARCHIVE"
note "      $ARCHIVE.sha256"
note ""
note "Next steps (local test — nothing installed):"
note "  cd server"
note "  GG_ADMIN_PASSWORD='pick-a-long-password' npm start     # dashboard on :3000"
note "  sudo GG_SERVER=http://127.0.0.1:3000 GG_AGENT_TOKEN=<token> \\"
note "       ./agent/loader --file-object ./agent/file.bpf.o \\"
note "                      --process-object ./agent/process.bpf.o \\"
note "                      --network-object ./agent/network.bpf.o"
