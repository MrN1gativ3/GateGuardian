# Install GateGuardian

Use the release bundle built for your distribution and architecture. The
installer checks kernel BTF, BPF LSM, runtime dependencies, and the platform.
Fedora is the current live test target. Ubuntu has a separate beta build.

## Central server and local agent

Download the archive and checksum from your trusted release source. Verify
the checksum against that source before installing.

```sh
archive=gateguardian-0.1.0-beta.1.tar.gz
sha256sum -c "$archive.sha256"
tar -xzf "$archive"
cd gateguardian-0.1.0-beta.1
./deploy/install.sh --check
sudo ./deploy/install.sh
```

Choose the dashboard administrator password when prompted on first install.
Open **http://127.0.0.1:3000** on the server. The install lives under
`/opt/gateguardian`. Use `sudo gateguardianctl status` to check services and
`sudo gateguardianctl logs` for diagnostics.

## Add an endpoint

On the dashboard, open **Agents → Enroll agent** and create a separate
credential for each endpoint. On a supported Fedora endpoint, extract the
Fedora bundle and run:

```sh
sudo ./deploy/install.sh --endpoint https://agents.example.org
```

Enter the endpoint token when prompted. Use an HTTPS ingest address configured
for your deployment. See the [fleet quickstart](fleet-quickstart.md) for a
two-machine lab and an agent-only ingress example.

## Upgrade and remove

To upgrade, verify and extract the new bundle and run its installer. A normal
installation keeps the existing configuration and database. Back up
`/etc/gateguardian` and `/var/lib/gateguardian` before upgrading. For a
Fedora checkout, the equivalent is `./scripts/build-fedora.sh` followed by
`./update-fedora.sh`.

Run `sudo ./deploy/uninstall-fedora.sh` or `sudo ./deploy/uninstall-ubuntu.sh`
from the matching bundle. Use the uninstaller's `--purge` option only to
remove configuration and stored data as well.

## Build from source

Run `./scripts/build-fedora.sh` on Fedora or `./scripts/build-beta.sh` on the
Ubuntu build target. The build scripts report missing prerequisites and write
the archive and checksum under `build/`.
