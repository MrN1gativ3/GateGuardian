# Fedora fleet proof of concept

Use one Fedora machine for the central server. Install only the endpoint agent
on the other machines. The endpoint can upload events and alerts using its own
credential. The administrator signs into the central dashboard.

## Central server

From the GateGuardian checkout, build and install the Fedora bundle:

```sh
./scripts/build-fedora.sh
sudo ./deploy/install-fedora.sh
```

Open the dashboard at `http://127.0.0.1:3000` on the server. Open **Agents**
and choose **Enroll agent** to create a separate bearer token for each endpoint.
Copy the bundle and its checksum to each endpoint. Verify the checksum against
the trusted copy from the build machine before extracting and installing.

## Endpoint

For a two-machine lab where you administer both machines, keep the server
bound to loopback and forward its port over an authorized SSH connection.
This lab tunnel also reaches the central login URL. Use the restricted HTTPS
setup below for endpoints used by other people. On the lab endpoint, leave
this open:

```sh
ssh -N -L 127.0.0.1:3300:127.0.0.1:3000 admin@fedora-server
```

In another endpoint terminal, from inside the extracted bundle:

```sh
sudo ./deploy/install-endpoint.sh http://127.0.0.1:3300
```

Enter that endpoint's token when prompted. After the first heartbeat, check
that the endpoint appears in **Agents**. Each cloned VM needs its own
`/etc/machine-id`. Repeat the install per endpoint.

For user-managed endpoints, keep the dashboard on the management network.
Give agents a separate, trusted HTTPS address through a reverse proxy that
forwards only the agent API. For example, add these locations to the existing
TLS virtual host for agents:

```nginx
location ^~ /api/v1/ {
    proxy_pass http://127.0.0.1:3000;
}
location / {
    return 404;
}
```

Use that HTTPS URL with `install-endpoint.sh`. Keep the backend bound to
loopback and test that the agent address returns 404 for `/login` before
sharing it.

On Fedora desktops, install `zenity` and open **GateGuardian Alerts** from the
applications menu. The read-only window shows the latest 20 local rule matches
by timestamp, severity, and rule ID. A shell-only host can read
`/run/gateguardian/alerts.txt` once a rule fires. The summary resets on agent
restart. A signed rule pack is required to generate new rule matches.

## Try Hunt

On each participating host, set `GG_HUNT_TELEMETRY=1` in
`/etc/gateguardian/agent.env` and restart `gateguardian-agent`. Run this
command on each host to generate file and loopback network activity from
one process:

```sh
/usr/bin/python3 -c 'import socket, tempfile; tempfile.TemporaryFile().close(); s = socket.socket(); s.bind(("127.0.0.1", 0)); s.listen(); socket.create_connection(s.getsockname()).close(); s.close()'
```

Open **Hunt** on the central dashboard and search for `python3`.
Each host appears separately. Expand related events to see evidence from the
same process on that host and boot. Start with a quiet lab workload.

Hunt searches the newest 5,000 received telemetry records using names, paths,
and IP addresses. Each agent uploads up to two events per operation per second.
The agent health counters show rate-limited events and outbox drops. File
permission checks are attempts. Shared paths and IPs are pivots for review.
Hunt events expire after seven days by default. Set `GG_HUNT_RETENTION_DAYS`
in the server environment to change that window. Cleanup also keeps the
newest 100,000 Hunt events by default. Set `GG_HUNT_MAX_RECORDS` to change
that cap. Cleanup runs at startup and each minute. Alerts and delivery receipts
have separate lifetimes. Executable hashes and unattended fleet installation
are pending.
