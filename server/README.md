# GateGuardian server

The server stores agent health and alerts in SQLite and serves the web dashboard.

```sh
npm install
GG_ADMIN_PASSWORD='use-a-long-password' npm run build
GG_ADMIN_PASSWORD='use-a-long-password' npm start
```

It listens on `127.0.0.1:3000` by default. Set `GG_HOST=0.0.0.0` only behind a
TLS reverse proxy or another protected network boundary. Set
`GG_SECURE_COOKIES=1` when the dashboard is served over HTTPS. `GG_DB` changes
the SQLite path and `PORT` changes the listen port. If a reverse proxy supplies
client addresses, list only its IP/CIDR values in `GG_TRUSTED_PROXIES`.

On first startup, `GG_ADMIN_PASSWORD` is required and must contain at least 12
characters. Create an agent token from the Agents page. Each token binds to the
first host that uses it and cannot submit health or alerts for another host.

Agent endpoints:

- `POST /api/v1/ingest/health`
- `POST /api/v1/ingest/alerts`

Both use `Authorization: Bearer <token>`. Alerts accept a JSON batch or the raw
`ALERT ...` lines printed by the GateGuardian loader. Request bodies are limited
to 4 MiB and alert batches to 1,000 records.

Alert batches include `host_id` and either a `boot_id` for monotonic event
timestamps or a stable `event_id` on each alert. This keeps retries idempotent
without merging events across machine reboots.

Run checks with:

```sh
npm test
npm run build
```
