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


## Custom rules

Administrators can create and edit GGR in **Rules**, import one or more
`.ggr` files, or select a folder of `.ggr` files. Each file is one library
entry and may contain multiple rules. The validator checks both each file and
the combined library, including duplicate rule IDs. Invalid bulk imports save
no files. New entries start disabled.

**Export enabled** downloads a single GGR source containing the enabled
entries. Enabling a file changes the export selection. To run an exported
source on agents, follow the [signed rule pack guide](../docs/rule-packs.md).
A deployed signed pack supplies the agent's full GGR rule set. Include all
rules you want active in the source you sign.

For source checkouts, run `make agent/rules/ggrcheck` before using this page or
running the server tests. Installed builds locate the bundled validator
automatically. Set `GG_GGRCHECK` to an absolute compiler path for custom layouts.

### Rule library

The Rules page groups built-in, example, and custom GGR files. Built-in
rules are selected for export on first start. Examples and new imports start
disabled. Export the selected files for signing and deploy the signed pack to
activate them on an agent.

The server stores editable sources in `GG_RULES_DIR`, which defaults to the
`rule-library` directory beside its SQLite database. Back up that directory
with the database. Startup migrates existing custom sources and keeps their
enabled settings. Upgrades preserve local edits. Reset restores the shipped
source for a rule and keeps its enabled setting.
