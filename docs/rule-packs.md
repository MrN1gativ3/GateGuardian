# Signed rule packs

The agent receives the public key, signed `.ggp` pack, and a root-owned
revision state file.

## Dashboard signing

Select rules on the Rules page, choose **Sign enabled**, then download the
pack and public key. The server validates the source, signs a new revision,
verifies it, and records the administrator's action in the audit log.
Deployment is manual.

The first signing request generates a key pair in the private `rule-signing`
directory beside the server database. To use an existing pair, set both
`GG_RULE_SIGNING_KEY` and `GG_RULE_SIGNING_PUBLIC_KEY` to matching files.
Keep the private key owned by the server account with mode `0600` and
outside the web root. Back up the private key securely along with the
database so restored servers retain their signing identity and revision
history. For rotation, provision a new pair, configure the server to use
it, and install the new public key with a newly signed pack on endpoints.
Keep the revision above the highest revision already installed on the fleet.

## Offline signing

Put the rules you want to deploy in `rules/custom/site.ggr`, then validate
and sign that source:

```sh
agent/rules/ggrpack keygen gate-private.key gate-public.key
agent/rules/ggrcheck rules/custom/site.ggr
agent/rules/ggrpack sign rules/custom/site.ggr site.ggp gate-private.key gate-site 1 GateGuardian "$(date +%F)"
agent/rules/ggrpack verify site.ggp gate-public.key 1
```

Install `site.ggp` and `gate-public.key` as root-owned files that are not
group- or world-writable. Create root-owned configuration and state directories. The
revision file itself is created atomically by the agent.

```sh
sudo install -d -m 0700 /var/lib/gateguardian/agent
sudo install -d -m 0750 /etc/gateguardian/rules
sudo install -m 0600 site.ggp /etc/gateguardian/rules/active.ggp
sudo install -m 0600 gate-public.key /etc/gateguardian/rules/public.key
sudo agent/loader/loader \
  --rule-pack /etc/gateguardian/rules/active.ggp \
  --rule-public-key /etc/gateguardian/rules/public.key \
  --rule-revision-state /var/lib/gateguardian/agent/rule-revision
```

All three loader options are required together. Startup fails on an invalid
signature, insecure file ownership or permissions, malformed pack, compiler
error, or revision lower than the last activated revision. The revision is
persisted only after the sensors and kernel policy have loaded successfully.
Without a configured signed pack, the collector runs with zero active GGR
rules. The sources under `rules/` are available for explicit deployment.

For each update, increase the revision and sign a new pack. Deleting or
lowering the endpoint revision state weakens rollback protection and should be
treated as an administrative security event.
