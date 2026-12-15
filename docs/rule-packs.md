# Signed rule packs

Keep the private signing key on the administrator or build system. The agent
only receives the public key, signed `.ggp` pack, and a root-owned revision
state file.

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
sudo install -d -m 0700 /var/lib/gateguardian
sudo install -d -m 0755 /etc/gateguardian
sudo install -m 0600 site.ggp /etc/gateguardian/rules.ggp
sudo install -m 0600 gate-public.key /etc/gateguardian/rule-public.key
sudo agent/loader/loader \
  --rule-pack /etc/gateguardian/rules.ggp \
  --rule-public-key /etc/gateguardian/rule-public.key \
  --rule-revision-state /var/lib/gateguardian/rule-revision
```

All three loader options are required together. Startup fails on an invalid
signature, insecure file ownership or permissions, malformed pack, compiler
error, or revision lower than the last activated revision. The revision is
persisted only after the sensors and kernel policy have loaded successfully.
Without a configured signed pack, the collector runs with zero active GGR
rules. The sources under `rules/` are available for explicit deployment.

For each update, increase the revision and sign a new pack offline. Deleting or
lowering the endpoint revision state weakens rollback protection and should be
treated as an administrative security event.
