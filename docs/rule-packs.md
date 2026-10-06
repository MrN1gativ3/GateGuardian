# Signed rule packs

Keep the private signing key on the administrator or build system. The agent
only receives the public key, signed `.ggp` pack, and a root-owned revision
state file.

Create keys and sign a validated GGR source file:

```sh
agent/rules/ggrpack keygen gate-private.key gate-public.key
agent/rules/ggrpack sign rules/default.ggr default.ggp gate-private.key gate-default 1 GateGuardian 2026-10-06
agent/rules/ggrpack verify default.ggp gate-public.key 1
```

Install `default.ggp` and `gate-public.key` as root-owned files that are not
group- or world-writable. Create root-owned configuration and state directories. The
revision file itself is created atomically by the agent.

```sh
sudo install -d -m 0700 /var/lib/gateguardian
sudo install -d -m 0755 /etc/gateguardian
sudo install -m 0600 default.ggp /etc/gateguardian/rules.ggp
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
Embedded rules remain the default when no signed-pack options are supplied.

For each update, increase the revision and sign a new pack offline. Deleting or
lowering the endpoint revision state weakens rollback protection and should be
treated as an administrative security event.
