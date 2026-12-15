# Custom rules

See `../../docs/rule-language.md` for the GGR V1 syntax and validated examples.

Keep locally authored `.ggr` sources in this directory. Editable source files
are never opened directly by the running agent.

Local rule and pack files are ignored by Git so they do not clutter the
project or expose private rules.

Sign the source you want to deploy with `ggrpack` and configure the agent
with the signed pack, trusted public key, and revision state. See
[Signed rule packs](../../docs/rule-packs.md). The agent starts collecting
telemetry with zero active GGR rules when no pack is configured.

`../default.ggr` is a reference bundle available for explicit deployment.
