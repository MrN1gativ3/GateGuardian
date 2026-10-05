# Custom rules

See `../../docs/rule-language.md` for the GGR V1 syntax and validated examples.

Keep locally authored `.ggr` sources in this directory. Editable source files
are never opened directly by the running agent.

Local rule and pack files are ignored by Git so they do not clutter the
project or expose private rules.

For a local build, copy `../default.ggr` to `active.ggr`, add your rules, and
run `make`. The build automatically embeds `active.ggr`; when it is absent,
the standard `../default.ggr` is embedded. Rebuild and restart the agent after
changing the source.

Runtime installation of signed `.ggp` packs belongs to the next activation and
rollback milestone. Until then, `active.ggr` is a build-time developer path.
