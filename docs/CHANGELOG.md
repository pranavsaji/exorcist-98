# Changelog

## Unreleased

- m18-hooks: the Kiro hook guards fail closed. A shell command passes only when the guard fully
  understands it (complete parse, known programs, wrappers, `-c` strings, substitutions, `eval`,
  `xargs` and `find -exec` followed); anything else is blocked with a reason and what to do instead.
  `guard-run-scripts` follows workspaces, npm aliases, test runners, `dotenv` loads and local import
  chains; `guard-shell-read` reads recursive readers, more tools and every kind of glob; `on-access`
  covers Kiro's search tools and every spelling of a file's role; `guard-env-write` checks every
  encoding of a value, shell writes and ignored env files only; `guard-web-fetch` tracks secrets split
  across fetches, checks searches and shell network tools and holds Powers registry fetches;
  `guard-commit` follows aliases and wrappers; `guard-mcp-write` guards the person's own config by real
  path. Tests: `packages/cli/src/__tests__/m18-hooks.test.ts`.
