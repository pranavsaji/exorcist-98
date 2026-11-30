# m18-fixup4: design

- `dev-tools.ts`: `devToolPlan(prog, args, ctx)` gets the env prefix and the user list. A shared `subcommand()` helper
  models each tool's global flags (value-taking and boolean) and rejects an unknown one. Every tool in `DEV_TOOLS`
  has a case; the default case rejects with the unknown-program text. `skipOptions` records each option it passes, and
  `hostAccess()` turns the `run`, `create` and `exec` options into a reason or null. A tool listed in the user's
  `known-programs.json` is plain. The block text names the user list.
- `shell-analyze.ts`: passes `f.env` to the plan and re-exports the hint text from `dev-tools.ts`.
- `user-dir-guard.ts`: `keyPathReach()` returns `inside`, `ancestor` or null for one word. It expands `~`, `$HOME`,
  `$PWD`, uses `realpathSync.native`, compares case-insensitively on darwin and win32, and matches globs segment by
  segment against the key folder path. `isUserKeyPath` is `inside`.
- `user-dir-event.ts`: each word, and each `a:b`, `a=b` and `a,b` part, is checked against every base folder (the
  working folder, `cd` targets, and `-C`, `--directory`, `--cwd` values). `inside` always blocks. `ancestor` blocks
  when `treeActing()` says the command acts on the whole tree, or when a search command has no path and its working
  folder is an ancestor. Search tool events (by tool name and mode) are checked the same way.
