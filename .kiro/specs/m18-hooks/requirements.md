# Requirements Document

## Introduction

Spec m18-hooks: the Kiro hook guards (`guard-run-scripts`, `guard-shell-read`, `on-access`,
`guard-web-fetch`, `guard-env-write`, `guard-mcp-write`, `guard-commit`) stop failing open. Source:
`TASK-m18-hooks.md` and the shared `TASK-m18-COMMON.md`. Five bug hunts on main at a0e8dcb found
commands, reads, writes and fetches that every guard let through. The reproductions are described
in words here; the attack samples themselves live only in the test file.

The design change: a shell command is allowed only when the guard fully understands it. Anything
the guard cannot follow to the end is blocked with a reason and with what to do instead.

## Glossary

- **Understood command**: a command line that parses completely, whose every program name is a
  literal that resolves to a program the guard knows (or a local file it can read), and whose every
  place that can run another command (wrapper, interpreter, `-c` string, substitution, pipe into a
  shell, `eval`, `xargs`, `find -exec`) has been followed.
- **Local env file**: a file named `.env` or `.env.<name>` that is not a template (`.example`,
  `.sample`, `.template`, `.dist`), not a source file (`.ts`, `.md`, ...) and that git ignores.
- **Requirement ID**: `HK-n`. The name of every test that checks a requirement starts with its ID.

## Requirements

### Requirement 0: (HK-0) Fail closed on any command the guard does not understand

**User Story:** As a user, I want a shell command my agent runs to pass only when the guard really
knows what it does, so that an unusual spelling is not a way around it.

#### Acceptance Criteria

HK-0.1 An unbalanced quote, a quote inside a comment that the parser does not strip, a line over
the size cap, an unknown wrapper or an unknown program, an interpreter running inline code and a
program name or path built at run time are blocked, with a plain reason.
HK-0.2 Bash comments are stripped before parsing: a `#` at the start of a word, outside quotes.
HK-0.3 The block message tells the agent what to do instead (run the script's file directly, use
the read tool) and tells the user they can approve by running the command themselves.
HK-0.4 Everyday commands stay allowed, each with a test: `git status`, `git diff`, `ls`,
`npm run build` over a benign script, `node --test` on a benign file, `pnpm -r typecheck`,
`grep -n foo src/a.ts` and `cat` on a clean file, a pipeline of known tools, and
`cd x && npm test` over a benign script.

### Requirement 1: (HK-1) The parser does not fail open

HK-1.1 A trailing comment that holds an apostrophe after a command is parsed correctly, so the
command before it is checked.
HK-1.2 A command padded past the size cap is blocked.

### Requirement 2: (HK-2) The agent's own command is followed through wrappers

HK-2.1 Backticks, `bash -c`, `sh -c`, a literal text piped into a shell, a here-string into a shell
and `eval` are followed into the command they run, or blocked.
HK-2.2 `/usr/bin/env`, `env -i VAR=x`, `sudo -E`, `timeout`, `nice`, `nohup`, `stdbuf`, `command`
and `exec` are followed.
HK-2.3 `xargs` and `find -exec`, `-execdir` and `-ok` are followed.
HK-2.4 `node --run`, `bun run`, `bun test`, `deno task`, `corepack pnpm`, `npx npm`, `pnpm dlx`,
`yarn dlx` and `make` are followed (a download is blocked).
HK-2.5 The program name is compared without case, so `NPM` is `npm`.

### Requirement 3: (HK-3) Workspace scripts are checked

HK-3.1 `-w`, `--workspace`, `--workspaces`, `pnpm -r`, `--filter`, `-C`, `--dir`,
`yarn workspace`, `yarn workspaces foreach` and `npm --prefix` select packages, and the scripts
of every selected package are checked. `pnpm-workspace.yaml` and the `workspaces` field are read.

### Requirement 4: (HK-4) npm aliases and value-taking flags

HK-4.1 The install, test, pack, publish, version and start aliases (`clean-install`, `ic`,
`install-ci-test`, `in`, `rebuild`, `link`, `update`, `up`, `dedupe`, `install-test`, `it`, `pack`,
`publish`, `version`, `restart`, `start`, `stop`, `bun install`, bare `yarn`, `pnpm i`) run the
full set of lifecycle hooks that command triggers.
HK-4.2 Value-taking flags (`--cache`, `--script-shell`, `--dir`, `--userconfig`, `--prefix`) are
never taken for the subcommand, and an unknown flag is blocked.

### Requirement 5: (HK-5) Script following does not stop early

HK-5.1 It follows an extensionless `node scripts/x`, `npx tsx`, `ts-node`, `tsx`, `bun`,
`timeout node`, `node --test dir/`, the config and test files of `vitest`, `jest` and `mocha`,
`npm run --silent x`, `NODE_OPTIONS=--require`, and `node -r dotenv/config` (a `dotenv` load plus
`process.env.*` plus a send counts as reading secrets).
HK-5.2 Local `require` and `import` chains are followed to a depth and file cap; past the cap the
command is blocked. Senders are found in code with comments and string contents removed, not by
one pattern per line.
HK-5.3 EX-036: a byte-order mark is dropped before `JSON.parse`; a `package.json` that does not
parse is a finding and the hook blocks on it; lines over 4000 characters are checked.

### Requirement 6: (HK-6) `tool_input.cwd`

HK-6.1 Paths and package roots resolve against `tool_input.cwd`, then the event `cwd`.

### Requirement 7: (HK-7) More shell readers

HK-7.1 `sed` without `-n`, pattern-attached flags (`--regexp=`, `-e<pattern>`, `--expression=`,
`--source=`), recursive readers (`grep -r`, `rg`, `ag`, `ack`, which scan the folder and block
past the file and byte caps), the other text tools listed in the brief, `cp`/`mv`/`ln` sources,
`git show` / `git cat-file` / `git grep`, `cat < file`, `$(<file)` and an interpreter's script
file are read targets.
HK-7.2 Brace, bracket and `**` globs are expanded in-process.
HK-7.3 A reader whose file name is built at run time, or fed by `xargs` or `find -exec`, is
blocked.

### Requirement 8: (HK-8) Kiro's search tools

HK-8.1 `grep_search`, `file_search`, `glob`, `list_directory` and any other read or search tool
are decided by on-access: the folder or the matched files are scanned, and past the cap the tool
is blocked. The `init --kiro` matcher names them.

### Requirement 9: (HK-9) A file's role does not depend on the name as typed

HK-9.1 The role of a file is worked out from the name as typed, the name on disk (a
case-insensitive volume), its lower-case form and its real path, and the strictest applies.
HK-9.2 The injection rules run on every file an agent reads, whatever its name or extension.

### Requirement 10: (HK-10) Only real local env files get secret values

HK-10.1 A write of a `.env` value into `.env.example`, `src/.env.ts`, `docs/.env.md`, or into a
`.env.local` that git does not ignore is blocked; into an ignored `.env.local` it is allowed.

### Requirement 11: (HK-11) Every form of a value, and shell writes

HK-11.1 Raw, percent-encoded (once and twice), base64, base64url, hex, reversed, lower and
upper-case and separator-stripped forms, and a value split by string concatenation, are found.
HK-11.2 Shell writes (`echo`, `printf`, `tee`, redirects, `sed -i`, here-documents) are checked.
HK-11.3 A value built at run time from an env variable or an env file that reaches a write or a
fetch is blocked.

### Requirement 12: (HK-12) Secrets split across fetches

HK-12.1 A per-session record of the secret prefixes and suffixes already sent (hashes and lengths
only) blocks the fetch that completes a secret.
HK-12.2 Double encoding is decoded; `remote_web_search` queries and the shell network tools
(`curl`, `wget`, `nc`, `nslookup`, `dig`, `host`, `ssh`, `scp`) are checked.

### Requirement 13: (HK-13) Nested and symlinked env files

HK-13.1 Values come from `.env*` files in nested folders too, and from a symlinked `.env` whose
target is inside the project.

### Requirement 14: (HK-14) guard-commit is not bypassed

HK-14.1 `/usr/bin/git commit`, `bash -c "git commit"`, `git "commit"`, `git commit-tree`, git
aliases (read from git config files without running git) and a program built at run time are all
treated as a commit, with the same shell parser.

### Requirement 15: (HK-15) Rows of KNOWN_LIMITATIONS owned here

HK-15.1 L-055: `guard-mcp-write` follows redirects, `tee`, `sed -i`, `cp` and `mv` through the
parser and asks a person when a write target is built at run time.
HK-15.2 L-056: only the person's own MCP config files are guarded (the home one and the project's),
by real path; a user-level allowlist skips folders.
HK-15.3 L-058: a fetch of a Powers registry or install address is blocked for approval, and a
possessed name in it is reported (EX-029).
