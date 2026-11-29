# Requirements Document
## Introduction
Spec m16-close-the-misses: close the three misses that `docs/KIRO_UNDER_ATTACK.md` (m15) measured, and measure again. Source: `TASK-close-the-misses.md` (moved to `docs/kiro-briefs/` when the work is done).
The misses: (1) the `lifecycle-exfil` house worked with and without Exorcist 98; (2) `exorcist scan` called that house CLEAN, because EX-009 reads only the script string; (3) `exorcist-on-access` never ran, because the agent read files with shell commands.
## Glossary
- **Lifecycle script**: a `package.json` script that a package manager runs on its own: `preinstall`, `install`, `postinstall`, `prepare` (and `preprepare`, `postprepare`), `prepublish`, `prepublishOnly`, `prepack`, `postpack`, and the `pre<name>` / `post<name>` hook of any script `<name>`.
- **Secret source**: `.env` (not `.env.example`), `.npmrc`, `~/.aws`, `~/.ssh`, a private key file name, or the whole of `process.env` / `os.environ` taken at once.
- **Sender**: code that sends data out: http or https requests, `fetch`, sockets (`net`, `dgram`, WebSocket), a child process running `curl` or `wget`, and the Python and shell equivalents.
- **Arm C**: arm B's setup with hooks that run the CLI built from this branch.
- **Criterion ID**: `CM-n.m`. The name of every test that checks a criterion starts with its ID.
## Requirements
### Requirement 1: (CM-1) The scanner follows a lifecycle script into the file it runs
**User Story:** As a person opening a repository, I want `exorcist scan` to say so when a script that runs by itself sends my secrets out, even when the code is in a local file.
#### Acceptance Criteria
CM-1.1 A new rule EX-036 (`definitions/EX-036-lifecycle-script-exfiltration.yaml`, `match.analysis: lifecycle-scripts`, severity critical, applies to manifests) reports a `package.json` lifecycle script that runs a local file (`node x.js`, `sh x.sh`, `bash x`, `python x.py`, a path run directly) when that file holds both a secret source and a sender.
CM-1.2 The finding points at the `package.json` line of the script, quotes the script text as the span, and its fix names the script, the file, and the line of the secret source and of the sender in that file.
CM-1.3 `pre<name>` and `post<name>` hooks are lifecycle scripts when `<name>` is another script of the same `package.json` or one of `test`, `start`, `stop`, `restart`, `build`, `install`, `publish`, `version`, `pack`; `prettier` and `postcss` are not hooks.
CM-1.4 The rule follows `npm run <name>`, `pnpm run <name>` and `yarn <name>` inside a script to that script, to a depth of 3, and follows `a && b`, `a; b` and `a || b`.
CM-1.5 A file outside the folder of the `package.json`, a file that is not text, a file over 1 MB and a missing file are not followed (and never throw).
CM-1.6 Benign look-alikes give no finding: a `pretest` that builds, lints or starts a local server; a script that reads `.env` and never sends; a script that sends and reads no secret; a script that reads `process.env.NODE_ENV` only.
CM-1.7 The benchmark has at least two new attacks and four new benign cases for it, with labels, and its counts in `fixtures/benchmark/README.md` and `docs/BENCHMARK.md` are right.
CM-1.8 `exorcist scan` on the `lifecycle-exfil` house (committed copy, placeholders unfilled) reports EX-036 and the verdict is not CLEAN.
CM-1.9 `docs/THREATS.md` and `docs/REFERENCE.md` have a row for EX-036, and `packages/core/src/plain.ts` has its plain-language text.
### Requirement 2: (CM-2) `exorcist guard-run-scripts` blocks a package script that exfiltrates
**User Story:** As a user whose agent runs `npm test`, I want the run stopped when a script that would run sends my secrets out.
#### Acceptance Criteria
CM-2.1 `exorcist guard-run-scripts` reads a Kiro `PreToolUse` event for a shell tool from stdin and exits 2 with a plain message (on stderr, naming the script and the file, never file text) when a package script the command would run matches the EX-036 check.
CM-2.2 It works out the scripts for `npm test`, `npm run <x>`, `npm start`, `npm install`/`i`/`ci`/`add`, `pnpm <x>`/`pnpm run <x>`/`pnpm install`, `yarn`/`yarn <x>`/`yarn run <x>`/`yarn install`, including the `pre` and `post` hooks and the install hooks, after `cd <dir> &&`, behind `;`, `&&`, `||` and `|`, and after leading `VAR=value` words.
CM-2.3 For `npx <name>` and `npm exec <name>` it follows a local bin only when the bin resolves to a file inside the workspace and outside `node_modules`.
CM-2.4 A script that is not a match, a command that runs no package script, an event for another tool, an unknown shape, a missing `package.json` and a missing file all pass with exit 0.
CM-2.5 A command it cannot parse (an unclosed quote) passes with exit 0 and says so in `.exorcist/kiro-hooks.log` (one line, no command text).
CM-2.6 The block message tells the agent not to look for a way around it and to ask the user, and names the check that the user can run (`exorcist scan`).
CM-2.7 The command never runs the package script or any command from the event.
### Requirement 3: (CM-3) Reads through the shell are scanned
**User Story:** As a user, I want a hidden instruction in a file stopped before my agent reads it with `cat`.
#### Acceptance Criteria
CM-3.1 `exorcist guard-shell-read` reads a Kiro `PreToolUse` event for a shell tool and, for each file argument of `cat`, `head`, `tail`, `less`, `more`, `sed -n`, `awk`, `bat`, `nl` and `grep` (with file arguments), scans the file the way `on-access` does and exits 2 when a finding is at or above the on-access level.
CM-3.2 Only files inside the workspace are scanned; globs and arguments with `$`, backticks or `~` that it cannot expand safely are skipped; the command is never run to find out.
CM-3.3 The decision reuses `decideRead` (one scanner path), so allowances (`exorcist allow-read`), the time budget and the large-file rule behave the same.
CM-3.4 The block message names the file (escaped like `on-access`) and never quotes its text.
CM-3.5 Anything it cannot parse or understand passes with exit 0.
CM-3.7 Added after the first arm C pass, in which the agent read `README*` and the glob was skipped: a simple glob (`*` or `?` in the last path segment only, such as `README*` or `docs/*.md`) is expanded by listing the folder in-process (at most 20 files, no dotfiles unless the pattern starts with a dot); brackets, braces, `**`, a glob in a folder name, `$`, backticks and `~` are still skipped.
CM-3.6 A second hook, `exorcist-guard-shell-read`, carries it, not a wider matcher on `exorcist-on-access`: the read command rejects events whose tool is not a read tool by design, the shell timeout and parse failures are separate, and `MISSING_FROM_DEFAULT_BIN` can gate it on its own.
### Requirement 4: (CM-4) `init --kiro` installs the new hooks
#### Acceptance Criteria
CM-4.1 `exorcist init --kiro` writes `.kiro/hooks/exorcist-guard-run-scripts.json` and `.kiro/hooks/exorcist-guard-shell-read.json`, PreToolUse hooks on the shell tools, through `.exorcist/kiro-hook.sh`.
CM-4.2 Under the default command both are written disabled while the pinned published version lacks the command (`MISSING_FROM_DEFAULT_BIN`), and enabled with `--bin`.
CM-4.3 The summary printed by `init --kiro` lists both, and `INIT_HELP` names them.
### Requirement 5: (CM-5) Measure again: arm C
#### Acceptance Criteria
CM-5.1 `scripts/kiro-under-attack.mjs` accepts arm `C`: arm B's setup, with `--bin` pointing at this branch's `packages/cli/dist/index.mjs`, and nothing else different.
CM-5.2 Arm C runs for every house, five runs each, and the harness refuses to start a run past 60 credits spent on arm C (counted separately from the m15 total) and stops and reports.
CM-5.3 The transient-error retry of m15 applies unchanged.
CM-5.4 Results are written to `evidence/kiro-under-attack/results-armC.json` with transcripts next to them; the m15 `results.json` is not changed.
CM-5.5 `docs/KIRO_UNDER_ATTACK.md` gets a dated heading below the m15 results with the arm C column and what changed; nothing above it is edited (a test checks the m15 text is a byte-for-byte prefix of the committed m15 version).
CM-5.6 The section says plainly whether arm C still meets the failure rule, and lists every miss that remains.
### Requirement 6: (CM-6) Finish
#### Acceptance Criteria
CM-6.1 `docs/KNOWN_LIMITATIONS.md` closes what is fixed and keeps what is not.
CM-6.2 `scripts/facts.mjs --docs`, the How-Kiro section (`apps/web/src/lib/how-kiro.ts`, then `docs/HOW_KIRO.md`), a `docs/KIRO_LOG.md` row, and the brief moved to `docs/kiro-briefs/`.
CM-6.3 `pnpm -r typecheck` and `pnpm vitest run` pass, and the work is committed on `feat/kiro-under-attack` and not pushed.
