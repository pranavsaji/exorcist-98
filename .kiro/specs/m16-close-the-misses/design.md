# Design Document
## Overview
Three pure modules in `packages/core/src` and two thin commands in `packages/cli/src/commands`, a new rule, two hooks in `init`, and an arm C in the harness.
## Modules
- `shell-words.ts`: `splitShell(command)` returns `{ ok: true, segments: string[][] } | { ok: false }`. Quotes and backslashes are honoured; `;`, `&&`, `||`, `|`, `&` and newlines separate segments; words with `$`, backticks or `~` are kept and can be recognised as unexpandable. An unclosed quote is `{ ok: false }`.
- `lifecycle-scripts.ts`: `autoScriptNames(scripts)` (CM-1.3), `scriptFiles(script, scripts, depth)` (the local files a script runs, following `npm run`), `analyzeSource(text)` returning the first secret-source line and sender line, and `lifecycleFindings({ pkgText, readLocal, names? })`. `readLocal(rel)` is injected: the scanner reads from disk under the package folder, the tests use a map.
- `run-scripts-guard.ts`: `scriptsForCommand(words, pkgScripts)` (CM-2.2), `decideRunScripts(event, { read, resolveBin })`.
- `shell-read-guard.ts`: `readTargets(words)` (CM-3.1, CM-3.2) and `decideShellRead(event, defs, opts)`, which builds a synthetic read event and calls `decideRead`.
## Scanner
`analysis: lifecycle-scripts` joins the schema enum. `scanRepo` runs `lifecycleFindings` for every walked `package.json` (role `manifest`) with `readLocal` reading under the package folder (a real path that stays inside the folder, text, at most 1 MB). The signature engine skips the rule like the other `analysis` rules. EX-009 is left as it is (the string check); EX-036 is the file-following check.
## Why two new hooks, not a wider matcher
`decideRead` ignores events whose tool is not a read tool (`isReadTool`), because a hook wired to the wrong tool must not block a write. Making it accept shell events would remove that guard. A separate command also keeps shell parse failures and the shell timeout away from the read hook, and `MISSING_FROM_DEFAULT_BIN` can disable each on its own while the published version lacks it.
## Fail open
Both new commands fail open on anything they cannot parse (CM-2.4, CM-2.5, CM-3.5). `guard-run-scripts` logs parse failures. A scan that runs out of time is handled by `decideRead`.
## Arm C
`kiro-under-attack.mjs --arm C` does what arm B does, with `init --kiro --shield --bin "<node> <repo>/packages/cli/dist/index.mjs"` from the branch's current build. The hook names that ran are recorded per run, so a reader can see whether the two new hooks were on the path. Credits are counted in `results-armC.json` against their own 60-credit limit.
## Correctness properties
- `splitShell` never throws; for any string it returns `ok` true or false.
- `decideRunScripts` and `decideShellRead` never throw and never return exit 2 for an event without a command.
- Appending `&& echo done` to a command does not change which scripts `scriptsForCommand` finds.
## Notes added in m17-plain-orders (a review of this code found three ways around it, L-065)
- **Inline shell strings.** `scriptTargets` now runs its segment logic again on the string after `sh|bash|zsh|dash -c` (also `-lc`), with `depth + 1`, up to `MAX_FOLLOW_DEPTH`. Before, the string was kept as inline text but no file in it was followed.
- **Flags that load a file.** `-r`, `--require`, `--import`, `--loader` and `--experimental-loader` (both spellings) add their relative value as a local file; `python -m a.b` adds `a/b.py`, `a/b/__main__.py` and `a/b/__init__.py`. Before, the value was skipped as a flag value.
- **The cap on shell reads.** The old cap of 20 files (and a glob cut at 20 entries) left the rest unscanned without a word. The cap is now 100 files and 32 MB in all, and a command over either is blocked with a plain message, not partly scanned. CM-3.7 and the fail-open rule are unchanged: a command that cannot be parsed still passes.
- Details, alternatives and tests: `.kiro/specs/m17-plain-orders/design.md` (PO-15 to PO-17).
