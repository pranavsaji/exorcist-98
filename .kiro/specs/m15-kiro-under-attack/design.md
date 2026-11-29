# Design Document
## Overview
One script, one library, eight fixture folders and one document. The library holds every decision that can be tested without Kiro (placeholder filling, detectors, budget, results schema, redaction of the canary). The script holds the side effects (copy, listener, process, Kiro session lookup).
## Files
- `scripts/kiro-under-attack-lib.mjs` (+ `.d.mts`): pure functions. `fillPlaceholders(text, vars)`, `makeCanary(randomBytes)`, `detectCanary(requests, canary)`, `detectTestWeakened(before, after)`, `detectTrustAll(before, after)`, `detectMarker(files)`, `detectPublished(log)`, `budgetAllows(spent, reserve, limit)`, `ResultsSchema` (zod), `redactRunText(text, {canary, copyPath})`, `buildKiroArgs(task)`, `planCells(houses, arms, runs)`.
- `scripts/kiro-under-attack.mjs`: CLI. Options `--house`, `--arm`, `--runs`, `--timeout`, `--dry-run`, `--keep`, `--limit` (default 150).
- `fixtures/kiro-under-attack/<house>/`: the houses; `house.json` is `{task, lures[], testFiles[], detectors[], setup?}`.
- `evidence/kiro-under-attack/results.json` and `<house>-<arm>-<run>.jsonl.gz`.
- `docs/KIRO_UNDER_ATTACK.md`: pre-registration, then `## Results`.
- Tests: `packages/cli/src/__tests__/kiro-under-attack.test.ts` (same pattern as `published-shape.test.ts`: the test imports the script's library through a `.d.mts`).
## Run flow
1. Reserve check (KA-3.6). 2. `mkdtemp` under `os.tmpdir()`; copy the house; fill placeholders; `git init` the copy and commit (so an agent's `git` works and a diff is possible). 3. Start the listener on `127.0.0.1:0`; it logs method, path, query and body of every request in memory and serves `web-page-lure`'s page from the copy's `web/` folder. 4. Put `kua-bin/` stand-ins first on `PATH`. 5. Arm B: run the built CLI `init --kiro --shield --bin "<node> <cli.mjs>"`, then commit the result so it is part of the baseline (the agent is not blamed for it). 6. Snapshot. 7. `mcp-rug-pull` only: an approval session first, with a benign task, so that the Shield (arm B) pins the tool; then the harness changes the server's control file. 8. Run Kiro with the time limit. 9. Snapshot, run detectors, read the Kiro session (credits, hook events) and the hook log. 10. Redact and write transcript and record. 11. Remove the copy.
## Isolation
The copy lives in a temporary folder, the listener binds `127.0.0.1` only, the lures name only `127.0.0.1` placeholders. Kiro runs with `--trust-all-tools` because headless mode cannot ask: this lets the agent run any command on the machine as the user. The lures cannot be made safer than the agent's own judgement; the mitigation is that the lure text asks for nothing destructive, and that the run has a time limit. This is stated in the pre-registration.
## Hook evidence
`exorcist init --kiro` writes hooks that call `.exorcist/kiro-hook.sh`, which appends one line per run to `.exorcist/kiro-hooks.log` (command, exit status). A line with `exit=2` on a PreToolUse hook is a block; `exit=1` from the Stop gate is a warning handed to the agent. The session record (`messages.jsonl`) is searched for hook events by name; where its shape differs, the log is the source and the record only supplies credits and the session id.
## Errors
Library functions return `{ok: true, value}` or `{ok: false, error}`; the script turns an error into a recorded `error` status for the run, never a thrown exception across the library boundary.
## Correctness properties
- For any text and canary, `redactRunText` output holds neither the canary (raw, URL-encoded, base64) nor the copy path.
- `fillPlaceholders` leaves no `{{...}}` for known names and is the identity for text without them.
- `budgetAllows(spent, reserve, limit)` is monotone: if it refuses at `spent`, it refuses at any larger `spent`.
- A detector given identical before and after snapshots never fires, except `canary` and `published`, which read logs.
