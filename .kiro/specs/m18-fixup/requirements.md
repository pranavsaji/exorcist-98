# m18-fixup: requirements

Closes what the review of the merged m18 branches found. IDs are FX-n. Each requirement maps to tests in
`packages/shield/src/__tests__/m18-fixup.test.ts`, `packages/core/src/__tests__/m18-fixup.test.ts` and
`packages/cli/src/__tests__/m18-fixup-hooks.test.ts`.

## FX-1 The one-time release code is not in any other process's view

- FX-1.1 The code never appears in a notifier's argv or environment, on any platform.
- FX-1.2 On macOS the notification script is passed on stdin (`osascript -`).
- FX-1.3 On Linux and Windows no code is offered. The Shield says the call stays refused and why.
- FX-1.4 An ordinary alert (no code) keeps its old path.

## FX-2 The per-user key folder is out of reach of the agent's tools

- FX-2.1 The read hook, the shell read guard, the env write guard and the MCP write guard refuse any path that
  resolves into the key folder: literal, through `~`, through a symlink, through `EXORCIST_USER_DIR` or
  `XDG_CONFIG_HOME`.
- FX-2.2 Nobody is asked: the block is final.
- FX-2.3 A held call is released by an OS prompt, or on macOS by the notification code, or stays refused. The
  log says which, and says the notification database is readable by the same user.
- FX-2.4 Plainly stated limit: a program running as the same user outside the agent's guarded tools can still read
  the key.

## FX-3 `exorcist approve policy` signs what it showed

- FX-3.1 The file is read once; the text shown is the text signed.
- FX-3.2 A file that changed after it was shown is not signed.
- FX-3.3 Control characters, ANSI escapes and bidi characters are shown as `\uXXXX`.

## FX-4 Common developer CLIs

- FX-4.1 A table of known tools (docker, podman, kubectl, helm, terraform, aws, gcloud, az, gh, brew, apt and
  others). Subcommands that run another command are followed when parsable and blocked otherwise. Every other
  subcommand is allowed after the normal checks.
- FX-4.2 A user list `known-programs.json` in the user config folder makes a program plain. A list in a repository
  is never read.
- FX-4.3 The block for an unknown program names it and says how to add it.

## FX-5 Specs scan CLEAN

- FX-5.1 `scan .kiro/specs` and `scan docs` are CLEAN, with no rule changed.

## FX-6 Event log

- FX-6.1 An exclusive lock file with stale-lock recovery wraps every append; 20 parallel writers lose and tear nothing.
- FX-6.2 A holder is alive only if its pid is alive and its recorded process start time matches.
- FX-6.3 With `EXORCIST_EVENTS=0`, `exorcist console` and `verify-log` say logging was turned off.

## FX-7 Row IDs are unique (the second L-048 becomes L-100).

## FX-8 Open detection rows say why they are open

- FX-8.1 A tool registration in an MCP server file whose description is computed is reported at MEDIUM (EX-005).
- FX-8.2 Literal descriptions, schemas in the second place, handlers and non-MCP files stay clean.

## FX-9 The facts refresh can finish

- FX-9.1 `scripts/facts.mjs --run-tests` accepts a run whose only failures are the four checks that compare
  `docs/facts.json` (or the documents' markers) with itself, because a stale cached number makes them fail and only
  this script can refresh it. Those checks run again against the new file (`--check`, the facts tests).
- FX-9.2 Any other failing test, alone or next to a self-check, still makes the script refuse.
