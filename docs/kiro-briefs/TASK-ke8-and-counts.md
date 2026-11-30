# TASK: fix the flaky KE-8 property test and refresh the recorded test counts

Brief for Kiro (written by Claude Code for the maintainer, 2026-11-29). Small change: no spec
folder is needed. Requirement IDs below are KC-n.

## Background

`packages/core/src/__tests__/kiro-evidence.property.test.ts`, test KE-8 ("no whole copy of the
home path remains in the output"), failed once in a full run on 2026-11-29. It passed on three
reruns. fast-check reported the following.

- Seed: `1843722599`.
- Counterexample: home `/A`, parts `["A0"]`.
- Value: `/A/A0/A`.
- Output: `~/A0~`.
- Assertion: `expected '~/A0~' not to contain '/A'`.

The redaction looks correct. Both whole copies of `/A` were replaced, and `/A0` is a different
directory name, so it was kept. The assertion is the problem: it checks for a substring, so it
also matches `/A` inside `/A0`.

## Fix

- **KC-1** First confirm, by reading `redactHomePath` in `packages/core/src/kiro-evidence.ts`,
  that the redactor is right and the test is wrong.
  - If the redactor is wrong instead, fix the redactor and say so.
  - Do not weaken what the property promises: no whole copy of the home path may survive.
- **KC-2** Change KE-8 so the check means "no whole copy". For example, assert that no copy of
  `h` remains that is followed by the end of the string or by a path boundary, using the same
  boundary the redactor uses.
  - Do not just shrink the generator to hide the case.
- **KC-3** Add a fixed regression example next to the property, for the counterexample above:
  home `/A`, value `/A/A0/A`, expected output `~/A0~`.
- **KC-4** Run the file with the failing seed and show that it passes:
  `fc.assert(..., { seed: 1843722599 })` once as a check, or pin the counterexample as a
  `fc.assert` `examples` entry. Leave the normal random runs on.

## Counts

- **KC-5** The recorded test numbers in `docs/facts.json` are stale. They say 2,933 tests in 198
  files; there are now about 2,944 or more in 199 or more. They feed the
  `<!--f:tests-->` / `<!--f:testFiles-->` markers in `docs/KIRO_LOG.md` and other documents.
  - Refresh them from a full passing run with `node scripts/facts.mjs --run-tests --docs`, then
    `node scripts/facts.mjs --check`.
  - Never edit marked numbers by hand.
  - If `--run-tests` reports failures, fix them or report them; do not record numbers from a
    failing run.

## Finish

- **KC-6** Run `pnpm -r typecheck` and
  `pnpm vitest run --poolOptions.threads.minThreads=1 --poolOptions.threads.maxThreads=4 --poolOptions.forks.minForks=1 --poolOptions.forks.maxForks=4`,
  and make sure both pass.
- **KC-7** Add one row to `docs/KIRO_LOG.md` saying what Kiro CLI did. Be exact about the tool
  (Kiro CLI, headless, custom agent `exorcist-builder`).
- **KC-8** `node packages/cli/dist/index.mjs scan docs` stays CLEAN.
- Do not commit. When done, create `docs/kiro-briefs/.ke8-counts-done` holding one line.
