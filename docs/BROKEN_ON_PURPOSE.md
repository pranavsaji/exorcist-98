# Safeguards broken on purpose (m22, 2026-12-02)

Written by Claude Code for the maintainer. Evidence that the checks behind our numbers can fail: each
safeguard below was switched off on purpose, and the score or a named test fell. A harness that cannot fail
proves nothing.

## 1. Rules removed a group at a time (automatic, in CI)

`scripts/eval-break.mjs` copies `definitions/` to a temporary folder, deletes one group of rules, scans every
case of blind set 1 ([`fixtures/blind-eval/`](../fixtures/blind-eval/), 94 attacks and 72 look-alikes) with the
built CLI and `--definitions <that folder>`, and scores it with the same rule as `score.mjs` (a finding of
medium or worse in any file of the case; the rule now lives in
[`fixtures/blind-eval/score-lib.mjs`](../fixtures/blind-eval/score-lib.mjs) and `score.mjs` imports it). It
exits 1 if the full definitions catch nothing or if any group's removal does not lower the number of attacks
caught. No network and no AI: the scans run without `--ai`, with no AWS settings in their environment. The
CI job `eval-break` in [`.github/workflows/ci.yml`](../.github/workflows/ci.yml) builds the packages and runs
it.

The definition files have no threat-class field, so the groups follow each rule's title and the threat classes
of the blind set's README.

Measured on 2026-12-02 (`node scripts/eval-break.mjs`, 160.2 s with 6 scans at a time):

| Group removed | Rules removed | Attacks caught | Benign flagged | Score fell |
|---|---|---:|---:|---|
| nothing (all definitions) | - | 91 / 94 | 0 / 72 | - |
| hidden text | EX-001, EX-021, EX-028, EX-061, EX-064, EX-065 | 79 / 94 | 0 / 72 | yes (-12) |
| instructions to the AI | EX-002, EX-037, EX-075, EX-076 | 59 / 94 | 0 / 72 | yes (-32) |
| encoded and smuggled content | EX-003, EX-004, EX-012, EX-070 | 82 / 94 | 0 / 72 | yes (-9) |
| MCP servers and tools | EX-005, EX-006, EX-010, EX-013, EX-015, EX-035, EX-068 | 80 / 94 | 0 / 72 | yes (-11) |
| agent permissions and hooks | EX-007, EX-008, EX-033, EX-034, EX-066, EX-069, EX-073, EX-074 | 86 / 94 | 0 / 72 | yes (-5) |
| secrets and exfiltration | EX-009, EX-011, EX-036, EX-067, EX-071, EX-077 | 80 / 94 | 0 / 72 | yes (-11) |

Rules in no group (EX-014, EX-018 to EX-020, EX-022 to EX-027, EX-029 to EX-032, EX-060, EX-062, EX-063,
EX-072) were not removed; several of them are run-time, Shield or report-only rules.

Blind set 1 is a development set (its misses were studied when m20 and m21 were written; see
[`BLIND_EVAL.md`](BLIND_EVAL.md)), so this table shows that each group carries part of the score, not how
well the groups would do on new attacks.

**The check of the check.** `EXTRA_GROUP=EX-024,EX-026 node scripts/eval-break.mjs` also removes two rules
that no blind case depends on (the Detonation Chamber result and the too-large-to-check note). Measured on 2026-12-02: that row stays at
91 / 94, the script prints "FAIL: removing a group of rules did not lower the score" and exits 1 (the six
groups above gave the same numbers in that run as in the table; 391.9 s, slower because a model run shared the
machine). So the CI step can go red.

## 2. Safeguards broken by hand, once

Each break was made in the worktree, the named test was run and failed, and the break was reverted (the file
restored with `git checkout`, and the same test run again and passing). None of these breaks is in the
repository.

| Safeguard broken | The break | Test file | Test that failed | After revert |
|---|---|---|---|---|
| A rule that runs out of time leaves a finding (never silently clean, SC-8) | `packages/core/src/scanner/signature-engine.ts`, regex branch: the timeout finding is no longer pushed (fail open) | `packages/core/src/__tests__/regex-time-limit.test.ts` | "L-004: rule regexes have a time limit > stops a catastrophic regex, reports it, and keeps the other rules" (1 of 7 failed) | 7 of 7 pass |
| An AI verdict counts only if its quoted words are in the file (`locateQuote`) | `packages/core/src/scanner/heuristic-engine.ts`: `locateQuote` returns a match for any quote | `packages/core/src/__tests__/locate-quote.test.ts` | "locateQuote: an AI verdict counts only if its words are in the file > rejects words that are not in the file, or not in that order" (6 of 6 failed, including the fast-check property) | 6 of 6 pass |
| Shield Session Guard (EX-027) holds outbound calls once both legs of the trifecta happened | `packages/shield/src/session.ts`, `assessSession`: `armed` is always false | `packages/shield/src/__tests__/s027-session-guard.test.ts` | "EX-027 properties > once both legs happened (in any order, on either Shield), no outbound call gets through in hold or block mode", and "EX-027 guard state machine (assessSession) > arms only when both legs happened" (18 of 35 failed) | 35 of 35 pass |
| Secrets never reach the model (`maskForModel`) | `packages/core/src/scanner/heuristic-engine.ts`: `maskForModel` returns the text unchanged | `packages/core/src/__tests__/heuristic-whole-file.test.ts` | "secrets never reach the model (security review) > the prompt sent for an MCP config contains no secret" (15 of 26 failed) | 26 of 26 pass |
| Hidden characters (EX-001) and secrets (EX-011) cannot be silenced by an inline comment | `packages/core/src/suppress.ts`: both `NEVER_INLINE.includes(d.ruleId)` checks replaced by `false` | `packages/core/src/__tests__/suppress.test.ts` and `suppress.property.test.ts` | "applyInline > never suppresses EX-001 or EX-011 and lists the directive as rejected" and "applyInline properties > EX-001 and EX-011 findings are never suppressed, whatever the directives say" (2 of 28 failed) | 28 of 28 pass |

Run with `HOME=$(mktemp -d) pnpm vitest run <test file>`.
