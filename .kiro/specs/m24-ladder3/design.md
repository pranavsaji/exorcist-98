# Design: m24-ladder3

## Overview

The eval ladder already compares four detectors (B0–B3) on two frozen sets. This milestone adds a third set
(`fixtures/holdout-r1`, labelled `set3`) and two environment variables that let callers control which sets and model
rungs a run uses, without changing the behaviour callers who do not set those variables already see.

## Key decisions

### File layout for set3 results
Set3 results use a `set3-` prefix (`docs/eval-ladder/set3-b0.jsonl`, etc.) to keep them separate from the set1/set2
files that the existing report reads. The `report()` function reads from the prefixed files; the `local()` and
`models()` functions receive a `prefix` argument already, so this is a minimal change.

### SETS and RUNGS env vars
`SETS` defaults to `set1,set2` so existing invocations are unchanged. Each value is validated against the known set
keys. `RUNGS` defaults to all rungs; each value is validated against `B2` and `B3`.

### Cap refusal for set3
The existing cap guard applies per-call. The new check computes how many set3 B3 cases still need a call and
refuses before starting when that count exceeds `remaining()`. The brief says "80 cases, at most 85 calls", so a
set3-only B3 run with 80 pending cases must be allowed when 85 calls remain. The refusal triggers only when
needed > remaining.

### Reproduction check per set
The existing local-mode check (91/94, 0/72) only runs when `set1` is in the active sets. A parallel check
(26/40, 6/40) runs when `set3` is active.

### Report section
`MODE=report` builds the main table from set1/set2 data (unchanged) then appends a "Held-out set (set 3)" section
with its own B0/B1/B3 table, the set3 hash, and the tuning statement. When a set3 rung JSONL file is absent or
empty, the row shows "not run (cap)".
