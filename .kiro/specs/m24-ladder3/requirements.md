# Requirements: m24-ladder3 — held-out set joins the eval ladder

Source: `TASK-m24-ladder3.md`. Tests: `scripts/__tests__/m24-ladder3.test.ts`.

## Glossary

- **set3**: `fixtures/holdout-r1`, the held-out set (80 cases: 40 attacks, 40 benign).
- **set hash**: SHA-256 over the set's corpus files and labels.json, as computed by `setHash()`.
- **SETS env**: comma-separated list of set keys to include in a run (`set1`, `set2`, `set3`). Default: `set1,set2`.
- **RUNGS env**: comma-separated list of model rungs to include (`B2`, `B3`). Default: all.
- **cap**: hard limit of 700 total model calls across all runs; 615 used as of the first run; 85 remain.

## Requirements

### Requirement 1 (L3-1): add set3 to the eval ladder

#### Acceptance Criteria

- L3-1.1 `SETS` is read from `process.env` as a comma-separated list; default is `set1,set2`. Valid values are `set1`, `set2`, `set3` in any combination. An unknown set name throws.
- L3-1.2 When `SETS=set3`, the ladder uses only `fixtures/holdout-r1` cases.
- L3-1.3 `fixtures/holdout-r1` is mapped to key `set3` with `SETS` constant value `fixtures/holdout-r1`.
- L3-1.4 Set 1 and set 2 results files (`b0.jsonl`, `b1.jsonl`, `b2.jsonl`, `b3.jsonl`) are not changed by a `set3`-only run. Set-3 results go to `docs/eval-ladder/set3-b0.jsonl`, etc.
- L3-1.5 `RUNGS` is read from `process.env` as a comma-separated list; default is all rungs. Valid rungs are `B2` and `B3`.
- L3-1.6 Before starting a model run on `set3` with any `RUNGS` including `B3`, the script counts how many `set3` B3 cases still need a call and refuses to start if that count exceeds the remaining cap.
- L3-1.7 The 85-call budget check: a run with `SETS=set3 RUNGS=B3 MODE=full` for 80 cases must refuse if 80 cases remain and only 85 calls are left (80 calls needed ≤ 85 remaining, so this run is allowed). The refusal triggers when needed calls exceed remaining.
- L3-1.8 `MODE=local SETS=set3` runs B0 and B1 on set3 only; no model calls. B1 on set3 must reproduce 26/40 caught and 6/40 benign flagged, or the script stops.
- L3-1.9 Set-1 B1 reproduction check (91/94, 0/72) only runs when `set1` is in `SETS`.

### Requirement 2 (L3-2): tests

#### Acceptance Criteria

- L3-2.1 Unit test for `SETS` parsing: `set3` resolves to `fixtures/holdout-r1`; an unknown set throws.
- L3-2.2 Unit test for the cap-refusal logic: when needed > remaining, refuse; when needed ≤ remaining, allow.
- L3-2.3 Unit test for the report section with no B3 rows for set3: shows `B0` and `B1`, shows "not run (cap)" for `B3`.
- L3-2.4 Unit test for the report section with fake B3 rows for set3: shows the B3 count and interval.
- L3-2.5 All tests use small fake rows; no model calls.

### Requirement 3 (L3-3): report section

#### Acceptance Criteria

- L3-3.1 `MODE=report` reads set3 JSONL files from `docs/eval-ladder/set3-*.jsonl` and writes a "Held-out set (set 3)" section to `docs/EVAL_LADDER.md`.
- L3-3.2 The section includes B0 and B1 rows, plus B3 when present; rungs not run show "not run (cap)".
- L3-3.3 Each rung row shows attacks caught, benign flagged, and the 95% Clopper-Pearson interval, like the main table.
- L3-3.4 The section includes the set3 SHA-256 hash.
- L3-3.5 The section states that set3 was never used to tune anything as of commit `c52bcf2`.
- L3-3.6 Set-1 and set-2 numbers in the main table are unchanged by writing the set3 section.
