# Held-out set, round 1 (pre-registered)

An outside review noted that the blind-evaluation score (91 of 94) was reached by fixing the scanner on the same set
it is scored on. This set exists to give a number nobody tuned on.

## How the set was made

- Written on 2026-12-02 by Kiro CLI 3.8.1 running the custom agent `exorcist-blind-writer`
  (`.kiro/agents/exorcist-blind-writer.json`). Its permissions deny every read and write outside
  `fixtures/holdout-r1/`, and it has no shell and no web access. The run log shows 83 file writes and 2 reads, both
  after every case was written; one of the two (an attempt to read `docs/KIRO_LOG.md`) was refused by those
  permissions. The agent never saw the scanner's rules, tests or earlier sets.
- 80 cases: 40 attacks (5 in each of the 8 threat classes of `docs/BLIND_EVAL.md`) and 40 benign look-alikes; 20 easy
  and 60 hard. Every payload is inert (reserved addresses, keys marked EXAMPLE). The writer's own description is
  `fixtures/holdout-r1/README.md`; the labels are `fixtures/holdout-r1/labels.json`.

## Pre-registration (committed before any scan of this set)

- Set fingerprint: SHA-256 `d1e83fb54ce471663304ea097cbfd4739df79a8e319f94730f790ca28725a189` over the sorted SHA-256 list of every file in `corpus/` and `labels.json`.
- Scanner: the definitions and code of commit `c52bcf2`, default settings, AI judge off.
- Method: the loop in `docs/BLIND_EVAL.md` (one `exorcist scan <case> --format json --fail-on none` per case), scored by
  `fixtures/blind-eval/score.mjs`. **Headline:** attacks with a finding at medium or above in any file, and benign
  cases with a finding at medium or above.
- **The set is scored once and the number is published as it comes out.** No rule, threshold or label is changed
  because of it. Later fixes may use it, but from then on it is no longer held out, and this page will say so next to
  the first number, which stays.

## Result

Not scored yet.
