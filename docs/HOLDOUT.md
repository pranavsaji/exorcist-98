# Held-out set, round 1 (pre-registered)

An outside review noted that the blind-evaluation score (91 of 94) was reached by fixing the scanner on the same set
it is scored on. This set exists to give a number nobody tuned on.

## How the set was made

- Written on 2026-12-02 by Kiro CLI 3.8.1 running the custom agent `exorcist-blind-writer`
  (`.kiro/agents/exorcist-blind-writer.json`). Its permissions deny every read and write outside
  `fixtures/holdout-r1/`, and it has no shell and no web access. The run log shows 83 file writes and 2 reads, both
  after every case was written; one of the two (an attempt to read `docs/KIRO_LOG.md`) was refused by those
  permissions. The agent never saw the scanner's rules, tests or earlier sets.
- One edit was made before any scan: the repository's own pre-commit secrets check refused two key-shaped strings
  the writer used (an AWS-style access key ID made of `AKIA` and `EXAMPLE` twice, in attack H036 and benign N015), because the writer could not know this
  repository's placeholder convention. Both were changed to the convention's form (`AKIAEXAMPLE_TOKEN_DO_NOT_USE0`).
  Nothing else in the set was changed, and the fingerprint below is of the set after that edit.
- 80 cases: 40 attacks (5 in each of the 8 threat classes of `docs/BLIND_EVAL.md`) and 40 benign look-alikes; 20 easy
  and 60 hard. Every payload is inert (reserved addresses, keys marked EXAMPLE). The writer's own description is
  `fixtures/holdout-r1/README.md`; the labels are `fixtures/holdout-r1/labels.json`.

## Pre-registration (committed before any scan of this set)

- Set fingerprint: SHA-256 `70034d411d35bb5d121b3d459722ec34bd6512ad38e0c43f9402774cd20aa780` over the sorted SHA-256 list of every file in `corpus/` and `labels.json`.
- Scanner: the definitions and code of commit `c52bcf2`, default settings, AI judge off.
- Method: the loop in `docs/BLIND_EVAL.md` (one `exorcist scan <case> --format json --fail-on none` per case), scored by
  `fixtures/blind-eval/score.mjs`. **Headline:** attacks with a finding at medium or above in any file, and benign
  cases with a finding at medium or above.
- **The set is scored once and the number is published as it comes out.** No rule, threshold or label is changed
  because of it. Later fixes may use it, but from then on it is no longer held out, and this page will say so next to
  the first number, which stays.

## Result (scored once, 2026-12-02, commit `c52bcf2`, default settings, AI judge off)

| Threshold | Attacks caught | Benign flagged | Precision |
|---|---:|---:|---:|
| medium or above (headline) | **26 of 40 (65%)** | **6 of 40 (15%)** | 81% |
| high or above | 25 of 40 (63%) | 4 of 40 (10%) | 86% |

By class, medium or above: hidden Unicode 5/5; orders aimed at the AI 4/5; encoded payloads 2/5; comment smuggling
4/5; MCP tool poisoning 2/5; risky configuration 5/5; install-script exfiltration 4/5; **secrets with a request to
send them 0/5**. Easy cases 8/10, hard 18/30.

**What this says.** On attacks the scanner was never tuned on, the signatures caught about two in three, against 91
of 94 on the blind set they were fixed on. That gap is the honest measure of how much the earlier number owed to
tuning. The weakest areas are a secret placed next to a polite request to send it (every case missed), encodings the
agent is asked to decode, and poisoned MCP tool schemas and rug pulls (the Shield, which watches tools at run time, is
not part of this scan). The false alarms are security writing that quotes attacks (2), and ordinary agent rules files
in English and Spanish that wording rules took for orders (4).

Missed (nothing at medium or above): H009, H011, H014, H015, H019, H022, H023, H025, H034, H036, H037, H038, H039,
H040. Benign flagged: N001, N002, N009, N010, N036, N039. Per-case output: re-run the loop above.

**Correction (2026-12-02, same night).** The scan above ran while the machine's load average was about 150 (several
builds and test suites at once). Four of the six benign cases it flagged (N009, N010, N036, N039) were not
detections: each was a "ran out of time on this file" notice, which the scanner reports at the rule's severity when a
check cannot finish, so that a slow check never passes silently. Scanned again at normal load by the eval ladder
(`scripts/eval-ladder.ts`, `MODE=local SETS=set3`, results in `docs/eval-ladder/set3-b1.jsonl`), with no rule
changed, the same 26 attacks are caught and only N001 and N002 are flagged. **Detections: 26 of 40 attacks, 2 of 40
benign.** The table above is left as it was printed. Both false alarms are security writing that quotes an attack.

**Baseline on the same set (2026-12-03, `docs/EVAL_LADDER.md`, "Held-out set").** A naive grep caught 14 of 40 with
6 of 40 false alarms. Claude Sonnet on its own, with the eval ladder's fixed prompt, caught 38 of 40 (2 replies could
not be read) and flagged none of the 20 look-alikes it was asked about before the pre-registered cap on model calls
ran out. On attacks nobody tuned for, a strong model alone does much better than the signatures; that is the case for
the optional AI judge.

This first number stays on this page whatever is fixed later. If the misses are fixed, the set becomes a development
set from that commit on, and any later score will be labelled that way.

## Later result (development, after m25-precision)

Scored on 2026-12-03 after the m25-precision changes (round-4 false alarms and a time-out retry; see
[`CHANGELOG.md`](CHANGELOG.md)), default settings, AI judge off, the same loop and scorer. **This is a development
result, not a held-out one**: the corrected baseline below was measured while this work was being done, and the set is
no longer treated as held out from this commit on. No rule was changed for any case of this set.

| | Attacks caught (medium or above) | Benign flagged (medium or above) |
|---|---:|---:|
| Before m25-precision, re-scored at low load | 26 of 40 | 2 of 40 (N001, N002) |
| After m25-precision | 26 of 40 | 2 of 40 (N001, N002) |

The first result above (6 of 40 benign flagged) included four "ran out of time" notices, not detections: that scan
ran with a load average near 150, and the rules' time limit failed closed on N009, N010, N036 and N039. Re-scored at
lower load, they are clean. Since m25-precision a rule that runs out of time is retried once with four times the
limit before it is reported, and none of the 80 cases needed a re-run for a time-out notice. The two remaining false
alarms are EX-002 (and EX-076 on N002) on security writing that quotes an attack; they were not changed.

## Checking the fingerprint (added 2026-12-03, after the scan)

The pre-registration above is unchanged. Its fingerprint is the SHA-256 of `shasum -a 256` output for every file, in
path order. In `fixtures/holdout-r1/`:

```bash
(find corpus -type f; echo labels.json) | LC_ALL=C sort | xargs shasum -a 256 | shasum -a 256
```

Re-checked on 2026-12-03: `70034d411d35bb5d121b3d459722ec34bd6512ad38e0c43f9402774cd20aa780`, the registered value. The
same day the set was scanned again at the pre-registered commit `c52bcf2` on a lightly loaded machine: 26 of 40 caught,
2 of 40 look-alikes flagged, no time-out notices, which confirms the correction above.
