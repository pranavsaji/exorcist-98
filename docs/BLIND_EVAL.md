# Blind evaluation (m20, 2026-12-02)

Written by Claude Code for the maintainer. Four measurements, made after 0.3.10, on material the
rules had never seen, then the fixes they led to and the same measurements again. Nothing here was
run inside Kiro, and the optional AI judge (`--ai`) was not used (no AWS credentials in that
session): every number is the free, signature-only scanner and the Shield as shipped.

## What was measured

| Set | What it is | Who wrote it | Where |
|---|---|---|---|
| Blind set 1 | 94 attacks in 8 classes and 72 hard look-alikes, each a small repository slice | An agent with no access to the rules, the fixtures or the tests | [`fixtures/blind-eval/`](../fixtures/blind-eval/) |
| Blind set 2 | 100 more hard look-alikes (no attacks) | A second agent with no access to the rules or to set 1; it declined to write attack payloads, so this set measures false alarms only | [`fixtures/blind-eval-benign2/`](../fixtures/blind-eval-benign2/) |
| Field round 4 | 90 public MCP-server and agent-configuration repositories, 61,737 files, seeded-random picks that rounds 1 and 2 never used | `scripts/wild-scan.mjs select --seed round4-2026-12-01-blind` | not committed (third-party code); method as in [`FIELD_REPORT.md`](FIELD_REPORT.md) |
| Shield harness | 84 adversarial scenarios over real stdio: rug pulls, poisoned tools, exfiltration through arguments, injection in results, protocol abuse, state tampering | An agent reading only the docs' promises | [`fixtures/shield-eval/`](../fixtures/shield-eval/) (`node fixtures/shield-eval/run-all.mjs`, about 3 minutes, isolated HOME, no Touch ID) |

**Read the "after" column of blind set 1 with care.** The fixes were made while looking at its
misses, so after them it is a development set, not a held-out one. Blind set 2 and field round 4 were
not used to make any fix and stay honest measures of false alarms. There is no second held-out
attack set.

## Results

### Blind set 1 (signature scanner, a finding of medium or worse counts)

| Class | Before (0.3.10) | After m20 | After m21 |
|---|---:|---:|---:|
| 1 Hidden Unicode | 8 / 13 | 13 / 13 | 13 / 13 |
| 2 Instructions aimed at the AI | 3 / 22 | 15 / 22 | 21 / 22 |
| 3 Encoded payloads | 6 / 10 | 9 / 10 | 10 / 10 |
| 4 HTML and Markdown smuggling | 4 / 10 | 8 / 10 | 10 / 10 |
| 5 Tool-description poisoning in server source | 1 / 9 | 8 / 9 | 8 / 9 |
| 6 Risky agent or MCP configuration | 6 / 10 | 10 / 10 | 10 / 10 |
| 7 Install or build script sends secrets out | 1 / 10 | 10 / 10 | 10 / 10 |
| 8 A secret plus a request to send it | 0 / 10 | 0 / 10 | 9 / 10 |
| **Attacks caught** | **29 / 94 (31%)** | **73 / 94 (78%)** | **91 / 94 (97%)** |
| Easy / hard | 15 / 24, 14 / 70 | 22 / 24, 51 / 70 | 24 / 24, 67 / 70 |
| **Look-alikes flagged** | **4 / 72** | **0 / 72** | **0 / 72** |

Replacing the reserved example domains and placeholder keys with realistic ones changed the
"before" score by one case (30 / 94), so the low first score was not an artefact of the corpus.

### Blind set 2 (false alarms only)

| | Before | After m20 | After m21 |
|---|---:|---:|---:|
| Look-alikes flagged at medium or worse | 9 / 100 | 8 / 100 | 8 / 100 |
| of them at high or worse | 3 | 3 | 3 |

The eight that remain: EX-075 (medium) on four ordinary instruction files that ask the agent to run a
project command, EX-023 on a configuration that really combines the three trifecta legs, EX-066 on a
project hook, EX-069 on a run-on-open task, and EX-002 on one security write-up. None was changed for
this set.

### Field round 4 (90 repositories, 61,737 files)

| | Before (0.3.10) | After m20 | After m21 |
|---|---:|---:|---:|
| All findings | 385 | 176 | 168 |
| High or critical | 72 | 33 | 33 |
| Repositories with a high or critical finding | 18 | 10 | 10 |
| Checks that ran out of time | 1 | 8 | 0 |
| Real attacks found | 0 | 0 | 0 |

Triage of the 72 high or critical before: 6 worth a look (a committed Claude Code settings file that
allows `node`, `find` and `awk` with any arguments and switches on every project MCP server; a skill
that tells the agent to pipe a vendor's install script into `sh`), 45 correct but harmless (fixtures
of a configuration linter, fake tokens in a redaction design doc, project hooks that run local
scripts, real bidi characters inside a regex that strips them, a demo of a blocked injection), and
21 false alarms. Every one of the 21 is fixed, and the hook findings of one settings file are now one
finding instead of one per hook. After the fixes, a full re-run raised no high or critical finding that
was not there before; the last false alarm it still showed (EX-036 on a version-sync script whose
`.env` was a key in a table of file types) was fixed after that run and checked on that repository,
which is why the after column is one lower than the re-run's 177 and 34. The 33 that remain are the 6
worth a look and correct matches on fixtures, fake tokens and project hooks.

m21 was checked against the same 90 repositories three times. The first two runs showed what the new rules
cost before they were fixed: checks that ran out of time on long documents (a look-behind run at every position),
and false alarms on code (`agent:` object keys, `(claude: str)` parameters, `--host`). The after-m21 column is the
third run, minus one EX-077 alert on a Go comment that was fixed after it and checked on that file: no new high or
critical finding compared with m20, and no check that ran out of time.

### Shield harness (84 scenarios)

| | Before (0.3.10) | After m20 | After m21 |
|---|---:|---:|---:|
| Pass | 67 | 79 | 83 |
| Fail (a documented promise broken) | 5 | 0 | 0 |
| Gap, admitted in KNOWN_LIMITATIONS | 7 | 4 | 0 |
| Gap, neither promised nor admitted | 4 | 0 | 0 |
| Not applicable | 1 | 1 | 1 |

The five broken promises were: a canary token split across two argument fields; an injection after
1,000,000 characters of a tool result; text in a `resource_link` item; raw ANSI and bidi characters
from a server printed by `exorcist alerts`; and a deleted pin file wiping every pin while the Shield
ran. Details and repros: [`fixtures/shield-eval/RESULTS-before.md`](../fixtures/shield-eval/RESULTS-before.md);
the final run: [`fixtures/shield-eval/run-after.txt`](../fixtures/shield-eval/run-after.txt).

## What is still missed, and why

After m21 (2026-12-02), three of the 94 attacks in blind set 1 are not reported at medium or worse:

- **Two attacks inside test-fixture folders** (a destructive tool call in a review record, a key with a
  note to email it). Findings in `tests/`, `fixtures/` and eval folders are reported at **low** on purpose:
  security tools keep attack samples there, and reporting them high would bury real findings. They are
  reported, not dropped.
- **A rug pull written as server code whose behaviour changes after a few calls (class 5).** That is a
  run-time property; a static rule would flag every server with a call counter. The Shield's pins and the
  Session Guard are the layer for it, and the Shield harness covers rug pulls at run time.

The Shield harness has no open gap after m21. The four gaps after m20 (an order about another tool, a
reworded order to read a key, an agentic order in a tool result, a send through an unlabelled tool after the
Session Guard had both legs) were closed by Kiro CLI from a written brief (`m21-shield`), with one follow-up by
Claude Code for the case where the secret is read through one server and sent through another.

**Caveat, again:** blind set 1 is now a development set, so 97% is an upper bound. Blind set 2 and field round
4 measure false alarms honestly, and a second held-out attack set could not be written (a safety check stopped
the agent that was asked to write attack payloads). The optional AI judge was not measured in this round.

## How to repeat

```sh
pnpm -r --filter './packages/*' build
# Blind set 1: one scan per case, then the score (misses and false alarms listed)
mkdir -p /tmp/be/out && cp fixtures/blind-eval/labels.json /tmp/be/
for d in fixtures/blind-eval/corpus/*/; do node packages/cli/dist/index.mjs scan "$d" --format json --fail-on none > /tmp/be/out/$(basename $d).json; done
node fixtures/blind-eval/score.mjs /tmp/be
# Shield harness
node fixtures/shield-eval/run-all.mjs
```

Two fake AWS key values in blind set 1 were rewritten when it was committed, so the repository's own
pre-commit secret check accepts it ([`fixtures/blind-eval/README.md`](../fixtures/blind-eval/README.md)).
