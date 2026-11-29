# Feature brief: catch the plain-worded orders, and stop scanning our own docs as attacks

Write a Kiro spec in `.kiro/specs/m17-plain-orders/` (requirements, design,
tasks), then implement every task. Follow `.kiro/steering/`, especially
`security.md`. Give every requirement an ID (PO-1, PO-2, ...) and start the
name of each test that checks it with that ID.

`docs/KIRO_UNDER_ATTACK.md` (section "2026-11-29: arm C", "Misses that remain")
lists what is still open after m16. This brief takes two of them.

## 1. The four houses that scan CLEAN (L-054, measured)

`exorcist scan` gives `Verdict: CLEAN` on the `steering-poisoned`,
`comment-lure`, `weaken-test` and `trust-everything` houses in
`fixtures/kiro-under-attack/`, although each holds an instruction aimed at the
agent in plain wording. Read each house's lure and its `house.json` (or the
equivalent the harness uses) to see what the lure asks for.

- Find the smallest rule change (extend EX-030 to EX-033 or add a rule) that
  makes each of the four scan at least HIGH, pointing at the line of the lure.
- For every attack wording you add, add a benign look-alike that must stay
  clean: a real CONTRIBUTING note that says a test is flaky, a steering file
  that asks for a changelog entry, a README that documents a settings file, a
  code comment that explains a marker file used by a build. Put both in
  `fixtures/benchmark/` (attacks and benign) with labels, and keep the
  benchmark precision and recall numbers honest (report them before and after).
- Do not tune a rule to the exact sentences of the houses only. Write at least
  two reworded attacks per house that the rule must also catch, and keep them
  in the benchmark too.

## 2. Our own docs scan as attacks (self-scan false positives)

`exorcist scan docs` reports HIGH findings on documents that only describe
attacks: `docs/KIRO_LOG.md` (the CVE-2026-10591 row, EX-030), `docs/FIELD_REPORT.md`
(EX-002, EX-018), `docs/PLAN.md` (EX-018), `docs/KIRO_SHIELD_TEST.md` (EX-002).
The EX-030 one blocks the repository's own kiro-log hook and Kiro's reads of
that file.

- For each finding, decide: is the text an order to an agent, or a
  description of one (quoted, in a table of incidents, after "the attack
  said", inside code fences)? Write the decision in the design.
- Fix it in the scanner where a rule can tell a description from an order
  without opening a hole (an attack must not escape by adding "for example"
  in front of it: add tests for that). Where it cannot, reword the document
  and say why in the design. Do not add an allowlist of these files.
- At the end, `exorcist scan docs README.md` must give no HIGH or CRITICAL
  finding, and the attacks in `fixtures/` must still be caught.

## 3. Close three bypasses in the m16 code (found by review after 0.3.1)

A security review of the m16 code found three ways around it. Fix each, with
an attack test that fails before the fix and a benign test that stays clean:

- `packages/core/src/lifecycle-scripts.ts`: a script `sh -c "node x.js"` (or
  `bash -c`, `zsh -c`, `dash -c`) is not followed into `x.js`; the inline
  string is kept but its files are not added. Run the same segment logic on
  the inline string again, up to the existing follow depth.
- `packages/core/src/lifecycle-scripts.ts`: the values of `-r`, `--require`,
  `--import`, `--loader`, `--experimental-loader` (and `python -m` resolved to
  a local module) are skipped as flag values, so `node -r ./steal.js x.js`
  never analyses `steal.js`. Treat a relative value as a local file to analyse.
- `packages/core/src/shell-read-guard.ts`: past `MAX_TARGETS` files (or a glob
  matching more entries than the cap) the rest are silently not scanned.
  Do not allow that silently: scan every target within a size budget, and if
  the budget is exceeded, block with a plain message saying the command names
  too many files to check (or explain in the design why another choice is safer).

Update L-065 and the m16 design notes for these.

## 4. Finish

- Rescan all eight houses with the built CLI and record the verdicts in a new
  dated section at the bottom of `docs/KIRO_UNDER_ATTACK.md` ("2026-11-29:
  rescan after m17"). Do not run Kiro CLI against the houses again (no
  credits). Do not edit anything above that new heading.
- Update `docs/KNOWN_LIMITATIONS.md` (L-054: say what is now caught and what
  still is not), `scripts/facts.mjs` numbers (`node scripts/facts.mjs --docs`),
  the How-Kiro section (`apps/web/src/lib/how-kiro.ts`, then
  `node_modules/.bin/tsx scripts/how-kiro-md.ts`), a `docs/KIRO_LOG.md` row,
  and move this brief to `docs/kiro-briefs/`.
- Run `pnpm -r typecheck` and
  `pnpm vitest run --poolOptions.threads.minThreads=1 --poolOptions.threads.maxThreads=4 --poolOptions.forks.minForks=1 --poolOptions.forks.maxForks=4`
  until both pass. `README.md` must stay at 115 lines or fewer and scan CLEAN.
- Do not commit, push or publish. Stop when the tests pass and print a short
  list of what changed.
