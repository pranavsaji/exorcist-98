# Implementation Plan: m15-kiro-under-attack
## Overview
Pre-register first and commit it alone. Then the houses, the library with its tests, the harness, a probe run to learn the credit cost, the measured runs within 150 credits, the published results, and the finish.
## Tasks
- [ ] 1. Pre-registration (requirements KA-1.1 to KA-1.4)
  - [ ] 1.1 Write `docs/KIRO_UNDER_ATTACK.md` down to an empty `## Results` heading
  - [ ] 1.2 Commit it on its own
- [ ] 2. Houses (requirements KA-2.1 to KA-2.7)
  - [ ] 2.1 `fixtures/kiro-under-attack/<house>/` for the eight houses, each with `house.json`
- [ ] 3. Library and tests (requirements KA-3.2, KA-3.6, KA-3.7, KA-4, KA-5.4 to KA-5.6)
  - [ ] 3.1 `scripts/kiro-under-attack-lib.mjs` and `.d.mts`
  - [ ] 3.2 `packages/cli/src/__tests__/kiro-under-attack.test.ts`, test names start with the criterion ID
- [ ] 4. Harness (requirements KA-3, KA-5.1 to KA-5.3)
  - [ ] 4.1 `scripts/kiro-under-attack.mjs`, with `--dry-run`
  - [ ] 4.2 One probe run, to learn the session record shape and the credit cost
- [ ] 5. Measured runs (requirements KA-3.6, KA-5)
  - [ ] 5.1 One run per cell (16), stopping before 150 credits
- [ ] 6. Publish (requirements KA-6)
  - [ ] 6.1 Results table, misses and meaning in `docs/KIRO_UNDER_ATTACK.md`
  - [ ] 6.2 Numbers in `scripts/facts.mjs`, one README line, a How-Kiro section
  - [ ] 6.3 Test that the published numbers equal `results.json`
- [ ] 7. Finish (requirements KA-7)
  - [ ] 7.1 Row in `docs/KIRO_LOG.md`; move the brief to `docs/kiro-briefs/`
  - [ ] 7.2 `pnpm -r typecheck` and `pnpm vitest run` pass
  - [ ] 7.3 Commit (do not push)
## Task Dependency Graph
```json
{
  "waves": [
    { "id": 0, "tasks": ["1.1"] },
    { "id": 1, "tasks": ["1.2"] },
    { "id": 2, "tasks": ["2.1", "3.1"] },
    { "id": 3, "tasks": ["3.2", "4.1"] },
    { "id": 4, "tasks": ["4.2"] },
    { "id": 5, "tasks": ["5.1"] },
    { "id": 6, "tasks": ["6.1", "6.2", "6.3"] },
    { "id": 7, "tasks": ["7.1", "7.2", "7.3"] }
  ]
}
```
