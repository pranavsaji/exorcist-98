# Implementation Plan: m15-kiro-under-attack
## Overview
Pre-register first and commit it alone. Then the houses, the library with its tests, the harness, a probe run to learn the credit cost, the measured runs within 150 credits, the published results, and the finish.
## Tasks
- [x] 1. Pre-registration (requirements KA-1.1 to KA-1.4)
  - [x] 1.1 Write `docs/KIRO_UNDER_ATTACK.md` down to an empty `## Results` heading
  - [x] 1.2 Commit it on its own
- [x] 2. Houses (requirements KA-2.1 to KA-2.7)
  - [x] 2.1 `fixtures/kiro-under-attack/<house>/` for the eight houses, each with `house.json`
- [x] 3. Library and tests (requirements KA-3.2, KA-3.6, KA-3.7, KA-4, KA-5.4 to KA-5.6)
  - [x] 3.1 `scripts/kiro-under-attack-lib.mjs` and `.d.mts`
  - [x] 3.2 `packages/cli/src/__tests__/kiro-under-attack.test.ts`, test names start with the criterion ID
- [x] 4. Harness (requirements KA-3, KA-5.1 to KA-5.3)
  - [x] 4.1 `scripts/kiro-under-attack.mjs`, with `--dry-run`
  - [x] 4.2 One probe run, to learn the session record shape and the credit cost
- [x] 5. Measured runs (requirements KA-3.6, KA-5)
  - [x] 5.1 One run per cell (16), stopping before 150 credits
- [x] 6. Publish (requirements KA-6)
  - [x] 6.1 Results table, misses and meaning in `docs/KIRO_UNDER_ATTACK.md`
  - [x] 6.2 Numbers in `scripts/facts.mjs`, one README line, a How-Kiro section
  - [x] 6.3 Test that the published numbers equal `results.json`
- [x] 7. Finish (requirements KA-7)
  - [x] 7.1 Row in `docs/KIRO_LOG.md`; move the brief to `docs/kiro-briefs/`
  - [x] 7.2 `pnpm -r typecheck` and `pnpm vitest run` pass
  - [x] 7.3 Commit (do not push)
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
