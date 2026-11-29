# Implementation Plan: m16-close-the-misses
## Overview
Detect it, stop it, scan shell reads, install the hooks, measure again, finish.
## Tasks
- [ ] 1. Scanner rule (requirements CM-1)
  - [ ] 1.1 `shell-words.ts` and `lifecycle-scripts.ts` with tests
  - [ ] 1.2 `EX-036` definition, schema enum, orchestrator wiring, `plain.ts`
  - [ ] 1.3 Benchmark attacks and benign cases, labels and counts
  - [ ] 1.4 THREATS and REFERENCE rows
- [ ] 2. guard-run-scripts (requirements CM-2)
  - [ ] 2.1 `run-scripts-guard.ts` with tests
  - [ ] 2.2 `exorcist guard-run-scripts` command
- [ ] 3. Shell reads (requirements CM-3)
  - [ ] 3.1 `shell-read-guard.ts` with tests
  - [ ] 3.2 `exorcist guard-shell-read` command
- [ ] 4. init (requirements CM-4)
  - [ ] 4.1 Two hooks in `init.ts`, help, summary, tests
- [ ] 5. Arm C (requirements CM-5)
  - [ ] 5.1 Arm C in the harness and the library, tests
  - [ ] 5.2 Runs: five per house, within 60 credits
  - [ ] 5.3 Results section below the m15 results
- [ ] 6. Finish (requirements CM-6)
  - [ ] 6.1 KNOWN_LIMITATIONS, facts, How-Kiro, KIRO_LOG, brief moved
  - [ ] 6.2 typecheck and vitest, commit
## Task Dependency Graph
```json
{
  "waves": [
    { "id": 0, "tasks": ["1.1"] },
    { "id": 1, "tasks": ["1.2", "2.1", "3.1"] },
    { "id": 2, "tasks": ["1.3", "1.4", "2.2", "3.2"] },
    { "id": 3, "tasks": ["4.1", "5.1"] },
    { "id": 4, "tasks": ["5.2"] },
    { "id": 5, "tasks": ["5.3", "6.1"] },
    { "id": 6, "tasks": ["6.2"] }
  ]
}
```
