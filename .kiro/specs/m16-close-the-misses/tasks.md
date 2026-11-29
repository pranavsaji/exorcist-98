# Implementation Plan: m16-close-the-misses
## Overview
Detect it, stop it, scan shell reads, install the hooks, measure again, finish.
## Tasks
- [x] 1. Scanner rule (requirements CM-1)
  - [x] 1.1 `shell-words.ts` and `lifecycle-scripts.ts` with tests
  - [x] 1.2 `EX-036` definition, schema enum, orchestrator wiring, `plain.ts`
  - [x] 1.3 Benchmark attacks and benign cases, labels and counts
  - [x] 1.4 THREATS and REFERENCE rows
- [x] 2. guard-run-scripts (requirements CM-2)
  - [x] 2.1 `run-scripts-guard.ts` with tests
  - [x] 2.2 `exorcist guard-run-scripts` command
- [x] 3. Shell reads (requirements CM-3)
  - [x] 3.1 `shell-read-guard.ts` with tests
  - [x] 3.2 `exorcist guard-shell-read` command
- [x] 4. init (requirements CM-4)
  - [x] 4.1 Two hooks in `init.ts`, help, summary, tests
- [x] 5. Arm C (requirements CM-5)
  - [x] 5.1 Arm C in the harness and the library, tests
  - [x] 5.2 Runs: five per house, within 60 credits
  - [x] 5.3 Results section below the m15 results
- [x] 6. Finish (requirements CM-6)
  - [x] 6.1 KNOWN_LIMITATIONS, facts, How-Kiro, KIRO_LOG, brief moved
  - [x] 6.2 typecheck and vitest, commit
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
