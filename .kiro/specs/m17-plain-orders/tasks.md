# Implementation Plan: m17-plain-orders
## Overview
Find the plain-worded orders, stop scanning our own documents as attacks, close three bypasses, rescan, finish.
## Tasks
- [x] 1. Plain-worded orders (requirements PO-1 to PO-7)
  - [x] 1.1 EX-037 definition, EX-030 reverse shape, `plain.ts`, THREATS and REFERENCE rows
  - [x] 1.2 Benchmark attacks and look-alikes, labels, counts, before and after numbers
- [x] 2. Our own documents (requirements PO-8 to PO-14)
  - [x] 2.1 EX-030, EX-002 and EX-018 precision fixes
  - [x] 2.2 Reword `docs/PLAN.md` and `docs/BLOG.md`, decisions in the design
  - [x] 2.3 `scan docs` and `README.md` give no HIGH or CRITICAL finding
- [x] 3. Bypasses (requirements PO-15 to PO-17)
  - [x] 3.1 Inline shell strings in `lifecycle-scripts.ts`
  - [x] 3.2 Module flags and `python -m`
  - [x] 3.3 Too many files in `shell-read-guard.ts`
- [x] 4. Finish (requirement PO-18)
  - [x] 4.1 Rescan of the eight houses in `docs/KIRO_UNDER_ATTACK.md`
  - [x] 4.2 KNOWN_LIMITATIONS, facts, How-Kiro, KIRO_LOG, brief moved
  - [x] 4.3 typecheck and vitest
## Task Dependency Graph
```json
{
  "waves": [
    { "id": 0, "tasks": ["1.1", "3.1", "3.2", "3.3"] },
    { "id": 1, "tasks": ["1.2", "2.1"] },
    { "id": 2, "tasks": ["2.2", "2.3"] },
    { "id": 3, "tasks": ["4.1", "4.2", "4.3"] }
  ]
}
```
