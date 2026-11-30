# Implementation Plan: m19-scan
## Overview
Read field descriptions, say what the scan cannot read, prove the Shield side, widen the plain-wording rules, add EX-075, finish.
## Tasks
- [x] 1. Tests first (SN-1 to SN-7): `packages/core/src/__tests__/m19-scan.test.ts`, `packages/shield/src/__tests__/m19-scan.test.ts`
- [x] 2. Tool text (SN-1, SN-2, SN-3)
  - [x] 2.1 Field descriptions in `source-tools.ts`
  - [x] 2.2 Plain message for a computed description
  - [x] 2.3 Shield tests
- [x] 3. Plain wording (SN-4 to SN-7)
  - [x] 3.1 EX-037 phrasings, `wide_paths` in the schema and the engine
  - [x] 3.2 Other languages in EX-037 and EX-002
  - [x] 3.3 EX-075
  - [ ] 3.4 Plain-language entry for EX-075 in `packages/core/src/plain.ts` (not done: the on-access hook blocks reading that file, EX-071 at line 254)
- [ ] 4. Finish (SN-8)
  - [x] 4.1 Benchmark cases, labels and counts
  - [x] 4.2 KNOWN_LIMITATIONS, THREATS, REFERENCE, CHANGELOG, KIRO_LOG
  - [ ] 4.3 Full test run, typecheck, self-scans, done marker (typecheck and self-scans pass; the suite fails only on the missing plain entry and the cached benchmark facts that need a passing `--run-tests`)
## Task Dependency Graph
```json
{
  "waves": [
    { "id": 0, "tasks": ["1"] },
    { "id": 1, "tasks": ["2.1", "2.2", "2.3", "3.1", "3.2", "3.3"] },
    { "id": 2, "tasks": ["4.1", "4.2"] },
    { "id": 3, "tasks": ["4.3"] }
  ]
}
```
