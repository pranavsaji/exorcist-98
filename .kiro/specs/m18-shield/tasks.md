# Implementation Plan: m18-shield
## Overview
Write the tests, then the code, then the docs. (The first run of the new tests was after the code, not before it; this is noted in the final reply.)
## Tasks
- [x] 1. Tests in `packages/shield/src/__tests__/m18-shield.test.ts` and `packages/mcp-server/src/__tests__/m18-shield.test.ts` (MS-1 to MS-9)
- [x] 2. User key, signed state and policy (MS-2)
- [x] 3. Whole-object fingerprint and scan, wrong types (MS-3, MS-6)
- [x] 4. Opaque ids, pending cap (MS-1, MS-7)
- [x] 5. Resources, prompts, completion, notifications (MS-4)
- [x] 6. Vault paths and signed entries (MS-5)
- [x] 7. Bound approvals and platform prompts (MS-8)
- [x] 8. Log anchor and `console --verify` (MS-9)
- [x] 9. Docs, KNOWN_LIMITATIONS, changelog, KIRO_LOG, facts
- [x] 10. typecheck and full vitest run
## Task Dependency Graph
```json
{
  "waves": [
    { "id": 0, "tasks": ["1"] },
    { "id": 1, "tasks": ["2", "3", "6", "8"] },
    { "id": 2, "tasks": ["4", "5", "7"] },
    { "id": 3, "tasks": ["9"] },
    { "id": 4, "tasks": ["10"] }
  ]
}
```
