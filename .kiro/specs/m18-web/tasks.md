# Implementation Plan: m18-web
## Overview
Finish Next 15, harden the web routes, close W-008, W-009 and W-015.
## Tasks
- [x] 1. Tests first (requirements WB-0 to WB-10)
  - [x] 1.1 `m18-zip.test.ts` in core and `m18-web.test.ts` in the web app
- [x] 2. Core
  - [x] 2.1 ZIP reader (WB-1)
  - [x] 2.2 `judgeTextDetailed` and the prompt line (WB-3)
- [x] 3. Web
  - [x] 3.1 Next 15 forms and config (WB-0, WB-6)
  - [x] 3.2 Limits, `/api/scan` body, AI judge handler and panel (WB-2, WB-3, WB-4)
  - [x] 3.3 File names, CSP middleware (WB-5, WB-7)
  - [x] 3.4 Haunted Repo skip list, findings without a cap (WB-8, WB-9)
  - [x] 3.5 Accessibility checks (WB-10)
- [x] 4. Finish
  - [x] 4.1 KNOWN_LIMITATIONS, REFERENCE, CHANGELOG, KIRO_LOG
  - [x] 4.2 build, typecheck, vitest, scans, facts
## Task Dependency Graph
```json
{
  "waves": [
    { "id": 0, "tasks": ["1.1"] },
    { "id": 1, "tasks": ["2.1", "2.2", "3.1"] },
    { "id": 2, "tasks": ["3.2", "3.3", "3.4", "3.5"] },
    { "id": 3, "tasks": ["4.1", "4.2"] }
  ]
}
```
