# Requirements Document
## Introduction
Spec m18-fixup2: two web regressions found by the browser run of the merged m18 code. Source: `TASK-m18-fixup2.md`. Tests are in `apps/web/src/__tests__/m18-fixup2.test.ts`.
## Glossary
- **Threat list**: the worst-first list of findings in the results window.
- **Windowed list**: a list that draws only the rows near the visible part.
- **Criterion ID**: `FX2-n`. The name of every test that checks a criterion starts with its ID.
## Requirements
### Requirement 1: (FX2-1) The threat list does not hide findings
**User Story:** As a reader using find-in-page or a screen reader, I want every finding to be in the page.
#### Acceptance Criteria
- FX2-1 The threat list draws every row when there are at most 300 findings. Above 300 it is windowed, and each drawn row carries `aria-setsize` (the full count) and `aria-posinset` (its place). Arrow, Page, Home and End keys move through all rows and scroll the target row into the page before it takes focus. The list has no cap: every finding is kept and the heading counts them all.
### Requirement 2: (FX2-2) Contrast holds under forced colours and more contrast
**User Story:** As a person using forced colours or asking for more contrast, I want readable text everywhere.
#### Acceptance Criteria
- FX2-2 Under `@media (forced-colors: active)` the scan log, its line classes, the severity classes, the threat list, the finding details and the window title bar use system colours (`Canvas`, `CanvasText`, `LinkText`, `Highlight`) and no fixed hex colour. Under `prefers-contrast: more` the scan log text is light on its dark background. The browser axe step resets every media feature before each label and throws when axe reports any violation.
