# Requirements Document
## Introduction
Spec m18-web: harden the public site, finish the Next 15 upgrade and close the web rows of `docs/KNOWN_LIMITATIONS.md`. Source: `TASK-m18-web.md`, with the reproductions from the m18 bug hunt (`hunt-web`).
## Glossary
- **Bucket**: the token bucket that limits one visitor for one kind of request (`apps/web/src/lib/limits.ts`).
- **Recovered bucket**: a bucket that has refilled to its own policy's capacity. It carries no state worth keeping.
- **Format character**: a Unicode character in category Cf or Cc, such as a bidi override or a zero-width space.
- **Criterion ID**: `WB-n`. The name of every test that checks a criterion starts with its ID. Tests are in `apps/web/src/__tests__/m18-web.test.ts`, and `packages/core/src/__tests__/m18-zip.test.ts` for the ZIP reader.
## Requirements
### Requirement 0: (WB-0) The Next 15 upgrade is finished
**User Story:** As the maintainer, I want the site to build and run on Next 15 and React 19.
#### Acceptance Criteria
- WB-0 Every page and route handler uses the Next 15 forms (`params` is awaited). A `json_path` value that holds a script expression is refused by the engine, never run, under jsonpath-plus 11. `pnpm --filter @exorcist-98/web build` passes and its output lists `/robots.txt` and `/sitemap.xml`.
### Requirement 1: (WB-1) A small ZIP cannot cost much CPU
**User Story:** As the operator, I want one upload to be unable to burn the server.
#### Acceptance Criteria
- WB-1 The ZIP reader refuses an archive whose entries share or overlap local-header ranges, before inflating anything. Every inflated byte counts toward the unpacked cap, including bytes of entries that are later skipped. An entry that declares a size over the per-file cap is skipped before it is inflated. The asynchronous reader yields to the event loop between entries. The 20,000-entry overlapping repro is refused in well under a second with an event-loop stall under 250 ms.
### Requirement 2: (WB-2) Rate-limit buckets cannot be dodged or reset
**User Story:** As the operator, I want limits that one actor cannot sidestep.
#### Acceptance Criteria
- WB-2 An IPv6 client is keyed by its /64, and an IPv4-mapped IPv6 address by its IPv4 address. A full table evicts least recently used recovered buckets, judged against each bucket's own policy, and never a bucket whose visitor is still limited. A new visitor that finds no room shares a stricter overflow bucket. The AI judge also has a per-visitor daily cap, on top of the site-wide daily budget, because the repo has no shared store.
### Requirement 3: (WB-3) The AI judge never fails open to clean
**User Story:** As a visitor, I want to know when the AI judge could not decide.
#### Acceptance Criteria
- WB-3 When triage says the text is not benign but the judge's answer cannot be parsed, or its quote is not found in the text, the answer is `inconclusive`, and the page says the judge could not decide and the signature results stand. The prompt marks the text as data inside random fences and requires an exact quote. A benign triage is still `clean`.
### Requirement 4: (WB-4) Request bodies have a cap
**User Story:** As the operator, I want no route to buffer an unbounded body.
#### Acceptance Criteria
- WB-4 `/api/scan` checks `Content-Length`, takes a rate-limit slot before it reads, and reads at most 2 KB through `readCapped`. Every other route that reads a body already does the same; a test covers each.
### Requirement 5: (WB-5) Hidden characters in file names are visible
**User Story:** As a reader, I want a file name that hides characters to show them.
#### Acceptance Criteria
- WB-5 A shared helper shows each format or control character as `[U+XXXX]`. Every place the UI prints a scanned file name uses it: the finding list, the finding detail, the summary, the log, the map and the patch.
### Requirement 6: (WB-6) Tracing includes
#### Acceptance Criteria
- WB-6 `next.config.mjs` lists `definitions/` for `/api/scan-zip` and `/api/ai-judge`, and `outputFileTracingRoot`, `outputFileTracingIncludes` and `serverExternalPackages` are top-level options, not under `experimental`.
### Requirement 7: (WB-7) Nonce-based CSP
#### Acceptance Criteria
- WB-7 A middleware makes a fresh nonce per request and sets a CSP whose `script-src` has that nonce and no `'unsafe-inline'`. The boot script in the root layout carries the nonce. `style-src` still works. The other security headers stay.
### Requirement 8: (WB-8) The Haunted Repo filter is not the only thing hiding test files
#### Acceptance Criteria
- WB-8 `fixtures/haunted-repo/` holds only the planted samples. Its test helpers live outside it. The engine scans the folder with no filter and reports no finding outside the `EX-NNN-` files.
### Requirement 9: (WB-9) No finding is lost
#### Acceptance Criteria
- WB-9 The server sends every finding, with no cap and no truncation notice. The browser keeps every finding and every threat log line, and the threat list draws only the rows in view.
### Requirement 10: (WB-10) Accessibility that can be measured
#### Acceptance Criteria
- WB-10 axe finds no violation on the main page with the high-contrast media, forced-colors and reduced-motion style sheets, and the colours the style sheet uses meet WCAG AA contrast.
