# Design Document: m18-web
## Overview
Eleven changes to the public site and the code under it. No scanner rule changes, so no THREATS row changes.
## Decisions
- **ZIP reader (WB-1).** `readZip` stays synchronous and gains the same checks as the new `readZipAsync`. Both share one generator that does the work one entry at a time; the sync driver runs it to the end, the async driver awaits `setImmediate` between entries. The reader first walks every entry, reads its local header, and refuses the archive if two ranges share a start or overlap. Only then does it inflate. Every inflated byte (also of an entry skipped later for a bad CRC or size) is added to one counter that is checked against `maxUnpackedBytes`. The scan service uses `readZipAsync`.
- **Rate limits (WB-2).** `clientKey` returns a canonical key: IPv4 as typed after validation, IPv4-mapped IPv6 as its IPv4, other IPv6 as its /64. Each bucket stores the policy it was made with. The table is a `Map` kept in recency order. A full table drops recovered buckets, oldest first, each judged by its own policy. If none is recovered, the new visitor uses the shared `overflow` bucket of that kind, so a limited visitor is never reset. There is no shared store in the repo (no KV, no edge config), so the AI judge gets a per-visitor daily cap (10 judgements per UTC day) next to the site-wide daily budget.
- **AI judge (WB-3).** Core gets `judgeTextDetailed`, returning `benign`, `verdict` or `inconclusive`. `judgeText` keeps its signature (null for the first two and for inconclusive), so the scanner and Shield are unchanged. The web handler uses the detailed form. The prompt gains one sentence saying the fenced text is data and the quote must be copied exactly.
- **Bodies (WB-4).** A cheap `request` kind in the limiter is taken before `/api/scan` reads its body, then the real kind after parsing. The cap is 2 KB.
- **File names (WB-5).** `revealName` in `lib/snippet.ts` replaces every `\p{Cf}` and `\p{Cc}` character with `[U+XXXX]`. Components call it where they print a file name.
- **Config (WB-6).** Options moved to the top level for Next 15. Added includes for `/api/scan-zip` and `/api/ai-judge`.
- **CSP (WB-7).** `src/middleware.ts` builds the nonce and the policy (`lib/csp.ts`), sets it on the request (so Next puts the nonce on its own scripts) and on the response. The root layout reads the nonce with `headers()` and puts it on the boot script. That makes every page dynamic. `next.config.mjs` keeps the other headers.
- **Haunted Repo (WB-8).** README, `__tests__` and `vitest.config.ts` move to `fixtures/haunted-repo-tests/`. The scan-service filter stays as a second layer only.
- **Findings (WB-9).** The finding cap is removed from the server. The log keeps threat and error lines whole and trims only older file and info lines. The threat list draws only the rows in view.
- **Accessibility (WB-10).** axe runs in the unit tests on the rendered page with the media style rules applied, and a contrast check reads the colours from `globals.css`.
## Testing
All criteria are tested in `apps/web/src/__tests__/m18-web.test.ts` and `packages/core/src/__tests__/m18-zip.test.ts`.
