# Changelog

## Unreleased

### m18-web: harden the public site

- Next 15 and React 19 finished: pages read `params` as a Promise, and the web build passes with `/robots.txt` and `/sitemap.xml` listed (WB-0).
- ZIP uploads: overlapping or shared entries are refused before anything is inflated, every inflated byte counts toward the cap, and the async reader yields to the event loop (WB-1).
- Rate limits: IPv6 visitors are keyed by /64, a full table drops only recovered buckets and never resets a limited visitor, and the AI judge has a per-visitor daily cap (WB-2).
- The AI judge answers "inconclusive" instead of "clean" when it cannot decide, and the page says so (WB-3).
- `/api/scan` caps its body at 2 KB and rate-limits before reading it (WB-4).
- File names that hide characters are shown as `[U+XXXX]` everywhere the page prints them (WB-5).
- Tracing includes for `/api/scan-zip` and `/api/ai-judge`; Next 15 option names (WB-6).
- Content-Security-Policy with a per-request script nonce, no `'unsafe-inline'` for scripts; pages are rendered on demand (WB-7).
- Haunted Repo: the engine takes a caller-owned `ignore` list; the server sends every finding with no cap; the threat list draws only visible rows (W-008, W-009).
- Contrast test for every colour pair, forced-colors and more-contrast style rules, a reduced-motion rule for the glitch, and a browser axe step for the three media settings (W-015).
