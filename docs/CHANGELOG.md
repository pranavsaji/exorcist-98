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

### m18-shield: every known hole in the Shield and the MCP server is closed

- **Reply ids (MS-1).** The Shield gives every request it forwards a fresh random id and maps the reply back to the agent's own id and type. A reply under any other id is dropped. Its own tool-list checks use random ids too.
- **State from the user (MS-2).** Pins and policy are signed with a per-user key kept in the user's config folder (`~/.config/exorcist-98`, or `EXORCIST_USER_DIR`). An unsigned or foreign pin file is ignored. An unsigned project policy can only make the Shield stricter; sign one with `exorcist approve policy`, or put weakening settings in the user-level `policy.json`. Every tool is scanned on every list. **Upgrading re-pins every tool once** (the fingerprint now covers the whole tool object); run `exorcist lock` again to refresh `exorcist.lock`.
- **Whole tool object (MS-3).** The fingerprint and the scan cover every field. A change that grants more trust is reported at critical.
- **Resources, prompts and more (MS-4).** `resources/list`, `resources/templates/list` and `prompts/list` are pinned like tools. Replies to `resources/read`, `prompts/get`, `completion/complete`, error replies, `initialize` instructions and every server notification get the text scan and the canary check.
- **Vault (MS-5).** The state and vault folders may not be symlinks or belong to another user. Vault entries are signed. `vault restore` refuses unsigned entries and targets that moved.
- **Wrong types (MS-6) and abuse (MS-7).** Tools and calls with a wrong type are dropped or refused. At most 1,000 requests wait at once.
- **Release of a held call (S-027, S-030, L-057).** A release is for one call (its digest), lasts five minutes and works once. `exorcist approve session` was removed; use `exorcist approve call <id>` with the one-time code the Shield shows in a desktop notification. Linux uses polkit and Windows uses Windows Hello when present (command lines tested; not run on real machines).
- **Event log (S-031, S-028).** The log head is anchored, signed, in the user's config folder. `exorcist console --verify` and `exorcist verify-log` report a rewrite as tampering. The console no longer prints its secret URL when it opens the browser itself.
### m18-hooks: the Kiro hook guards fail closed

- The Kiro hook guards fail closed. A shell command passes only when the guard fully
  understands it (complete parse, known programs, wrappers, `-c` strings, substitutions, `eval`,
  `xargs` and `find -exec` followed); anything else is blocked with a reason and what to do instead.
  `guard-run-scripts` follows workspaces, npm aliases, test runners, `dotenv` loads and local import
  chains; `guard-shell-read` reads recursive readers, more tools and every kind of glob; `on-access`
  covers Kiro's search tools and every spelling of a file's role; `guard-env-write` checks every
  encoding of a value, shell writes and ignored env files only; `guard-web-fetch` tracks secrets split
  across fetches, checks searches and shell network tools and holds Powers registry fetches;
  `guard-commit` follows aliases and wrappers; `guard-mcp-write` guards the person's own config by real
  path. Tests: `packages/cli/src/__tests__/m18-hooks.test.ts`.
