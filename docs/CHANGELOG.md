# Changelog

## Unreleased

### m18-shield: every known hole in the Shield and the MCP server is closed

- **Reply ids (MS-1).** The Shield gives every request it forwards a fresh random id and maps the reply back to the agent's own id and type. A reply under any other id is dropped. Its own tool-list checks use random ids too.
- **State from the user (MS-2).** Pins and policy are signed with a per-user key kept in the user's config folder (`~/.config/exorcist-98`, or `EXORCIST_USER_DIR`). An unsigned or foreign pin file is ignored. An unsigned project policy can only make the Shield stricter; sign one with `exorcist approve policy`, or put weakening settings in the user-level `policy.json`. Every tool is scanned on every list. **Upgrading re-pins every tool once** (the fingerprint now covers the whole tool object); run `exorcist lock` again to refresh `exorcist.lock`.
- **Whole tool object (MS-3).** The fingerprint and the scan cover every field. A change that grants more trust is reported at critical.
- **Resources, prompts and more (MS-4).** `resources/list`, `resources/templates/list` and `prompts/list` are pinned like tools. Replies to `resources/read`, `prompts/get`, `completion/complete`, error replies, `initialize` instructions and every server notification get the text scan and the canary check.
- **Vault (MS-5).** The state and vault folders may not be symlinks or belong to another user. Vault entries are signed. `vault restore` refuses unsigned entries and targets that moved.
- **Wrong types (MS-6) and abuse (MS-7).** Tools and calls with a wrong type are dropped or refused. At most 1,000 requests wait at once.
- **Release of a held call (S-027, S-030, L-057).** A release is for one call (its digest), lasts five minutes and works once. `exorcist approve session` was removed; use `exorcist approve call <id>` with the one-time code the Shield shows in a desktop notification. Linux uses polkit and Windows uses Windows Hello when present (command lines tested; not run on real machines).
- **Event log (S-031, S-028).** The log head is anchored, signed, in the user's config folder. `exorcist console --verify` and `exorcist verify-log` report a rewrite as tampering. The console no longer prints its secret URL when it opens the browser itself.
