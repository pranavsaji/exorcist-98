# Design Document
## Overview
All changes sit in `packages/shield`, `packages/mcp-server` and the four CLI commands. Pure helpers stay pure; file access is in small modules. Errors are typed results.
## Components
- `userkey.ts`: the user config folder, the user key, `signText` and `verifyText` (HMAC-SHA256 with a domain label). Refuses symlinks, foreign owners and loose modes. The folder is `EXORCIST_USER_DIR`, else `$XDG_CONFIG_HOME/exorcist-98`, else `~/.config/exorcist-98`.
- `state.ts`: `saveState` adds a `mac` field over the canonical state. `loadState` returns the state only when the mac verifies. Otherwise it returns an empty state plus a `foreign` note.
- `policy.ts`: `loadPolicy(path, opts)` merges the user-level policy, then the project policy. The project policy counts in full only with a valid `policy.sig`. Otherwise `strictOnly` keeps the stricter fields. `signPolicyFile` is used by `exorcist config policy`-style writers and by tests.
- `hash.ts` / `inspect.ts`: the fingerprint is SHA-256 of the canonical whole tool object. `toolText` joins every string. `toolShapeProblem` finds wrong types. `trustGain` compares annotation hints.
- `engine.ts`: with `strictIds` (always on in `prepareShield`) each forwarded request id is replaced by a random opaque id kept in `idMap` (cap 1,000). A reply is accepted only through that map. Verify requests use random ids tracked in `verifying`. A generic `reviewItems` pins resources, templates and prompts under prefixed keys in the same pin table (`resource:`, `template:`, `prompt:`), so `approve tool` works unchanged. Replies to read, get and complete go through the text scan. All server notifications go through the text scan.
- `approval.ts`: call digest, hold records (keyed hash of a one-time code), approvals (signed, expiring, consumed once).
- `os-auth.ts`: `selectOsAuth(platform, env, has)` picks macOS Touch ID, Linux polkit or Windows Hello. Each has a fixed command line. Each reports its method name.
- `anchor.ts`: signed head anchor in the user config folder; `checkAnchor`.
- `vault.ts`: `safeStateDir` and `ensureVaultDir` use `lstat` on every path part. Manifests carry a `mac`. `restoreEntry` checks target containment.
## Decisions
1. The id rewrite is switched on by an engine option (`strictIds`), because the older engine tests drive the engine with the agent's ids on both sides. `prepareShield` turns it on by default (its `strictIds: false` is for tests only), and so does the remote proxy, which uses `prepareShield`. A test proves a running Shield rewrites ids. An engine without the option keeps the old readable check id, which the Possession Lab reads; a running Shield never sends it.
2. Pins are not migrated. The fingerprint changes, so all old pins are foreign or different and tools are re-pinned on first sight. This is noted in the changelog.
3. A signed policy file is a sidecar `policy.sig` so the policy schema stays strict. Weakening needs a signed project policy or the user-level policy.
4. Resource and prompt pins live in the tool pin table with a prefix, so no state schema change is needed.
5. The one-time code is shown through the existing desktop notifier. Without one there is no out-of-band channel, so the call stays refused. This is stated, not hidden.
6. A pin made by `exorcist approve tool` carries `approved: true`. It is still scanned, and a match is reported once at medium, but the version stays available: the person saw the diff and decided. A pin from first use has no flag and is withheld if it matches.
7. Session-wide grants (`approve session`) are removed. A running Shield (one with an approval store) ignores them.
8. The log anchor records the head after each chained write. A Shield that finds the log no longer matches does not move the anchor. Verification also reports a log that runs more than one event past the anchor.
## Testing
`packages/shield/src/__tests__/m18-shield.test.ts` has one `describe` per requirement ID. Tests that touch the user key set `EXORCIST_USER_DIR` to a temporary folder. The vitest configs set a shared temporary user folder for the rest of the suite.
