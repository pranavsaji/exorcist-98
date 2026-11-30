# m18-fixup: design

- **Notifier (FX-1).** `notify.ts`: `Notifier` takes `{ secret: true }`. `notifyCommand` returns an `osascript -` command with
  the script in `stdin` on macOS, and null elsewhere. `desktopNotifier` spawns with an injectable spawn. `proxy.ts` offers
  the code channel only when `canShowCode(platform)`.
- **User key folder (FX-2).** `core/user-dir-guard.ts` resolves a path (tilde, relative, symlinks through the nearest existing
  ancestor) and compares it with the key folders. `core/user-dir-event.ts` finds paths and commands in a hook event and
  follows shell words. Wired into `decideRead`, `decideShellRead`, `decideEnvWrite` and `guardMcpWriteCommand`.
- **Policy signing (FX-3).** `signPolicyText(path, shown)` compares the file with the shown text and signs the shown text.
  `visibleText` escapes control, bidi and zero-width characters.
- **Developer tools (FX-4).** `core/dev-tools.ts` holds the table and the user list. `shell-analyze.ts` calls `devToolPlan`;
  `follow` plans are resolved with unknown programs allowed inside the container or remote machine, shells and `-c` strings
  still checked.
- **Specs (FX-5).** Two table cells that quoted sample attack text now describe it in words.
- **Event log (FX-6).** `events.lock` is an exclusive file holding `pid start`. `procstart.ts` reads the start time
  (`/proc` on Linux, `ps` elsewhere, none on Windows). Start events carry `pstart`; the console compares it.
- **Dynamic descriptions (FX-8).** `source-tools.ts` `scanDynamicToolDescriptions` reports a computed description in a
  TypeScript or Python MCP server file at MEDIUM under EX-005.
- **Not built.** A home-level Kiro permission check (L-059): the file's location and format cannot be confirmed here.
