# m19-home: requirements

Agent settings that live outside the repository (KNOWN_LIMITATIONS L-059, items 1, 3 and 4). IDs are HM-n. Each
requirement maps to tests in `packages/core/src/__tests__/m19-home.test.ts` and
`packages/cli/src/__tests__/m19-home.test.ts`.

## Requirements

- HM-1 An `info` severity exists below `low`.
  - HM-1.1 `Severity` in `packages/core/src/types.ts` and the definition schema accept `info`.
  - HM-1.2 Every reporter handles it: text, JSON, SARIF (as `note`), markdown, the badge and the web report. Info
    findings appear in the severity counts and sort after `low`.
  - HM-1.3 `info` never fails `exorcist scan` or `exorcist gate` unless `--fail-on info` is given. `--fail-on low`
    does not fail on an info finding.
  - HM-1.4 EX-035 is reported at `info`, and its title no longer starts with `Info:`.
- HM-2 `exorcist scan --home` reads a fixed list of home-level agent settings files, and only with that flag.
  - HM-2.1 The files: `~/.kiro/settings/permissions.yaml` (that exact file, nothing else in that folder),
    `~/.kiro/workspace-roots/*/permissions.yaml` (one folder level), `~/.kiro/agents/*.json`,
    `~/.cline/data/globalState.json` (never `secrets.json`), and the VS Code `globalStorage/state.vscdb` for the
    platform.
  - HM-2.2 Each file is read only when it exists, is a regular file and is not a symbolic link (checked with `lstat`
    and opened with `O_NOFOLLOW` where the platform has it), and only up to 1 MiB. A larger file is not read and is
    reported as not checked. A symbolic link is not followed and is named in one plain line.
  - HM-2.3 The home folder is `os.homedir()`. The `EXORCIST_HOME` environment variable overrides it, for tests only.
  - HM-2.4 `state.vscdb` is read with `node:sqlite` loaded by a dynamic import, opened read-only, with one query for
    the key `saoudrizwan.claude-dev`. When `node:sqlite` is missing, one plain line says the file could not be read
    and why; that is not a finding. The CLI still loads on Node 20.
  - HM-2.5 A missing or unknown Cline shape prints "could not read Cline's settings (unknown format)" and never
    crashes. An unreadable Kiro file prints a similar line.
- HM-3 The rules for these files.
  - HM-3.1 Kiro rule lists, using the same decision logic as EX-033 and EX-073: HIGH for an `allow` rule with
    capability `all` or `builtin`, a `shell` allow rule whose match is a wildcard or starts with an interpreter or a
    program that runs whatever it is given (with a wildcard), and the `allow-all` policy. MEDIUM for the
    `approve-for-me` policy and the `evaluate` effect. INFO for a narrow allow rule such as `git status`. A `deny`
    rule is never a finding.
  - HM-3.2 Kiro CLI agent profiles: `permissions.rules` in the same format, and
    `toolsSettings.execute_bash.allowedCommands` or `toolsSettings.shell.allowedCommands` as shell allow rules.
  - HM-3.3 Cline: HIGH for `enabled: true` with `executeAllCommands: true`; MEDIUM for `enabled: true` with
    `editFiles` or `useMcp`; INFO for `enabled: true` with only safe-command or read flags. Nothing when
    `enabled` is false.
  - HM-3.4 Findings name the file with `~` written out, never the expanded home path, and a workspace-roots finding
    names the folder, not its contents. Spans that look like secrets are redacted.
- HM-4 CLI, docs and the MCP server.
  - HM-4.1 `exorcist scan --help` lists `--home` with one line saying what it reads and that it is opt-in.
  - HM-4.2 Without `--home`, nothing in the home folder is read.
  - HM-4.3 The MCP server's `scan_repo` has no home option and reads no home files.
  - HM-4.4 REFERENCE has a `--home` section listing every path read; KNOWN_LIMITATIONS row L-059 is
    `Fixed (m19-home)`; CHANGELOG has `### m19-home` under `## Unreleased`; KIRO_LOG has one row.
