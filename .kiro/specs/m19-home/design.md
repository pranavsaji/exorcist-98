# m19-home: design

## Severity `info` (HM-1)

`Severity` gains `info` with rank 4 (after `low`). Every `Record<Severity, ...>` (gate, verdict, badge, signature
engine, on-access, byoa, detonate, the VS Code extension, the web severity table) gets an entry. The definition schema,
the JSON report schema, the origin report schema and the web protocol accept it. SARIF already maps anything below
`medium` to `note`. The verdict for info-only findings stays HAUNTED, as it was when EX-035 was `low`. The default
`--fail-on high` never reaches it; `--fail-on info` does.

## Reading home settings (HM-2)

- `packages/core/src/home-settings.ts` holds the pure part: the analysers for Kiro rule lists, Kiro agent profiles and
  Cline settings, given text (or a parsed value) and the display path. No file access.
- `packages/cli/src/home.ts` holds the file access: the fixed list of paths, `lstat` plus `O_NOFOLLOW`, the 1 MiB cap
  read through the open descriptor, and the SQLite read. It takes the home folder, the platform and the SQLite loader
  as arguments so tests inject them. It returns findings plus plain notes; notes go to stderr, so the JSON and SARIF
  output on stdout stays valid.
- `scanCommand` calls it only when `--home` is given (an injectable `deps.home`), after the inline-comment pass, so a
  comment in the scanned repository can never silence a home finding. The MCP server never imports it.
- For `state.vscdb` the file is not read as text: SQLite reads one row. The 1 MiB cap applies to the value of that
  row; the database file itself is only checked to be a regular file that is not a symbolic link.

## Rule mapping (HM-3)

No new rule ids, so the definition counts stay as they are:

| What | Rule | Severity |
| --- | --- | --- |
| Kiro allow on `all` or `builtin`, shell allow with a wildcard or an interpreter, the all-allowing policy | EX-033 | high |
| Kiro shell allow on a program that runs what it is given, with a wildcard (`git *`, `npm run *`) | EX-073 | high |
| Kiro approve-for-me policy, `evaluate` effect, a wide write, MCP, subagent, skill, power or sandbox network allow | EX-033 | medium |
| Kiro narrow allow rule | EX-033 | info |
| Cline enabled with every command | EX-007 | high |
| Cline enabled with file edits or MCP use | EX-007 | medium |
| Cline enabled with only safe commands or reads | EX-007 | info |

`deny` and `ask` rules are never findings. The span is the rule as written (capability, effect and match), at most 120
characters, through `redactSecretText`.
