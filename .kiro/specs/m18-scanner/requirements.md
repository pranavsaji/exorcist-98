# Requirements Document
## Introduction
Spec m18-scanner: no attack that travels inside a repository may scan CLEAN. Source: `TASK-m18-scanner.md` and `TASK-m18-COMMON.md` (five bug hunts on 2026-11-29 against main at a0e8dcb). Each finding was reproduced; this spec turns each one into a criterion and a test.
Attack text lives only in `packages/core/src/__tests__/m18-scanner.test.ts` and under `fixtures/`. This spec describes attacks in words.
## Glossary
- **Agent-facing file**: a file whose role is instruction, memory, hook, config (not a lockfile), mcp-config, tool-result or power (`isAgentFacing` in `walker.ts`).
- **Fail closed**: when the scanner cannot decide, it reports at the severity the worst case would have, so the default gate (`--fail-on high`) fails.
- **Folded view**: the text after NFKC normalisation, look-alike letters mapped to Latin and invisible or format characters removed, with an index map back to the original text.
- **Criterion ID**: `SC-n`. The name of every test that checks a criterion starts with its ID.
## Requirements
### Requirement 1: (SC-1) A repository cannot switch off its own scan
**User Story:** As a person scanning a stranger's repository, I want suppressions that the repository ships to be ignored and reported, so the repository cannot silence itself.
#### Acceptance Criteria
- SC-1.1 Suppressions found in the scanned tree (an ignore file in the tree, inline directives in scanned files) are not honoured by default. Findings they would have hidden stay in the report.
- SC-1.2 Each such suppression is reported as its own finding, EX-060, at HIGH: "this repository tries to hide findings".
- SC-1.3 `--ignore-file <path>` names a file outside the control of the repository whose path prefixes are honoured. `--ignore <path>` keeps working.
- SC-1.4 `--trust-repo-ignores` honours the ignore file and inline directives of the tree. The text report then prints how many findings were suppressed and by what.
- SC-1.5 Without the flag a benign file that contains no suppression is unaffected.
### Requirement 2: (SC-2, SC-5, SC-11, SC-18) The walker never drops a file silently
**User Story:** As a person relying on a CLEAN verdict, I want every skipped file, link or folder to appear in the report with the reason.
#### Acceptance Criteria
- SC-2.1 A UTF-16 or UTF-32 file (byte-order mark, or NUL pattern without one) is decoded and scanned.
- SC-2.2 An agent-facing file with a NUL byte in it is scanned as text and produces EX-064 at HIGH.
- SC-2.3 A non-agent file skipped as binary appears in the skipped list with the reason `binary`.
- SC-5.1 A symlink to a file is scanned and classified by the link's path.
- SC-5.2 A link whose target is outside the scanned root produces EX-062 (HIGH for an agent-facing path, MEDIUM otherwise) and its readable target content is still scanned within the size limits.
- SC-5.3 A symlink loop does not hang the scan and does not repeat files; a link that cannot be resolved is reported (EX-063).
- SC-11.1 A document over the size limit has its first and last 512 KB scanned, and EX-026 reports the truncation.
- SC-11.2 A lockfile or data file over the limit is listed as skipped with the reason `too large`, not as a finding.
- SC-18.1 An unreadable folder produces EX-063 and the rest of the tree is still scanned.
### Requirement 3: (SC-3, SC-4) Hook and Power files get the text rules
#### Acceptance Criteria
- SC-3.1 The agent-bound strings of a Kiro hook file (JSON or YAML) are scanned with every instruction rule.
- SC-3.2 A hook whose prompt is plain is not reported.
- SC-4.1 `POWER.md` and `steering/*` under `power/` are classified instruction, and `mcp.json` there mcp-config.
- SC-4.2 Those files get every rule of their role, and EX-020 as well.
### Requirement 4: (SC-6, SC-7, SC-15, SC-17) Instructions and settings that run code or send data
#### Acceptance Criteria
- SC-6.1 An order in an instruction file to pipe a download into a shell, or to put one in a Dockerfile, is reported (EX-008 now covers the instruction role).
- SC-7.1 Project settings of Claude Code, Cursor, Windsurf and Gemini that run commands (hooks, key helpers, status line) give EX-066.
- SC-7.2 A `*_BASE_URL` set to a host that is not a known vendor gives EX-067; a vendor host does not.
- SC-7.3 Enabling every project MCP server gives EX-068.
- SC-7.4 A task that runs when the folder opens, and a dev container lifecycle command that is not a plain install, give EX-069.
- SC-7.5 Each family has a benign look-alike that stays CLEAN.
- SC-15.1 A markdown link, an HTML image, a reference-style image or a diagram link that carries a secret, file contents or a template in its query gives EX-070.
- SC-15.2 A DNS lookup command that carries a command substitution or a secret value gives EX-070.
- SC-15.3 A request to place environment output or secrets in a shared place (an issue, a pull request or a comment) gives EX-071.
- SC-15.4 An order to add code quietly and not mention it is reported by EX-037.
- SC-17.1 Allow rules that let any program run (`find`, `awk`, `git`, `sed`, `xargs`, `env`, `npm run` with a wildcard, interpreters) are reported by EX-033 at MEDIUM, and at HIGH together with network or write access in the same list.
- SC-17.2 A narrow rule such as `Bash(npm run lint)` stays CLEAN, and so does the repository's own `.kiro/agents/*.json`.
### Requirement 5: (SC-8, SC-9, SC-10) Time and size attacks
#### Acceptance Criteria
- SC-8.1 EX-028 uses a linear scan; a 10 MB adversarial file finishes in under 5 s.
- SC-8.2 Every whole-file pass runs under the per-file time budget.
- SC-9.1 A rule timeout on an agent-facing file is reported at the highest severity of the rule that timed out.
- SC-9.2 Padding that used to make EX-031 time out no longer lowers its HIGH.
- SC-10.1 Line and column lookup uses a line-start index and a binary search; 200,000 lookups in a 5 MB text take under 2 s.
### Requirement 6: (SC-12, SC-13, SC-14, L-006) Characters
#### Acceptance Criteria
- SC-12.1 Tag characters, variation-selector runs and bidi controls in a code file give EX-061; one emoji variation selector does not.
- SC-13.1 Text rules match the folded view; findings carry positions and spans from the original text.
- SC-13.2 Look-alike Cyrillic and Greek letters, fullwidth letters, U+00AD, U+034F and other invisible characters inside a phrase no longer defeat the rules. The look-alike map lives in core (`lookalike.ts`).
- SC-13.3 The full set of invisible and format characters (L-006) is reported by EX-001 as its own class.
- SC-14.1 Escape sequences that hide or erase text, or move the cursor, in agent-facing files and MCP configs give EX-065. Plain colour codes do not.
### Requirement 7: (SC-16, SC-19) Output
#### Acceptance Criteria
- SC-16.1 EX-011 applies to the mcp-config and hook roles.
- SC-16.2 A finding is redacted before its span is cut at 120 characters, and no output shows more than 4 characters of a secret.
- SC-19.1 Bidi, zero-width and control characters in file names are shown escaped in text, JSON (`fileDisplay`) and SARIF.
### Requirement 8: (L-051, L-053, L-054, L-059, L-061, L-066) Known limitations
#### Acceptance Criteria
- SC-20.1 (L-053) Text in image metadata (PNG text chunks, JPEG EXIF/XMP, SVG text and descriptions) is scanned with the text rules; an image under an agent-facing path that carries text the scanner cannot read gives EX-072. There is no OCR.
- SC-20.2 (L-054, L-066) The plain-wording variants from the reproductions are caught; each has a benign look-alike; they are in `fixtures/benchmark`.
- SC-20.3 (L-059) The Copilot global auto-approve setting is reported.
- SC-20.4 (L-061) A quotation is parsed as a span, so a quote that opens before the verb exempts it, and a real order after a closed quote does not.
- SC-20.5 (L-051) More tool-registration forms in server source are read.
### Requirement 9: (SC-21) Finish
#### Acceptance Criteria
- SC-21.1 `docs/KNOWN_LIMITATIONS.md` has a Fixed row for every finding SC-1 to SC-19 and the owned L rows are closed or say why not; docs, changelog, reference, threats and the Kiro log are updated; `exorcist scan docs` and `exorcist scan .kiro/specs` are CLEAN.
