# Design Document
## Overview
The walker yields every file with the information the scan needs (how it was decoded, whether it came through a link, whether it was cut), and yields a record for everything it does not scan. The orchestrator turns agent-relevant records into findings. Text rules run on a folded view of the text. Settings files are read by a small parser per family. The CLI no longer trusts suppressions that the scanned tree carries.
## Components
- `lookalike.ts`: the look-alike map, the invisible-character set and `foldText(text)`, which returns the folded text and an index map to the input (SC-13).
- `text-decode.ts`: `decodeFileBytes(buffer, agentFacing)`: UTF-8, UTF-16 and UTF-32 by byte-order mark or NUL pattern; a NUL-mixed file is binary unless agent-facing (SC-2).
- `line-index.ts`: `buildLineIndex(text)` and `positionAt(index, offset)` with a binary search (SC-10).
- `walker.ts`: follows links with a visited set of real paths, yields `RepoFile` with `link`, `truncated` and `alsoRoles`, and `skipped` records. `classifyFile` maps Power files by what they are (SC-4, SC-5, SC-11, SC-18).
- `hidden-text.ts`: the opening-tag scan is a linear scanner (SC-8).
- `scanner/signature-engine.ts`: uses the folded view as the second text of every regex rule; a timed-out rule on an agent-facing file keeps the rule's own severity; position lookup uses the line index (SC-9, SC-10, SC-13). `only_paths` limits a rule to named paths.
- `project-settings.ts`: pure functions that read a settings file and return the commands, base URLs, auto-enable flags and folder-open tasks it holds, with positions (SC-7).
- `image-text.ts`: reads text from PNG chunks, JPEG segments and SVG, and says when an image carries nothing readable (L-053).
- `scanner/orchestrator.ts`: decodes files, runs hook strings through instruction rules (SC-3), emits the walker's notes as EX-062, EX-063, EX-064, EX-026 and EX-072, and runs the settings families.
- `suppress.ts`: `repoHidingFindings` turns would-be suppressions into EX-060 findings; the CLI honours them only with `--trust-repo-ignores` (SC-1).
- Reporters: `fileDisplay` in JSON, escaped URIs in SARIF (SC-19). Redaction runs before any cut (SC-16).
## Decisions
- New rule ids start at EX-060, to stay clear of ids that parallel m18 briefs may take.
- Findings that the scanner itself raises (EX-060 to EX-064, EX-072) have a definition file with `enabled: false`, like EX-026, so the title, OWASP mapping and fix come from one place.
- A rule that times out on an agent-facing file reports at the rule's own severity. A file that is not agent-facing keeps the medium note.
- The folded view uses per-character NFKC so that the index map is exact.
- No OCR: no dependency is added. An image that may carry text is reported, never called clean.
## Error handling
Walker and decoder errors are typed values: a record with a reason, never a thrown error across the package boundary.
