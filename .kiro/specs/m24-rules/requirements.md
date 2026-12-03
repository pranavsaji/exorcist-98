# Requirements Document
## Introduction
Spec m24-rules: three definitions (EX-002, EX-037, EX-076) are single regular expressions of 8 to 13 KB on one line. An outside review called them hard to read, review or test. This spec adds named phrase lists to the definition format and rewrites those three rules with them. Detection must not change. Source: `TASK-m24-rules.md` and `TASK-m19-COMMON.md`.
## Glossary
- **Phrase list**: a named, ordered list of regular-expression fragments, written under `phrases:` in a definition file.
- **Reference**: `{{name}}` inside a match pattern or inside another list's fragment.
- **Expansion**: replacing a reference with the non-capturing alternation `(?:a|b|c)` of that list, in list order, before the pattern is compiled.
- **Criterion ID**: `RL-n.m`. The name of every test that checks a criterion starts with its ID.
## Requirements
### Requirement 1: (RL-1) Phrase lists in the definition format
**User Story:** As a rule author, I want to name the parts of a long pattern so a reviewer can read and test each part.
#### Acceptance Criteria
- RL-1.1 A definition may have an optional top-level `phrases` map from a name (`[A-Za-z_][A-Za-z0-9_]*`) to a list of strings.
- RL-1.2 A reference `{{name}}` in a `match` pattern field (`regex`, `value_regex`, `exclude_regex`, `file_regex`, `quoted_example_cues`, `negated_cues`, `decoded_flag_regex`, `order_regex`) is expanded by the loader to `(?:` plus the list's fragments joined by `|` in list order plus `)`, before the pattern is compiled.
- RL-1.3 A fragment may itself hold references to other lists. They are expanded the same way, depth first.
- RL-1.4 Loading fails closed, with a message that names the rule id and the list, for: a reference to an unknown list, a list no pattern uses (directly or through another used list), an empty list, a list that refers to itself (directly or through others), a non-string fragment, and a reference inside a character class (`[...]`), in a pattern or in a fragment.
- RL-1.5 A pattern without references, in a definition without `phrases`, is unchanged by loading.
- RL-1.6 Expansion is deterministic: the same definition always gives the same pattern.
- RL-1.7 The same expansion runs when a LiveUpdate bundle is validated, so a bundle cannot carry what the loader refuses.
### Requirement 2: (RL-2) EX-002, EX-037 and EX-076 use named lists
**User Story:** As a reviewer, I want to read each part of these rules and see what it matches.
#### Acceptance Criteria
- RL-2.1 For each of the three rules the expanded `regex` is byte-identical to the pattern it had before this change (kept in the test file as a fixture string).
- RL-2.2 No line of the three YAML files is longer than 400 characters.
- RL-2.3 Every named list in the three files has a test with one phrase it must match, inside a sentence, and one look-alike it must not match.
- RL-2.4 Every other field of the three rules, and the benchmark, are unchanged. The benchmark still has every case correct.
### Requirement 3: (RL-3) Guard against the next big rule
**User Story:** As a maintainer, I want a failing test when someone adds another huge one-line pattern.
#### Acceptance Criteria
- RL-3.1 A test fails if any definition file has a line longer than 2,000 characters, or a `match` pattern string (before expansion) longer than 2,000 characters.
- RL-3.2 `docs/REFERENCE.md` documents the `phrases` format.
