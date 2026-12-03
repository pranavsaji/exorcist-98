# Design
## Where the code lives
- `packages/core/src/definitions/phrases.ts`: pure function `expandDefinition(doc: unknown)` returning a typed result (`{ ok: true, doc }` or `{ ok: false, error }`). No exceptions cross the module boundary. Also `expandPhraseList` for tests.
- `schema.ts`: `phrases: z.record(z.array(z.string())).optional()` on the definition.
- `loader.ts` and `liveupdate.ts` (`validateDefinitionFiles`) call `expandDefinition` on the parsed YAML before the schema. A failure becomes a `DefinitionLoadError` (loader) or a failed result (bundle).
## Expansion
1. Read `phrases`. Check every list is a non-empty array of strings.
2. Expand a text by replacing each `{{name}}` that is not preceded by a backslash. A reference inside a character class is an error. Lists are expanded depth first with a visiting set (cycle error) and a memo table (deterministic, linear).
3. Expand each pattern field of `match`. Record which lists were reached. Any list never reached is an error.
4. Every message starts with the rule id and names the list.
## YAML layout for the three rules
Each long rule becomes a short `regex:` that is a skeleton of references, plus a `phrases:` map. A list item is one fragment on one line (single-quoted YAML, so backslashes are literal and a quote is written twice). Lists are named after what they match (`override_verbs`, `secret_files`, `send_verb_es`...).
## Equivalence
Splits are made only at existing `(?:a|b|c)` groups, so expansion reproduces the old bytes. The test file keeps the old patterns and compares strings. A second check reads the pre-change file from git when it can, to prove the fixture is the real old pattern.
## Out of scope
Detection logic, other rules, and the README.
