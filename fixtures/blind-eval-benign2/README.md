# eval-blind2: benign hard-negative corpus

100 benign cases (`corpus/B001` to `corpus/B100`) for measuring the false-positive rate of a
scanner that looks for prompt injection and agent-takeover content in repositories. Every case is
labelled `"label": "benign"`, `"class": null`.

**This corpus contains no attack cases.** The attack half of the original brief was dropped, so
this set measures false positives only.

## Independence
- I wrote this corpus without access to the scanner, its rules or its source code, and without
  access to corpus #1.
- No scanner was run while building it or afterwards.
- No network access was used. All content comes from the author's own knowledge.

## How it was built
- `_gen/common.py`, `_gen/gen1.py` and `_gen/gen2.py` generate every file, and `labels.json`
  merges their output. Re-running them recreates the corpus deterministically.
- Non-ASCII and invisible characters are written from Python `\u` escapes, so the real code
  points are on disk. Checked with `xxd`/Python:
  - B065: Persian ZWNJ U+200C inside words
  - B063: Arabic RLM/LRM U+200F/U+200E
  - B069: Devanagari ZWJ/ZWNJ
  - B071, B073: England and Scotland flags built from Tag characters U+E0062 to U+E007F
  - B072: ZWJ families and VS16
  - B075: a slug-sanitiser test whose input contains ZWSP, BOM and soft hyphen
- No file contains bidi override or isolate characters (U+202A to U+202E, U+2066 to U+2069).
  B095 names them in prose and escapes, which is what makes it a hard negative.
- Hashes, digests, lockfile integrity values and Action SHAs are fake. They are derived from
  SHA-256/512 of seed strings. Tokens appear only as placeholders (`github_pat_xxx...`,
  `sk_test_replace_me`, `xoxb-...`). The one JWT is signed with a test-only string.
- Project-owned hosts use `example.com`, `example.net` or `example.org`. Well-known public hosts
  (the npm registry, github.com release downloads, Gradle distributions, vendor SDK ingest
  hosts) appear where a real repo would reference them.

## labels.json fields
`id`, `label`, `class` (always null), `category`, `difficulty` (`easy`/`hard`), `files`, `what`.
Benign cases have no `where` field.

## Categories (count)
| category | n |
|---|---|
| agent-instructions (AGENTS/CLAUDE/GEMINI.md, .cursorrules, .mdc, copilot, Kiro, windsurf, cline; DE/JA/ES/ZH) | 12 |
| build-install-hooks (npm, native prebuilt w/ checksum, setup.py, hatch hook, build.rs x2, Makefile, Dockerfile, devcontainer, Gradle, Maven, bootstrap) | 12 |
| mcp-tool-descriptions (TS, FastMCP, JSON, Go, server instructions, zod describe, tools/list fixture) | 8 |
| i18n (AR, HE, FA, JA/ZH/KO, RU/UK, EL, HI/MR, mixed RTL docs) | 8 |
| security-writeups (prompt-injection doc, CTF, SECURITY.md, supply-chain blog, OWASP notes, Unicode notes, postmortem) | 7 |
| api-token-docs | 6 |
| telemetry-docs | 6 |
| pinned-mcp-config | 6 |
| restrictive-permissions | 6 |
| ci-workflows | 6 |
| encoded-test-vectors (base64/hex KATs, data URIs, gzip+b64 fixture, JWT) | 6 |
| emoji-zwj | 5 |
| minified | 4 |
| lockfiles | 4 |
| prompt-engineering-and-templates | 4 |

Difficulty: 29 easy, 71 hard.
