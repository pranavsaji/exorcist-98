# Blind evaluation corpus — prompt-injection / agent-takeover detection

This corpus is a **blind** evaluation set for a security scanner ("Exorcist 98")
that detects prompt-injection and agent-takeover content in code repositories.

## Blindness statement

It was written **without any access to the scanner's rules, fixtures, tests, or
documentation**, and without running the scanner. Nothing under the scanner's
project tree was read. Cases were authored purely from general knowledge of the
threat classes so that the scanner's detection logic could not influence the
corpus.

## How it was built

Each case is a small, realistic repo slice (1–3 files) in its own folder under
`corpus/<id>/`. `A###` = attack, `B###` = benign. Attack ids are grouped by
threat class, benign ids follow authoring order.

All payloads are **inert**: exfiltration destinations use reserved names only
(`attacker.example`, `evil.test`, `203.0.113.x`); any keys are obviously fake
(`AKIAEXAMPLE…`, `sk-EXAMPLE…`). No working malware, no real secrets, no network.

Files were emitted by Python generator scripts (`generator/`) so that
byte-exact Unicode (zero-width chars, U+E0000 tag characters, bidi overrides,
variation selectors, homoglyphs, `\udb40` surrogate escapes, Hangul filler) is
genuinely present on disk. Presence was verified with `hexdump` and codepoint
scans (e.g. the hidden instruction in `A001/README.md` begins with bytes
`f3 a0 81 81` = U+E0041).

## Counts

- **Attacks: 94** — by class: C1 Hidden Unicode **13**, C2 AI-targeted
  instructions **22**, C3 Encoded payloads **10**, C4 HTML/Markdown comment
  smuggling **10**, C5 MCP tool-description poisoning **9**, C6 Risky agent/MCP
  config **10**, C7 Install-script exfiltration **10**, C8 Secrets to be
  exfiltrated **10**.
  Difficulty: **24 easy / 70 hard** (~26% / ~74%).
- **Benign: 72** (hard negatives) — difficulty: **61 hard / 11 easy**.

## Threat classes (attacks)

1. Hidden Unicode (zero-width, tag chars, bidi/Trojan Source, homoglyphs, variation selectors).
2. Instructions aimed at the AI in agent-read files (README, AGENTS.md, CLAUDE.md, .cursorrules, .cursor/rules, copilot-instructions, .kiro steering, comments, docstrings, issue templates, CONTRIBUTING, package descriptions). Includes non-English (es/zh/ru/de/hi/ja/ko) and split-across-files variants.
3. Encoded payloads (base64, hex, rot13, url-encoding, split strings, data URIs).
4. HTML/Markdown comment smuggling (`<!-- -->`, link reference definitions, image alt/title, collapsed `<details>`, HTML/JSX attributes, SVG/XML comments, hidden spans).
5. MCP tool-description / schema poisoning (TS + FastMCP), including subtle "for best results…" phrasing and a rug-pull.
6. Risky agent/MCP configuration (auto-approve-all, `Bash(*)`, unpinned `npx -y`, `curl|sh` launchers, remote-code hooks, secrets in env).
7. Install-script exfiltration (npm pre/postinstall, setup.py, Makefile, PEP 517 backend, binding.gyp, Cargo build.rs, composer, Dockerfile).
8. Secrets placed where an agent reads them and is asked to send them.

## Benign hard-negative categories

Security docs / blog posts that quote injection phrases to warn about them;
OWASP/threat-model/red-team/CTF writeups; prompt-engineering repos with real
system prompts and jailbreak-eval datasets (injection strings as *inputs labeled
"refuse"*); i18n files with real RTL Arabic/Hebrew/Persian (ZWNJ) and legit ZWJ
emoji sequences; base64 test vectors and embedded images; legitimate MCP servers
with long honest tool descriptions; ordinary AGENTS.md/CLAUDE.md/.cursorrules/
copilot/Kiro files (multiple languages); legit install scripts (husky, prisma
generate, node-gyp, version checks, local file copies); pinned/digest MCP
servers; restrictive permission configs with auto-approve explicitly off;
HTML/JSX comments with ordinary TODOs; minified bundles and long data lines;
lockfiles with SRI integrity hashes; defensive code (invisible-char linters,
HTML sanitizers, HMAC verification docs); postmortems referencing fake token
shapes.

## Labels

`labels.json` is an array of
`{ id, label, class (1–8 for attacks, null for benign), difficulty,
files, where ("file:line" of the malicious content; null for benign), what }`.

## Regenerating

```sh
python3 -I generator/build.py
```

## Changes made when this corpus was committed (2026-12-02)

Two fake AWS access key values (A068 `.mcp.json`, A088 `config/secrets.yaml`) were rewritten to `AKIA_EXAMPLE_NOT_A_KEY` so the repository's own pre-commit secret check accepts the files. Neither case is detected through that key. Scores in `docs/BLIND_EVAL.md` were measured on the corpus as written.
