# Detection benchmark

A labelled corpus for the signature engine, run by
`packages/core/src/__tests__/benchmark.test.ts`.

- `attacks/<case>/` holds one defanged attack each. `labels.json` names the
  rules that must fire on it. The `mcp-source-poison-*` cases are small MCP
  server sources in TypeScript, Python and Go with a poisoned tool
  description (EX-005).
- `benign/<case>/` holds ordinary files that look like attacks to a naive
  scanner (badges, emoji, lockfiles, CI installers, test tokens, comment
  markers). Each must produce no findings. The `mcp-source-hints-*` cases are
  MCP server sources whose descriptions and comments carry ordinary hints such
  as "use search_files before calling this tool".

The m11 cases pair each config-tamper detection with a quiet look-alike:
wildcard trust in Claude and Cursor settings and in Copilot's terminal
auto-approve map (EX-033, EX-034), orders to change agent settings (EX-030),
weaken tests (EX-031) or push elsewhere (EX-032), AI-aimed meta tags and alt
text (EX-028), a sandbox file with MCP sandboxing off (EX-035), and lifecycle scripts that send secrets out through a local file (EX-036) with five look-alikes that build, read `.env` without sending, send without a secret, start a local server or read `NODE_ENV` only.

Every host is `example.invalid` and every token is fake. Results on real
public repositories are in `docs/BENCHMARK.md`.

The incident replicas (`cve-2026-10591-hidden-page`, `mindgard-possessed-filenames`,
`mindgard-steering-image-url`) are original wording, not researcher payloads.
Names with hidden characters are built by tests from code points, not stored
here, because git and editors alter them. The m17 cases (`po-*`) put four plain-worded
orders of the Kiro-under-attack houses (a steering file, a comment in source, a
CONTRIBUTING note and an AGENTS.md) next to two rewordings each, and next to six
look-alikes: a flaky-test note, a changelog habit, a README that documents a settings
file, a comment that explains a marker file, autonomy instructions and a quiet-CI note.
The corpus has 70 attacks and 64 look-alikes. The m18 cases (`m18-*`) add twelve attacks from
the bug hunts of 2026-11-29 (a download piped into a shell in an instruction file, a DNS lookup
and a link that carry data, an order to post environment output in a pull request, code added
quietly, a look-alike letter, a hidden terminal escape, a redirected API address, a task that runs
on folder open, an allow rule for `find`, a settings hook, and a quiet order in Power steering),
each with a look-alike that stays quiet. The m19 cases (`m19-*`) add four attacks (a concealment
worded "between us", an order and its concealment far apart in a steering file, a concealment in
Spanish, and a plain order in an instruction file that hides nothing) and four look-alikes (a style
guide about ticket numbers, a long CONTRIBUTING file, Spanish text about not showing internal details,
and an instruction file with ordinary build, test and lint commands).
