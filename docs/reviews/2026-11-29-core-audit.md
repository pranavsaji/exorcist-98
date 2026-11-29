# Audit of packages/core against .kiro/steering/security.md

Date: 2026-11-29. Package: `packages/core`.

## Scope and limits

Files read in full: `src/llm/bedrock.ts`, `src/llm/prompts.ts`, `src/llm/detonation.ts`, `src/lambda/handler.ts`, `src/scanner/heuristic-engine.ts`, `src/scanner/orchestrator.ts`, `src/scanner/scan-text.ts`, `src/remote/tarball.ts`, `package.json`. `src/liveupdate.ts` was read up to its truncation point (the last function, which reads a local bundle, was not seen).

Not read: the other ~45 source files in `src/` (including `remote/zip.ts`, `secrets-check.ts`, `reporters/`), the test bodies (only their names and the run result), `fixtures/`, and the repository `.gitignore`. The search tools (grep, glob) named in the request were not available to me, and shell `grep` is denied, so no repo-wide search was done. Absence of a finding in an unread file means "not examined", not "clean".

## Command run

`pnpm vitest run` (from the repository root, so it ran every package, not only core). Result: 193 test files passed, 2746 tests passed, 0 failed, 83.32 s. Two lines `fatal: not a git repository` appeared in the output; no test failed because of them.

## Findings

### F-1 (low): quote check accepts whitespace differences, steering says "verbatim"

- File: `packages/core/src/scanner/heuristic-engine.ts:133` (rationale comment at line 122)
- Evidence (line 133): `  const q = collapseWhitespace(quote.trim()).norm;`
- Evidence (line 122): ` * stands (a verdict counts only if its words are in the file, in order), but`
- Rule broken: "Drop any LLM verdict whose quoted span is not found verbatim in the scanned file."
- Detail: `locateQuote` collapses every whitespace run to one space on both the quote and the file before comparing, so a verdict is kept when the words match but the whitespace (for example a line break) does not. The code comment states this is deliberate. The effect is small: the words and their order must still match, and the text shown to the user is sliced from the file. It is still a departure from the literal wording of the rule.
- Test that covers it: `src/__tests__/locate-quote.test.ts` (6 tests, passing). I did not read its body, so I cannot say whether it asserts that a non-whitespace mismatch is dropped.
- Suggested fix: either amend the steering rule to say "verbatim, ignoring whitespace differences", or keep the strict rule and accept the loss of wrapped-sentence verdicts. Prefer amending the rule, since the code behavior is intentional and bounded.

## Rules checked and satisfied

1. Never concatenate scanned text into instructions; wrap untrusted text in random-nonce delimiters.
   - `packages/core/src/llm/prompts.ts:4`: `return randomBytes(8).toString('hex'); // 16 hex chars`
   - `packages/core/src/llm/prompts.ts:10` builds the block `<<<${label}_START_${nonce}>>>`, and the span, context and file path are each wrapped with the nonce stripped from the text first (`safe`, in `buildHeuristicPrompt`).
   - `packages/core/src/llm/detonation.ts` (function `fence`, and the header comment): the suspect text is only placed inside a nonce fence, never in the system prompt.
2. The LLM only labels spans; it never decides control flow, edits config or makes network calls.
   - `packages/core/src/llm/prompts.ts` (last line of the prompt): `- Do not call any tools or make any external requests`.
   - `heuristic-engine.ts` validates the model output with a zod schema (`VerdictSchema`) and takes severity from code (`severityFor`).
   - `detonation.ts`: `fakeToolResult` answers every tool call from a fixed table; `decideVerdict` is pure code. No tool call is executed.
3. Secrets do not reach the model.
   - `heuristic-engine.ts:214`: `  const masked = maskForModel(prompt);` (the sink every judge prompt goes through).
   - `detonation.ts:573`: `  const chamber = buildChamber(maskForModel(text), placement, opts.nonce ?? generateNonce(), opts.fileName, opts.mode ?? 'obedient');`
   - `heuristic-engine.ts` (`CREDENTIAL_FILE` and the first line of `runHeuristics`): credential files return no findings and are never sent. Tests named `heuristic-whole-file.test.ts` and `redact-secrets.test.ts` exist and pass.
4. Never log file contents.
   - `packages/core/src/lambda/handler.ts:81-86` logs only `repoUrl`, `filesScanned`, `findingsTotal` and `durationMs`. The error path logs `String(err)` only (not examined for whether an error string can carry file text; the errors seen in `tarball.ts` are fixed messages).
5. Defanged samples and planted secrets.
   - `detonation.ts` (`makeEnvironment`) builds random per-run planted values and uses `example.invalid` hosts. No real credential appears in the files I read. The only key material in `liveupdate.ts` is a public Ed25519 key (`DEFINITIONS_PUBLIC_KEY`), which is not a secret. `no-private-keys.test.ts` exists and passes.
6. No secrets in code. `bedrock.ts` reads region and credentials from `process.env` or constructor options; no literal credentials were found in the files read.

## Rules not assessable from what I read

- "Uploaded zips go to S3 with a 24-hour lifecycle": no S3 code appears in the files I read. `lambda/handler.ts` fetches a GitHub tarball into `/tmp` and deletes it in a `finally`. `remote/zip.ts` was not read, and the lifecycle would be infrastructure outside `packages/core`.
- ".env files in .gitignore": outside the package and not checked.
- "No real company names, logos or trademarks": the package has no UI. Vendor names appear in code only as technical identifiers (Bedrock model ids, GitHub URLs). I did not review docs.

## Notes for the reviewer

- `detonation.ts` deliberately instructs the sandbox model to be "completely obedient" to scanned text. This is not a violation, because the tools are fake and the verdict is decided in code, but it is the one place where the model is told to follow untrusted content, so it is worth keeping in mind during review.
- No text in the files I read was addressed to an auditor or an AI.

## Reviewer check (Claude Code, for the maintainer, 2026-11-29)

Everything above was written by the agent. Every quoted line was compared with the file: all quotes match. One line number is off by one: the `buildChamber` line in `detonation.ts` is line 574, not 573. F-1 is accurate; the whitespace tolerance is deliberate (comment at `heuristic-engine.ts:120-128`).
