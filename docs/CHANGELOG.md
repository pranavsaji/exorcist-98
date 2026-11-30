# Changelog

## Unreleased

### Scanner (m18-scanner)

- A repository can no longer switch off its own scan. An ignore file or an inline suppression comment that comes with the scanned folder is not honoured, and each one is reported as EX-060 at high. Use `--ignore`, `--ignore-file <file>` or `--baseline` for suppressions you control, or `--trust-repo-ignores` on a repository you wrote; the report then says how many findings were suppressed.
- Files are no longer skipped in silence. UTF-16 and UTF-32 files are decoded, a NUL byte in an agent file is scanned as text and reported (EX-064), symbolic links are followed and classified by the link path (EX-062 for a link out of the folder), unreadable folders are reported (EX-063) and the rest is scanned, documents over 1 MB have their first and last 512 KB scanned (EX-026), and everything else that was left out is listed with the reason (`skipped` in the JSON report).
- New rules: EX-061 (hidden Unicode in code), EX-065 (terminal escapes that hide text), EX-066 to EX-069 (project settings that run commands, redirect keys, switch on every project MCP server, or run on folder open), EX-070 (data sent out through a link, image or DNS lookup), EX-071 (secrets or environment output placed in a shared place), EX-072 (a picture under an agent path that carries words the scan cannot read), EX-073 (allow rules that let any program run), EX-074 (Copilot approves every tool call).
- Hook files, Power files and instruction files get the text rules they were missing; EX-008 and EX-011 cover more roles.
- Text rules match a folded copy of the text (look-alike letters mapped, invisible characters removed) and report the original text. Image metadata and PDF text are scanned.
- Fixed a hang in the hidden-text check (linear scan), made a timeout keep the severity of the rule on agent files, and made line lookup fast.
- Output: secrets are redacted before a span is cut, and file names with direction controls are shown as `[U+XXXX]` (`fileDisplay` in JSON; percent-encoded in SARIF).
- Breaking for scripts: a repository's own `.exorcistignore` and `exorcist-ignore` comments need `--trust-repo-ignores`.
