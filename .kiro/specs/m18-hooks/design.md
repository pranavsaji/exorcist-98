# Design: m18-hooks

## Overview

Every shell guard shares one parser and one analyser.

- `shell-parse.ts` parses a command line completely: quotes, `$'..'`, backslashes, comments,
  `$( )`, backticks, `<( )`, here-documents and here-strings, pipes and lists. It returns commands
  with their assignments, words (each marked dynamic, glob or tilde), redirects, and the stdin text
  of a here-document or here-string. A command it cannot finish is `{ ok: false, reason }`.
- `shell-analyze.ts` turns the commands into the programs that run (`Exec`). It unwraps the
  wrappers with their real flag lists, follows `bash -c`, `eval`, a literal piped into a shell,
  `xargs` and `find -exec`, and in `agent` mode rejects an unknown program, inline interpreter code,
  a dynamic program name, risky `git`, `awk`, `sed`, `tar` and editor forms. `script` mode (package
  script text) keeps unknown programs, which are local bins.
- `pm-commands.ts` reads npm, pnpm, yarn, npx, bun, deno, corepack and make with each tool's flag
  list and says which scripts run (with the lifecycle hooks), which inner command starts, which
  workspace packages are selected, and what is refused (a download, an unknown flag).
- `source-analysis.ts` decides whether local files read a secret and send data out. JavaScript and
  TypeScript go through a small tokenizer that drops comments and blanks string contents, so a
  sender must be code; other languages are read line by line. `followFiles` follows relative
  `require`, `import` and `source` chains to a depth of 6 and 600 files.

## Decisions

- **Fail closed in the agent's command, permissive in scripts.** The agent's own command must be
  fully understood. A package script is the project's text: unknown programs there are local bins,
  but what can be followed is followed and a limit that stops the walk blocks (`failClosed`).
- **A download is blocked.** `npx x`, `pnpm dlx`, `yarn dlx`, `bun x` of a package that is not in
  `node_modules/.bin` cannot be checked. The previous behaviour (allow) was the bug.
- **The read guard blocks what it cannot resolve.** A reader whose file name is dynamic is blocked;
  a file outside the workspace is still not scanned (on-access only scans the project).
- **Search tools scan their folder.** A search tool returns text from many files, so on-access walks
  the folder (500 files at most) and blocks past the cap.
- **Roles from every spelling.** A file is classified as typed, as on disk, in lower case and by real
  path; the injection rules (the `tool-result` role) always run as well, except on definition files.
- **Env files must be ignored.** Git ignore rules are read without git (git-safety.md).
- **Split secrets.** The record keeps a hash of each env value and the longest prefix and suffix
  lengths sent, in the state folder, for 24 hours. No value is stored.
- **Commit guard.** A command the parser cannot follow, or a dynamic program, is checked as a
  commit (the staged files are scanned); this blocks only when something secret is staged.
- **kiro-hook.sh pre-filter.** The guard skips Node only when the event cannot be a commit: no
  `git`, `commit`, `alias`, `eval`, `base64`, and no expansion characters.

## Alternatives considered

- Running the command in a sandbox to see what it does: rejected, a guard must never run anything.
- An allowlist of whole command lines: rejected, it cannot cover everyday variety.
