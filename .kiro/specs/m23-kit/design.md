# Design
- `scripts/kiro-share.mjs` exports a pure `classify`; `main` runs `git log main --no-merges --format=... --numstat` with `execFileSync` (no shell) and prints a table.
- `scripts/check-links.mjs` exports `checkLinks(root, files)` returning `{file, line, target, reason}[]` and `slug(heading)`. Links inside code fences are skipped. No network.
- `scripts/demo-workflow.sh` builds a list of steps and either prints them (`--dry-run`) or runs them. An exit `trap` turns the workflow setting off. `scripts/demo-workflow-filter.mjs` turns stream-json into one line per tool call.
- Type declarations for the two modules live in `.d.mts` files, as for the other script libraries.
