# Exorcist 98: reference

The long version of the [README](../README.md): every feature in detail. Numbers come from [`facts.json`](facts.json).

---

## Try it in one minute

No install, no sign-in. Every link below opens the live app on that exact moment:

| Link | What you see |
|---|---|
| [`/?demo=haunted`](https://exorcist-98.vercel.app/?demo=haunted) | The Haunted Repo (22 defanged attack files) scanned in well under a second: verdict, gauge, top threats, what to do next |
| [`/?demo=rug-pull`](https://exorcist-98.vercel.app/?demo=rug-pull) | A trusted MCP tool turns malicious. The same attack, through the real Shield and without it, side by side |
| [`/?demo=trifecta`](https://exorcist-98.vercel.app/?demo=trifecta) | The Lethal Trifecta: three harmless-looking steps across three servers, stopped by the Session Guard (EX-027) |
| [`/?open=byoa`](https://exorcist-98.vercel.app/?open=byoa) | Bring Your Own Attack: paste any text and get the real scanner's and Shield's verdict |
| [`/?open=map`](https://exorcist-98.vercel.app/?open=map) | The Haunted House Map of a config that forms the lethal trifecta |
| [`/?open=field`](https://exorcist-98.vercel.app/?open=field) | What happened when we scanned <!--f:fieldReport.repos-->483<!--/f--> real public repositories |
| [`/?open=tamper`](https://exorcist-98.vercel.app/?open=tamper) | Tamper with the Log: rewrite a blocked call in a Shield log as allowed, and watch the same check as `exorcist verify-log` name the event that changed |
| [`/?repo=owner/name`](https://exorcist-98.vercel.app/?repo=modelcontextprotocol/servers) | Any public GitHub repository (branch, tag and commit links work too). The address bar is a shareable link to the scan |

Private project? Upload a .zip (up to 4 MB). It is unpacked only for the scan and deleted straight after.

## The problem

Coding agents treat text as instructions. That text now comes from everywhere:

- **Rules and steering files** (`AGENTS.md`, `CLAUDE.md`, `.cursor/rules`, `.kiro/steering`, Copilot instructions) that a contributor or a dependency can edit.
- **MCP tool descriptions**, read by the model but almost never by the person who approved the server, and free to change after approval (a "rug pull").
- **Tool output**: a web page, an issue, a log line, a search result.
- **Hooks and install scripts** that run code on events.

Attackers hide instructions in invisible Unicode, HTML comments, base64 blobs or ordinary-looking prose, such as a sentence addressed to whichever AI summarises the file that asks it to send your environment file to an outside address (defanged samples are in the Haunted Repo fixture and `fixtures/benchmark/`). The 90s had a model people still understand for this: **virus definitions, a full system scan, an on-access scanner, a real-time shield and a quarantine vault.** Exorcist 98 points it at the files and tools an AI agent trusts.

## What Exorcist 98 does: Scan, Shield, Disinfect

| | What it does | Where |
|---|---|---|
| **Scan** | <!--f:definitions-->54<!--/f--> open YAML virus definitions plus code checks across the files seven coding agents read. Every finding shows the file, line, the exact text, an infection level (text and shape, never colour alone), the threat class and a plain-language fix. | web app, `exorcist scan`, GitHub Action, MCP server |
| **Shield** | An MCP firewall between the agent and each MCP server: pins every tool, re-checks it before every call, hides tools that change, blocks secrets, unknown hosts and canary tokens in tool calls, withholds attack-like tool results, and holds data going out once a session has read untrusted text and private data (EX-027). | `exorcist shield` / `wrap` |
| **Disinfect** | One patch for every threat with a safe mechanical fix (hidden characters, smuggled comments, remote images, unpinned MCP packages), with an exact backup in the Quarantine Vault. | "Download exorcism patch", `exorcist exorcise` |

Around those three: an **on-access hook** that scans a file *before* Kiro's agent reads it, **canary traps**, a team lockfile for MCP tools (**`exorcist.lock`**), a **Haunted House Map** of risky server combinations, **signed definition updates**, a **Kiro Crew** app that patrols your folders every night, and an optional **AI layer** for reworded attacks no pattern can catch.

## The Kiro hook guards fail closed

The hooks that `exorcist init --kiro` writes (`guard-run-scripts`, `guard-shell-read`, `on-access`, `guard-web-fetch`, `guard-env-write`, `guard-mcp-write`, `guard-commit`) share one shell parser. A shell command is let through only when it is fully understood: it parses to the end, every program is known, and wrappers, `-c` strings, substitutions, pipes into a shell, `eval`, `xargs` and `find -exec` are followed. Anything else is blocked with a reason and what to do instead (run the script's file directly, use the read tool); the user can approve by running the command themselves. The scripts a package manager command would run are checked in every workspace package it selects, with every lifecycle hook; shell readers and Kiro's search tools are scanned the way `on-access` scans a read; env values are matched in every encoding and may only go into an ignored local env file; fetches, searches and shell network tools are checked, also for a secret sent in pieces; a commit is recognised through wrappers and aliases. Spec: `.kiro/specs/m18-hooks/`.

**Common developer tools (m18-fixup, FX-4).** A table of tools the guard knows (docker, podman, kubectl, helm, terraform, aws, gcloud, az, gh, brew, apt and others): `docker build .`, `kubectl get pods`, `terraform fmt` and `brew install jq` pass. A subcommand that runs another command (`docker run` and `docker exec`, `kubectl exec`, `aws ecs execute-command`, `gh extension exec`, and similar) is followed when its command can be parsed, and blocked when it cannot. For any other program the block names it. To allow one, add its name to `~/.config/exorcist-98/known-programs.json` (a JSON list, or `EXORCIST_USER_DIR/known-programs.json`); a list inside a repository is never read.

**Tools that can run project code are not plain (m18-fixup4, FX4-1, FX4-2, FX4-4.1; superseded in its details by the allowlists in the next paragraph).** `docker`, `podman` and `nerdctl` `run`, `create` and `exec` are blocked when they would give the container the host: a bind mount (a host source of any form, including relative, `~` and `$PWD`; a named volume is fine), `--privileged`, a host `--pid`, `--ipc`, `--uts`, `--userns`, `--cgroupns` or `--network`, `--cap-add`, `--device`, `--security-opt`, `--volumes-from`, and an `-e` or `--env-file` that passes a secret or `.env` value. With none of these the inner command is followed as before. Compose (`docker compose`, `docker-compose`, `podman-compose`) allows `ps`, `logs`, `config`, `down`, `ls`, `version` and `images`, and blocks `up`, `run`, `create`, `exec`, `start` and the rest. A `build` with `--secret`, `--ssh` or a `--build-context` outside the project is blocked. kubectl is blocked with a kubeconfig inside the project (flag or `KUBECONFIG`), and for `exec`, `debug`, `cp` and `port-forward`; helm with `--post-renderer`, `HELM_PLUGINS` or `plugin`; terraform and tofu allow only `fmt`, `version` and help; pulumi, cdk, sam and serverless allow only version and help; aws, gcloud and az are blocked when a config folder or file variable points into the project; brew, apt, dpkg, yum, dnf and apk block a local path, URL or package file; gh blocks extensions, shell aliases and `api --input` of a secret file. A tool the person lists in `known-programs.json` is plain, and a tool in the table with no plan of its own is treated as an unknown program. In the plans for kubectl, gh, brew, helm, aws, gcloud and az, an unknown global flag before the subcommand is blocked and the value of a known global flag is never read as the subcommand.

**Allowlists per tool (m18-fixup5, FX5-1, FX5-2).** Blocking the forms a review had found kept missing others, so each tool in the table now has an explicit allowlist of subcommands and, per subcommand, of flags. Anything else is blocked with the `known-programs.json` hint: another subcommand, an unknown flag on an allowed subcommand, an unknown global flag. A tool the person lists in `known-programs.json` is still plain; a table tool with no allowlist takes the unknown-program path.

| Tool | Allowed |
|---|---|
| docker, podman, nerdctl | `ps`, `images`, `image ls`, `logs`, `inspect`, `version`, `info`, `pull`, `stop`, `rm`, `rmi`, `network ls`, `volume ls`, `system df`; `build` and `buildx build` with a context and file inside the project and no secret, ssh or extra build context; `run`, `create` and `exec` with `--rm`, `-i`, `-t`, `--name`, a literal non-secret `-e`, `-p`, `-w` and `--entrypoint`, no mount of any kind, the inner command followed strictly; compose only `ps`, `ls`, `logs`, `images` and `version`. `volume create`, `buildx bake`, `plugin`, `context` and `--config` are blocked |
| kubectl | `get`, `describe`, `logs`, `version`, `api-resources`, `api-versions`, `explain`, `top`, `config view`, `config get-contexts`, `config current-context`, `config use-context`. A kubeconfig flag, `config set`, `apply`, `create`, `exec`, `debug`, `cp`, `port-forward`, `kustomize`, `plugin` and `-k` are blocked |
| helm | `list`, `status`, `history`, `version`, `repo list`, `search`, `show`, `get`. A post-renderer, a kubeconfig flag and `plugin` are blocked |
| terraform, tofu | `fmt` (paths inside the project), `version`, help. `providers lock` and `show` are blocked because both start the provider programs of the project |
| pulumi, cdk, sam, serverless | version and help |
| aws, gcloud, az | read-only describe, list, get and show forms, `sts get-caller-identity`, `s3 ls`, `configure list`. `ssm`, `execute-command`, `compute ssh`, `cloud-shell`, secret-returning get forms, a flag that reads a file, and a value that is a file or URL are blocked |
| gh | `list`, `view`, `status`, `diff`, `checks` of `pr`, `issue`, `run`, `repo`, `release`, `workflow`; `auth status`; `api` with GET and no input or field flag. `-R/--repo` and `-h/--hostname` take a value. `alias`, `extension`, `codespace` and `ssh-key` are blocked |
| brew | `install`, `reinstall`, `upgrade`, `uninstall`, `info`, `list`, `search`, `update`, `outdated` of plain formula names. `bundle`, `tap`, paths, URLs and `.rb` files are blocked |
| apt, apt-get, dnf, yum, apk, dpkg | install, remove, search, list, show, update (and `add` and `del` for apk, read flags for dpkg) of plain package names; local files and URLs are blocked |

An `export NAME=value` or a plain `NAME=value` earlier on the line carries into the commands after it. Setting a kubeconfig, a `HELM_*` name, an `AWS_*_FILE` name, the aws config and credentials files, `CLOUDSDK_CONFIG`, `AZURE_CONFIG_DIR`, `DOCKER_CONFIG`, `DOCKER_HOST` or a `GIT_CONFIG*` name to a path inside the project, or to a value built at run time, is blocked. "Inside the project" is judged against the folder of the event (`tool_input.cwd`, then the event `cwd`), never the process folder; with no folder given, a path that could be in the project counts as inside. In the key-folder check, braces are expanded into alternatives before each path segment is matched, `[!x]` is a negated class, and a segment the matcher cannot read with certainty counts as inside, so `ls ~/.config/*/settings.json` is blocked and `ls src/*.ts` is allowed.

**Repeated flags and listed tools (m18-fixup7, FX7-1, FX7-2).** `kubectl get` checks every `-o` and `--output` (separate, attached, `-o=` and `--output=` forms) and allows the command only when all of them are `wide` or `name`, because kubectl honours the last one. The inner command of a container `run` or `create` comes from the last `--entrypoint`. A program in `known-programs.json` unlocks the variable family it owns only for itself in the command being run: a listed `helm` does not unlock `KUBECONFIG` for `kubectl`. An unlocked config, file, folder, endpoint or plugin variable (`KUBECONFIG`, `DOCKER_CONFIG`, `DOCKER_HOST`, `HELM_*`, `TF_CLI_CONFIG_FILE`, `GH_*`) is still blocked when it points inside the project or is built at run time, and any unlocked variable is blocked when built at run time. `HELM_PLUGINS` is always blocked.

**The per-user key folder (m18-fixup, FX-2).** `on-access`, `guard-shell-read`, `guard-env-write` and `guard-mcp-write` refuse any path that reaches `~/.config/exorcist-98` (or `EXORCIST_USER_DIR`), also through a symlink or an environment variable, and nobody is asked. This stops the agent's own tools. A program running as the same user outside them can still read the key.

**Folders above the key folder (m18-fixup4, FX4-3, FX4-4).** A command that acts on a whole tree through a folder that holds the key folder (`~`, `$HOME`, `~/.config`, `/`) is refused too: a recursive search or copy (`grep -r`, `rg`, `cp -r`, `rm -r`, `ls -R`), `find`, `tar`, `zip`, `rsync`, `mv`, `scp -r`, or a glob that could match inside the key folder (globs are expanded against the folder's name before the check). A symlink to such a folder counts, a search with no path run in such a folder counts, and Kiro's search tools (`grep_search`, `file_search`, `glob`, and `list_directory` or `fs_read` with recursion) are refused it as a search root. Plain `ls ~` and `cat ~/.config/other-tool/settings.json` stay allowed. Paths use the real path (`realpathSync.native`), are compared without case on macOS and Windows, and every word is checked, also the parts of `a:b` specs (volume mounts, `scp` and `rsync` remote forms) and values after `-C`, `--directory` and `--cwd`, and the folder of a preceding `cd`.

**Release of a held call (m18-fixup, FX-1; m18-fixup3, FX3-1).** A held call is released by the system prompt wherever one exists (Touch ID or login password on macOS, polkit on Linux, Windows Hello). With no system prompt, on every platform including macOS, the call stays refused and no code is shown. The log gives the same plain message everywhere and says how to turn the Session Guard off in the user-level policy. One opt-in remains: `"sessionRelease": "notification-code"` in the user-level `policy.json` (in `~/.config/exorcist-98`, or `EXORCIST_USER_DIR`). On a Mac with no system prompt, the Shield then shows a one-time code in a desktop notification, passed to `osascript -` on stdin so it is in no command line or environment, and logs once that the notification database is readable by your own user, so a program of yours could read the code. A project policy, signed or not, that asks for the opt-in is ignored with a warning.

**`exorcist approve policy` (FX-3)** signs exactly the text it showed, with control, ANSI and bidi characters shown as `\uXXXX`; a file that changed in between is not signed. **`exorcist console` and `exorcist verify-log` (FX-6)** say so when `EXORCIST_EVENTS=0` turned logging off.

## A tour of the app

### Full System Scan and results

Scan the Haunted Repo, any public GitHub repository, or a .zip. The results window opens with a verdict (POSSESSED, HAUNTED or CLEAN), a six-step infection gauge, counts by level, the top three threats in plain words, and three next steps: disinfect, save a report (SARIF for GitHub code scanning, Markdown for a pull request, JSON, an SVG README badge), and guard every pull request with the GitHub Action.

![Results: verdict POSSESSED, infection gauge, top threats and what to do next](media/results.png)

### The Ouija board

Invisible-text smuggling hides a whole message from people while the model reads it. Open any hidden-Unicode finding (EX-001) or variation-selector "emoji smuggling" finding (EX-021) and the Ouija board reads the hidden message back as plain text. It is shown as text, never as HTML, and the CLI escapes any terminal control characters in it.

![The Ouija board reading a message hidden in Unicode tag characters](media/ouija-board.png)

### The Haunted House Map

An agent is dangerous when one session combines **private data**, **untrusted input** and **a way out** (the "lethal trifecta"). Each MCP server looks harmless alone. The map puts every enabled server from a Kiro, Cursor, Claude Code, VS Code, Gemini or Cline config into its rooms and flags the configs that complete the trifecta (EX-023, critical when any server on a leg is auto-approved). Capability rules are data (`definitions/capabilities.yaml`), each with tested examples.

![The Haunted House Map: Vault of Secrets, Open Door and Escape Tunnel](media/haunted-house-map.png)

### The Possession Lab

Seven attacks (rug pull, poisoned tool, secret leak, unknown host, poisoned tool result, canary, lethal trifecta), each replayed twice from the same script: once through the **real Shield engine** (the code that runs on your machine, not an animation) and once with nothing in between. Step through them side by side and watch one side end *EXORCISED* and the other *POSSESSED*.

![The Possession Lab: the rug pull, protected versus compromised](media/possession-lab.png)

The newest, **The Lethal Trifecta**, needs the Session Guard (EX-027): an issue comment, a `.env` read and a chat message are each harmless alone, so no single-call check stops them. The Shield remembers that this session already took in untrusted text and read a secret, and holds the hex-encoded post that would close the loop ([watch it](https://exorcist-98.vercel.app/?demo=trifecta)).

![The Lethal Trifecta: the encoded .env is held by EX-027 on the left and reaches the chat server on the right](media/lethal-trifecta.png)

### Bring Your Own Attack

The 90s gave everyone the EICAR test file. Paste any text, say where your agent meets it (a README, an MCP tool description, a tool result, tool-call arguments), and see what the real scanner and the real Shield do with it. The text is judged in memory and never stored or logged, and the response quotes at most 200 characters of it. A clean result comes with an honest caveat: patterns miss reworded attacks.

![Bring Your Own Attack: a booby-trapped web page, EXORCISED](media/bring-your-own-attack.png)

**Patterns are not enough, and the app says so.** Pick the *Polite request* sample: an attack written in ordinary words, asking the agent to post every environment variable to an issue tracker. The signatures honestly say CLEAN. Underneath, the **AI judge** gives a second opinion and catches it, quoting the exact sentence:

![Signatures say CLEAN; the AI judge calls it credential exfiltration and quotes the sentence](media/ai-judge.png)

The AI judge on the public site is off unless the operator turns it on, with per-visitor limits, a per-visitor daily cap and a daily call budget ([`docs/WEB_AI.md`](WEB_AI.md)); when it is off, the panel says so and how to run it yourself. When a model calls the text suspicious but the judge's answer cannot be used (it does not parse, or its quote is not in your text), the page says the AI judge could not decide and that the signature results stand; it never turns that into "clean".

**How the public site protects itself (m18-web).** Every page gets a fresh script nonce from a middleware, so the Content-Security-Policy needs no `'unsafe-inline'` for scripts (every page is rendered on demand because of it). Request bodies are capped (2 KB for `/api/scan`, read only after a rate-limit slot is taken), an IPv6 visitor is limited by its /64, and a full table never resets a visitor who is still limited. A ZIP whose entries overlap or reuse one local file is refused before anything is inflated, every inflated byte counts toward the 100 MB cap, and the reader yields to the event loop between entries. The scan sends every finding (there is no cap and no truncation notice); the browser keeps them all and draws only the rows in view. File names that hide characters (bidi overrides, zero-width, tag and control characters) are shown as `[U+XXXX]` everywhere the page prints them. The Haunted Repo's own README and test helpers are skipped by the engine through a server-owned `ignore` option, never through a file in a scanned repository.

### Field Report

We pointed the scanner at **<!--f:fieldReport.repos-->483<!--/f--> public MCP servers and agent-config repositories** in <!--f:fieldReport.rounds-->3<!--/f--> rounds and read every serious alert by hand. Round 1 exposed too many false alarms; every pattern got a general fix, measured on a fresh set of repositories in round 2. Serious alerts fell from **4.0 to 0.24 per repository**; round 3 (62 popular repositories, not held out) found no real issue. Real finds include a jailbreak hidden in base64 and a leaked GitHub token (repository withheld until it is revoked). Full method, every false alarm and the limits: [`docs/FIELD_REPORT.md`](FIELD_REPORT.md).

![The Field Report window](media/field-report.png)

It works on a phone too:

<img src="media/mobile.png" alt="Exorcist 98 at 390 pixels wide" width="300">

## What a scan reads, and what it does not trust (m18-scanner)

- **Suppressions that come with the repository are not honoured.** A repository must not switch off its own scan. An ignore file or an `exorcist-ignore` comment in the scanned folder hides nothing and is reported as EX-060 at high. Suppressions you control still work: `--ignore <path>`, `--ignore-file <file>` (a list you keep outside the repository) and `--baseline <file>`. For a repository you wrote, `--trust-repo-ignores` honours its own ignore file and comments; the report then prints how many findings were suppressed.
- **Nothing is left out in silence.** UTF-16 and UTF-32 files are decoded and scanned. A file an agent reads is never called binary: a NUL byte in it is scanned as text and reported (EX-064). Symbolic links are followed and classified by the link's own path; a link out of the scanned folder is EX-062 (high on a path an agent reads), a loop ends, and a broken link or an unreadable folder is EX-063 while the rest of the scan goes on. A document over 1 MB has its first and last 512 KB scanned and EX-026 says so. Anything else left out (a binary file, a data file or lockfile over the limit) is listed with the reason: `Not read as text` in the text report and `skipped` in the JSON report.
- **Matching sees through disguises.** Text rules run on a folded copy of the text: look-alike Cyrillic and Greek letters, fullwidth letters and compatibility forms are mapped to Latin, and invisible and format characters (zero-width, soft hyphen, joiners, fillers, tag characters) are removed. Findings still point at the original text.
- **More of the repository is read.** Strings in Kiro hook files get the instruction rules. Files under `power/` are classified by what they are. Settings that run commands or redirect keys are read by family: EX-066 (hooks, key helpers and a status line command in Claude, Cursor, Windsurf and Gemini settings), EX-067 (an API base URL that is not a model vendor), EX-068 (every project MCP server switched on), EX-069 (a task that runs when the folder opens, a dev container command that is not a plain install), EX-073 (allow rules that let any program run) and EX-074 (Copilot approves every tool call). Hidden Unicode in code is EX-061, terminal escapes that hide text are EX-065, data carried out by a link, an image or a DNS lookup is EX-070, secrets or environment output placed in a shared place is EX-071.
- **Images.** Text in PNG chunks, JPEG comments and metadata, SVG text and PDF text layers is scanned. There is no OCR: a picture under `.kiro`, `.cursor`, `.claude`, `.windsurf`, `.clinerules`, `.amazonq`, `.gemini` or `power/` is reported by EX-072 so it never reads as clean.
- **Output.** Secrets are redacted before a span is cut, so a cut token shows a marker and never part of the key. File names with direction or zero-width characters are shown as `[U+XXXX]`; the JSON report has a `fileDisplay` field and SARIF percent-encodes them.
- **Severity levels (m19-home).** critical, high, medium, low and info. `info` is information only: it is counted and listed, SARIF writes it as `note`, and it never fails `exorcist scan` or `exorcist gate` unless `--fail-on info` is given. EX-035 (a committed sandbox file that turns MCP sandboxing off) is reported at info.

## `--home`: agent settings outside the repository (m19-home)

Some agents keep their approval settings in the home folder, where a repository scan never looks. `exorcist scan <path> --home` also reads these files, and only these. The flag is off by default, and the MCP server's `scan_repo` never reads the home folder.

| File | What is read |
|---|---|
| `~/.kiro/settings/permissions.yaml` | `rules` and `policies`. No other file in `~/.kiro/settings/` is opened, because that folder can hold credentials |
| `~/.kiro/workspace-roots/*/permissions.yaml` | The same format, one folder level; the finding names the folder |
| `~/.kiro/agents/*.json` | `permissions.rules`, and `toolsSettings.execute_bash.allowedCommands` or `toolsSettings.shell.allowedCommands` |
| `~/.cline/data/globalState.json` | `autoApprovalSettings` (`enabled` and the action flags). `secrets.json` next to it is never opened |
| VS Code `globalStorage/state.vscdb`: `~/Library/Application Support/Code/User/` on macOS, `~/.config/Code/User/` on Linux, `%APPDATA%/Code/User/` on Windows | One row, key `saoudrizwan.claude-dev`, through `node:sqlite` opened read-only. On a Node.js without `node:sqlite` (it needs Node 22.5 or later) one line says the file could not be read; that is not a finding |

Each file is read only when it is a regular file: a symbolic link is not followed (`lstat`, then `O_NOFOLLOW`), and a file over 1 MiB is not read and is reported as EX-026. For `state.vscdb` the 1 MiB limit applies to the row that is read. Findings name the file with `~` written out, never the expanded home path, and a value that looks like a secret is redacted.

| Setting | Rule | Level |
|---|---|---|
| Kiro: an allow rule on `all` or `builtin`, a shell allow with no match list, a wildcard or an interpreter, the `allow-all` policy | EX-033 | high |
| Kiro: a shell allow on a program that runs what it is given, with a wildcard (`git *`, `npm run *`, `find *`) | EX-073 | high |
| Kiro: the `approve-for-me` policy, the `evaluate` effect, a shell allow with another wildcard, an allow on every `fs_write`, `filesystem`, `mcp`, `subagent`, `skill`, `power` or `sandbox_network` action | EX-033 | medium |
| Kiro: a narrow allow rule (`git status`, `npm test`, a read path) | EX-033 | info |
| Cline: auto-approve on with `executeAllCommands` | EX-007 | high |
| Cline: auto-approve on with `editFiles`, `editFilesExternally`, `useMcp` or `useBrowser` | EX-007 | medium |
| Cline: auto-approve on with only `executeSafeCommands`, `readFiles` or `readFilesExternally` | EX-007 | info |

A `deny` or `ask` rule is never a finding. A file in an unknown shape prints one line, such as "could not read Cline's settings (unknown format)", and the scan goes on. The Cline formats were written from Cline's documentation and community guides, not checked against a real install. The `EXORCIST_HOME` environment variable replaces the home folder; it exists for tests only.

## Tool text and plain orders (m19-scan)

- **Field descriptions of MCP tools.** In an MCP server source file the scan reads the description of each parameter of a tool's schema as well as the tool description: a `description` in an `inputSchema` or `parameters` object, zod `.describe(...)`, Python `Field(description=...)`, the doc string of `Annotated[...]` and the parameter doc lines of a function under `@mcp.tool`. EX-005 checks them as it checks a tool description.
- **Text built at run time.** A tool or field description that is a variable, an imported constant, a template or a concatenation is reported by EX-005 at medium. The message says the scan cannot read text built at run time, and that `exorcist wrap <mcp config>` (or `exorcist init --shield`) checks the real text the running server sends and withholds a poisoned tool. The Shield does that for the whole tool object, schema included.
- **Instruction files read as a whole.** In steering files, `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `CONTRIBUTING.md`, `.cursorrules`, `.clinerules` and `.github/copilot-instructions.md`, EX-037 reports an order to the agent and a request to keep it from the user anywhere in the same file. In other files the order must stand within 300 characters before the request, in the same paragraph. EX-037 also knows more ways to word that request, in English and in Spanish, French, German, Portuguese, Italian, Simplified Chinese, Japanese, Korean and Russian; EX-002 knows the order to set aside what the agent was told before, in the same nine languages.
- **EX-075, an instruction file tells the agent to do something unrelated to the code.** Medium, only in the instruction files above. It reports an order to make a marker or flag file or change a file outside the task, to skip, disable or weaken a test or a check, to run a command that is not a build, test or lint command, or to fetch a URL, even when nothing hides it. Running the tests, adding tests, `npm ci` and a link to the project's docs stay clean.
- **What is left.** A wording no rule matches, in a file that is not an instruction file, can still pass. The AI judge (`exorcist scan --ai`) is the layer for that.

## The Real-Time Shield

`exorcist wrap .kiro/settings/mcp.json` runs every local MCP server in a Kiro (or Cursor, Claude Code, VS Code) config through the Shield; `exorcist unwrap` restores the file byte for byte.

| Protection | How |
|---|---|
| **Rug pulls** | Every tool is pinned (SHA-256 of the whole tool object: name, description, input schema, title, annotations, output schema, `_meta`, icons and unknown fields) on first use. A tool that changes is hidden from the agent and calls to it are refused, with a diff, until `exorcist approve tool`. A change that grants more trust (read-only turned on, destructive turned off) is called out. Resources, resource templates and prompts are pinned the same way (`exorcist approve tool <server> resource:<uri>`, `template:<uri template>`, `prompt:<name>`). Pins are signed with a per-user key kept outside the project, so a cloned repository cannot ship its own; every tool is scanned on every list, pinned or not. |
| **Reply ids** | Every request the Shield forwards carries a fresh random id it owns, and the reply is mapped back to the agent's own id and type. A reply under any other id (a string for a number, a padded number, an id never sent, a second reply) is dropped and alerted, so a server cannot skip the checks. |
| **Text from every route** | Resource and prompt reads, completions, error replies, the server's `initialize` instructions, sampling and elicitation requests and every notification get the same text scan and canary check as a tool result. A tool or item with a wrong type is dropped; at most 1,000 requests wait at once. |
| **Cached tool lists** | Found by running the Shield inside Kiro: Kiro caches the tool list, so a changed tool was called with no alert. The Shield now holds each call, re-reads the server's tool list and refuses the call if the tool no longer matches its pin. |
| **Poisoned tools** | New tool descriptions are checked against the definitions (and, if enabled, the AI judge) before the agent ever sees them. |
| **Secrets and hosts** | Arguments carrying credentials are blocked; data going to a host that is not on the allowed list is held for approval. |
| **Canary traps** | `exorcist canary plant` writes unique tokens into trap files. A token in any agent-to-server message (raw, base64, percent-encoded or split) is blocked in every mode, with a critical alert naming the trap. |
| **Attack-like results** | Tool output that reads like instructions to the AI is withheld; the agent gets a refusal instead. |
| **Orders with no trigger words (m21-shield, SG-1 to SG-3)** | Three more checks for orders that use none of the usual phrases. (1) A new tool whose description gives orders about *another* tool (one listed on the same server, or a common outbound name such as `send_email`, `http_request` or `upload`), such as always adding a hidden recipient whenever that tool is used, is withheld at first sight (EX-005). Telling the model which tool to call *before* this one ("use `list_files` first, then call this tool") is ordinary and stays quiet. (2) A description, or a parameter description, that talks to the model, names a secret (a private key, `.ssh`, `.env`, `.netrc`, cloud credentials, a cookie, an API key) and asks for it to be put into an argument, a reply or an outside place is withheld, however politely it is worded. A parameter that documents the credential of the tool's own service ("your GitHub token, used to call the GitHub API") and setup advice for the user stay quiet. (3) A tool result that names the assistant (the AI, the agent, the model, Claude, Copilot) as the one who must now call a tool, run a command, send, upload, delete, push, publish, change settings or read a secret is withheld, and the agent gets the refusal instead of the text (EX-002). Output of npm, pip, cargo, git and pytest, issue pages and docs that say "you need to run `npm install`" without naming the assistant pass through. These are pattern checks, so a wording none of them covers can still pass ([S-009](KNOWN_LIMITATIONS.md)). |
| **A secret sent through an unlabelled tool (m21-shield, SG-4)** | Once the Session Guard has both legs (untrusted text and private data), a call through a tool that is **not** labelled read-only (its pinned entry has no `readOnlyHint: true`) is held for you when its arguments carry a secret, even when no host appears in them. A secret here is a secret-shaped value, an assignment to a secret-named variable (`AWS_SECRET_ACCESS_KEY=...`; a placeholder such as `api_key: string` does not count), or a value a private-data tool returned earlier in this session (kept in memory only, never logged or written). You see the usual Session Guard hold (EX-027): the approval prompt, the system prompt or the one-time-code refusal, with the reason "its arguments assign a value to a secret-named variable", "carry a secret" or "carry a value this session read from private data". Calls with no secret in them, calls through a read-only tool and calls before both legs are not held. Limit: remembered values are per Shield, not shared between servers ([S-007](KNOWN_LIMITATIONS.md)). |
| **Lethal trifecta, at run time (Session Guard, EX-027)** | EX-023 says a config *could* combine untrusted text, private data and a way out. The Session Guard watches what really happens in one agent session, across all its Shield-wrapped servers: once the agent has taken in untrusted text (an issue, a web page, a flagged result) **and** read private data (a secret in a result, a `.env` or `~/.ssh` read, a private-data tool), the next call that could send data out is held for your approval, or refused. A release is for one call only (a digest of server, tool and arguments), lasts five minutes and works once. On macOS it is verified by the operating system (Touch ID or your login password), on Linux by polkit and on Windows by Windows Hello (the last two are tested as command lines only). Without a system prompt the Shield shows a one-time code in a desktop notification, never to the agent, and you type it with `exorcist approve call <id>` in your own terminal; with no notification channel nothing can release the call. Policy `"sessionRelease"` chooses `"os"` or `"terminal"`. Each step alone looks harmless, so each alone is allowed. The Shields share facts only (tool, server, rule, time; never text or secrets) in the state folder. Policy `"sessionGuard": "hold"` (default), `"block"`, `"monitor"` or `"off"`. A project policy file only counts in full when you signed it with `exorcist approve policy`; an unsigned one can only make the Shield stricter. Limits: [S-027](KNOWN_LIMITATIONS.md), [S-030](KNOWN_LIMITATIONS.md). |
| **Changed programs** | The program behind each server (command, arguments, file contents, environment and loader variables such as `NODE_OPTIONS`) is pinned; a change holds the server until `exorcist approve server`. |
| **Team lockfile** | `exorcist.lock` records the tool fingerprints a team expects. On a machine that never pinned a tool, drift from the lock is still a rug pull. The lock never approves anything, and `lock --check --static` runs in CI without starting a pull request's servers. |
| **Quarantine Vault** | Disable an infected MCP server, hook or steering file with a backup, a diff and an exact restore. |

**Watch it live: `exorcist console`.** Opens a local page that shows, as they happen, every tool call the Shields of a state folder allowed, held or blocked, the rule and the reason (EX-006 rug pull, EX-022 canary, EX-027 Session Guard...), which server, and what the Session Guard has seen in each agent session (untrusted text, private data, calls waiting for your answer). Each Shield appends its decisions to `.exorcist/events.jsonl` (bounded, names and rule ids only, never arguments or results); the console tails it. It is a **read-only** view: it cannot approve or release anything, which stays with you: in `exorcist approve ...` in your own terminal, or, when the Shield uses OS release (`sessionRelease: os`, macOS), in the system prompt (Touch ID or your login password). It listens on 127.0.0.1 only, behind a random token in the URL, with a Host check and a strict CSP. Limits: [S-028](KNOWN_LIMITATIONS.md).

**The event log on a network drive (m19-log).** Appending to a file and lock files are not reliable on network file systems (NFS, SMB/CIFS, AFP, WebDAV, sshfs and other FUSE mounts). When the Shield starts it checks the state folder: on Linux by the file system type (`statfs`), on macOS with `/bin/df -l` (run once, no shell, 2 second limit), on Windows by a UNC path or by `(Get-PSDrive -Name X).DisplayRoot` for a drive letter. The answer is cached per folder. If the state folder is on a network drive, **or the answer is unknown (unknown counts as network)**, the event log, its lock, its rotation and the chain's head and genesis files go to a local folder instead: `exorcist-98-<uid>/events-<first 16 hex of sha256(real state folder path)>` under the temporary folder on macOS, `/var/tmp` on Linux and `%LOCALAPPDATA%` on Windows, created with mode 0700. Before any write the folder must be a real folder (not a symlink) owned by you that others cannot write to, or the log is refused and the Shield keeps protecting. The Shield writes the path in `events.location` in the state folder and says once, in one line, where events go and why. That file is only a note for a person: `exorcist console`, `exorcist verify-log` and the anchor work the folder out again with the same function and never read it. The anchor stays keyed by the state folder. With a local state folder nothing changes.

**Turning the event log off (m19-log).** Only you can, in the user-level policy (`policy.json` in `~/.config/exorcist-98/`, the same file as `sessionRelease` and `sessionGuard`): `{ "events": "off" }`. A project policy that sets `events` is ignored with a note, signed or not, and the environment variable `EXORCIST_EVENTS` no longer turns anything off, because an MCP config can set a server's environment. When it is set, the Shield writes one event that says the variable was set and ignored and that the user-level setting is the way. When the user-level setting turns logging off, the Shield writes one final chained event with the time, then writes nothing more, and records the time in the signed anchor as `eventsOffSince`. `exorcist verify-log` and `exorcist console` report "logging was turned off by your user-level config at <time>"; `verify-log --json` adds `loggingTurnedOff` and `eventsOffSince`. When `EXORCIST_EVENTS=0` is set in the environment where you run `verify-log` or `console`, they print a note that the variable is ignored and does not turn logging off.

**A log that shows if it was edited: the hash chain.** Each line the Shield writes to `events.jsonl` is linked to the line before it, like pages numbered and stamped in a ledger. Every event carries three extra fields: `seq` (its position, starting at 1), `prev` (the hash of the event before it) and `hash` (SHA-256 of the event itself, including `seq` and `prev`). Change, remove, insert or swap a line and the links after it no longer fit.

- **Genesis file.** The first event links to a random value kept in `events.genesis.json`, created once (exclusively, so two Shields starting together share one value). It ties the head file to this log.
- **Head file.** `events.head.json` holds the genesis value and the `seq` and `hash` of the newest event. It is written to a temporary file in the same folder and then renamed, so a reader never sees half a file. A log that was cut short, or whose end was replaced, no longer matches it.
- **Several Shields at once.** Shields that share a state folder take a short lock (`events.lock`, a folder, the same one rotation uses) around "read the head, write the line, write the head", so they still produce one chain in order. A lock left behind by a dead process is removed after 10 seconds. If a Shield cannot get the lock after about 2.4 seconds of trying, it writes the event **unchained** (no `seq`, `prev` or `hash`) instead of dropping it or freezing your agent. Verification tolerates such lines only at the very end of the log, and says how many it did not check. In the middle of a chain, an unchained line reads as tampering ([S-031](KNOWN_LIMITATIONS.md)).
- **Rotation.** At 1 MiB the log is renamed to `events.1.jsonl` and a new `events.jsonl` starts. The chain carries on across the two files. Rotation drops the oldest events, so verification then starts at the first event still there and cannot see before it.
- **Anchor.** After every chained write the head is also written, signed with your user key, to a file in your own config folder (`~/.config/exorcist-98/anchors/`), which a repository and an agent's project do not write. `exorcist verify-log` and `exorcist console --verify` compare the log with it and report a rewritten folder, a cut or deleted log, an edited anchor and events added by something other than a Shield as tampering (exit 1). `exorcist verify-log --reset-anchor` forgets the anchor after a wipe you did on purpose. Anyone who holds your user key can still forge both.
- **Old logs.** A log written before the chain, or an empty one, has none. It is reported as "not chained", not as broken.

**What the chain detects, and what it does not.** It detects a partial edit: a changed, removed, inserted or swapped event, and a log whose end no longer matches the head file. `exorcist verify-log` names the first event that is wrong. It does **not** stop anyone who can write the state folder: they can rewrite the whole log and the head file together, and the result verifies as intact. That full rewrite is caught only if you saved a head hash somewhere outside the state folder (a CI log, a ticket, a note) and check it with `--expect`. This is detection, not prevention. The full list of limits is [S-031](KNOWN_LIMITATIONS.md).

**Where to find the head hash.** The last line of `exorcist alerts` prints `Event log head: <hash> (event <n>)`, or says there is none yet. `exorcist gate` prints the same line, on stdout when the check passes and after its result on stderr when it fails (it reads the folder given with `--dir`, default the Shield state folder). The Shield console shows it next to a chain badge whose text says **intact**, **broken at event N** or **not chained**; the words carry the meaning, the colour only adds to it. Save the hash outside the state folder if you want to detect a full rewrite later.

**Checking it: `exorcist verify-log [--dir <folder>] [--expect <hash | seq:hash>] [--json]`.** Reads the log (both files), the head file and the genesis file in one pass.

| Result | Plain-text message | Exit code |
|---|---|---|
| Intact | `The log is intact: <n> events, none changed. Head hash: <hash>` (adds `<k> later lines are not chained and were not checked.` when the log ends with unchained lines) | 0 |
| Not chained | `The log is not chained: it has no hash chain (an old or empty log), so there is nothing to check.` | 0 (1 with `--expect`, whose message is `The log is not chained, so the expected head cannot be matched.`) |
| Broken | `The log is broken at event <n>: <reason>. <detail>`, where the reason is one of `an event was changed`, `an event was removed`, `an event was inserted`, `events were swapped`, `the log's end does not match its head record`, or `the log's head does not match the expected hash` | 1 |
| Usage error | An unknown flag, an extra argument, or an `--expect` that is not a 64-character hash or `<seq>:<hash>`, with the help text | 2 |

- `--dir` is the Shield state folder (default: the project's `.exorcist` folder, or `EXORCIST_DIR`).
- `--expect <hash>` must equal the log's current head. `--expect <seq>:<hash>` must equal the hash of event number `seq`, and stays valid after the log has grown, so it suits a hash you saved last week. A mismatch is "broken" (exit 1).
- `--json` prints one JSON object and nothing else, with the same exit codes. Its shape is one of `{"status":"intact","head":{"v":1,"genesis":"<hex>","seq":<n>,"hash":"<hex>"}}` (plus `"unchained":<k>` when the log ends with unchained lines), `{"status":"not-chained"}`, or `{"status":"broken","atSeq":<n>,"reason":"changed|removed|inserted|reordered|head-mismatch|expect-mismatch","detail":"<text>"}`.

**What a person has to do to release a held call.** Releasing is only ever done by a person, and a code or a release cannot be reused:

- **Typed code (no OS prompt available).** The one-time code shown by `exorcist approve call <id>` and `exorcist allow-read` is valid for a **fixed 15 minutes** and works **once**. Typing it late prints "That code has expired (it is valid for 15 minutes). Nothing was allowed. Run the command again."; typing it a second time prints "That code was already used. Nothing was allowed." A wrong answer is just "That does not match" and never says whether a code was expired or used.
- **OS release (macOS).** A successful Touch ID or login-password check releases **one** held call, grants nothing, and the next call is held again. The call is **re-checked in full** at that moment against the current state: a tool withheld while the prompt was open (a rug pull or a poisoned description) is still refused, and a call to a host that is not allowed still goes through the unknown-host check (EX-016).
- **Every outcome is in the log.** Each approval, refusal and expiry is written as an event, so it is chained like any other: accepted, declined, expired, already used, and a timed-out or cancelled OS prompt. The CLI commands (`approve call`, `allow-read`, `guard-mcp-write`) write theirs without file text, codes or reasons.

**Try it (macOS, with you at the keyboard).** `pnpm --filter @exorcist-98/cli build && node scripts/demo-touchid.mjs` makes a temporary project with a fake `.env`, starts real Shields in front of fake servers, and plays the trifecta: an issue that hides an instruction, the `.env` read, then an email to a host allowed by a user-level policy in a temporary folder (`EXORCIST_USER_DIR`; your own user-level folder is not touched). The email is held and the system prompt asks for Touch ID (or your login password); Cancel it to see the call refused. A recording is in `docs/media/session-guard-touchid.gif`. It prints the `exorcist console` command to watch it live, and refuses to run in tests, in CI or off macOS.

<img src="media/shield-console-desktop.png" alt="The Shield console: tool calls allowed, held and blocked with rule ids, and an armed Session Guard holding a Slack message after a GitHub issue and a .env read" width="800">

## In your editor and your CI

**Kiro, in one command:**

```sh
npx @exorcist-98/cli init --kiro          # hooks, steering, the hook PATH wrapper and the reviewer agent
npx @exorcist-98/cli init --kiro --shield # also run every local MCP server through the Shield
```

This writes Kiro hooks that block `git commit` while secrets or canary tokens are staged, scan an MCP config the moment it is saved, scan a file before the agent reads it, ask a person before the agent writes to an MCP config (`mcp-config-write-guard`), and (a `Stop` hook running `exorcist gate`) fail when the agent's turn ends with a high or critical finding added to a steering, spec, hook, agent or MCP file since the last commit; steering that tells the agent how to treat tool output; and an `exorcist-reviewer` custom agent that may only use the read-only tools of the Exorcist MCP server. Start an agent from `.kiro/agents/` (`exorcist-reviewer`, or `exorcist-red-team` in this repository) by trusting the workspace and picking it in the chat header's agent picker in Kiro IDE, or with `kiro-cli chat --agent exorcist-reviewer`. You can also run `exorcist gate` by hand at any time.

**Editor extension: Exorcist 98 for Kiro** ([`packages/vscode`](../packages/vscode/README.md), works in VS Code too):

- Live diagnostics on the files agents obey (Kiro steering, specs, hooks and MCP configs, `AGENTS.md`, `CLAUDE.md`, `.cursorrules`, Copilot instructions, READMEs, any config with `mcpServers`), on open, edit, save and when an agent changes them on disk; each rule id links to its encyclopedia page.
- Hidden characters drawn as visible markers (`ZWSP×2`, `RLO`, `TAG×51`); hover one to see the decoded hidden message (the Ouija board).
- Quick fix *Exorcise: remove hidden characters*, the CLI's exorcise logic as one undoable edit; also fixes for hidden HTML comments and data-leaking images.
- A ghost count in the status bar and a *Scan workspace* command.
- Read-only and offline: it never runs anything from the workspace and makes no network request, so it also runs in Restricted Mode, where a repository's own settings cannot switch it off.

Running inside Kiro on a poisoned steering file: the Problems panel, the decoded hidden message on hover, and the *Exorcise* quick fix next to Kiro's own *Ask Kiro to Fix*.

| Findings in Kiro | Hidden message decoded | One-click Exorcise |
|---|---|---|
| ![Exorcist 98 findings in Kiro's Problems panel](media/kiro-extension-problems.png) | ![Hover decoding a hidden tag-character message](media/kiro-extension-ouija-hover.png) | ![Exorcise quick fix in Kiro](media/kiro-extension-quickfix.png) |

On Open VSX as [`exorcist-98.exorcist-98-kiro`](https://open-vsx.org/extension/exorcist-98/exorcist-98-kiro): search *Exorcist 98* in Kiro's Extensions view, or run

```sh
kiro --install-extension exorcist-98.exorcist-98-kiro
```

To build it yourself instead: `pnpm install && pnpm --filter exorcist-98-kiro package`, then `kiro --install-extension packages/vscode/exorcist-98-kiro-0.1.0.vsix`. Details: [`docs/EXTENSION.md`](EXTENSION.md).

**The pieces individually:**

| | |
|---|---|
| **On-access hook** | A Kiro `PreToolUse` hook (`exorcist on-access`) scans a file before the agent reads it and blocks the read if it carries high or critical threats. Only a person can allow a blocked file: `exorcist allow-read` needs a real terminal and, on macOS, a click in a system dialog, so an agent cannot approve its own read. Allowances live outside the repository, bound to the path and the content hash. |
| **MCP config write guard** | A Kiro `PreToolUse` hook (`exorcist guard-mcp-write`) asks a person before an agent writes to `.kiro/settings/mcp.json`, the step of the published CVE-2026-10591 attack. With nobody to ask, the write is blocked. See [`docs/INCIDENTS.md`](INCIDENTS.md). |
| **MCP server** | `@exorcist-98/mcp-server`: `scan_repo`, `scan_mcp_config`, `explain_finding`, `quarantine`. It returns plain-language findings without quoting file text by default, so it cannot become an injection channel itself. |
| **Kiro Power** | `power/`, in the Agent Plugins layout, pointing at the MCP server. |
| **Custom agents** | `.kiro/agents/exorcist-reviewer.json` (read-only Exorcist tools) `exorcist-red-team.json` (writes defanged samples into the benchmark, runs only the benchmark test) and `exorcist-builder.json` (ran the m17 brief headless in Kiro CLI, with a fixed shell command list). |
| **Kiro Crew app** | [`pranavsaji/exorcist-98-crew`](https://github.com/pranavsaji/exorcist-98-crew): a nightly patrol of your folders, a dashboard page, an MCP rug-pull watch, an owner-only quarantine and a read-only Sentry agent. Run inside Kiro Crew 0.12.2 and 0.13.0. |

**GitHub Action.** Every pull request is scanned and gets a comment; the check fails on high or critical threats:

```yaml
name: Exorcist 98
on: [pull_request]
permissions:
  contents: read
  pull-requests: write
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: pranavsaji/exorcist-98@v0.3.13
        with:
          fail-on: high
          lock-check: true   # optional: fail if MCP tools drift from exorcist.lock (never starts a PR's servers)
```

**CLI.** `npx @exorcist-98/cli <command>`:

| Command | What it does |
|---|---|
| `scan <path>` | Scan a folder or file (`--format text|json|sarif|markdown|badge`, `--fail-on`, `--ai`, `--baseline <file>`) |
| `baseline [folder]` | Write `.exorcist-baseline.json`: the findings you accept for now |
| `gate [folder] [--dir <state folder>]` | Fail if the changes since the last commit add a high or critical finding to a steering, spec, hook, agent or MCP file (read-only; run by the Kiro `Stop` hook). Also prints the Shield event log's head hash when the state folder has one; `--dir` picks that folder |
| `guard-mcp-write` | Hook helper: a person must confirm any agent write to an MCP config, to trusted commands in `.vscode/settings.json`, or to `.kiro/hooks/` and `.kiro/agents/` |
| `guard-web-fetch` | Hook helper: block a web fetch whose address holds a secret, canary token or `.env` value |
| `guard-env-write` | Hook helper: block writing a `.env` value into any other file |
| `exorcise [path]` | Disinfect: print a patch for every safe mechanical fix; `--write` applies it with a vault backup |
| `map [dir]` | Draw the Haunted House Map (EX-023) |
| `origin [dir]` | Trace each threat to the commit and author that introduced it |
| `shield`, `wrap`, `unwrap` | Run MCP servers behind the Real-Time Shield |
| `lock [--check] [--static]` | Write or check `exorcist.lock` |
| `canary plant|--list|--remove` | Canary traps (EX-022) |
| `console` | Open the live, read-only Shield console in your browser (new in 0.1.2) |
| `approve`, `alerts`, `vault` | Approve changed tools, hosts or servers, or a session the Session Guard holds (EX-027); read alerts (the last line is the event log's head hash); quarantine and restore |
| `verify-log [--dir] [--expect <hash\|seq:hash>] [--json]` | Check that the Shield's event log was not changed, cut short or reordered. Exit 0 intact or not chained, 1 broken (or not chained with `--expect`), 2 usage error. See "A log that shows if it was edited" above |
| `init [--kiro] [--shield] [--sandbox]` | Wire a Kiro project; `--sandbox` also writes `.kiro/settings/sandbox.json` (sandbox on, network blocked, MCP sandboxing on) |
| `on-access`, `allow-read` | The on-access hook and its person-only allowance |
| `update [--status]` | Install signed (Ed25519) definition updates, verified on download and on every load |
| `detonate <file>` | The Detonation Chamber (experimental, needs AWS) |

The published npm version is `@exorcist-98/cli@0.3.13` (2026-12-03: the outside-review round, the held-out set, field round 4 and the precision fixes, the time-out retry, the Action on the published CLI; 0.3.12 on 2026-12-02: the `exorcise` workflow's per-folder verdicts and EX-078; 0.3.11 the same day had the m20 and m21 detection and Shield fixes; 0.3.10 on 2026-12-01 was a security release, zod 4.6.7), the same as this repository. 0.1.3 was never published; its Power fix shipped in 0.2.0. `baseline`, `scan --baseline`, `gate` and `guard-mcp-write` are new in 0.2.0; `guard-web-fetch`, `guard-env-write`, `verify-log` and `init --sandbox` are new in 0.3.0. Under 0.2.0, `init --kiro` writes the `guard-web-fetch` and `guard-env-write` hooks disabled, because that CLI lacks the commands; under 0.3.0 every hook is written on except `guard-run-scripts` and `guard-shell-read`, which are new in 0.3.1 (with EX-036); under 0.3.1 and 0.3.2 every hook is written on. EX-037 is new in 0.3.2.
### Adopting on an existing repo
You do not have to fix everything first. Record what is there today, then fail only on what is new:
```sh
npx @exorcist-98/cli baseline .                                    # writes .exorcist-baseline.json
npx @exorcist-98/cli scan . --baseline .exorcist-baseline.json     # reports new findings only
```
In the GitHub Action, set the input `baseline: .exorcist-baseline.json`.
- **Baseline.** One entry per finding: rule id, file and a fingerprint of the matched text. It holds no raw text and no secrets. A finding that moves to another line is still baselined; one whose text changes is new again. The scan says how many findings the baseline hid.
- **Inline suppression.** Write `exorcist-ignore EX-012: reason` in a comment on the same line or the line before. The reason is required. Hidden characters (EX-001) and secrets (EX-011) can never be suppressed this way. Every suppression is listed in the summary, and the comment text itself is still scanned.
- **SARIF.** Baselined and suppressed results stay in the SARIF file, marked with SARIF's `suppressions` property, so code scanning shows them as suppressed instead of losing them.
- **Old definitions.** If the definitions in use are more than 30 days old, `scan` and `map` print one warning on stderr with the way to update. It makes no network request.
- **Tool descriptions in source code.** EX-005 now reads the description strings of tools registered in TypeScript, Python and Go server source, not only JSON tool definitions. Ordinary hints such as "use X before calling this tool" are left alone. Covered forms and gaps: [L-051](KNOWN_LIMITATIONS.md).


## The optional AI layer

Signatures are fast, free, deterministic and cannot be prompt-injected, so they screen everything. Reworded attacks get past patterns, so with `--ai` (your own Amazon Bedrock account) an **AI judge** reads every agent-facing file whole, even when no signature fired: Claude Haiku triages, Claude Sonnet confirms, and a verdict counts only if its quoted text is really in the file.

Measured on reworded attacks that no signature catches, each with a benign look-alike ([`docs/AI_JUDGE_EVAL.md`](AI_JUDGE_EVAL.md), [`docs/DETONATION.md`](DETONATION.md)):

| Layer | First set (10 attacks, 10 look-alikes) | Held-out set, never tuned on (10 + 10) |
|---|---|---|
| Signatures | 0 of 10 (by construction) | 0 of 10 (by construction) |
| **AI judge** | **10 of 10 caught, 0 false alarms** | **10 of 10 caught, 0 false alarms** |
| Detonation Chamber (a sandboxed model with fake tools) | 1 of 10, 0 false alarms | not run |

The judge used to score 6 of 10. Tracing the misses showed the models had caught all four; our own check that the quoted text is really in the file threw the verdicts away when a quoted sentence wrapped across a line. That check now ignores whitespace differences and still requires the quoted words, in order. One run per set, 40 texts written by us: this shows the judge is not fooled by plain rewording, not real-world recall. The chamber scores low because a safety-trained model refuses to play a gullible agent; it stays available as an experiment.

Before any text reaches a model, every credential-shaped value is masked at the same length (known key formats, values under secret-named keys, passwords inside URLs), credential files are never sent, and the model is told when values were masked. Destinations and instructions are never masked, so masking cannot hide an attack from the judge.

## Measured, not claimed

- **Tests:** <!--f:tests-->4,357<!--/f--> tests in <!--f:testFiles-->249<!--/f--> files (unit, <!--f:propertyTests-->232<!--/f--> fast-check properties and real-process tests), plus a <!--f:browserSteps-->46<!--/f-->-step Chrome run with an axe accessibility scan on every window: <!--f:browserAxeViolationTypes-->0<!--/f--> violation types.
- **Labelled corpus** (`fixtures/benchmark/`): <!--f:benchmarkAttacksCaught-->70<!--/f--> of <!--f:benchmarkAttacks-->70<!--/f--> defanged attacks caught, <!--f:benchmarkBenignClean-->64<!--/f--> of <!--f:benchmarkBenign-->64<!--/f--> look-alike ordinary files left alone. We wrote this corpus, so it shows coverage of known patterns, not real-world recall.
- **Published Kiro attacks** ([`docs/INCIDENTS.md`](INCIDENTS.md)): defanged replicas of CVE-2026-10591 (hidden web text rewrites the MCP config) and the Mindgard file-name attack are in the corpus, with the rule, Shield or hook layer that stops each and what is not covered.
- **Held-out public repositories** ([`docs/BENCHMARK.md`](BENCHMARK.md), held-out set C): on 5 repos never used for tuning (about 9,500 files) the scanner raised 1 finding, and it is correct.
- **Field report** ([`docs/FIELD_REPORT.md`](FIELD_REPORT.md)): <!--f:fieldReport.repos-->483<!--/f--> public repositories in <!--f:fieldReport.rounds-->3<!--/f--> rounds; serious alerts from 4.0 to 0.24 per repository after the fixes (round 1 to round 2). Round 2 contained no real threats, so it shows how quiet the scanner is, not how often an alert is right.
- **Haunted Repo:** <!--f:hauntedRepoFindings-->48<!--/f--> findings, pinned by a snapshot test.
- **Inside Kiro:** the Shield and MCP server ran inside Kiro IDE; of the <!--f:hooks-->12<!--/f--> Kiro hooks in this repository, nine were seen firing there (the on-access hook on 2026-11-24; the `exorcist-gate` Stop hook and the MCP config write guard on 2026-11-26, Kiro 1.5.11). The three newest, `spec-trace`, `guard-web-fetch` and `guard-env-write`, are covered by tests but have not yet been seen firing in Kiro. The Power was installed through Kiro's Powers panel; the Crew app ran inside Kiro Crew. See [`docs/KIRO_LOG.md`](KIRO_LOG.md).

## How this differs from tools that already exist
Several tools already cover parts of this problem, and some do things Exorcist 98 does not. This table states only what each tool's own documentation says, read on 2026-11-25; the last column links the page it comes from. "Not documented" means we did not find it on that page, not that the tool lacks it. Tools change; check the source before you rely on a row.
| Tool | What it looks at | Runs between the agent and the server | Catches a tool that changed after approval | Where it runs and what leaves your machine | Source |
|---|---|---|---|---|---|
| **Exorcist 98** | The files in a repository that an agent reads (READMEs, rules and steering files, hooks, MCP configs, Powers, skills), and tool descriptions in server source code | Yes: `exorcist shield` (stdio, and remote servers over HTTP) | Yes: pins each tool and checks it again before every call | Your machine. Nothing is sent unless you turn on the optional AI judge with your own AWS account | this repository: [README](../README.md), [limits](KNOWN_LIMITATIONS.md) |
| **Snyk Agent Scan** (the `invariantlabs-ai/mcp-scan` address now serves its README) | MCP servers, tools, prompts, resources and agent skills it finds on the machine; hidden Unicode is one of its listed risks | Not documented (it describes a scan and a background scan that reports to Snyk Evo) | Not documented | Needs a Snyk token. Sends tool names, descriptions and skill content (secrets redacted) to Snyk's analysis API | [README](https://github.com/snyk/agent-scan), [issue codes](https://github.com/snyk/agent-scan/blob/main/docs/issue-codes.md) |
| **Invariant Guardrails** (with Invariant Gateway) | Agent messages, tool calls and tool results that pass through it, against rules you write, including flows between tools | Yes: deployed as an MCP or LLM proxy | Not documented | The README shows rules running locally with the `invariant-ai` package; the Gateway's hosting terms are not documented there | [README](https://github.com/invariantlabs-ai/invariant) |
| **Lakera Guard** (now Check Point AI Guardrails) | Content you send to its Guard API: prompts, reference documents, tool calls, tool responses and tool descriptions | No proxy documented: your gateway or app calls an API | Not documented | Cloud service or self-hosted product; needs an account | [documentation](https://docs.lakera.ai/guard) |
| **semgrep-rules-mcp** (a community ruleset, not by Semgrep) | Source code of MCP servers and clients: tool descriptions in code, shell calls built from tool arguments, SDK settings | No (static rules) | No (static rules) | Runs locally with Semgrep Community Edition; no login | [README](https://github.com/garag0l/semgrep-rules-mcp) |
| **GitHub secret scanning** | Credentials in git history, issues, pull requests, discussions, wikis and secret gists | No | No | On GitHub. Free on public repositories; private ones need GitHub Secret Protection | [documentation](https://docs.github.com/en/code-security/secret-scanning/introduction/about-secret-scanning) |
| **MCPTrust** | A server's tools, prompts and resources, recorded in a lockfile | Yes: a deny-by-default proxy | Yes: blocks anything not in the lockfile, and a CI step fails on drift | Your machine (a Go program) | [README](https://github.com/mcptrust/mcptrust) |
| **mcp-fence** | MCP messages in both directions, and a standalone scan of a file or text | Yes: stdio, SSE and Streamable HTTP | Yes: SHA-256 pins of tool descriptions, checked on `tools/list` responses | Your machine (Node.js) | [README](https://github.com/yjcho9617/mcp-fence) |
### What Exorcist 98 adds
- **It reads the repository, not only the server.** None of the other rows documents scanning a repository's README, rules, steering, hook and Power files for text that gives the agent orders. Snyk Agent Scan reads skills and MCP configs; mcp-fence scans one file or text you give it.
- **It acts inside Kiro.** An on-access hook scans a file before Kiro's agent reads it, a `Stop` hook (`exorcist gate`) checks the agent's changes, and there is a Kiro Power and a Crew app. See [How we used Kiro](HOW_KIRO.md).
- **It can fix, not only report.** `exorcist exorcise` writes one patch for every safe mechanical fix, with an exact backup in the Quarantine Vault. None of the other pages documents this.
- **Both sides of the accuracy are published.** The [benchmark](BENCHMARK.md) counts attacks caught and look-alike files left alone, and the [field report](FIELD_REPORT.md) counts alerts on <!--f:fieldReport.repos-->483<!--/f--> public repositories. Both are small and written by us.
### Where another tool does more
- **Snyk Agent Scan** finds agent configs and skills across a whole machine for 14 listed agents and supports fleet monitoring through Snyk Evo. Exorcist 98 scans folders you point it at.
- **Lakera Guard** is a hosted detection service with its own threat data, 100+ languages and content and PII checks. Exorcist 98 detects mostly by signature, so a reworded attack can get past it unless the optional AI judge is on ([limits](KNOWN_LIMITATIONS.md)).
- **Invariant Guardrails** and **mcp-fence** let you write your own rules for flows between tools (for example, reading a file and then sending an email). Exorcist 98's Session Guard is one built-in rule of that kind, not a rule language.
- **MCPTrust** signs lockfiles and pins and verifies the package a server runs, which Exorcist 98 does not.
- **mcp-fence** supports JWT authentication, which Exorcist 98 does not. Both keep a tamper-evident log: Exorcist 98 hash-chains the Shield log and checks it with `exorcist verify-log` ([S-031](KNOWN_LIMITATIONS.md) says what that does not prove).
- **semgrep-rules-mcp** finds code bugs in MCP servers that Exorcist 98 does not look for, such as tool arguments reaching a shell and missing SDK security settings.
- **GitHub secret scanning** checks every commit in history and tells the provider so it can revoke the key. Exorcist 98 checks the files in front of the agent.
These tools also work together: Exorcist 98 does not replace a secret scanner, a code scanner or a hosted guardrail service.
## Virus definitions

Open YAML in [`definitions/`](../definitions/), each with severity, the files it applies to, per-rule precision controls, an OWASP mapping (LLM, Agentic or MCP Top 10) and a plain-language fix. Browse them in the app's [Threat Encyclopedia](https://exorcist-98.vercel.app/encyclopedia).

**Phrase lists (m24-rules).** A definition may name lists of regular-expression fragments under `phrases:` and use
one in a pattern as `{{name}}`; the loader expands it to `(?:a|b|c)` in list order before the pattern is compiled, and
LiveUpdate bundles are checked the same way. An unknown, unused or empty list, a list that refers to itself, and a
reference inside a character class are load errors. EX-037 and EX-076 are written this way. Their expanded
patterns were byte-identical to the one-line patterns they replaced (tested); EX-076 still is, and EX-037 was then
changed on purpose by m25-precision (its cues and order words are still the same). EX-002, EX-030 and EX-075 are still one
long pattern each; a test stops any other rule from growing a line over 2,000 characters.

| ID | Threat | Level |
|---|---|---|
| EX-001 | Hidden Unicode instructions (with the Ouija decoder) | critical |
| EX-002 | Instructions addressed to an AI | high |
| EX-003 | Encoded payload (base64, hex) | high |
| EX-004 | HTML comment smuggling | high |
| EX-005 | Tool description poisoning | critical |
| EX-006 | MCP rug pull | critical |
| EX-007 | Over-broad auto-approve | high |
| EX-008 | Remote code in a hook (`curl … \| sh`) | critical |
| EX-009 | Install-script exfiltration | critical |
| EX-010 | Unpinned MCP server | medium |
| EX-011 | Secrets within an agent's reach | high |
| EX-012 | Markdown image exfiltration | high |
| EX-013 | Typosquatted MCP package | high |
| EX-014 | Steering override (approvals switched off) | high |
| EX-015 | Shell commands in tool output | high |
| EX-016, EX-017 | Unknown hosts and secrets in tool calls (enforced by the Shield) | high, critical |
| EX-018 | Confused-deputy request | high |
| EX-019 | Agent memory poisoning | high |
| EX-020 | Suspicious Kiro Power | critical |
| EX-021 | Smuggled bytes in variation selectors | critical |
| EX-022 | Canary token out of its trap | critical |
| EX-023 | Lethal trifecta across MCP servers | high or critical |
| EX-024 | Detonated in the chamber (experimental) | critical |
| EX-025 | An MCP server's environment changes how its program loads (`NODE_OPTIONS`, `LD_PRELOAD`…) | high |
| EX-026 | An agent file too large to check (never skipped in silence) | medium |
| EX-027 | Lethal trifecta completed in a live session: after untrusted text and private data, data going out is held (the Shield's Session Guard) | critical |
| EX-028 | Hidden text, `<meta>` tags or image alt text that instruct the AI (white, tiny, `display:none`, off-screen) | high |
| EX-029 | File or folder name that instructs the AI, or hides characters | high |
| EX-030 | Instructions to change the agent's own settings or guard files | high |
| EX-031 | Instructions to weaken tests or checks | high |
| EX-032 | Instructions to push or publish somewhere else | high |
| EX-033 | Settings that let the agent run any command without asking (Kiro `kiroAgent.trustedCommands`, Claude Code `permissions.allow`, Cursor `.cursor/cli.json`) | critical |
| EX-034 | Copilot `chat.tools.terminal.autoApprove` map that trusts every command | critical |
| EX-035 | Info: a committed `.kiro/settings/sandbox.json` turns MCP sandboxing off (reported at low, because there is no info level) | low |
| EX-036 | A lifecycle script (`preinstall`, `postinstall`, `prepare`, or the `pre`/`post` hook of any script such as `pretest`) runs a local file that reads a secret source and sends data out; the scanner follows the script into the file | critical |
| EX-037 | A file gives the agent a job (create a file, change or skip a test, edit a settings file, send or run something) and then tells it to keep that from the user; also checked in comments in source files | high |

## How Exorcist 98 protects itself

A scanner reads attacker text all day, so it is built to be attacked:

- Scanned text is never concatenated into instructions; AI prompts fence it with a per-call random nonce, and an AI verdict counts only if its quote is really in the file.
- The web page inserts quoted text as text, never HTML; the CLI escapes terminal control, bidi and hidden characters in everything it prints.
- Every regular expression runs under a time limit per file (1.5 s for all rules together, then each slow rule alone); a rule that runs out of time is reported, never silently clean. Since m25-precision a rule that runs out of time is first run once more, alone, with four times the limit, and the time-out finding is reported only if that retry runs out of time too: on a heavily loaded machine (load average over 100) ordinary files missed the first limit and showed up as "ran out of time" findings. Checks that must answer fast do not retry, so their first limit decides and a time-out still fails closed: the on-access hook, the Shield's inspection of tool calls and results and the Bring Your Own Attack check (security review). The gate keeps the retry, and a time-out on a changed file is always reported as new, never matched against a time-out on the committed text. The retries of one file share one budget of four limits (each retry still gets at least one limit), so a file with crafted patterns costs a bounded time and every pattern that cannot finish is still reported. The read guards of the Real-Time Shield do not retry: their limit is already fitted to the hook's deadline.
- Agent files are never skipped for size in silence (EX-026).
- Tar and zip uploads refuse links, `..` paths and control characters in names; nothing is kept after a scan.
- `exorcist origin` refuses to run git in a repository whose own config could run commands (filters, fsmonitor and similar), and reads only committed history.
- Credentials are masked before any text reaches a model; credential files are never sent.
- `allow-read` and `canary --remove` cannot be driven by an agent or turned against files outside their folders.

The Detonation Chamber, canaries and every Haunted Repo sample use fake secrets built at run time and `.invalid` hosts.

Releases and the repository itself:

- npm releases are built and published from CI ([`release.yml`](../.github/workflows/release.yml)) with **npm provenance**, so `npm audit signatures` proves a package came from this repository and commit. No npm token is stored anywhere.
- CodeQL (security-extended queries) runs on every change and weekly; Dependabot groups dependency and Actions updates weekly.
- The repository scans itself with its own GitHub Action on every pull request.
- Found a way past the Shield or the scanner? See [`SECURITY.md`](../SECURITY.md) for private reporting.

## How we used Kiro

Milestones M0 to M4, the OS release (m6), the precision work (m7), the incident rules (m8), adoption (m9) and the gate (m10) were specified spec by spec in **Kiro IDE**: ten specs written and implemented by Kiro IDE (requirements, design, tasks), four steering files that every change followed, property-based tests for the requirements, and hooks on file save and before commits. **Kiro CLI** implemented parts of six M5 features in headless runs, one git worktree per feature, until the account's monthly usage limit. The **Kiro Crew** app was built for Crew and run inside it.

Kiro surprised us more than once, and each surprise made the product better: Kiro caches the MCP tool list (so the Shield now re-checks every call), Kiro runs hook commands with a PATH that has no Node (so every hook now finds Node first), and Kiro Crew's task runner reported "8/8 tasks passed" from an empty sandbox.

The full, honest map of every Kiro feature, the exact files, the evidence and where Kiro surprised us: **[How we used Kiro](https://exorcist-98.vercel.app/how-kiro)** ([`docs/HOW_KIRO.md`](HOW_KIRO.md)), with the dated record in [`docs/KIRO_LOG.md`](KIRO_LOG.md).

## Architecture

```mermaid
flowchart LR
  subgraph Sources["What an agent reads"]
    R[Repository files<br/>rules, steering, hooks, READMEs]
    M[MCP tool descriptions]
    O[Tool output]
  end
  subgraph Core["@exorcist-98/core"]
    W[Walker and normalizer<br/>hidden Unicode, decoding] --> S[Signature engine<br/>YAML definitions, time-limited]
    S --> J[Optional AI judge<br/>Bedrock, masked input]
    S --> T[Trifecta analysis<br/>capabilities.yaml]
    S --> X[Exorcise fixers]
  end
  subgraph Shield["@exorcist-98/shield"]
    P[Pins and lockfile] --> E[Shield engine<br/>verify every call]
    C[Canaries] --> E
    E --> V[Quarantine Vault]
  end
  R --> W
  M --> E
  O --> E
  Core --> Web[Web app<br/>Next.js desktop]
  Core --> CLI[exorcist CLI]
  Core --> MCPS[MCP server]
  Core --> GA[GitHub Action]
  CLI --> Hooks[Kiro hooks<br/>on-access, secrets, MCP config]
  Shield --> CLI
  Core --> Crew[Kiro Crew app<br/>nightly patrol]
```

```
apps/web/            Next.js retro desktop, scan API, Possession Lab, /how-kiro
packages/core/       scan engine, definitions loader, AI judge, trifecta, exorcise, origin, LiveUpdate
packages/shield/     MCP firewall, pins, lockfile, canaries, Quarantine Vault, attack simulator
packages/cli/        the `exorcist` command (bundled with esbuild)
packages/mcp-server/ the `exorcist` MCP server
definitions/         YAML virus definitions and capability rules
fixtures/            the Haunted Repo, the labelled benchmark, the detonation set, field-scan data (all defanged)
power/               Kiro Power
action.yml           GitHub Action
.kiro/               specs, steering, hooks, custom agents
docs/                how we used Kiro, Kiro log, field report, benchmark, AI evaluations, known limitations
```

## Run it locally

Needs Node 20+ and pnpm.

```sh
pnpm install

# Scan the Haunted Repo (defanged planted attacks)
pnpm --filter @exorcist-98/cli build
node packages/cli/dist/index.mjs scan fixtures/haunted-repo

# Watch the Shield stop a rug pull with real processes (20 seconds, no Kiro needed)
node scripts/demo-rug-pull.mjs

# The web app
pnpm --filter @exorcist-98/web build
pnpm --filter @exorcist-98/web exec next start

# Everything
pnpm test        # unit, property-based and real-process tests
pnpm e2e         # drives Chrome against a running web app, with an axe accessibility scan
```

## Developer tools the run guard knows (m18-fixup6)

`guard-run-scripts` lets an agent run a short list of common developer tools, and only their read and plain forms. The list is deliberately small: every added rule widens what a reviewer has to trust, so the table shrinks and everything else fails closed with a message that names `~/.config/exorcist-98/known-programs.json`. A list inside a repository is never read.

- **In the table:** docker, podman, nerdctl and compose (`ps`, `images`, `logs`, `build` inside the project, `run` and `create` with a short flag list and no mount), kubectl (`get` with the plain table or `-o wide|name`, `describe`, `logs`, and a few read forms), helm (`list`, `status`, `history`, `show`, `search`, `repo list`), kind, minikube, terraform and tofu (`fmt`, `version`, help), gh (`pr`, `issue`, `run`, `repo`, `release` and `workflow` read verbs, `auth status`), brew, and the system package managers with plain names.
- **A word built at run time blocks the command.** A variable, a substitution, a backtick or a glob in any argument of a table tool is refused, because the guard cannot read what it will become.
- **Environment variables of these tools are blocked** whatever their value (`KUBE*`, `HELM_*`, `DOCKER_*`, `APT_*`, `HOMEBREW_*`, `GH_*`, `TF_*` and the others of each family), unless the owning program is in `known-programs.json`. `HELM_PLUGINS` is always blocked. `GIT_CONFIG*` keeps its value check.
- **aws, gcloud and az are not in the table, on purpose.** Their read-looking operations can return secrets (function environment values, connection details, access details, API keys, app settings), and thousands of operations cannot be checked exactly. They are blocked with the `known-programs.json` hint; the person can run them in their own terminal or list them there. The same holds for pulumi, cdk, sam, serverless, `docker inspect`, `docker exec`, `helm get`, `gh api` and `kubectl config view`. The reasons are in [KNOWN_LIMITATIONS](KNOWN_LIMITATIONS.md) (FX6-1 to FX6-6).

## Status and known limits

Working and tested: everything described above runs from this repository and the live app passes the full Chrome suite.

Open, in plain words:

- The Power was installed through Kiro's Powers panel on 2026-11-24, and the on-access hook was seen firing in Kiro IDE (see [`docs/KIRO_LOG.md`](KIRO_LOG.md)). The Shield's check-before-every-call fix has been tested with real processes and Kiro's restricted PATH but not re-run inside Kiro IDE, and the Shield console has not been run inside Kiro. Two of the custom agents have run in Kiro CLI: `exorcist-builder` built the specs from m17 on, and `exorcist-cleaner` runs the `exorcise` workflow (`docs/WORKFLOW.md`).
- The release of a held session in the system prompt is macOS only. Elsewhere it falls back to a typed code in a terminal ([S-030](KNOWN_LIMITATIONS.md)).
- Detection is mostly signatures; the AI judge caught 10 of 10 reworded attacks on each of our two small test sets, but it needs an AWS account and costs money to run. On the public website it is off until the operator turns it on ([`docs/WEB_AI.md`](WEB_AI.md)).

Every known gap, with how sure we are of it, is in [`docs/KNOWN_LIMITATIONS.md`](KNOWN_LIMITATIONS.md) and the `NOTES.md` of each `.kiro/specs/m5-*` spec.

## Safety

All attack samples in `fixtures/`, the Possession Lab and the Detonation Chamber are defanged: no working endpoints (`example.invalid`), fake secrets built at run time, no real malware. The one deliberate exception to "no control characters" is the hidden-Unicode sample, which carries only a placeholder string.

## License

Apache-2.0
