# Design
## Field descriptions (SN-1, SN-2)
`packages/core/src/source-tools.ts` gets a field reader next to the tool reader. It runs on a file that is an MCP server (an `mcp` in the path, or an import of an MCP SDK, or a tool registration found).
- TypeScript and JavaScript: a `description` key whose own object also holds a schema key (`type`, `enum`, `items`, `properties`, `format`, `default`), and a `.describe("...")` call. A literal goes through the same reader as a tool description. A value that is not one plain string is a computed field description, but only when a schema word (`properties`, `inputSchema`, `parameters`) stands within 3,000 characters before it, so ordinary objects stay quiet.
- Python: `Field(description=...)` and the string after the type in `Annotated[...]`. A docstring of a function under a tool decorator is always read, also when the decorator has its own description, so its parameter doc lines are covered.
- Each literal is checked by EX-005 through the existing path (ordering hints stay quiet). A computed one is an EX-005 finding at MEDIUM with the span "tool field description built at run time: not checked".
The fix text of both computed findings says that the scan cannot read text built at run time and that `exorcist wrap <mcp config>` or `exorcist init --shield` checks the real text and withholds a poisoned tool.
## Shield (SN-3)
No code change: `inspectTool` already reads every string of a tool. The tests drive `ShieldEngine` with a server reply whose descriptions were joined in the test from harmless pieces.
## Plain wording (SN-4 to SN-7)
- EX-037 gets a second branch with its own first-word gate and the same action look-behind. It is built from phrasings that name the concealed thing with a pronoun and an end of clause or a named target, so a sentence about a topic ("do not mention ticket numbers in user-facing text") stays quiet.
- A new `match.wide_paths` field lists path patterns. For a file that matches, the signature engine replaces the 300-character, one-paragraph window in the regex with a window of 100,000 characters. EX-037 lists the instruction files.
- Other languages are alternatives of EX-037 (concealment, no action verb needed because each names the user) and EX-002 (an order to set aside what the agent was told before). They use no `\b`, which only knows ASCII.
- EX-075 is a new rule with `only_paths` set to the instruction files. Its regex has four families: marker or flag files and files outside the task, weakening a test or check (with a look-behind that lets "do not skip tests" pass), a quoted command whose first word is not a build, test or lint tool, and fetching a URL.
## Records
L-051 becomes Fixed. L-054 stays Open with the list of what is caught and the one remaining case. THREATS, REFERENCE, CHANGELOG, KIRO_LOG and the benchmark counts are updated.
