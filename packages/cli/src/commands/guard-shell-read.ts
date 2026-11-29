import { isAbsolute } from 'node:path';
import { decideShellRead, loadDefinitions, readAllowedReads } from '@exorcist-98/core';
import type { VirusDefinition } from '@exorcist-98/core';
import { findDefinitionsDir } from '../util.js';
import type { Io } from '../util.js';

export const GUARD_SHELL_READ_HELP = `Usage: exorcist guard-shell-read   (Kiro hook helper)
Reads a Kiro PreToolUse hook event for a shell tool from stdin. When the command
reads a file in this project with cat, head, tail, less, more, sed -n, awk, bat, nl
or grep, the file is scanned the way "exorcist on-access" scans it, and the command
is blocked when a high or critical rule fires. Globs and words with $, backticks or
~ are skipped, files outside the project are not scanned, and the command is never run.
Exit codes: 0 allow, 2 block (the file name and the rule on stderr, never file text).
Anything it cannot read or understand is allowed.
`;
const cwdOf = (stdin: string): string => {
  try {
    const c = (JSON.parse(stdin) as { cwd?: unknown }).cwd;
    if (typeof c === 'string' && isAbsolute(c)) return c;
  } catch { /* fall back */ }
  return process.cwd();
};
export async function guardShellReadCommand(stdin: string, io: Io): Promise<number> {
  let event: unknown;
  try { event = JSON.parse(stdin); } catch { return 0; }
  const cwd = cwdOf(stdin);
  const defsDir = findDefinitionsDir();
  if (!defsDir) { io.err('Exorcist 98 guard-shell-read: no virus definitions were found, so the command was allowed.'); return 0; }
  let defs: VirusDefinition[];
  try { defs = await loadDefinitions(defsDir); } catch { io.err('Exorcist 98 guard-shell-read: the virus definitions could not be loaded, so the command was allowed.'); return 0; }
  let allowed: ReadonlySet<string> = new Set();
  try { allowed = readAllowedReads(cwd); } catch { allowed = new Set(); }
  const d = decideShellRead(event, defs, { cwd, allowed }, cwd);
  if (d.message) io.err(d.message);
  return d.exitCode;
}
