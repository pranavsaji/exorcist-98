import { appendFileSync, existsSync } from 'node:fs';
import { isAbsolute, join } from 'node:path';
import { decideRunScripts, runScriptsBlockMessage } from '@exorcist-98/core';
import type { Io } from '../util.js';

export const GUARD_RUN_SCRIPTS_HELP = `Usage: exorcist guard-run-scripts   (Kiro hook helper)
Reads a Kiro PreToolUse hook event for a shell tool from stdin. When the command
would run a package script (npm test, npm run x, npm install, pnpm, yarn, npx of a
local bin) whose file reads a secret (.env, .npmrc, ~/.aws, ~/.ssh, the whole
environment) and sends data out, the command is blocked. Nothing is ever run.
Exit codes: 0 allow, 2 block (the script and the file on stderr, never file text).
Anything it cannot work out is allowed: the hook must never stop the agent from
working. A command it cannot parse is allowed and noted in .exorcist/kiro-hooks.log.
`;
const cwdOf = (event: unknown): string => {
  const c = typeof event === 'object' && event !== null ? (event as Record<string, unknown>)['cwd'] : undefined;
  return typeof c === 'string' && isAbsolute(c) ? c : process.cwd();
};
/** One line in the project's hook log, only when its folder exists. No command text. */
function logParseFailure(cwd: string): void {
  try {
    const dir = join(cwd, '.exorcist');
    if (!existsSync(dir)) return;
    appendFileSync(join(dir, 'kiro-hooks.log'), `${new Date().toISOString()} guard-run-scripts: the command could not be parsed, so it was allowed exit=0\n`);
  } catch { /* the log is best effort */ }
}
/** Thin wrapper: parse stdin, ask the pure decision. Fails open. */
export function guardRunScriptsCommand(stdin: string, io: Io): number {
  let event: unknown;
  try { event = JSON.parse(stdin); } catch { return 0; }
  const cwd = cwdOf(event);
  const d = decideRunScripts(event, cwd);
  if (d.block) { io.err(runScriptsBlockMessage(d.hit)); return 2; }
  if (d.parseFailed) logParseFailure(cwd);
  return 0;
}
