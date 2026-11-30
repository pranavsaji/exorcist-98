import { isAbsolute } from 'node:path';
import { decideRunScripts, decisionMessage } from '@exorcist-98/core';
import type { Io } from '../util.js';

export const GUARD_RUN_SCRIPTS_HELP = `Usage: exorcist guard-run-scripts   (Kiro hook helper)
Reads a Kiro PreToolUse hook event for a shell tool from stdin. A shell command is
let through only when the guard fully understands it: the command parses to the
end, every program is known, and wrappers, -c strings, substitutions, pipes into
a shell, eval, xargs and find -exec are followed. Anything else is blocked, with
a reason and what to do instead.
A command it understands is checked for the package scripts it would run (npm, pnpm,
yarn, bun, npx, make, in every workspace package it selects, with the pre and post
hooks and every lifecycle hook) and the local files it would run (node x, tsx, test
runners and their files). It is blocked when they read a secret (.env, .npmrc,
~/.aws, ~/.ssh, the whole environment) and send data out. Nothing is ever run.
Exit codes: 0 allow, 2 block (the reason on stderr, never file text). An event it
cannot read (bad JSON, another tool) is allowed: the hook must never stop the agent
from working. The user can approve a blocked command by running it themselves.
`;
const cwdOf = (event: unknown): string => {
  const c = typeof event === 'object' && event !== null ? (event as Record<string, unknown>)['cwd'] : undefined;
  return typeof c === 'string' && isAbsolute(c) ? c : process.cwd();
};
/** Thin wrapper: parse stdin, ask the pure decision. A command that is not understood is blocked. */
export function guardRunScriptsCommand(stdin: string, io: Io): number {
  let event: unknown;
  try { event = JSON.parse(stdin); } catch { return 0; }
  const d = decideRunScripts(event, cwdOf(event));
  if (d.block) { io.err(decisionMessage(d)); return 2; }
  return 0;
}
