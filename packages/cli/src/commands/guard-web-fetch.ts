import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { isAbsolute, join } from 'node:path';
import { canariesPath, decideShellNetwork, decideWebFetch, loadCanariesFile, loadEnvKeys, loadEnvValues, webFetchBlockMessage } from '@exorcist-98/core';
import type { SentRecord, SentStore } from '@exorcist-98/core';
import type { Io } from '../util.js';

export const GUARD_WEB_FETCH_HELP = `Usage: exorcist guard-web-fetch   (Kiro hook helper)
Reads a Kiro PreToolUse hook event for the web_fetch tool from stdin. When the
address holds a secret (a key or token), a canary token, or a value from a .env
file of this project, in plain form, percent-encoded, base64 or split up, the
fetch is blocked: a fetch sends its address to another computer.
Exit codes: 0 allow, 2 block (one line on stderr naming the kind of value and the
host, never the value or the address). Any other event, and any input it cannot
understand, is allowed: the hook must never stop the agent from working.
`;

/** The project folder: the event's own `cwd` when it is an absolute path, else the process folder. */
function projectDir(event: unknown): string {
  const cwd = typeof event === 'object' && event !== null ? (event as Record<string, unknown>)['cwd'] : undefined;
  return typeof cwd === 'string' && cwd !== '' && isAbsolute(cwd) ? cwd : process.cwd();
}

/** Thin wrapper: parse stdin, load the project's secrets, ask the pure decision. Fails open. */
export function guardWebFetchCommand(stdin: string, io: Io): number {
  let event: unknown;
  try { event = JSON.parse(stdin); } catch { return 0; }
  const cwd = projectDir(event);
  const records = loadCanariesFile(canariesPath(cwd));
  const ctx = {
    envValues: loadEnvValues(cwd),
    canaries: records.ok ? records.canaries : [],
    envKeys: loadEnvKeys(cwd),
    sent: sentStore(cwd, event),
  };
  const decision = decideShellNetwork(event, ctx).block ? decideShellNetwork(event, ctx) : decideWebFetch(event, ctx);
  if (!decision.block) return 0;
  io.err(webFetchBlockMessage(decision));
  return 2;
}

/** The per-session record of secret fragments already sent: hashes and lengths only, in the OS temp folder, 0600. */
function sentStore(cwd: string, event: unknown): SentStore {
  const sid = typeof event === 'object' && event !== null && typeof (event as Record<string, unknown>)['session_id'] === 'string' ? String((event as Record<string, unknown>)['session_id']) : '';
  const id = createHash('sha256').update(`${cwd}\0${sid}`).digest('hex').slice(0, 24);
  const file = join(tmpdir(), `exorcist98-sent-${id}.json`);
  return {
    load: () => { try { return JSON.parse(readFileSync(file, 'utf8')) as SentRecord; } catch { return {}; } },
    save: (r) => { writeFileSync(file, JSON.stringify(r), { mode: 0o600 }); },
  };
}
