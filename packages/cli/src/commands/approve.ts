import { existsSync, readFileSync } from 'node:fs';
import { displayMessage } from '@exorcist-98/core';
import { alertsPath, readHead, approveHost, approveServer, approveTool, loadState, saveState, statePath, policyPath, signPolicyText, ApprovalStore } from '@exorcist-98/shield';
import { stateDir, parse, str } from '../util.js';
import type { Io } from '../util.js';
import { processTerminal } from './on-access.js';
import type { Terminal } from './on-access.js';
import type { OsAuth } from '@exorcist-98/shield';

/**
 * Text as the person should see it before signing: control characters (including ANSI escape), DEL, C1,
 * bidi and zero-width characters are shown as \uXXXX, so nothing in the file can move the cursor, recolour
 * the screen or reorder the text. Line breaks and tabs stay.
 */
export function visibleText(s: string): string {
  return s.replace(/[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u00ad\u061c\u180e\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff\ufff9-\ufffb]|[\u{e0000}-\u{e007f}]/gu, (c) => {
    const cp = c.codePointAt(0) ?? 0;
    return cp > 0xffff ? `\\u{${cp.toString(16).toUpperCase()}}` : `\\u${cp.toString(16).toUpperCase().padStart(4, '0')}`;
  });
}

export const APPROVE_HELP = `Usage: exorcist approve tool <server> <tool> [--dir <folder>]
       exorcist approve host <server> <host> [--dir <folder>]
       exorcist approve server <server> [--dir <folder>]
       exorcist approve call [<call id>]
       exorcist approve policy [--dir <folder>]
       exorcist alerts [--dir <folder>] [--last <n>]

approve tool    Accept the changed version of a tool the shield hid (re-pins it). Also a resource,
                resource template or prompt: name it resource:<uri>, template:<uri template> or
                prompt:<name>.
approve host    Let a server send data to a host (a name like api.example.com, or *.example.com).
approve server  Accept a changed program behind a server (new code or arguments) and pin it.
approve call    Release ONE call the Session Guard (EX-027) is holding, once. The Shield shows a
                one-time code in a desktop notification (never to the agent); run this in your own
                terminal and type it. The release covers exactly that call (server, tool and
                arguments), expires after five minutes and works once. Without a code from the
                notification nothing can release the call from a terminal. On a machine with a
                system prompt (Touch ID, polkit, Windows Hello) the Shield asks that instead and
                this command is not needed.
approve policy  Sign the policy file in the state folder so the Shield honours all of it. An unsigned
                policy can only make the Shield stricter. Run it in your own terminal.
alerts          Show recent shield alerts.

Session-wide release ("approve session") was removed: a release must belong to one call.

The running shield picks the change up on the next request. Your AI client may
need to refresh its tool list (reconnect the MCP server) to see a restored tool.
`;

export async function approveCommand(argv: string[], io: Io, term: Terminal = processTerminal(), _osAuth?: OsAuth, store: ApprovalStore = new ApprovalStore()): Promise<number> {
  const p = parse(argv, { dir: { type: 'string' }, help: { type: 'boolean', short: 'h' } });
  if (!p.ok) { io.err(`${p.error}\n\n${APPROVE_HELP}`); return 2; }
  if (p.values['help']) { io.out(APPROVE_HELP); return 0; }
  const [kind, server, name] = p.positionals;
  if (kind === 'session') {
    io.err('exorcist approve session was removed. A release now belongs to one call: use exorcist approve call <call id>, with the one-time code the Shield showed in a desktop notification.');
    return 2;
  }
  if (kind === 'call') {
    // Only a person at a real terminal: the agent's shell tool has no terminal.
    if (!term.interactive) {
      io.err('exorcist approve call only runs in an interactive terminal: the user must run it themselves. Nothing was released.');
      return 1;
    }
    if (!server) {
      const open = store.openHolds();
      io.err(open.length > 0
        ? `Say which call. Held calls: ${open.map((h) => `${h.digest.slice(0, 12)} (${h.secondsLeft} s left)`).join(', ')}\n`
        : 'There is no held call waiting for a code.\n');
      return 2;
    }
    const code = await term.ask('One-time code from the desktop notification: ');
    const r = store.redeem(server, code);
    if (!r.ok) { io.err(r.error); return 1; }
    io.out('Approved this one call. Ask the agent to try it again within five minutes; the approval is used up by that one call.');
    return 0;
  }
  if (kind === 'policy') {
    if (!term.interactive) {
      io.err('exorcist approve policy only runs in an interactive terminal: the user must run it themselves. Nothing was signed.');
      return 1;
    }
    const file = policyPath(stateDir(str(p.values['dir'])));
    if (!existsSync(file)) { io.err(`There is no policy file at ${file}.`); return 1; }
    // Read the file once. What is shown is what is signed (FX-3): the bytes are not read again.
    let shown: string;
    try { shown = readFileSync(file, 'utf8'); } catch { io.err(`Could not read ${file}.`); return 1; }
    io.out(visibleText(shown));
    const answer = await term.ask('Sign this policy so the Shield honours all of it? Type yes: ');
    if (answer.trim().toLowerCase() !== 'yes') { io.err('Not signed.'); return 1; }
    const r = signPolicyText(file, shown);
    if (!r.ok) { io.err(r.error); return 1; }
    io.out('Signed. The Shield reads the policy in full the next time it starts.');
    return 0;
  }
  const known = kind === 'server' ? Boolean(server) : (kind === 'tool' || kind === 'host') && Boolean(server && name);
  if (!kind || !server || !known) {
    io.err(`Say what to approve.\n\n${APPROVE_HELP}`);
    return 2;
  }
  const path = statePath(stateDir(str(p.values['dir'])));
  const loaded = loadState(path);
  if (!loaded.ok) { io.err(loaded.error); return 1; }
  if (loaded.foreign) io.err(`Note: ${loaded.foreign}.`);
  const r = kind === 'server' ? approveServer(loaded.state, server)
    : kind === 'tool' ? approveTool(loaded.state, server, name as string) : approveHost(loaded.state, server, name as string);
  if (!r.ok) { io.err(displayMessage(r.error)); return 1; }
  saveState(path, loaded.state);
  io.out(displayMessage(r.message));
  return 0;
}

export async function alertsCommand(argv: string[], io: Io): Promise<number> {
  const p = parse(argv, { dir: { type: 'string' }, last: { type: 'string' }, help: { type: 'boolean', short: 'h' } });
  if (!p.ok) { io.err(p.error); return 2; }
  const dir = stateDir(str(p.values['dir']));
  const file = alertsPath(dir);
  const printHead = (): void => {
    const h = readHead(dir);
    if (!h.ok) io.out(`Event log head: unreadable (${h.error.replace(/[^\x20-\x7e]/g, '?')}).`);
    else io.out(h.value === null ? 'Event log head: none yet (nothing has been logged in this folder).' : `Event log head: ${h.value.hash} (event ${h.value.seq})`);
  };
  if (!existsSync(file)) { io.out('No alerts.'); printHead(); return 0; }
  const n = Math.max(1, Number.parseInt(str(p.values['last']) ?? '20', 10) || 20);
  const lines = readFileSync(file, 'utf8').split('\n').filter(Boolean).slice(-n);
  for (const l of lines) {
    try {
      const a = JSON.parse(l) as { time: unknown; severity: unknown; ruleId: unknown; server: unknown; tool?: unknown; message: unknown };
      // Every field can hold text a server chose (tool and server names, messages quoting them): control, ANSI,
      // bidi and hidden characters are shown as [U+XXXX] markers, never printed raw (m20, E14).
      const show = (v: unknown): string => displayMessage(String(v ?? ''));
      io.out(`${show(a.time)}  ${show(a.severity).toUpperCase().padEnd(8)} ${show(a.ruleId)}  ${show(a.server)}${a.tool ? `/${show(a.tool)}` : ''}: ${show(a.message)}`);
    } catch { /* skip a damaged line */ }
  }
  printHead();
  return 0;
}
