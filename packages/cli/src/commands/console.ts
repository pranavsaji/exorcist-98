import { execFile } from 'node:child_process';
import { loadCapabilityRules } from '@exorcist-98/core';
import type { CapabilityRule } from '@exorcist-98/core';
import { verifyLogDir } from '@exorcist-98/shield';
import { startConsole } from '../console/server.js';
import type { ConsoleServer } from '../console/server.js';
import { DEFAULT_DIR, findDefinitionsDir, parse, stateDir, str } from '../util.js';
import { envSwitchNote, eventsOffNote, eventsOffSince } from './verify-log.js';
import type { Io } from '../util.js';

export const CONSOLE_HELP = `Usage: exorcist console [--dir <folder>] [--port <n>] [--no-open]

Open the live Shield console in your browser: every tool call the Real-Time
Shield allowed, held or blocked (and why), the servers it protects, its alerts,
and what the Session Guard (EX-027) has seen in each agent session.

It reads the state folder's event log (events.jsonl) and session records. It
is read-only: nothing on the page can approve or release anything. A held
call is answered in your agent's approval prompt. A held call is released
in the system prompt (Touch ID, polkit or Windows Hello) when the Shield uses
sessionRelease "os", and otherwise with "exorcist approve call <id>" in your
own terminal, using the one-time code the Shield showed in a notification.

The page is served on 127.0.0.1 only, at a URL with a secret token. When the
console opens the browser itself the URL is not printed. Stop with Ctrl+C.

Options:
  --dir <folder>   State folder the Shields use (default: ${DEFAULT_DIR})
  --port <n>       Port to listen on (default: a random free port)
  --no-open        Print the URL instead of opening a browser
  --verify         Do not start the console. Check the event log against its hash chain
                   and the signed anchor kept outside the state folder; exit 1 on tampering
`;

/** Open a URL in the default browser, without a shell. */
export function openCommand(platform: NodeJS.Platform, url: string): { file: string; args: string[] } | null {
  if (!/^http:\/\/127\.0\.0\.1:\d+\/[A-Za-z0-9_-]+\/$/.test(url)) return null;
  if (platform === 'darwin') return { file: 'open', args: [url] };
  if (platform === 'win32') return { file: 'rundll32', args: ['url.dll,FileProtocolHandler', url] };
  return { file: 'xdg-open', args: [url] };
}

export type ConsoleDeps = {
  /** Resolves when the console should stop (Ctrl+C by default). */
  until?: (server: ConsoleServer) => Promise<void>;
  open?: (url: string) => void;
};

const untilSignal = (): Promise<void> =>
  new Promise((resolve) => {
    const stop = (): void => { process.off('SIGINT', stop); process.off('SIGTERM', stop); resolve(); };
    process.on('SIGINT', stop);
    process.on('SIGTERM', stop);
  });

export async function consoleCommand(argv: string[], io: Io, deps: ConsoleDeps = {}): Promise<number> {
  const p = parse(argv, { dir: { type: 'string' }, port: { type: 'string' }, 'no-open': { type: 'boolean' }, verify: { type: 'boolean' }, help: { type: 'boolean', short: 'h' } });
  if (!p.ok) { io.err(`${p.error}\n\n${CONSOLE_HELP}`); return 2; }
  if (p.values['help']) { io.out(CONSOLE_HELP); return 0; }
  if (p.values['verify'] === true) {
    // MS-9: check the log against the chain and the signed anchor kept outside the state folder. Exit 1 on tampering.
    const verifyDir = stateDir(str(p.values['dir']));
    const offAt = eventsOffSince(verifyDir);
    if (offAt !== null) io.err(eventsOffNote(offAt));
    const envNote = envSwitchNote();
    if (envNote !== null) io.err(envNote);
    const status = verifyLogDir(verifyDir);
    if (status.status === 'broken') {
      io.out(`TAMPERED: the event log is broken at event ${status.atSeq}. ${status.detail.replace(/[^\x20-\x7e]/g, '?')}`);
      return 1;
    }
    io.out(status.status === 'intact' ? `The event log is intact: ${status.head.seq} events, and it matches the anchor kept outside the state folder (if one exists). Head hash: ${status.head.hash}` : 'The event log is not chained (an old or empty log), so there is nothing to check.');
    return 0;
  }
  const portText = str(p.values['port']);
  const port = portText === undefined ? 0 : Number(portText);
  if (!Number.isInteger(port) || port < 0 || port > 65535) { io.err(`"${portText}" is not a port number.`); return 2; }

  const dir = stateDir(str(p.values['dir']));
  // Capability labels make the Session Guard's facts read better; optional.
  let rules: CapabilityRule[] = [];
  const defs = findDefinitionsDir();
  if (defs) {
    const r = await loadCapabilityRules(defs);
    if (r.ok) rules = r.rules;
  }

  let server: ConsoleServer;
  try {
    server = await startConsole({ dir, port, rules });
  } catch (err) {
    io.err(`Could not start the console: ${String((err as Error).message ?? err)}`);
    return 1;
  }
  io.out(`Exorcist 98 Shield console (read-only) for ${dir}`);
  const offAtStart = eventsOffSince(dir);
  if (offAtStart !== null) io.out(eventsOffNote(offAtStart));
  const envNoteAtStart = envSwitchNote();
  if (envNoteAtStart !== null) io.out(envNoteAtStart);
  if (p.values['no-open'] === true) {
    io.out(`  ${server.url}`);
    io.out('Only this machine can open it, and only with the token in the URL. Press Ctrl+C to stop.');
  } else {
    // MS-9.3: the address holds the secret token. When the console opens the browser itself, it is not printed,
    // so an agent that reads this terminal does not get it. Use --no-open to print it.
    io.out('Opening the console in your browser. The address holds a secret token, so it is not printed here (use --no-open to print it). Press Ctrl+C to stop.');
  }
  io.out('Read-only. A held call is released in the system prompt when the Shield uses OS release, otherwise with "exorcist approve call <id>" in your own terminal.');
  if (p.values['no-open'] !== true) {
    const opener = deps.open ?? ((url: string) => {
      const c = openCommand(process.platform, url);
      if (c) execFile(c.file, c.args, () => { /* the URL is printed above */ });
    });
    opener(server.url);
  }
  await (deps.until ?? untilSignal)(server);
  await server.close();
  return 0;
}
