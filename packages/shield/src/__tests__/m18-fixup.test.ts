/**
 * m18-fixup, Shield part: FX-1 (the one-time code never in argv or env), FX-2 (no release path a same-user
 * process could finish by reading a file or a notification), FX-3 (sign what was shown), FX-6 (event log lock,
 * pid reuse).
 */
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { spawn } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, utimesSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { PassThrough, Writable } from 'node:stream';
import { desktopNotifier, canShowCode, notifyCommand } from '../notify.js';
import type { NotifyCommand } from '../notify.js';
import { prepareShield } from '../proxy.js';
import { policyIsSigned, policySigPath, signPolicyText } from '../policy.js';
import { forgetUserKeys } from '../userkey.js';
import { EventLog, eventsPath, parseEventLines } from '../events.js';
import { holderAlive, processStart } from '../procstart.js';
import { loadOrCreateGenesis, readHead, verifyChain } from '../chain.js';

const ROOT = join(import.meta.dirname, '../../../..');
const TSX = join(ROOT, 'node_modules/.bin/tsx');
const WORKER = join(import.meta.dirname, 'event-writer-worker.ts');

const dirs: string[] = [];
const savedUserDir = process.env['EXORCIST_USER_DIR'];
beforeEach(() => { process.env['EXORCIST_USER_DIR'] = tmp(); forgetUserKeys(); });
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
  if (savedUserDir === undefined) delete process.env['EXORCIST_USER_DIR']; else process.env['EXORCIST_USER_DIR'] = savedUserDir;
  forgetUserKeys();
});
function tmp(): string { const d = realpathSync(mkdtempSync(join(tmpdir(), 'x98-fixup-'))); dirs.push(d); return d; }

const CODE = 'q7Zk3Mx9Rt2Lp5Vb8Hn4Yd6';
const PLATFORMS: NodeJS.Platform[] = ['darwin', 'linux', 'win32', 'freebsd', 'aix'];

type Spawned = { file: string; args: readonly string[]; env: NodeJS.ProcessEnv | undefined; stdin: string };

/** A spawn that records everything it was given, including what was written to stdin. */
function fakeSpawn(): { spawn: typeof spawn; calls: Spawned[] } {
  const calls: Spawned[] = [];
  const fn = ((file: string, args: readonly string[], opts?: { env?: NodeJS.ProcessEnv }) => {
    const rec: Spawned = { file, args, env: opts?.env, stdin: '' };
    calls.push(rec);
    const stdin = new Writable({ write(chunk, _enc, cb) { rec.stdin += String(chunk); cb(); } });
    const child = Object.assign(new PassThrough(), { stdin, unref: () => undefined, kill: () => true });
    return child;
  }) as unknown as typeof spawn;
  return { spawn: fn, calls };
}

describe('FX-1: the one-time code is never in a command line or an environment', () => {
  it('FX-1.1 macOS: the script comes through stdin (osascript -), the argv holds no text of the alert', () => {
    const c = notifyCommand('darwin', 'Exorcist 98', `One-time code ${CODE} for the call`, { secret: true }) as NotifyCommand;
    expect(c.file).toBe('/usr/bin/osascript');
    expect(c.args).toEqual(['-']);
    expect(c.stdin).toContain(CODE);
    expect(c.env).toBeUndefined();
  });

  it('FX-1.2 Linux, Windows and the rest: no command at all for a code', () => {
    for (const p of PLATFORMS.filter((x) => x !== 'darwin')) {
      expect(notifyCommand(p, 'T', `code ${CODE}`, { secret: true }), p).toBeNull();
      expect(canShowCode(p), p).toBe(false);
    }
    expect(canShowCode('darwin')).toBe(true);
  });

  it('FX-1.3 on every platform, the spawned argv and env never hold the code', () => {
    for (const p of PLATFORMS) {
      const f = fakeSpawn();
      desktopNotifier(p, f.spawn)('Exorcist 98: code', `One-time code ${CODE} for the call`, { secret: true });
      for (const c of f.calls) {
        expect(JSON.stringify([c.file, c.args]), p).not.toContain(CODE);
        expect(JSON.stringify(c.env ?? {}), p).not.toContain(CODE);
      }
      expect(f.calls.length, p).toBe(p === 'darwin' ? 1 : 0);
      if (p === 'darwin') expect(f.calls[0]?.stdin).toContain(CODE);
    }
  });

  it('FX-1.4 a hostile text cannot leave the AppleScript string', () => {
    const c = notifyCommand('darwin', 'T', 'x" & (do shell script "id") & "', { secret: true }) as NotifyCommand;
    expect(c.stdin).toContain('\\"');
    expect(c.stdin?.split('\n').filter(Boolean)).toHaveLength(1);
  });

  it('FX-1.5 an ordinary alert still goes through the old path (look-alike)', () => {
    const f = fakeSpawn();
    desktopNotifier('linux', f.spawn)('Exorcist 98: warning', 'a plain alert');
    expect(f.calls).toHaveLength(1);
    expect(f.calls[0]?.file).toBe('notify-send');
  });
});

describe('FX-2: release of a held call needs an OS prompt, or stays refused', () => {
  const defs = resolve(import.meta.dirname, '../../../../definitions');
  async function logsFor(platform: NodeJS.Platform): Promise<string> {
    const dir = join(tmp(), '.exorcist');
    mkdirSync(dir, { recursive: true });
    const stderr = new PassThrough();
    let out = '';
    stderr.on('data', (c: Buffer) => { out += c.toString(); });
    const r = await prepareShield({
      server: 'notes', dir, definitionsDir: defs, stderr, lockPath: null, platform, notify: () => undefined,
      osAuth: { available: async () => false, verify: async () => 'error' },
    });
    expect(typeof r).not.toBe('number');
    return out;
  }

  it('FX-2.1 Linux and Windows without an OS prompt: no code is offered, the call stays refused, and the log says so', async () => {
    for (const p of ['linux', 'win32'] as const) {
      const out = await logsFor(p);
      expect(out, p).toContain('Held calls stay refused');
      expect(out, p).toContain('command line');
      expect(out, p).not.toContain('one-time code shown by');
    }
  });

  it('FX-2.2 macOS without Touch ID: the notification code is kept, and the log says the notification database is readable by the user', async () => {
    const out = await logsFor('darwin');
    expect(out).toContain('one-time code shown by a desktop notification');
    expect(out).toContain('readable by your own user');
  });
});

describe('FX-3: sign what was shown', () => {
  const A = '{"mode":"enforce"}\n';
  const B = '{"mode":"monitor","sessionGuard":"off"}\n';
  it('FX-3.1 the shown text is signed and a later swap does not verify', () => {
    const f = join(tmp(), 'policy.json');
    writeFileSync(f, A);
    expect(signPolicyText(f, A)).toEqual({ ok: true });
    expect(policyIsSigned(f)).toBe(true);
    writeFileSync(f, B);
    expect(policyIsSigned(f)).toBe(false);
  });

  it('FX-3.2 a file swapped before signing is not signed, and no signature is written', () => {
    const f = join(tmp(), 'policy.json');
    writeFileSync(f, B);
    const r = signPolicyText(f, A);
    expect(r.ok).toBe(false);
    expect(existsSync(policySigPath(f))).toBe(false);
    expect(policyIsSigned(f)).toBe(false);
  });
});

describe('FX-6: the event log lock', () => {
  const lines = (dir: string): string[] => readFileSync(eventsPath(dir), 'utf8').split('\n').filter(Boolean);

  it('FX-6.1 twenty writer processes lose no line and tear none, and the chain is intact', async () => {
    const dir = tmp();
    const run = (name: string): Promise<number> => new Promise((done) => {
      spawn(TSX, [WORKER, dir, name, '10', String(64 * 1024 * 1024)], { stdio: 'ignore' }).on('close', (c) => done(c ?? 1));
    });
    const codes = await Promise.all(Array.from({ length: 20 }, (_, i) => run(`w${i}`)));
    expect(codes.every((c) => c === 0)).toBe(true);
    const raw = lines(dir);
    expect(raw).toHaveLength(200);
    const parsed = parseEventLines(raw.join('\n'));
    expect(parsed.skipped).toBe(0);
    expect(parsed.events).toHaveLength(200);
    expect(parsed.events.map((e) => e.seq)).toEqual(Array.from({ length: 200 }, (_, i) => i + 1));
    const head = readHead(dir);
    const g = loadOrCreateGenesis(dir);
    if (!head.ok || !g.ok) throw new Error('chain files unreadable');
    expect(verifyChain(parsed.events, head.value, g.value).status).toBe('intact');
    expect(existsSync(join(dir, 'events.lock'))).toBe(false);
  }, 120_000);

  it('FX-6.2 plain (unchained) writers try the same lock and lose nothing', () => {
    const dir = tmp();
    const logs = [0, 1, 2].map((i) => new EventLog(dir, { server: `p${i}`, chain: false }));
    for (let n = 0; n < 30; n++) expect((logs[n % 3] as EventLog).write({ kind: 'call', tool: `t${n}`, decision: 'allowed' })).toBe(true);
    expect(parseEventLines(lines(dir).join('\n')).events).toHaveLength(30);
  });

  it('FX-6.3 a lock left by a dead process is removed at once, however young it is', () => {
    const dir = tmp();
    writeFileSync(join(dir, 'events.lock'), '999999 t1\n');
    const log = new EventLog(dir, { server: 'w', lockAttempts: 2, alive: () => false });
    expect(log.write({ kind: 'call', tool: 'a', decision: 'allowed' })).toBe(true);
    expect(log.problem).toBeNull();
    expect(lines(dir)).toHaveLength(1);
    expect(existsSync(join(dir, 'events.lock'))).toBe(false);
  });

  it('FX-6.4 pid reuse: a live pid with another start time is not the holder', () => {
    const dir = tmp();
    writeFileSync(join(dir, 'events.lock'), `${process.pid} t100\n`);
    const log = new EventLog(dir, { server: 'w', lockAttempts: 2, alive: () => true, startOf: (pid) => (pid === process.pid ? 't999' : null) });
    expect(log.write({ kind: 'call', tool: 'a', decision: 'allowed' })).toBe(true);
    expect(log.problem).toBeNull();
    expect(JSON.parse(lines(dir)[0] ?? '{}').seq).toBe(1);
  });

  it('FX-6.5 look-alike: a live holder with the same start time keeps the lock, and the event is still written, unchained', () => {
    const dir = tmp();
    mkdirSync(dir, { recursive: true });
    const lock = join(dir, 'events.lock');
    writeFileSync(lock, `${process.pid} t100\n`);
    const log = new EventLog(dir, { server: 'w', lockAttempts: 2, alive: () => true, startOf: () => 't100' });
    expect(log.write({ kind: 'call', tool: 'a', decision: 'allowed' })).toBe(true);
    expect(log.problem).toContain('lock could not be taken');
    expect(JSON.parse(lines(dir)[0] ?? '{}').seq).toBeUndefined();
    expect(existsSync(lock)).toBe(true);
  });

  it('FX-6.6 a lock folder from an older version is removed once it is old', () => {
    const dir = tmp();
    mkdirSync(join(dir, 'events.lock'));
    const old = new Date(Date.now() - 60_000);
    utimesSync(join(dir, 'events.lock'), old, old);
    const log = new EventLog(dir, { server: 'w', lockAttempts: 2 });
    expect(log.write({ kind: 'call', tool: 'a', decision: 'allowed' })).toBe(true);
    expect(existsSync(join(dir, 'events.lock'))).toBe(false);
  });

  it('FX-6.7 the start event carries the process start time, so a reader can tell a reused pid', () => {
    const dir = tmp();
    const log = new EventLog(dir, { server: 'w', startOf: () => 't42' });
    log.write({ kind: 'start', mode: 'enforce', guard: 'hold', remote: false });
    const first = parseEventLines(lines(dir).join('\n')).events[0];
    expect(first?.kind === 'start' ? first.pstart : undefined).toBe('t42');
  });

  it('FX-6.8 holderAlive needs the pid and the start time to agree', () => {
    expect(holderAlive(5, 't1', { alive: () => true, startOf: () => 't1' })).toBe(true);
    expect(holderAlive(5, 't1', { alive: () => true, startOf: () => 't2' })).toBe(false);
    expect(holderAlive(5, 't1', { alive: () => false, startOf: () => 't1' })).toBe(false);
    expect(holderAlive(5, undefined, { alive: () => true })).toBe(true);
    expect(holderAlive(5, 't1', { alive: () => true, startOf: () => null })).toBe(true);
  });

  it('FX-6.9 the start time of this process is readable and stable (not on Windows)', () => {
    if (process.platform === 'win32') { expect(processStart(process.pid)).toBeNull(); return; }
    const a = processStart(process.pid);
    expect(a).not.toBeNull();
    expect(processStart(process.pid)).toBe(a);
  });
});
