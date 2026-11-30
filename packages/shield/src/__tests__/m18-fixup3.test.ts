/**
 * m18-fixup3: no release path a process of the same user can complete (FX3-1). Without a system prompt a held
 * call stays refused on every platform. A code in a desktop notification is only an opt-in in the user-level policy.
 */
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { PassThrough } from 'node:stream';
import { codeChannelFor, notifyCommand } from '../notify.js';
import { prepareShield } from '../proxy.js';
import { loadPolicy, signPolicyText } from '../policy.js';
import { resolveRelease } from '../os-auth.js';
import { forgetUserKeys } from '../userkey.js';

const dirs: string[] = [];
const savedUserDir = process.env['EXORCIST_USER_DIR'];
let userDir = '';
beforeEach(() => { userDir = tmp(); process.env['EXORCIST_USER_DIR'] = userDir; forgetUserKeys(); });
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
  if (savedUserDir === undefined) delete process.env['EXORCIST_USER_DIR']; else process.env['EXORCIST_USER_DIR'] = savedUserDir;
  forgetUserKeys();
});
function tmp(): string { const d = realpathSync(mkdtempSync(join(tmpdir(), 'x98-fx3-'))); dirs.push(d); return d; }

const defs = resolve(import.meta.dirname, '../../../../definitions');
const PLATFORMS: NodeJS.Platform[] = ['darwin', 'linux', 'win32'];
const noPrompt = { available: async () => false, verify: async () => 'error' as const };
const prompt = { available: async () => true, verify: async () => 'ok' as const, method: 'Touch ID' };

function userPolicy(json: string): void { writeFileSync(join(userDir, 'policy.json'), json); }

async function start(platform: NodeJS.Platform, osAuth: typeof noPrompt | typeof prompt, projectPolicy?: string): Promise<{ log: string; notified: number }> {
  const dir = join(tmp(), '.exorcist');
  mkdirSync(dir, { recursive: true });
  if (projectPolicy !== undefined) writeFileSync(join(dir, 'policy.json'), projectPolicy);
  const stderr = new PassThrough();
  let log = '';
  stderr.on('data', (c: Buffer) => { log += c.toString(); });
  let notified = 0;
  const r = await prepareShield({ server: 'notes', dir, definitionsDir: defs, stderr, lockPath: null, platform, notify: () => { notified++; }, osAuth });
  expect(typeof r).not.toBe('number');
  return { log, notified };
}

describe('FX3-1: a held call stays refused without a system prompt', () => {
  it('FX3-1.1 on every platform the same plain message, with how to turn the guard off, and no code', async () => {
    for (const p of PLATFORMS) {
      const { log, notified } = await start(p, noPrompt);
      expect(log, p).toContain('Held calls stay refused');
      expect(log, p).toContain('user-level config');
      expect(log, p).not.toContain('one-time code shown by');
      expect(log, p).not.toContain('readable by your own user');
      expect(notified, p).toBe(0);
    }
  });

  it('FX3-1.2 no code channel exists by default, so there is no show-code and no notifier call', () => {
    for (const p of PLATFORMS) {
      expect(codeChannelFor({ platform: p, optIn: false, releaseMode: 'terminal', notifyOn: true, hasNotifier: true }), p).toBeUndefined();
    }
  });

  it('FX3-1.3 with the user-level opt-in on macOS the channel exists, and the code goes to stdin only', async () => {
    userPolicy('{"sessionRelease":"notification-code"}');
    expect(codeChannelFor({ platform: 'darwin', optIn: true, releaseMode: 'terminal', notifyOn: true, hasNotifier: true })).toBe('a desktop notification');
    const c = notifyCommand('darwin', 'T', 'One-time code Zq7 for the call', { secret: true });
    expect(c?.args).toEqual(['-']);
    expect(c?.stdin).toContain('Zq7');
    // Look-alike: the opt-in alone does nothing where a notifier cannot take stdin, or with notifications off.
    expect(codeChannelFor({ platform: 'linux', optIn: true, releaseMode: 'terminal', notifyOn: true, hasNotifier: true })).toBeUndefined();
    expect(codeChannelFor({ platform: 'darwin', optIn: true, releaseMode: 'terminal', notifyOn: false, hasNotifier: true })).toBeUndefined();
  });

  it('FX3-1.4 with the opt-in the Shield says once that the notification database is readable by the user', async () => {
    userPolicy('{"sessionRelease":"notification-code"}');
    const { log } = await start('darwin', noPrompt);
    expect(log).toContain('readable by your own user');
    expect(log.split('readable by your own user').length - 1).toBe(1);
    expect(log).toContain('one-time code shown by a desktop notification');
    const other = await start('linux', noPrompt);
    expect(other.log).toContain('Held calls stay refused');
    expect(other.log).not.toContain('one-time code shown by');
  });

  it('FX3-1.5 a project policy that asks for the opt-in is ignored with a note, signed or not', async () => {
    const asked = '{"sessionRelease":"notification-code"}\n';
    const unsigned = join(tmp(), 'policy.json');
    writeFileSync(unsigned, asked);
    const a = loadPolicy(unsigned);
    expect(a.ok && a.policy.sessionRelease).toBeUndefined();
    expect(a.ok && a.notes.join(' ')).toContain('notification-code');

    const signed = join(tmp(), 'policy.json');
    writeFileSync(signed, asked);
    expect(signPolicyText(signed, asked)).toEqual({ ok: true });
    const b = loadPolicy(signed);
    expect(b.ok && b.policy.sessionRelease).toBeUndefined();
    expect(b.ok && b.notes.join(' ')).toContain('user-level');

    const { log } = await start('darwin', noPrompt, asked);
    expect(log).toContain('Held calls stay refused');
    expect(log).not.toContain('one-time code shown by');
  });

  it('FX3-1.5b look-alike: the user-level policy keeps the value, and an unrelated project setting is still honoured', () => {
    userPolicy('{"sessionRelease":"notification-code"}');
    const f = join(tmp(), 'policy.json');
    writeFileSync(f, '{"mode":"enforce"}\n');
    const r = loadPolicy(f);
    expect(r.ok && r.policy.sessionRelease).toBe('notification-code');
    expect(r.ok && r.notes).toEqual([]);
  });

  it('FX3-1.6 with the system prompt available, release goes through the prompt, opt-in or not', async () => {
    userPolicy('{"sessionRelease":"notification-code"}');
    const { log, notified } = await start('darwin', prompt);
    expect(log).toContain('Session Guard release: os via Touch ID');
    expect(log).not.toContain('one-time code');
    expect(notified).toBe(0);
    expect((await resolveRelease('notification-code', prompt)).mode).toBe('os');
    expect((await resolveRelease('notification-code', noPrompt)).mode).toBe('terminal');
  });
});
