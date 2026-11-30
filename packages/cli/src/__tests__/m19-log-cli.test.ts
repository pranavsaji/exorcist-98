/** m19-log: `verify-log` and `console --verify` on a moved log (LG-1.8) and when logging was turned off (LG-2.5). */
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { EventLog, forgetUserKeys, setLogLocationDeps } from '@exorcist-98/shield';
import { verifyLogCommand } from '../commands/verify-log.js';
import { consoleCommand } from '../commands/console.js';
import { ConsoleModel } from '../console/model.js';

const roots: string[] = [];
const savedUser = process.env['EXORCIST_USER_DIR'];
let state = '';
let base = '';

const tmp = (): string => { const d = mkdtempSync(join(tmpdir(), 'm19-log-cli-')); roots.push(d); return d; };
beforeEach(() => {
  process.env['EXORCIST_USER_DIR'] = tmp();
  forgetUserKeys();
  base = tmp();
  state = join(tmp(), 'state');
  mkdirSync(state);
});
afterEach(() => {
  setLogLocationDeps(null);
  if (savedUser === undefined) delete process.env['EXORCIST_USER_DIR']; else process.env['EXORCIST_USER_DIR'] = savedUser;
  forgetUserKeys();
  for (const d of roots.splice(0)) rmSync(d, { recursive: true, force: true });
});

async function verify(args: string[]): Promise<{ code: number; out: string; err: string }> {
  let out = '';
  let err = '';
  const code = await verifyLogCommand(args, { out: (s) => { out += s; }, err: (s) => { err += s; } });
  return { code, out, err };
}
async function consoleVerify(): Promise<{ code: number; out: string; err: string }> {
  let out = '';
  let err = '';
  const code = await consoleCommand(['--verify', '--dir', state], { out: (s) => { out += s; }, err: (s) => { err += s; } });
  return { code, out, err };
}

describe('LG-1.8 verify-log and console find a moved log', () => {
  it('LG-1.8 verify-log and console --verify report the moved log intact; the console model reads its events', async () => {
    setLogLocationDeps({ isNetworkFs: () => true, base });
    const log = new EventLog(state, { server: 's', pid: 1 });
    for (let i = 0; i < 3; i++) log.write({ kind: 'call', tool: `t${i}`, decision: 'allowed' });
    const v = await verify(['--dir', state]);
    expect(v.code).toBe(0);
    expect(v.out).toContain('intact');
    expect(v.out).toContain('3 events');
    const c = await consoleVerify();
    expect(c.code).toBe(0);
    expect(c.out).toContain('intact');
    const model = new ConsoleModel(state);
    expect(model.poll()).toHaveLength(3);
    expect(model.state().chain?.status).toBe('intact');
  });

  it('LG-1.8 a forged pointer file does not redirect verify-log', async () => {
    setLogLocationDeps({ isNetworkFs: () => true, base });
    new EventLog(state, { server: 's', pid: 1 }).write({ kind: 'call', tool: 'a', decision: 'allowed' });
    const other = join(tmp(), 'other');
    mkdirSync(other);
    writeFileSync(join(state, 'events.location'), `${other}\n`);
    const v = await verify(['--dir', state, '--json']);
    expect(JSON.parse(v.out)).toMatchObject({ status: 'intact', head: { seq: 1 } });
  });

  it('LG-1.11 with a local folder verify-log reads the state folder, as before', async () => {
    setLogLocationDeps({ isNetworkFs: () => false, base });
    new EventLog(state, { server: 's', pid: 1 }).write({ kind: 'call', tool: 'a', decision: 'allowed' });
    const v = await verify(['--dir', state]);
    expect(v.code).toBe(0);
    expect(v.out).toContain('1 events');
  });
});

describe('LG-2.5 logging turned off by the user-level config', () => {
  function turnedOff(): void {
    setLogLocationDeps({ isNetworkFs: () => false });
    new EventLog(state, { server: 's', pid: 1 }).write({ kind: 'call', tool: 'before', decision: 'allowed' });
    new EventLog(state, { server: 's', pid: 1 }).writeOff();
  }

  it('LG-2.5 verify-log reports when logging was turned off, from the signed anchor', async () => {
    turnedOff();
    const v = await verify(['--dir', state]);
    expect(v.code).toBe(0);
    expect(v.err).toMatch(/logging was turned off by your user-level config at \d{4}-\d\d-\d\dT/);
    expect(v.err).not.toContain('EXORCIST_EVENTS');
    const j = await verify(['--dir', state, '--json']);
    expect(JSON.parse(j.out)).toMatchObject({ status: 'intact', loggingTurnedOff: true });
  });

  it('LG-2.5 console --verify reports it too', async () => {
    turnedOff();
    const c = await consoleVerify();
    expect(c.code).toBe(0);
    expect(c.err).toMatch(/logging was turned off by your user-level config at /);
  });

  it('LG-2.3 the environment variable alone makes no "turned off" note; the readers say it is ignored', async () => {
    setLogLocationDeps({ isNetworkFs: () => false });
    new EventLog(state, { server: 's', pid: 1 }).write({ kind: 'call', tool: 'a', decision: 'allowed' });
    const saved = process.env['EXORCIST_EVENTS'];
    process.env['EXORCIST_EVENTS'] = '0';
    try {
      const v = await verify(['--dir', state]);
      expect(v.err).not.toMatch(/turned off by your user-level config/);
      expect(v.err).toContain('EXORCIST_EVENTS=0');
      expect(v.err).toMatch(/ignored/);
      const j = await verify(['--dir', state, '--json']);
      expect(JSON.parse(j.out)).not.toHaveProperty('loggingTurnedOff');
      const c = await consoleVerify();
      expect(c.err).toMatch(/EXORCIST_EVENTS=0 .*ignored/);
    } finally {
      if (saved === undefined) delete process.env['EXORCIST_EVENTS']; else process.env['EXORCIST_EVENTS'] = saved;
    }
  });
  it('LG-2.3 a look-alike: without the variable no note is printed', async () => {
    setLogLocationDeps({ isNetworkFs: () => false });
    new EventLog(state, { server: 's', pid: 1 }).write({ kind: 'call', tool: 'a', decision: 'allowed' });
    const saved = process.env['EXORCIST_EVENTS'];
    delete process.env['EXORCIST_EVENTS'];
    try {
      expect((await verify(['--dir', state])).err).toBe('');
    } finally {
      if (saved !== undefined) process.env['EXORCIST_EVENTS'] = saved;
    }
  });
});
