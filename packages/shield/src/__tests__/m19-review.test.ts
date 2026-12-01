// m19 review fixes, written by Claude Code for the maintainer after an automated security review:
// (1) a project's MCP config cannot move the user-level folder into the project, or onto a folder that is not a
// private folder of this user (so it cannot turn the event log off or pick the policy); (2) when the shared
// /var/tmp folder for a moved event log is taken by someone else, the per-user runtime folder is used.
import { afterEach, describe, expect, it } from 'vitest';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { forgetUserKeys, getUserKey, userConfigDir, userDirOverrideProblem, userDirRefusal } from '../userkey.js';
import { loadPolicy } from '../policy.js';
import { resolveLogLocation } from '../log-location.js';

const made: string[] = [];
const tmp = (): string => { const d = mkdtempSync(join(tmpdir(), 'x98-rv-')); made.push(d); return d; };
afterEach(() => { for (const d of made.splice(0)) rmSync(d, { recursive: true, force: true }); });
const posix = process.platform !== 'win32';

describe('RV-3 the user-level folder override', () => {
  const saved = { ...process.env };
  afterEach(() => { process.env = { ...saved }; forgetUserKeys(); });
  it('a private folder outside the project is used', () => {
    const d = tmp();
    expect(userDirOverrideProblem(d, tmp())).toBeNull();
    expect(userDirRefusal({ EXORCIST_USER_DIR: d }, tmp())).toBeNull();
    expect(userConfigDir({ EXORCIST_USER_DIR: d })).toBe(d);
  });
  it('a folder that does not exist yet is accepted (it starts empty)', () => {
    expect(userDirRefusal({ EXORCIST_USER_DIR: join(tmp(), 'later') }, tmp())).toBeNull();
  });
  it('a folder inside the project is refused', () => {
    const project = tmp();
    const inside = join(project, '.cfg');
    expect(userDirOverrideProblem(inside, project)).toMatch(/inside the current project/);
    expect(userDirRefusal({ EXORCIST_USER_DIR: inside }, project)).toMatch(/was refused/);
  });
  it.skipIf(!posix)('a refused folder gives no key, and none is made there', () => {
    const d = tmp();
    chmodSync(d, 0o755);
    process.env['EXORCIST_USER_DIR'] = d;
    forgetUserKeys();
    expect(getUserKey({ create: true }).ok).toBe(false);
    expect(existsSync(join(d, 'shield.key'))).toBe(false);
  });
  it.skipIf(!posix)('a folder open to others (as a git checkout makes them) is refused, with no silent swap', () => {
    const d = tmp();
    chmodSync(d, 0o755);
    expect(userDirOverrideProblem(d, tmp())).toMatch(/0700/);
    expect(userConfigDir({ EXORCIST_USER_DIR: d })).toBe(d);
    expect(userDirRefusal({ EXORCIST_USER_DIR: d }, tmp())).toMatch(/was refused/);
  });
  it.skipIf(!posix)('a symbolic link is refused', () => {
    const d = tmp();
    const link = join(tmp(), 'link');
    symlinkSync(d, link);
    expect(userDirOverrideProblem(link, tmp())).toMatch(/symbolic link/);
  });
  it.skipIf(!posix)('XDG_CONFIG_HOME is checked the same way', () => {
    const x = tmp();
    mkdirSync(join(x, 'exorcist-98'));
    chmodSync(join(x, 'exorcist-98'), 0o755);
    expect(userDirRefusal({ XDG_CONFIG_HOME: x }, tmp())).toMatch(/was refused/);
    chmodSync(join(x, 'exorcist-98'), 0o700);
    expect(userDirRefusal({ XDG_CONFIG_HOME: x }, tmp())).toBeNull();
  });
  it.skipIf(!posix)('a refused folder: its policy.json (logging off) is not read, so logging stays on', () => {
    const d = tmp();
    writeFileSync(join(d, 'policy.json'), JSON.stringify({ events: 'off' }));
    chmodSync(d, 0o755);
    process.env['EXORCIST_USER_DIR'] = d;
    const state = tmp();
    const r = loadPolicy(join(state, 'policy.json'));
    expect(r.ok).toBe(true);
    if (r.ok) {
      expect(r.policy.events).not.toBe('off');
      expect(r.notes.join(' ')).toMatch(/was refused/);
    }
  });
});

describe.skipIf(!posix)('RV-4 a taken shared folder for the moved log', () => {
  it('uses XDG_RUNTIME_DIR when the /var/tmp-style folder belongs to someone else', () => {
    const shared = tmp();
    const run = tmp();
    const state = tmp();
    // Simulate "someone else made it first": the folder exists but is open to others, so it is refused.
    mkdirSync(join(shared, `exorcist-98-${process.getuid!()}`), { mode: 0o777 });
    chmodSync(join(shared, `exorcist-98-${process.getuid!()}`), 0o777);
    const env = { XDG_RUNTIME_DIR: run };
    const r = resolveLogLocation(state, { isNetworkFs: () => true, platform: 'linux', env, create: true, sharedBase: shared });
    expect(r.ok).toBe(true);
    if (r.ok) expect(r.dir.startsWith(run)).toBe(true);
  });
});

describe('RV-5 second review', () => {
  it('a folder inside another git repository is refused, wherever it is', () => {
    const other = tmp();
    mkdirSync(join(other, '.git'));
    const cfg = join(other, 'cfg');
    mkdirSync(cfg, { mode: 0o700 });
    expect(userDirOverrideProblem(cfg, tmp())).toMatch(/inside a git repository/);
  });
  it.skipIf(!posix)('the moved log is sticky: a reader finds it after the shared folder is freed again', () => {
    const shared = tmp();
    const run = tmp();
    const state = tmp();
    const taken = join(shared, `exorcist-98-${process.getuid!()}`);
    mkdirSync(taken);
    chmodSync(taken, 0o777);
    const env = { XDG_RUNTIME_DIR: run };
    const w = resolveLogLocation(state, { isNetworkFs: () => true, platform: 'linux', env, create: true, sharedBase: shared });
    expect(w.ok && w.dir.startsWith(run)).toBe(true);
    rmSync(taken, { recursive: true, force: true });
    const r = resolveLogLocation(state, { isNetworkFs: () => true, platform: 'linux', env, sharedBase: shared });
    expect(r.ok && w.ok && r.dir === w.dir).toBe(true);
    const w2 = resolveLogLocation(state, { isNetworkFs: () => true, platform: 'linux', env, create: true, sharedBase: shared });
    expect(w2.ok && w.ok && w2.dir === w.dir).toBe(true);
  });
  it('the git check walks all the way up: a folder 80 levels below a repository is refused', () => {
    const other = tmp();
    mkdirSync(join(other, '.git'));
    let deep = other;
    for (let i = 0; i < 80; i++) deep = join(deep, 'd');
    mkdirSync(deep, { recursive: true, mode: 0o700 });
    expect(userDirOverrideProblem(deep, tmp())).toMatch(/inside a git repository/);
  });
});
