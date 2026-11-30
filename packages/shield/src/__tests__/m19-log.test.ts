/**
 * m19-log (S-028): the event log on network drives (LG-1) and the off switch that belongs to the person (LG-2).
 * The name of every test starts with its criterion ID. Nothing here touches the network or a real network drive:
 * the file-system probes are injected.
 */
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { createHash } from 'node:crypto';
import { chmodSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Writable } from 'node:stream';
import { EventLog, EventTail, anchorPath, eventsPath, forgetUserKeys, loadPolicy, policyPath, readAnchor, userConfigDir, verifyLogDir, wrapConfig } from '../index.js';
import { prepareShield } from '../proxy.js';
import { NETWORK_FS_MAGIC, classifyDf, clearFsKindCache, isNetworkFs, isUncPath } from '../fs-kind.js';
import { resolveLogLocation, setLogLocationDeps } from '../log-location.js';
import type { ShieldContext } from '../proxy.js';

const DEFS = join(dirname(fileURLToPath(import.meta.url)), '..', '..', '..', '..', 'definitions');
const roots: string[] = [];
const saved = { user: process.env['EXORCIST_USER_DIR'], ev: process.env['EXORCIST_EVENTS'] };
let user = '';
let base = '';
let state = '';

const tmp = (): string => { const d = mkdtempSync(join(tmpdir(), 'm19-log-')); roots.push(d); return d; };
const sha16 = (p: string): string => createHash('sha256').update(realpathSync(p)).digest('hex').slice(0, 16);
const me = (): number => (typeof process.getuid === 'function' ? process.getuid() : 0);

beforeEach(() => {
  user = tmp();
  process.env['EXORCIST_USER_DIR'] = user;
  delete process.env['EXORCIST_EVENTS'];
  forgetUserKeys();
  clearFsKindCache();
  base = tmp();
  state = join(tmp(), 'state');
  mkdirSync(state);
});
afterEach(() => {
  setLogLocationDeps(null);
  if (saved.user === undefined) delete process.env['EXORCIST_USER_DIR']; else process.env['EXORCIST_USER_DIR'] = saved.user;
  if (saved.ev === undefined) delete process.env['EXORCIST_EVENTS']; else process.env['EXORCIST_EVENTS'] = saved.ev;
  forgetUserKeys();
  for (const d of roots.splice(0)) rmSync(d, { recursive: true, force: true });
});

const asNetwork = (): void => setLogLocationDeps({ isNetworkFs: () => true, base });
const userPolicy = (obj: Record<string, unknown>): void => {
  mkdirSync(user, { recursive: true, mode: 0o700 });
  writeFileSync(join(user, 'policy.json'), JSON.stringify(obj), { mode: 0o600 });
};
const sink = (): { w: Writable; text: () => string } => {
  let t = '';
  return { w: new Writable({ write(c, _e, cb) { t += String(c); cb(); } }), text: () => t };
};
async function start(dir = state): Promise<{ ctx: ShieldContext; err: () => string }> {
  const s = sink();
  const ctx = await prepareShield({ server: 'srv', dir, definitionsDir: DEFS, stderr: s.w, lockPath: null, sessionKey: 'k1' });
  if (typeof ctx === 'number') throw new Error(`the Shield did not start: ${s.text()}`);
  return { ctx, err: s.text };
}
const kinds = (dir: string): string[] => new EventTail(dir).read().map((e) => (e.kind === 'alert' ? `alert:${e.message}` : e.kind));

describe('LG-1.1 isNetworkFs on Linux', () => {
  const linux = (type: number | bigint) => ({ platform: 'linux' as const, statfs: () => ({ type }) });
  it('LG-1.1 every listed magic number is network', () => {
    const want = [0x6969, 0x517b, 0xff534d42, 0xfe534d42, 0x65735546, 0x00c36400, 0x01021997, 0x5346414f, 0x73757245, 0x564c, 0x0bd00bd0];
    expect([...NETWORK_FS_MAGIC].sort()).toEqual([...want].sort());
    for (const t of want) { clearFsKindCache(); expect(isNetworkFs(`/mnt/x${t}`, linux(t))).toBe(true); }
  });
  it('LG-1.1 a local type (ext4, tmpfs) is not network, a bigint type works, a failing statfs is unknown', () => {
    expect(isNetworkFs('/a', linux(0xef53))).toBe(false);
    expect(isNetworkFs('/b', linux(0x01021994))).toBe(false);
    expect(isNetworkFs('/c', linux(BigInt(0x6969)))).toBe(true);
    expect(isNetworkFs('/d', { platform: 'linux', statfs: () => { throw new Error('boom'); } })).toBeNull();
  });
});

describe('LG-1.2 isNetworkFs on macOS (df -l)', () => {
  const header = 'Filesystem   512-blocks      Used Available Capacity iused ifree %iused  Mounted on\n';
  it('LG-1.2 a data line with exit 0 is local', () => {
    expect(classifyDf({ status: 0, stdout: `${header}/dev/disk3s5 1 2 3 4% 5 6 7% /System/Volumes/Data\n`, stderr: '' })).toBe(false);
  });
  it('LG-1.2 only the header, or "No such file system", is not local', () => {
    expect(classifyDf({ status: 0, stdout: header, stderr: '' })).toBe(true);
    expect(classifyDf({ status: 1, stdout: '', stderr: 'df: /Volumes/share: No such file system' })).toBe(true);
    expect(classifyDf({ status: 0, stdout: '', stderr: 'df: /x: No such file system\n' })).toBe(true);
  });
  it('LG-1.2 anything else is unknown', () => {
    expect(classifyDf(null)).toBeNull();
    expect(classifyDf({ status: 1, stdout: '', stderr: 'df: permission denied' })).toBeNull();
    expect(classifyDf({ status: null, stdout: '', stderr: '' })).toBeNull();
    expect(classifyDf({ status: 0, stdout: '', stderr: '' })).toBeNull();
  });
  it('LG-1.2 isNetworkFs runs the injected df with the folder', () => {
    const seen: string[] = [];
    const df = (d: string) => { seen.push(d); return { status: 0, stdout: header, stderr: '' }; };
    expect(isNetworkFs('/Volumes/nas/p', { platform: 'darwin', df })).toBe(true);
    expect(seen).toEqual(['/Volumes/nas/p']);
  });
});

describe('LG-1.3 isNetworkFs on Windows', () => {
  it('LG-1.3 a UNC path is network, a plain drive path is not a UNC path', () => {
    expect(isUncPath('\\\\server\\share\\proj')).toBe(true);
    expect(isUncPath('\\\\?\\UNC\\server\\share')).toBe(true);
    expect(isUncPath('\\\\?\\C:\\proj')).toBe(false);
    expect(isUncPath('C:\\proj')).toBe(false);
    expect(isNetworkFs('\\\\server\\share\\.exorcist', { platform: 'win32' })).toBe(true);
  });
  it('LG-1.3 a drive letter is network when DisplayRoot is not empty', () => {
    const seen: string[] = [];
    const ps = (letter: string) => { seen.push(letter); return letter === 'Z' ? '\\\\nas\\share\n' : '\n'; };
    expect(isNetworkFs('Z:\\proj', { platform: 'win32', powershell: ps })).toBe(true);
    expect(isNetworkFs('c:\\proj', { platform: 'win32', powershell: ps })).toBe(false);
    expect(seen).toEqual(['Z', 'C']);
  });
  it('LG-1.3 a PowerShell error is unknown, and a path with no drive is unknown', () => {
    expect(isNetworkFs('D:\\p', { platform: 'win32', powershell: () => null })).toBeNull();
    expect(isNetworkFs('relative\\p', { platform: 'win32', powershell: () => '' })).toBeNull();
  });
});

describe('LG-1.4 the result is cached per folder', () => {
  it('LG-1.4 one probe for two calls on the same folder, one more for another folder', () => {
    let n = 0;
    const statfs = () => { n++; return { type: 0xef53 }; };
    isNetworkFs('/p1', { platform: 'linux', statfs });
    isNetworkFs('/p1', { platform: 'linux', statfs });
    expect(n).toBe(1);
    isNetworkFs('/p2', { platform: 'linux', statfs });
    expect(n).toBe(2);
  });
});

describe('LG-1.5 to LG-1.6, LG-1.10 where the log goes', () => {
  it('LG-1.5 a network state folder gets a local folder named from the real path, mode 0700', () => {
    const r = resolveLogLocation(state, { isNetworkFs: () => true, base, create: true });
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.moved).toBe(true);
    expect(r.dir).toBe(join(base, `exorcist-98-${me()}`, `events-${sha16(state)}`));
    expect(lstatSync(r.dir).isDirectory()).toBe(true);
    if (process.platform !== 'win32') expect(lstatSync(r.dir).mode & 0o077).toBe(0);
  });
  it('LG-1.5 the base per platform: tmpdir on macOS, /var/tmp on Linux, LOCALAPPDATA on Windows', () => {
    const at = (platform: NodeJS.Platform, env: NodeJS.ProcessEnv) => resolveLogLocation(state, { isNetworkFs: () => true, platform, env });
    const mac = at('darwin', {});
    const lin = at('linux', {});
    const win = at('win32', { LOCALAPPDATA: 'C:\\Users\\u\\AppData\\Local' });
    expect(mac.ok && mac.dir.startsWith(tmpdir())).toBe(true);
    expect(lin.ok && lin.dir.startsWith('/var/tmp/exorcist-98-')).toBe(true);
    expect(win.ok && win.dir.includes('AppData')).toBe(true);
    expect(at('win32', {}).ok).toBe(false);
  });
  it('LG-1.5 two state folders get two log folders; the same folder through a symlink gets the same one', () => {
    const other = join(tmp(), 'state2');
    mkdirSync(other);
    const link = join(tmp(), 'link');
    symlinkSync(state, link);
    const a = resolveLogLocation(state, { isNetworkFs: () => true, base });
    const b = resolveLogLocation(other, { isNetworkFs: () => true, base });
    const c = resolveLogLocation(link, { isNetworkFs: () => true, base });
    expect(a.ok && b.ok && c.ok).toBe(true);
    if (a.ok && b.ok && c.ok) { expect(a.dir).not.toBe(b.dir); expect(a.dir).toBe(c.dir); }
  });
  it('LG-1.10 an unknown result counts as network', () => {
    const r = resolveLogLocation(state, { isNetworkFs: () => null, base });
    expect(r.ok && r.moved).toBe(true);
  });
  it('LG-1.11 a local state folder keeps the log in place', () => {
    const r = resolveLogLocation(state, { isNetworkFs: () => false, base });
    expect(r).toEqual({ ok: true, dir: state, moved: false });
  });
  it.skipIf(process.platform === 'win32')('LG-1.6 a folder owned by someone else is refused', () => {
    const r = resolveLogLocation(state, { isNetworkFs: () => true, base, uid: me() + 1, create: true });
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.error).toMatch(/owned by|belongs to/);
    const again = resolveLogLocation(state, { isNetworkFs: () => true, base, uid: me() + 1 });
    expect(again.ok).toBe(false);
  });
  it.skipIf(process.platform === 'win32')('LG-1.6 a symlink in place of the user folder or the log folder is refused', () => {
    const target = tmp();
    symlinkSync(target, join(base, `exorcist-98-${me()}`));
    expect(resolveLogLocation(state, { isNetworkFs: () => true, base, create: true }).ok).toBe(false);
    expect(readdirEmpty(target)).toBe(true);

    const base2 = tmp();
    mkdirSync(join(base2, `exorcist-98-${me()}`), { mode: 0o700 });
    symlinkSync(target, join(base2, `exorcist-98-${me()}`, `events-${sha16(state)}`));
    expect(resolveLogLocation(state, { isNetworkFs: () => true, base: base2, create: true }).ok).toBe(false);
  });
  it.skipIf(process.platform === 'win32')('LG-1.6 a log folder others can write to is refused', () => {
    const r = resolveLogLocation(state, { isNetworkFs: () => true, base, create: true });
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    chmodSync(r.dir, 0o777);
    expect(resolveLogLocation(state, { isNetworkFs: () => true, base }).ok).toBe(false);
  });
  it.skipIf(process.platform === 'win32')('LG-1.6 EventLog writes nothing when the folder is refused, and says why', () => {
    setLogLocationDeps({ isNetworkFs: () => true, base, uid: me() + 1 });
    const log = new EventLog(state, { server: 's', pid: 1 });
    expect(log.write({ kind: 'call', tool: 't', decision: 'allowed' })).toBe(false);
    expect(log.problem).toMatch(/owned by|belongs to/);
    expect(existsSync(eventsPath(state))).toBe(false);
  });
});

function readdirEmpty(d: string): boolean {
  try { return !existsSync(join(d, 'events.jsonl')) && !existsSync(join(d, 'events.lock')); } catch { return true; }
}

describe('LG-1.7 to LG-1.9 a moved log', () => {
  it('LG-1.7 events go to the local folder, a pointer is left, and one line says where and why', async () => {
    asNetwork();
    const { ctx, err } = await start();
    expect(ctx.events?.write({ kind: 'call', tool: 't', decision: 'allowed' })).toBe(true);
    const loc = resolveLogLocation(state);
    expect(loc.ok && loc.moved).toBe(true);
    if (!loc.ok) return;
    expect(existsSync(eventsPath(loc.dir))).toBe(true);
    expect(existsSync(eventsPath(state))).toBe(false);
    expect(readFileSync(join(state, 'events.location'), 'utf8')).toContain(loc.dir);
    const lines = err().split('\n').filter((l) => l.includes(loc.dir));
    expect(lines).toHaveLength(1);
    expect(lines[0]).toMatch(/network|unknown/i);
  });
  it('LG-1.8 verify-log and the console tail find the moved log, and the chain is intact', async () => {
    asNetwork();
    const { ctx } = await start();
    ctx.events?.write({ kind: 'call', tool: 'moved-tool', decision: 'blocked' });
    const st = verifyLogDir(state);
    expect(st.status).toBe('intact');
    const loc = resolveLogLocation(state);
    expect(loc.ok && loc.moved).toBe(true);
    expect(new EventTail(state).read().some((e) => e.kind === 'call' && e.tool === 'moved-tool')).toBe(true);
  });
  it('LG-1.8 a forged pointer is never followed', async () => {
    asNetwork();
    const { ctx } = await start();
    ctx.events?.write({ kind: 'call', tool: 'real', decision: 'allowed' });
    // A forged log in another folder, and a pointer in the state folder that names it.
    const forgedState = join(tmp(), 'forged');
    mkdirSync(forgedState);
    setLogLocationDeps({ isNetworkFs: () => false });
    const f = new EventLog(forgedState, { server: 'x', pid: 2 });
    f.write({ kind: 'call', tool: 'forged', decision: 'allowed' });
    writeFileSync(join(state, 'events.location'), `${forgedState}\n`);
    asNetwork();
    const tools = new EventTail(state).read().filter((e) => e.kind === 'call').map((e) => (e.kind === 'call' ? e.tool : ''));
    expect(tools).toEqual(['real']);
    expect(verifyLogDir(state).status).toBe('intact');
  });
  it('LG-1.9 the anchor stays keyed by the state folder', async () => {
    asNetwork();
    const { ctx } = await start();
    ctx.events?.write({ kind: 'call', tool: 't', decision: 'allowed' });
    expect(existsSync(anchorPath(state))).toBe(true);
    const a = readAnchor(state);
    expect(a.ok && a.anchor !== null && a.anchor.seq >= 1).toBe(true);
    const loc = resolveLogLocation(state);
    if (loc.ok) expect(existsSync(anchorPath(loc.dir))).toBe(false);
  });
  it('LG-1.8 an edit of the moved log is reported as tampering', async () => {
    asNetwork();
    const { ctx } = await start();
    ctx.events?.write({ kind: 'call', tool: 'aaa', decision: 'allowed' });
    const loc = resolveLogLocation(state);
    if (!loc.ok) throw new Error('no location');
    writeFileSync(eventsPath(loc.dir), readFileSync(eventsPath(loc.dir), 'utf8').replace('aaa', 'bbb'));
    expect(verifyLogDir(state).status).toBe('broken');
  });
  it('LG-1.11 with a local state folder nothing moves and no pointer is written', async () => {
    setLogLocationDeps({ isNetworkFs: () => false, base });
    const { ctx, err } = await start();
    ctx.events?.write({ kind: 'call', tool: 't', decision: 'allowed' });
    expect(existsSync(eventsPath(state))).toBe(true);
    expect(existsSync(join(state, 'events.location'))).toBe(false);
    expect(existsSync(join(base, `exorcist-98-${me()}`))).toBe(false);
    expect(err()).not.toMatch(/events are written in/i);
  });
});

describe('LG-2 the off switch belongs to the person', () => {
  it('LG-2.3 EXORCIST_EVENTS=0 alone keeps logging on and writes an event that says it was ignored', async () => {
    process.env['EXORCIST_EVENTS'] = '0';
    setLogLocationDeps({ isNetworkFs: () => false });
    const { ctx, err } = await start();
    expect(ctx.events).not.toBeNull();
    ctx.events?.write({ kind: 'call', tool: 'still-logged', decision: 'allowed' });
    const k = kinds(state);
    const note = k.find((x) => x.startsWith('alert:') && x.includes('EXORCIST_EVENTS'));
    expect(note).toBeDefined();
    expect(note).toMatch(/ignored/);
    expect(note).toMatch(/user-level/);
    expect(k).toContain('call');
    expect(err()).toContain('EXORCIST_EVENTS');
    expect(readAnchor(state)).toMatchObject({ ok: true });
    const a = readAnchor(state);
    expect(a.ok && a.anchor?.eventsOffSince).toBeUndefined();
  });
  it('LG-2.2 a project policy with events: off is ignored with a note, signed or not', () => {
    const p = policyPath(state);
    writeFileSync(p, JSON.stringify({ events: 'off' }));
    const r = loadPolicy(p);
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.policy.events).not.toBe('off');
    expect(r.notes.join('\n')).toMatch(/events/);
    expect(r.notes.join('\n')).toMatch(/user-level/);
  });
  it('LG-2.2 a project policy that sets events does not undo a user-level off, and cannot turn it on either', () => {
    userPolicy({ events: 'off' });
    const p = policyPath(state);
    writeFileSync(p, JSON.stringify({ events: 'on' }));
    const r = loadPolicy(p);
    expect(r.ok && r.policy.events).toBe('off');
  });
  it('LG-2.1 the user-level policy accepts events: off', () => {
    userPolicy({ events: 'off' });
    const r = loadPolicy(policyPath(state));
    expect(r.ok && r.policy.events).toBe('off');
    userPolicy({ events: 'sometimes' });
    expect(loadPolicy(policyPath(state)).ok).toBe(false);
  });
  it('LG-2.2 a project policy that sets events leaves the Shield logging', async () => {
    writeFileSync(policyPath(state), JSON.stringify({ events: 'off' }));
    setLogLocationDeps({ isNetworkFs: () => false });
    const { ctx, err } = await start();
    expect(ctx.events).not.toBeNull();
    expect(err()).toMatch(/Ignored "events"/);
  });
  it('LG-2.4 the user-level setting turns logging off, writes one final chained event and the anchor field', async () => {
    userPolicy({ events: 'off' });
    setLogLocationDeps({ isNetworkFs: () => false });
    const fixed = Date.now();
    const { ctx } = await start();
    expect(ctx.events).toBeNull();
    const k = kinds(state);
    expect(k).toHaveLength(1);
    expect(k[0]).toMatch(/^alert:.*turned off.*user-level/i);
    const a = readAnchor(state);
    expect(a.ok).toBe(true);
    if (!a.ok || a.anchor === null) throw new Error('no anchor');
    const since = a.anchor.eventsOffSince;
    expect(typeof since).toBe('string');
    expect(Math.abs(Date.parse(since as string) - fixed)).toBeLessThan(60_000);
    expect(k[0]).toContain(since as string);
    expect(verifyLogDir(state).status).toBe('intact');
    // A second Shield start adds nothing more.
    await start();
    expect(kinds(state)).toHaveLength(1);
  });
  it('LG-2.4 the anchor field is signed: changing it is reported', async () => {
    userPolicy({ events: 'off' });
    setLogLocationDeps({ isNetworkFs: () => false });
    await start();
    const p = anchorPath(state);
    const rec = JSON.parse(readFileSync(p, 'utf8')) as Record<string, unknown>;
    rec['eventsOffSince'] = '2001-01-01T00:00:00.000Z';
    writeFileSync(p, JSON.stringify(rec));
    expect(readAnchor(state).ok).toBe(false);
    expect(verifyLogDir(state).status).toBe('broken');
  });
  it('LG-2.4 the anchor field is kept when a later Shield with logging on writes the anchor', async () => {
    userPolicy({ events: 'off' });
    setLogLocationDeps({ isNetworkFs: () => false });
    await start();
    rmSync(join(user, 'policy.json'));
    const log = new EventLog(state, { server: 's', pid: 3 });
    log.write({ kind: 'call', tool: 't', decision: 'allowed' });
    const a = readAnchor(state);
    expect(a.ok && typeof a.anchor?.eventsOffSince).toBe('string');
  });
  it('LG-2.6 a wrapped server entry whose env sets EXORCIST_EVENTS=0 still logs', async () => {
    const cfg = { mcpServers: { s: { command: 'node', args: ['server.js'], env: { EXORCIST_EVENTS: '0' } } } };
    const w = wrapConfig(cfg, { bin: 'exorcist', dir: state });
    const env = (w.config.mcpServers?.['s']?.['env'] ?? {}) as Record<string, string>;
    expect(env['EXORCIST_EVENTS']).toBe('0');
    // The MCP client starts the Shield with the entry's env.
    process.env['EXORCIST_EVENTS'] = env['EXORCIST_EVENTS'] as string;
    setLogLocationDeps({ isNetworkFs: () => false });
    const { ctx } = await start();
    expect(ctx.events).not.toBeNull();
    ctx.events?.write({ kind: 'call', tool: 'wrapped', decision: 'allowed' });
    expect(kinds(state)).toContain('call');
  });
});

describe('LG-2 a benign look-alike', () => {
  it('LG-2.3 other variables and values leave things as they are: no ignored-event when the variable is absent', async () => {
    setLogLocationDeps({ isNetworkFs: () => false });
    const { ctx } = await start();
    expect(ctx.events).not.toBeNull();
    expect(kinds(state).some((x) => x.includes('EXORCIST_EVENTS'))).toBe(false);
    expect(userConfigDir()).toBe(user);
  });
});
