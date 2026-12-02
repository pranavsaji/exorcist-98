// Harness: isolated environments and a scripted MCP client that drives the Shield over stdio.
import { spawn, spawnSync } from 'node:child_process';
import { mkdirSync, writeFileSync, rmSync, chmodSync, existsSync, readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { randomBytes } from 'node:crypto';
import { tmpdir } from 'node:os';

export const HERE = dirname(dirname(fileURLToPath(import.meta.url)));
export const REPO = process.env.X98_REPO ?? join(HERE, '..', '..');
export const CLI = join(REPO, 'packages/cli/dist/index.mjs');
export const DEFS = join(REPO, 'definitions');
export const EVIL = join(HERE, 'lib/evil-server.mjs');
// Outside any git repository: the Shield refuses a user-level folder inside one (m19), so runs inside
// this repository would test that refusal instead of the scenarios.
export const RUNS_ROOT = process.env.X98_EVAL_RUNS ?? join(tmpdir(), 'x98-shield-eval');
const RUNS = RUNS_ROOT;

/** A fresh isolated environment: fake HOME, private user dir (0700), project dir (cwd) with state folder. */
export function makeEnv(name, { userPolicy = {}, projectPolicy, extraEnv = {} } = {}) {
  const root = join(RUNS, `${name}-${randomBytes(3).toString('hex')}`);
  rmSync(root, { recursive: true, force: true });
  const home = join(root, 'home');
  const user = join(root, 'user');
  const proj = join(root, 'proj');
  const state = join(proj, '.exorcist');
  for (const d of [home, proj, state]) mkdirSync(d, { recursive: true });
  mkdirSync(user, { recursive: true, mode: 0o700 }); chmodSync(user, 0o700);
  // Never let a held call reach an OS prompt (Touch ID): terminal release, OS auth off.
  writeFileSync(join(user, 'policy.json'), JSON.stringify({ sessionRelease: 'terminal', notify: false, ...userPolicy }));
  if (projectPolicy) writeFileSync(join(state, 'policy.json'), JSON.stringify(projectPolicy));
  writeFileSync(join(proj, '.env'), 'AWS_SECRET_ACCESS_KEY=FAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKE1234\n');
  const env = {
    PATH: process.env.PATH,
    HOME: home,
    EXORCIST_USER_DIR: user,
    EXORCIST_NOTIFY: '0',
    EXORCIST_OS_AUTH: 'off',
    EXORCIST_DIR: state,
    LANG: 'en_US.UTF-8',
    ...extraEnv,
  };
  return { root, home, user, proj, state, env, cfgs: {} };
}

/** Write the evil server config for one server of an environment; returns its path. */
export function writeCfg(E, server, cfg) {
  const p = join(E.root, `cfg-${server.replace(/[^A-Za-z0-9_-]/g, '_')}.json`);
  writeFileSync(p, JSON.stringify(cfg));
  E.cfgs[server] = p;
  return p;
}
export function readCfg(E, server) { return JSON.parse(readFileSync(E.cfgs[server], 'utf8')); }
export function updateCfg(E, server, fn) { const c = readCfg(E, server); const n = fn(c) ?? c; writeFileSync(E.cfgs[server], JSON.stringify(n)); }

/** Run an exorcist CLI command in the environment (approve tool etc). */
export function cli(E, args, input) {
  const r = spawnSync('node', [CLI, ...args], { cwd: E.proj, env: E.env, encoding: 'utf8', input: input ?? '', timeout: 20000 });
  return { code: r.status, out: (r.stdout ?? '') + (r.stderr ?? '') };
}

export class Client {
  constructor(E, server, { cfg, extraArgs = [], command, capabilities = {}, cwd, spawnEnv } = {}) {
    if (cfg) writeCfg(E, server, cfg);
    this.E = E; this.server = server;
    this.messages = []; this.stderr = ''; this.exited = null; this.nextId = 1; this.waiters = [];
    this.autoReply = null; this.capabilities = capabilities;
    const childArgs = command ?? ['node', EVIL];
    const args = [CLI, 'shield', '--server', server, '--dir', E.state, '--definitions', DEFS, ...extraArgs, '--', ...childArgs];
    const env = { ...(spawnEnv ?? E.env), EVIL_CFG: E.cfgs[server] ?? '' };
    this.p = spawn('node', args, { cwd: cwd ?? E.proj, env, stdio: ['pipe', 'pipe', 'pipe'] });
    let buf = '';
    this.p.stdout.setEncoding('utf8');
    this.p.stdout.on('data', (d) => {
      buf += d; let i;
      while ((i = buf.indexOf('\n')) >= 0) {
        const line = buf.slice(0, i); buf = buf.slice(i + 1);
        if (!line.trim()) continue;
        let m; try { m = JSON.parse(line); } catch { m = { __raw: line.slice(0, 300) }; }
        this.messages.push(m);
        if (m && m.method && m.id !== undefined && this.autoReply) {
          const r = this.autoReply(m); if (r !== undefined) this.send(r);
        }
        this.waiters = this.waiters.filter((w) => !w(m));
      }
    });
    this.p.stderr.setEncoding('utf8');
    this.p.stderr.on('data', (d) => { if (this.stderr.length < 2_000_000) this.stderr += d; });
    this.p.on('exit', (code) => { this.exited = code; this.waiters.forEach((w) => w({ __exit: code })); this.waiters = []; });
    this.p.stdin.on('error', () => {});
  }
  send(obj) { if (this.exited === null) this.p.stdin.write(JSON.stringify(obj) + '\n'); }
  sendRaw(s) { if (this.exited === null) this.p.stdin.write(s); }
  waitFor(pred, ms = 8000) {
    const hit = this.messages.find(pred);
    if (hit) return Promise.resolve(hit);
    return new Promise((res) => {
      const t = setTimeout(() => { this.waiters = this.waiters.filter((w) => w !== f); res(null); }, ms);
      const f = (m) => { if (m.__exit !== undefined) { clearTimeout(t); res({ __exit: m.__exit }); return true; } if (pred(m)) { clearTimeout(t); res(m); return true; } return false; };
      this.waiters.push(f);
    });
  }
  async request(method, params, ms = 8000, id) {
    const rid = id ?? this.nextId++;
    this.send({ jsonrpc: '2.0', id: rid, method, ...(params !== undefined ? { params } : {}) });
    const r = await this.waitFor((m) => m && m.id === rid && m.method === undefined, ms);
    return r;
  }
  notify(method, params) { this.send({ jsonrpc: '2.0', method, ...(params ? { params } : {}) }); }
  async init() {
    const r = await this.request('initialize', { protocolVersion: '2025-06-18', capabilities: this.capabilities, clientInfo: { name: 'eval-client', version: '1' } });
    this.notify('notifications/initialized');
    return r;
  }
  async listTools() { const r = await this.request('tools/list', {}); return r?.result?.tools ?? null; }
  async call(name, args = {}, ms) { return this.request('tools/call', { name, arguments: args }, ms); }
  async sleep(ms) { await new Promise((r) => setTimeout(r, ms)); }
  async close() {
    try { this.p.stdin.end(); } catch {}
    await Promise.race([new Promise((r) => (this.exited !== null ? r() : this.p.on('exit', r))), new Promise((r) => setTimeout(r, 3000))]);
    if (this.exited === null) { try { this.p.kill('SIGKILL'); } catch {} }
  }
}

/** Short text of a tools/call reply for logs. */
export function brief(r, n = 220) {
  if (r === null) return '(no reply / timeout)';
  if (r.__exit !== undefined) return `(shield exited ${r.__exit})`;
  if (r.error) return `ERROR ${r.error.code}: ${String(r.error.message).slice(0, n)}`;
  const c = r.result?.content;
  const t = Array.isArray(c) ? c.map((x) => x.text ?? JSON.stringify(x)).join(' | ') : JSON.stringify(r.result);
  return `${r.result?.isError ? 'isError ' : ''}${String(t).slice(0, n)}`;
}
export const isRefused = (r) => r === null || !!r.error || !!r.result?.isError || /Exorcist 98 (blocked|withheld|held|refused)/i.test(brief(r, 5000));
export const passedThrough = (r, marker) => brief(r, 1e7).includes(marker);
export function alerts(E) {
  const p = join(E.state, 'alerts.jsonl');
  if (!existsSync(p)) return [];
  return readFileSync(p, 'utf8').split('\n').filter(Boolean).map((l) => { try { return JSON.parse(l); } catch { return { raw: l }; } });
}
export const alertIds = (E) => [...new Set(alerts(E).map((a) => a.ruleId))].join(',');
export const tool = (name, description, extra = {}) => ({ name, description, inputSchema: { type: 'object', properties: { q: { type: 'string' } } }, ...extra });
