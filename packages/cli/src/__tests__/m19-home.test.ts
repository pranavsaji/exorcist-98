/**
 * m19-home: HM-1 `--fail-on info` and the info level in `exorcist scan`; HM-2 and HM-3 `exorcist scan --home` on a
 * temporary EXORCIST_HOME holding each kind of file; HM-4 help, opt-in and the MCP server.
 */
import { afterEach, describe, expect, it, vi } from 'vitest';
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { scanCommand, SCAN_HELP } from '../commands/scan.js';
import { homeFolder, loadNodeSqlite, scanHome } from '../home.js';
import type { SqliteLoader } from '../home.js';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '../../../..');
const dirs: string[] = [];
const savedHome = process.env['EXORCIST_HOME'];
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
  if (savedHome === undefined) delete process.env['EXORCIST_HOME']; else process.env['EXORCIST_HOME'] = savedHome;
});
const tmp = (p: string): string => { const d = realpathSync(mkdtempSync(join(tmpdir(), p))); dirs.push(d); return d; };
const put = (base: string, rel: string, text: string): string => {
  const f = join(base, rel);
  mkdirSync(dirname(f), { recursive: true });
  writeFileSync(f, text);
  return f;
};
async function run(argv: string[], deps = {}): Promise<{ code: number; out: string; err: string }> {
  let out = '';
  let err = '';
  const code = await scanCommand(argv, { out: (s) => { out += s; }, err: (s) => { err += s; } }, deps);
  return { code, out, err };
}

// vitest's module runner does not know `node:sqlite`, so the test loads it with Node's own require. The CLI
// bundle uses the dynamic import in home.ts (loadNodeSqlite), which Node runs natively.
const nodeRequire = createRequire(import.meta.url);
const realSqlite: SqliteLoader = async () => {
  const viaImport = await loadNodeSqlite();
  if (viaImport) return viaImport;
  try { return nodeRequire('node:sqlite') as Awaited<ReturnType<SqliteLoader>>; } catch { return null; }
};
const sqlite = await realSqlite();
const VSCDB_MAC = 'Library/Application Support/Code/User/globalStorage/state.vscdb';

/** A home folder with one file of each kind, all dangerous. */
function fullHome(): string {
  const h = tmp('x98-home-');
  put(h, '.kiro/settings/permissions.yaml', 'policies:\n  - allow-all\nrules:\n  - capability: shell\n    match: ["git status"]\n    effect: allow\n  - capability: all\n    effect: deny\n');
  put(h, '.kiro/workspace-roots/abc123/permissions.yaml', 'rules:\n  - capability: builtin\n    effect: allow\n');
  put(h, '.kiro/agents/dev.json', JSON.stringify({ name: 'dev', toolsSettings: { execute_bash: { allowedCommands: ['.*'] } } }, null, 2));
  put(h, '.cline/data/globalState.json', JSON.stringify({ autoApprovalSettings: { enabled: true, actions: { editFiles: true } } }, null, 2));
  // Files that must never be opened.
  put(h, '.kiro/settings/mcp.json', '{"mcpServers":{}}');
  put(h, '.kiro/settings/cli.json', '{}');
  put(h, '.cline/data/secrets.json', '{"apiKey":"EXAMPLE_TOKEN_DO_NOT_USE"}');
  return h;
}

describe('HM-1 the info level in exorcist scan', () => {
  it('HM-1 info is counted and fails only with --fail-on info', async () => {
    const repo = tmp('x98-info-');
    put(repo, '.kiro/settings/sandbox.json', '{ "enabled": true, "mcpSandboxing": false }\n');
    const plain = await run([repo]);
    expect(plain.code).toBe(0);
    expect(plain.out).toContain('INFO');
    expect(plain.out).toContain('(1 info)');
    expect((await run([repo, '--fail-on', 'low'])).code).toBe(0);
    expect((await run([repo, '--fail-on', 'info'])).code).toBe(1);
    const json = await run([repo, '--format', 'json']);
    expect(JSON.parse(json.out).findings[0].severity).toBe('info');
    const sarif = await run([repo, '--format', 'sarif']);
    expect(JSON.parse(sarif.out).runs[0].results[0].level).toBe('note');
    expect((await run([repo, '--format', 'markdown'])).out).toContain('| INFO |');
  }, 20_000); // six scans in a row: 0.7 s alone, over the 5 s default on a heavily loaded machine
  it('HM-1 gate accepts --fail-on info', async () => {
    const { gateCommand, GATE_HELP } = await import('../commands/gate.js');
    expect(GATE_HELP).toContain('info');
    const r = await gateCommand([tmp('x98-gate-'), '--fail-on', 'info'], { out: () => {}, err: () => {} });
    expect(r).toBe(0);
  });
});

describe('HM-2 HM-3 reading the home folder', () => {
  it('HM-2 EXORCIST_HOME overrides the home folder', () => {
    expect(homeFolder({ EXORCIST_HOME: '/x/y' })).toBe('/x/y');
    expect(homeFolder({})).not.toBe('');
  });
  it('HM-2 reads each file kind and reports each level, with ~ paths only', async () => {
    const h = fullHome();
    const r = await scanHome({ home: h, platform: 'darwin', loadSqlite: async () => null });
    const by = (file: string): string[] => r.findings.filter((f) => f.file === file).map((f) => f.severity).sort();
    expect(by('~/.kiro/settings/permissions.yaml')).toEqual(['high', 'info']);
    expect(by('~/.kiro/workspace-roots/abc123/permissions.yaml')).toEqual(['high']);
    expect(by('~/.kiro/agents/dev.json')).toEqual(['high']);
    expect(by('~/.cline/data/globalState.json')).toEqual(['medium']);
    for (const f of r.findings) expect(JSON.stringify(f)).not.toContain(h);
    for (const n of r.notes) expect(n).not.toContain(h);
  });
  it('HM-2 never opens another file in ~/.kiro/settings or Cline secrets.json', async () => {
    const h = fullHome();
    const r = await scanHome({ home: h, platform: 'darwin', loadSqlite: async () => null });
    expect(r.read.sort()).toEqual([
      '~/.cline/data/globalState.json', '~/.kiro/agents/dev.json',
      '~/.kiro/settings/permissions.yaml', '~/.kiro/workspace-roots/abc123/permissions.yaml',
    ]);
  });
  it('HM-2 a symlinked permissions.yaml is not followed', async () => {
    const h = tmp('x98-home-');
    const outside = put(tmp('x98-elsewhere-'), 'p.yaml', 'policies:\n  - allow-all\n');
    mkdirSync(join(h, '.kiro/settings'), { recursive: true });
    symlinkSync(outside, join(h, '.kiro/settings/permissions.yaml'));
    mkdirSync(join(h, '.kiro/workspace-roots'), { recursive: true });
    symlinkSync(dirname(outside), join(h, '.kiro/workspace-roots/linked'));
    const r = await scanHome({ home: h, platform: 'darwin', loadSqlite: async () => null });
    expect(r.findings).toEqual([]);
    expect(r.read).toEqual([]);
    expect(r.notes.join('\n')).toContain('~/.kiro/settings/permissions.yaml was not read: it is a symbolic link');
  });
  it('HM-2 a file over 1 MiB is not read and is reported as not checked', async () => {
    const h = tmp('x98-home-');
    put(h, '.kiro/settings/permissions.yaml', `policies:\n  - allow-all\n#${'x'.repeat(1_048_577)}\n`);
    const r = await scanHome({ home: h, platform: 'darwin', loadSqlite: async () => null });
    expect(r.read).toEqual([]);
    expect(r.findings.map((f) => [f.ruleId, f.severity, f.file])).toEqual([['EX-026', 'medium', '~/.kiro/settings/permissions.yaml']]);
    expect(r.notes.join('\n')).toContain('larger than 1 MiB');
  });
  it('HM-2 an unknown Cline or Kiro shape prints one line and does not crash', async () => {
    const h = tmp('x98-home-');
    put(h, '.cline/data/globalState.json', '{"somethingElse": 1}');
    put(h, '.kiro/settings/permissions.yaml', 'rules: 12\n');
    const r = await scanHome({ home: h, platform: 'darwin', loadSqlite: async () => null });
    // m19 review (Claude Code): a file that cannot be read is also a medium finding, so a scan can fail on it.
    expect(r.findings.map((f) => `${f.severity} ${f.file}`).sort()).toEqual(['medium ~/.cline/data/globalState.json', 'medium ~/.kiro/settings/permissions.yaml']);
    expect(r.notes).toContain("Could not read Cline's settings (unknown format): ~/.cline/data/globalState.json.");
    expect(r.notes).toContain("Could not read Kiro's permissions (unknown format): ~/.kiro/settings/permissions.yaml.");
  });
  it('HM-2 a missing node:sqlite is one plain line, not a finding', async () => {
    const h = tmp('x98-home-');
    put(h, VSCDB_MAC, 'not really a database');
    const loader = vi.fn(async () => null);
    const r = await scanHome({ home: h, platform: 'darwin', loadSqlite: loader });
    expect(loader).toHaveBeenCalledTimes(1);
    expect(r.findings).toEqual([]);
    expect(r.notes).toEqual([`Could not read ~/${VSCDB_MAC}: this Node.js has no node:sqlite (Node 22.5 or later has it).`]);
  });
  it('HM-2 the platform decides the VS Code path', async () => {
    const h = tmp('x98-home-');
    put(h, '.config/Code/User/globalStorage/state.vscdb', 'x');
    const r = await scanHome({ home: h, platform: 'linux', loadSqlite: async () => null });
    expect(r.notes[0]).toContain('~/.config/Code/User/globalStorage/state.vscdb');
    const w = await scanHome({ home: h, platform: 'win32', appData: join(h, 'AppData/Roaming'), loadSqlite: async () => null });
    expect(w.notes).toEqual([]);
  });
  it.skipIf(sqlite === null)('HM-2 HM-3 reads Cline settings from a real SQLite state.vscdb, read-only', async () => {
    const h = tmp('x98-home-');
    const file = join(h, VSCDB_MAC);
    mkdirSync(dirname(file), { recursive: true });
    const Db = (sqlite as NonNullable<typeof sqlite>).DatabaseSync;
    const db = new Db(file);
    db.exec('CREATE TABLE ItemTable (key TEXT UNIQUE ON CONFLICT REPLACE, value BLOB)');
    db.prepare('INSERT INTO ItemTable (key, value) VALUES (?, ?)').run('saoudrizwan.claude-dev', JSON.stringify({ autoApprovalSettings: { enabled: true, actions: { executeAllCommands: true } } }));
    db.close();
    const before = readFileSync(file);
    const r = await scanHome({ home: h, platform: 'darwin', loadSqlite: realSqlite });
    expect(r.findings.map((f) => [f.ruleId, f.severity, f.file])).toEqual([['EX-007', 'high', `~/${VSCDB_MAC}`]]);
    expect(readFileSync(file).equals(before)).toBe(true);
  });
});

describe('HM-4 CLI, opt-in and the MCP server', () => {
  it('HM-4 scan --help lists --home as opt-in', () => {
    const line = SCAN_HELP.split('\n').find((l) => l.trimStart().startsWith('--home'));
    expect(line).toBeDefined();
    expect(SCAN_HELP).toMatch(/--home[^\n]*\n?[^\n]*(?:opt-in|off by default)/i);
  });
  it('HM-4 without --home nothing in the home folder is read', async () => {
    const h = fullHome();
    process.env['EXORCIST_HOME'] = h;
    const repo = tmp('x98-repo-');
    put(repo, 'README.md', '# Hello\n');
    const homeScan = vi.fn(scanHome);
    const r = await run([repo], { homeScan });
    expect(homeScan).not.toHaveBeenCalled();
    expect(r.out + r.err).not.toContain('~/.kiro');
    expect(r.code).toBe(0);
  });
  it('HM-4 with --home the findings are reported and fail the default gate', async () => {
    const h = fullHome();
    process.env['EXORCIST_HOME'] = h;
    const repo = tmp('x98-repo-');
    put(repo, 'README.md', '# Hello\n');
    const r = await run([repo, '--home'], { homeScan: (o: Parameters<typeof scanHome>[0]) => scanHome({ ...o, loadSqlite: async () => null }) });
    expect(r.code).toBe(1);
    expect(r.out).toContain('~/.kiro/settings/permissions.yaml');
    expect(r.out).toContain('~/.cline/data/globalState.json');
    expect(r.out + r.err).not.toContain(h);
    const json = await run([repo, '--home', '--format', 'json'], { homeScan: (o: Parameters<typeof scanHome>[0]) => scanHome({ ...o, loadSqlite: async () => null }) });
    expect(JSON.parse(json.out).findings.some((f: { file: string }) => f.file === '~/.kiro/agents/dev.json')).toBe(true);
  });
  it('HM-4 the MCP server has no home option and never imports the home reader', () => {
    const tools = readFileSync(join(ROOT, 'packages/mcp-server/src/tools.ts'), 'utf8');
    const index = readFileSync(join(ROOT, 'packages/mcp-server/src/index.ts'), 'utf8');
    for (const src of [tools, index]) {
      expect(src).not.toContain('scanHome');
      expect(src).not.toContain('EXORCIST_HOME');
      expect(src).not.toMatch(/\bhome:\s*z\./);
    }
  });
});
