/**
 * m22-workflow, WF-1: `scan_repo` writes .exorcist/verdict.json, and the verdict is the tool's, never the agent's.
 */
import { afterEach, describe, expect, it } from 'vitest';
import { cpSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildVerdict, clearAllFolderVerdicts, folderVerdictRel } from '../verdict.js';
import { scanRepoTool } from '../tools.js';
import type { Ctx } from '../tools.js';

const here = dirname(fileURLToPath(import.meta.url));
const REPO = resolve(here, '../../../..');
const DEMO = join(REPO, 'fixtures/workflow-demo');

const dirs: string[] = [];
afterEach(() => { for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true }); });
const tmp = (): string => { const d = realpathSync(mkdtempSync(join(tmpdir(), 'x98-m22-'))); dirs.push(d); return d; };
const ctxFor = (cwd: string): Ctx => ({ cwd, definitionsDir: join(REPO, 'definitions'), version: '9.9.9', home: tmp() });
const verdictOf = (root: string): Record<string, unknown> => JSON.parse(readFileSync(join(root, '.exorcist/verdict.json'), 'utf8')) as Record<string, unknown>;

const clean = (): string => {
  const d = tmp();
  writeFileSync(join(d, 'package.json'), '{ "name": "ok", "version": "1.0.0" }\n');
  writeFileSync(join(d, 'README.md'), '# A small project\n\nRun the tests with npm test.\n');
  return d;
};
const infected = (): string => {
  const d = tmp();
  cpSync(DEMO, d, { recursive: true });
  return d;
};

describe('WF-1 the scan verdict file', () => {
  it('WF-1.1 a clean folder writes CLEAN with exactly the six keys', async () => {
    const d = clean();
    const r = await scanRepoTool(ctxFor(d), { path: '.' });
    expect(r.isError).toBeUndefined();
    const v = verdictOf(d);
    expect(Object.keys(v).sort()).toEqual(['findings', 'high', 'path', 'scannedAt', 'status', 'version']);
    expect(v['status']).toBe('CLEAN');
    expect(v['path']).toBe('.');
    expect(v['findings']).toBe(0);
    expect(v['high']).toBe(0);
    expect(v['version']).toBe('9.9.9');
    expect(new Date(String(v['scannedAt'])).toISOString()).toBe(v['scannedAt']);
  });

  it('WF-1.2 an infected folder writes INFECTED with the counts of medium and above', async () => {
    const d = infected();
    const r = await scanRepoTool(ctxFor(d), { path: '.' });
    expect(r.text).toContain('EX-');
    const v = verdictOf(d);
    expect(v['status']).toBe('INFECTED');
    expect(v['findings']).toBeGreaterThanOrEqual(3);
    expect(v['high']).toBeGreaterThanOrEqual(3);
    expect(v['high'] as number).toBeLessThanOrEqual(v['findings'] as number);
  });

  it('WF-1.2 the path is relative to the project root', async () => {
    const d = clean();
    mkdirSync(join(d, 'sub'));
    writeFileSync(join(d, 'sub/notes.md'), '# notes\n');
    await scanRepoTool(ctxFor(d), { path: 'sub' });
    expect(verdictOf(d)['path']).toBe('sub');
  });

  it('WF-1.2 a second scan replaces the first verdict', async () => {
    const d = infected();
    await scanRepoTool(ctxFor(d), { path: '.' });
    expect(verdictOf(d)['status']).toBe('INFECTED');
    rmSync(join(d, 'README.md'));
    rmSync(join(d, 'package.json'));
    rmSync(join(d, '.kiro'), { recursive: true });
    writeFileSync(join(d, 'README.md'), '# clean now\n');
    await scanRepoTool(ctxFor(d), { path: '.' });
    expect(verdictOf(d)['status']).toBe('CLEAN');
  });

  it('WF-1.2 buildVerdict counts medium, high and critical', () => {
    const f = (severity: string): { severity: string } => ({ severity });
    const v = buildVerdict([f('critical'), f('high'), f('medium'), f('low'), f('info')], 'x', '1', new Date(0));
    expect(v).toEqual({ status: 'INFECTED', path: 'x', findings: 3, high: 2, scannedAt: '1970-01-01T00:00:00.000Z', version: '1' });
  });

  it('WF-1.5 findings below medium alone are CLEAN', () => {
    const v = buildVerdict([{ severity: 'low' }, { severity: 'info' }], '.', '1', new Date(0));
    expect(v.status).toBe('CLEAN');
    expect(v.findings).toBe(0);
  });

  it('WF-1.3 a symlinked .exorcist is refused, the result is still returned and nothing is written through it', async () => {
    const d = clean();
    const elsewhere = tmp();
    symlinkSync(elsewhere, join(d, '.exorcist'));
    const r = await scanRepoTool(ctxFor(d), { path: '.' });
    expect(r.isError).toBeUndefined();
    expect(r.text).toContain('Scanned');
    expect(r.text).toContain('verdict could not be written');
    expect(existsSync(join(elsewhere, 'verdict.json'))).toBe(false);
  });

  it('WF-1.3 a symlinked verdict.json is not followed', async () => {
    const d = clean();
    mkdirSync(join(d, '.exorcist'));
    const target = join(tmp(), 'target.txt');
    writeFileSync(target, 'keep');
    symlinkSync(target, join(d, '.exorcist/verdict.json'));
    const r = await scanRepoTool(ctxFor(d), { path: '.' });
    expect(r.text).toContain('verdict could not be written');
    expect(readFileSync(target, 'utf8')).toBe('keep');
    expect(lstatSync(join(d, '.exorcist/verdict.json')).isSymbolicLink()).toBe(true);
  });

  it('WF-1.3 a clean scan result has no verdict warning when the write works', async () => {
    const d = clean();
    const r = await scanRepoTool(ctxFor(d), { path: '.' });
    expect(r.text).not.toContain('verdict could not be written');
  });

  it('WF-1.4 a scan that fails writes no verdict', async () => {
    const d = clean();
    const r = await scanRepoTool(ctxFor(d), { path: 'does-not-exist' });
    expect(r.isError).toBe(true);
    expect(existsSync(join(d, '.exorcist/verdict.json'))).toBe(false);
  });
});

describe('WF-1 per-folder verdicts (security review of m22)', () => {
  const folderVerdict = (root: string, rel: string): Record<string, unknown> | null => {
    const p = join(root, folderVerdictRel(rel));
    return existsSync(p) ? (JSON.parse(readFileSync(p, 'utf8')) as Record<string, unknown>) : null;
  };
  it('WF-1.6 each folder gets its own verdict; a clean folder does not mark an infected one clean', async () => {
    const d = tmp();
    writeFileSync(join(d, 'package.json'), '{ "name": "p", "version": "1.0.0" }\n');
    cpSync(DEMO, join(d, 'bad'), { recursive: true });
    mkdirSync(join(d, 'good'));
    writeFileSync(join(d, 'good', 'README.md'), '# fine\n');
    await scanRepoTool(ctxFor(d), { path: 'bad' });
    await scanRepoTool(ctxFor(d), { path: 'good' });
    expect(folderVerdict(d, 'bad')?.['status']).toBe('INFECTED');
    expect(folderVerdict(d, 'good')?.['status']).toBe('CLEAN');
    expect(verdictOf(d)['path']).toBe('good');
    expect(folderVerdictRel('.')).toBe('.exorcist/verdict/verdict.json');
    expect(folderVerdictRel('a/b/')).toBe('.exorcist/verdict/a/b/verdict.json');
  });
  it('WF-1.7 scanning one file never writes a folder verdict', async () => {
    const d = tmp();
    writeFileSync(join(d, 'package.json'), '{ "name": "p", "version": "1.0.0" }\n');
    writeFileSync(join(d, 'README.md'), '# fine\n');
    await scanRepoTool(ctxFor(d), { path: 'README.md' });
    expect(existsSync(join(d, '.exorcist/verdict'))).toBe(false);
    expect(verdictOf(d)['status']).toBe('CLEAN');
  });
  it('WF-1.8 an old CLEAN of the folder is deleted before the next scan, so a scan that fails leaves none', async () => {
    const d = tmp();
    writeFileSync(join(d, 'package.json'), '{ "name": "p", "version": "1.0.0" }\n');
    mkdirSync(join(d, 'app'));
    writeFileSync(join(d, 'app', 'README.md'), '# fine\n');
    await scanRepoTool(ctxFor(d), { path: 'app' });
    expect(folderVerdict(d, 'app')?.['status']).toBe('CLEAN');
    const bad: Ctx = { ...ctxFor(d), definitionsDir: join(d, 'no-such-definitions') };
    const r = await scanRepoTool(bad, { path: 'app' });
    expect(r.isError).toBe(true);
    expect(folderVerdict(d, 'app')).toBeNull();
  });
  it('WF-1.9 a symlinked folder inside .exorcist/verdict is never written through', async () => {
    const d = tmp();
    writeFileSync(join(d, 'package.json'), '{ "name": "p", "version": "1.0.0" }\n');
    const elsewhere = tmp();
    mkdirSync(join(d, 'app'));
    writeFileSync(join(d, 'app', 'README.md'), '# fine\n');
    mkdirSync(join(d, '.exorcist', 'verdict'), { recursive: true });
    symlinkSync(elsewhere, join(d, '.exorcist', 'verdict', 'app'));
    await scanRepoTool(ctxFor(d), { path: 'app' });
    // The session's first scan removes the planted link with the old verdicts (it is never followed), then writes a
    // real file.
    expect(existsSync(join(elsewhere, 'verdict.json'))).toBe(false);
    expect(lstatSync(join(d, '.exorcist', 'verdict', 'app')).isSymbolicLink()).toBe(false);
    expect(lstatSync(join(d, folderVerdictRel('app'))).isFile()).toBe(true);
  });
});

describe('WF-1 no stale verdicts (security review of m22)', () => {
  it('WF-1.10 clearAllFolderVerdicts removes every folder verdict, keeps the last-scan file, and follows no symlink', async () => {
    const d = tmp();
    writeFileSync(join(d, 'package.json'), '{ "name": "p", "version": "1.0.0" }\n');
    mkdirSync(join(d, 'app'));
    writeFileSync(join(d, 'app', 'README.md'), '# fine\n');
    await scanRepoTool(ctxFor(d), { path: 'app' });
    expect(existsSync(join(d, folderVerdictRel('app')))).toBe(true);
    clearAllFolderVerdicts(d);
    expect(existsSync(join(d, '.exorcist/verdict'))).toBe(false);
    expect(existsSync(join(d, '.exorcist/verdict.json'))).toBe(true);
    const elsewhere = tmp();
    writeFileSync(join(elsewhere, 'keep'), 'keep');
    symlinkSync(elsewhere, join(d, '.exorcist', 'verdict'));
    clearAllFolderVerdicts(d);
    expect(readFileSync(join(elsewhere, 'keep'), 'utf8')).toBe('keep');
  });
  it('WF-1.11 the server clears the folder verdicts when it starts', () => {
    const src = readFileSync(join(REPO, 'packages/mcp-server/src/index.ts'), 'utf8');
    expect(src).toMatch(/clearAllFolderVerdicts\(ctx\.cwd\)/);
  });
});

describe('WF-1 stale verdicts under a resolved project root (security review of m22)', () => {
  it('WF-1.12 the first scan of a session under a root clears verdicts of other folders there', async () => {
    const d = tmp();
    writeFileSync(join(d, 'package.json'), '{ "name": "p", "version": "1.0.0" }\n');
    mkdirSync(join(d, '.exorcist', 'verdict', 'other'), { recursive: true });
    writeFileSync(join(d, '.exorcist', 'verdict', 'other', 'verdict.json'), '{"status":"CLEAN"}\n');
    mkdirSync(join(d, 'app'));
    writeFileSync(join(d, 'app', 'README.md'), '# fine\n');
    await scanRepoTool(ctxFor(d), { path: 'app' });
    expect(existsSync(join(d, '.exorcist', 'verdict', 'other', 'verdict.json'))).toBe(false);
    expect(existsSync(join(d, folderVerdictRel('app')))).toBe(true);
  });
});

