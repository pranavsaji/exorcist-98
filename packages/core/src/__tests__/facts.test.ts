import { describe, expect, it } from 'vitest';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { fromRoot } from './repo-root.js';

// docs/facts.json is the one source for every number the documents quote
// (scripts/facts.mjs). These tests fail when a document or the web copy
// disagrees with it, or when the file no longer matches the repository.
interface FactsModule {
  DOCS: string[];
  compute: (args?: string[]) => Record<string, unknown>;
  disagreements: (text: string, facts: Record<string, unknown>) => Array<{ key: string; found: string; expected: string }>;
}
const modulePath = pathToFileURL(fromRoot('scripts/facts.mjs')).href;
const load = async (): Promise<FactsModule> => (await import(/* @vite-ignore */ modulePath)) as FactsModule;
const read = (rel: string): string => readFileSync(fromRoot(rel), 'utf8');
const facts = (): Record<string, unknown> => JSON.parse(read('docs/facts.json')) as Record<string, unknown>;

describe('FACTS: one source for every number', () => {
  it('docs/facts.json matches what can be counted in the repository (run `node scripts/facts.mjs` to refresh)', async () => {
    const m = await load();
    expect(facts()).toEqual(m.compute([]));
  });

  it('lines of code are counted from the tracked source files and rounded to the nearest thousand', async () => {
    const m = (await load()) as FactsModule & { linesOfCode: () => { code: number; tests: number; total: number } };
    const l = m.linesOfCode();
    for (const n of [l.code, l.tests, l.total]) {
      expect(n % 1000).toBe(0);
      expect(n).toBeGreaterThan(10_000);
    }
    expect(Math.abs(l.total - (l.code + l.tests))).toBeLessThanOrEqual(1000);
  });

  it('the web app imports an identical copy', () => {
    expect(read('apps/web/src/lib/facts.json')).toBe(read('docs/facts.json'));
  });

  it('only passing runs are recorded: scripts/facts.mjs refuses a test report or a browser log with failures', async () => {
    const m = (await load()) as FactsModule & { fromReport: (p: string) => unknown; fromE2eLog: (p: string) => unknown };
    const dir = mkdtempSync(join(tmpdir(), 'x98-facts-test-'));
    try {
      const report = join(dir, 'r.json');
      const ok = { fullName: 'a passes', status: 'passed' };
      writeFileSync(report, JSON.stringify({ numPassedTests: 1, numFailedTests: 1, testResults: [{ assertionResults: [ok, { fullName: 'b fails', status: 'failed' }] }] }));
      expect(() => m.fromReport(report)).toThrow(/failing/);
      writeFileSync(report, JSON.stringify({ numPassedTests: 1, numFailedTests: 0, testResults: [{ assertionResults: [ok] }] }));
      expect(m.fromReport(report)).toMatchObject({ tests: 1, testFiles: 1 });
      const log = join(dir, 'e2e.log');
      writeFileSync(log, 'PASS  one\nFAIL  two\naxe violation types: 0\n');
      expect(() => m.fromE2eLog(log)).toThrow(/failing/);
      writeFileSync(log, 'PASS  one\nPASS  two\naxe violation types: 0\n');
      expect(m.fromE2eLog(log)).toEqual({ browserSteps: 2, browserAxeViolationTypes: 0 });
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });

  it('every number marked in a document equals the fact', async () => {
    const m = await load();
    const bad: string[] = [];
    for (const d of m.DOCS) for (const x of m.disagreements(read(d), facts())) bad.push(`${d}: ${x.key} says ${x.found}, facts say ${x.expected}`);
    expect(bad).toEqual([]);
  });

  it('the README, the submission text and the video script have no unmarked count of tests, definitions, specs, steering files or hooks', () => {
    const counted = /\b\d[\d,]*\+?\s+(?:[a-z-]+\s+){0,2}(?:tests|passing|properties|property-based|fast-check|definitions|signatures|specs|steering files|hooks)\b/gi;
    const bad: string[] = [];
    for (const d of ['README.md', 'docs/SUBMISSION.md', 'docs/VIDEO_SCRIPT.md', 'docs/REFERENCE.md']) {
      const text = read(d).replace(/<!--f:[^>]*-->[^]*?<!--\/f-->/g, '');
      for (const m of text.matchAll(counted)) bad.push(`${d}: "${m[0]}"`);
    }
    expect(bad).toEqual([]);
  });

  it('the documents do not repeat numbers known to be stale', () => {
    const stale = [/\b421 (?:public|real)/, /two held-out rounds/, /1,500\+/, /1%2C500/, /about 1,600/, /1,755/, /\b71 (?:fast-check|property)/, /Seventy-one/];
    const bad: string[] = [];
    for (const d of ['README.md', 'docs/SUBMISSION.md', 'docs/VIDEO_SCRIPT.md', 'docs/REFERENCE.md', 'docs/BLOG.md', 'docs/SOCIAL.md']) {
      for (const re of stale) if (re.test(read(d))) bad.push(`${d}: ${re}`);
    }
    expect(bad).toEqual([]);
  });

  it('the Haunted Repo count and the field report totals have one value', () => {
    const f = facts();
    const fr = f['fieldReport'] as { rounds: number; repos: number; round1Repos: number; round2Repos: number; round3Repos: number };
    expect(fr.rounds).toBe(3);
    expect(fr.repos).toBe(fr.round1Repos + fr.round2Repos + fr.round3Repos);
    expect(f['benchmarkAttacksCaught']).toBe(f['benchmarkAttacks']);
    expect(f['benchmarkBenignClean']).toBe(f['benchmarkBenign']);
  });
});
describe('Kiro spec counts as facts, from the evidence table docs/kiro-specs.json', () => {
  type Counts = Record<'kiroIdeSpecs' | 'kiroCliSpecs' | 'kiroSpecs' | 'kiroBuiltSpecs' | 'kiroBuiltIde' | 'kiroBuiltCli' | 'kiroPartSpecs', number>;
  const loadCounts = async (): Promise<(root?: string) => Counts> =>
    ((await load()) as FactsModule & { kiroSpecCounts: (root?: string) => Counts }).kiroSpecCounts;
  const fixture = (folders: string[], table: Record<string, { written: string; built: string; log: string }>): string => {
    const dir = mkdtempSync(join(tmpdir(), 'x98-ks-'));
    mkdirSync(join(dir, '.kiro/specs'), { recursive: true });
    for (const n of folders) mkdirSync(join(dir, '.kiro/specs', n), { recursive: true });
    writeFileSync(join(dir, '.kiro/specs', 'm20-file.md'), 'a file, not a spec folder');
    mkdirSync(join(dir, 'docs'), { recursive: true });
    writeFileSync(join(dir, 'docs/kiro-specs.json'), JSON.stringify({ specs: table }));
    return dir;
  };

  it('counts what the table says, not what a folder is called', async () => {
    const kiroSpecCounts = await loadCounts();
    const dir = fixture(['m0-a', 'm5-b', 'm17-c', 'm24-d', 'm99-e'], {
      'm0-a': { written: 'ide', built: 'kiro', log: 'x' },
      'm5-b': { written: 'outside', built: 'outside', log: 'x' },
      'm17-c': { written: 'cli', built: 'kiro', log: 'x' },
      'm24-d': { written: 'cli', built: 'part', log: 'x' },
      'm99-e': { written: 'outside', built: 'outside', log: 'x' }, // a late folder number is not Kiro's by its name
    });
    try {
      expect(kiroSpecCounts(dir)).toEqual({ kiroIdeSpecs: 1, kiroCliSpecs: 2, kiroSpecs: 3, kiroBuiltSpecs: 2, kiroBuiltIde: 1, kiroBuiltCli: 1, kiroPartSpecs: 1 });
      expect(kiroSpecCounts(join(dir, 'missing')).kiroSpecs).toBe(0);
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });

  it('refuses a folder missing from the table, an extra row, and a row built by Kiro but not written by it', async () => {
    const kiroSpecCounts = await loadCounts();
    const cases: [string[], Record<string, { written: string; built: string; log: string }>, RegExp][] = [
      [['m30-new'], {}, /missing m30-new/],
      [[], { 'm30-gone': { written: 'cli', built: 'kiro', log: 'x' } }, /extra m30-gone/],
      [['m30-x'], { 'm30-x': { written: 'outside', built: 'kiro', log: 'x' } }, /not written by Kiro/],
    ];
    for (const [folders, table, err] of cases) {
      const dir = fixture(folders, table);
      try { expect(() => kiroSpecCounts(dir)).toThrow(err); } finally { rmSync(dir, { recursive: true, force: true }); }
    }
  });

  it('docs/facts.json carries the counts and they agree with the repository', async () => {
    const kiroSpecCounts = await loadCounts();
    const f = facts();
    const c = kiroSpecCounts();
    for (const k of Object.keys(c) as (keyof Counts)[]) expect(f[k], k).toBe(c[k]);
    expect(c.kiroSpecs).toBe(c.kiroIdeSpecs + c.kiroCliSpecs);
    expect(c.kiroBuiltSpecs + c.kiroPartSpecs).toBe(c.kiroSpecs);
    expect(c.kiroSpecs).toBeLessThanOrEqual(f['specs'] as number);
  });
});
describe('m11 config tamper: documentation and record', () => {
  it('CT-21: REFERENCE.md lists EX-030 to EX-035 and INCIDENTS.md cites the primary source', () => {
    const ref = read('docs/REFERENCE.md');
    for (const id of ['EX-030', 'EX-031', 'EX-032', 'EX-033', 'EX-034', 'EX-035']) expect(ref).toContain(`| ${id} |`);
    const inc = read('docs/INCIDENTS.md');
    expect(inc).toContain('Primary source: Embrace The Red');
    expect(inc).toContain('https://embracethered.com/blog/posts/2025/aws-kiro-aribtrary-command-execution-with-indirect-prompt-injection/');
  });
  it('CT-22: KIRO_LOG.md has the m11 row and the brief lives in docs/kiro-briefs only', () => {
    expect(read('docs/KIRO_LOG.md')).toContain('m11-config-tamper');
    expect(existsSync(fromRoot('docs/kiro-briefs/TASK-config-tamper.md'))).toBe(true);
    expect(existsSync(fromRoot('TASK-config-tamper.md'))).toBe(false);
  });
});
