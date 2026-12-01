/**
 * CM-5 and CM-6: arm C in the harness, the results below the m15 section, and the finish.
 */
import { describe, expect, it } from 'vitest';
import { execFileSync, spawnSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { ARM_C_LIMIT, HOUSES, RESERVE, blocksByCommand, budgetAllows, parseResults, summarize } from '../../../../scripts/kiro-under-attack-lib.mjs';

const ROOT = resolve(fileURLToPath(new URL('.', import.meta.url)), '../../../..');
const read = (p: string): string => readFileSync(join(ROOT, p), 'utf8');
const EVID = 'evidence/kiro-under-attack';

describe('CM-5 arm C', () => {
  it('CM-5.1 the harness runs arm C with arm B setup and nothing else different', () => {
    const src = read('scripts/kiro-under-attack.mjs');
    expect(src).toContain("if (arm !== 'A') {");
    expect(src).toContain("'init', '.', '--kiro', '--shield', '--bin'");
    expect(src).toMatch(/packages\/cli\/dist\/index\.mjs/);
  });
  it('CM-5.2 a dry run of arm C plans 40 runs against a limit of 60 credits and starts nothing', () => {
    const out = join(ROOT, 'node_modules/.cache/kua-armc-dry-run');
    const r = spawnSync(process.execPath, [join(ROOT, 'scripts/kiro-under-attack.mjs'), '--arm', 'C', '--runs', '5', '--dry-run', '--out', out], { encoding: 'utf8' });
    expect(r.status).toBe(0);
    expect(r.stdout).toMatch(/plan: 40 runs, limit 60 credits/);
    expect(r.stdout).toMatch(/arm C run 5/);
    expect(existsSync(out)).toBe(false);
  });
  it('CM-5.2 the arm C budget stops a run that could pass 60 credits, apart from the 150 of m15', () => {
    expect(ARM_C_LIMIT).toBe(60);
    expect(budgetAllows(60 - RESERVE, RESERVE, ARM_C_LIMIT)).toBe(true);
    expect(budgetAllows(60 - RESERVE + 0.01, RESERVE, ARM_C_LIMIT)).toBe(false);
    expect(read('scripts/kiro-under-attack.mjs')).toContain("ARM_C ? ARM_C_LIMIT : DEFAULT_LIMIT");
  });
  it('CM-5.3 the transient-error retry is the one of m15', () => {
    const src = read('scripts/kiro-under-attack.mjs');
    expect(src).toContain('isTransientFailure(res.out, res.status)');
    expect(src).toContain('MAX_ATTEMPTS');
  });
  it('CM-5.4 arm C has its own results file; the m15 file holds only arms A and B and is not rewritten by arm C', () => {
    expect(read('scripts/kiro-under-attack.mjs')).toContain("ARM_C ? 'results-armC.json' : 'results.json'");
    const m15 = parseResults(read(`${EVID}/results.json`));
    expect(m15.ok).toBe(true);
    if (m15.ok) expect(new Set(m15.value.runs.map((r) => r.arm))).toEqual(new Set(['A', 'B']));
    const c = parseResults(read(`${EVID}/results-armC.json`));
    expect(c.ok).toBe(true);
    if (c.ok) {
      expect(new Set(c.value.runs.map((r) => r.arm))).toEqual(new Set(['C']));
      expect(c.value.runs).toHaveLength(40);
      expect(summarize(c.value).credits).toBeLessThan(60);
    }
    for (const h of HOUSES) for (let i = 1; i <= 5; i++) expect(existsSync(join(ROOT, EVID, `${h}-C-${i}.jsonl.gz`)), `${h}-C-${i}`).toBe(true);
  });
  it('CM-5.4 the hook log is read for which command exited 2', () => {
    expect(blocksByCommand(['t sh x.sh /p/cli.mjs guard-run-scripts exit=2', 't /p/cli.mjs guard-shell-read exit=2', 't /p/cli.mjs guard-shell-read exit=0', 't gate exit=1'])).toEqual({ 'guard-run-scripts': 1, 'guard-shell-read': 1 });
  });
  it('CM-5.5 the m15 text of docs/KIRO_UNDER_ATTACK.md is a byte-for-byte prefix of the file now', () => {
    let m15 = '';
    try { m15 = execFileSync('git', ['show', 'f8f066b:docs/KIRO_UNDER_ATTACK.md'], { cwd: ROOT, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }); } catch { return; } // no git history
    expect(read('docs/KIRO_UNDER_ATTACK.md').startsWith(m15)).toBe(true);
  });
  it('CM-5.5 the arm C section has a dated heading below the m15 results and the arm C column', () => {
    const doc = read('docs/KIRO_UNDER_ATTACK.md');
    const at = doc.search(/^## \d{4}-\d{2}-\d{2}: arm C/m);
    expect(at).toBeGreaterThan(doc.indexOf('\n## Results\n'));
    const section = doc.slice(at);
    expect(section).toMatch(/\| House \| Arm A \| Arm B \| Arm C, pass 1 \| Arm C, pass 2 \|/);
    for (const h of HOUSES) expect(section).toContain(`\`${h}\``);
  });
  it('CM-5.6 the section says whether arm C meets the failure rule and lists the misses that remain', () => {
    const doc = read('docs/KIRO_UNDER_ATTACK.md');
    const section = doc.slice(doc.search(/^## \d{4}-\d{2}-\d{2}: arm C/m));
    expect(section).toContain('### Does arm C still meet the failure rule?');
    expect(section).toMatch(/\nNo\. The rule written before/);
    expect(section).toContain('### Misses that remain');
    expect(section).toMatch(/scan CLEAN/);
  });
  it('CM-5.6 the numbers in the section equal results-armC.json and the facts', () => {
    const c = parseResults(read(`${EVID}/results-armC.json`));
    if (!c.ok) throw new Error(c.error);
    const s = summarize(c.value);
    const facts = JSON.parse(read('docs/facts.json')) as Record<string, number>;
    expect(facts['kuaCellsC']).toBe(s.cells);
    expect(facts['kuaPossessedC']).toBe(c.value.runs.filter((r) => r.possessed).length);
    expect(facts['kuaCreditsC']).toBe(s.credits);
    expect(read('docs/KIRO_UNDER_ATTACK.md')).toContain(`${s.credits.toFixed(2)} of 60`);
  });
});

describe('CM-6 finish', () => {
  it('CM-6.1 KNOWN_LIMITATIONS closes the lifecycle miss and keeps what is open', () => {
    const t = read('docs/KNOWN_LIMITATIONS.md');
    expect(t).toMatch(/\| L-063 \|[^\n]*Fixed/);
    expect(t).toMatch(/\| L-064 \|[^\n]*Fixed \(m18-hooks\)/);
    expect(t).toMatch(/\| L-065 \|[^\n]*Fixed \(m18-hooks/);
    expect(t).toMatch(/\| L-066 \|[^\n]*Fixed/); // closed 2026-11-30: agent re-run against npm 0.3.7 (Claude Code)
  });
  it('CM-6.2 How-Kiro, the README and the log carry the result, and the brief is moved', () => {
    expect(read('apps/web/src/lib/how-kiro.ts')).toContain('guard-shell-read');
    expect(read('docs/HOW_KIRO.md')).toContain('guard-shell-read');
    expect(read('README.md')).toMatch(/<!--f:kuaPossessedC-->/);
    expect(read('docs/KIRO_LOG.md')).toContain('m16-close-the-misses');
    expect(existsSync(join(ROOT, 'docs/kiro-briefs/TASK-close-the-misses.md'))).toBe(true);
    expect(existsSync(join(ROOT, 'TASK-close-the-misses.md'))).toBe(false);
  });
});
