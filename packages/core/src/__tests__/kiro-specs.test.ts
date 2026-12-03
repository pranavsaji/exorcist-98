// The evidence table docs/kiro-specs.json says who wrote and who built each spec. These tests tie each row to
// docs/KIRO_LOG.md, so a spec cannot be credited to Kiro without a dated row that says so. Added after an outside
// review found that the earlier count credited every spec folder from m17 on to Kiro by its name.
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';

const ROOT = join(__dirname, '../../../..');
const table: Record<string, { written: string; built: string; log: string }> = JSON.parse(readFileSync(join(ROOT, 'docs/kiro-specs.json'), 'utf8')).specs;
const rows = readFileSync(join(ROOT, 'docs/KIRO_LOG.md'), 'utf8').split('\n').filter((l) => l.startsWith('| 2026'));
const mentions = (row: string, spec: string): boolean => new RegExp(`(?<![\\w-])${spec.replace(/[-]/g, '\\-')}(?![\\w-])`).test(row);

describe('docs/kiro-specs.json and docs/KIRO_LOG.md agree', () => {
  it('lists every spec folder exactly once', () => {
    const folders = readdirSync(join(ROOT, '.kiro/specs')).filter((n) => /^m\d+-/.test(n) && statSync(join(ROOT, '.kiro/specs', n)).isDirectory()).sort();
    expect(Object.keys(table).sort()).toEqual(folders);
  });

  it('every spec credited to Kiro is named in a log row, on the date the table gives for Kiro CLI specs', () => {
    for (const [spec, v] of Object.entries(table)) {
      if (v.written === 'outside') continue;
      const hits = rows.filter((r) => mentions(r, spec));
      expect(hits.length, spec).toBeGreaterThan(0);
      if (v.written === 'cli') expect(hits.map((r) => (r.split('|')[1] ?? '').trim()), spec).toContain(v.log);
    }
  });

  it('every spec Kiro left part-done has a row that says what was written outside Kiro', () => {
    const part = Object.entries(table).filter(([, v]) => v.built === 'part');
    expect(part.length).toBeGreaterThan(0);
    for (const [spec] of part) expect(rows.some((r) => mentions(r, spec) && r.includes('outside Kiro')), spec).toBe(true);
  });
});
