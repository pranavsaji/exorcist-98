import { describe, expect, it } from 'vitest';
import { readdirSync, readFileSync } from 'node:fs';
import { fromRoot } from './repo-root.js';

// m24-readme: the README's first screen, the Kiro headline, and references that must not go stale.
const read = (rel: string): string => readFileSync(fromRoot(rel), 'utf8');
const README = (): string => read('README.md');
/** The first screen: everything above "What it protects you from", which must start within the first 40 lines. */
const firstScreen = (): string => {
  const lines = README().split('\n');
  const end = lines.indexOf('## What it protects you from');
  expect(end, 'the first screen ends within 40 lines').toBeGreaterThan(0);
  expect(end).toBeLessThan(40);
  return lines.slice(0, end).join('\n');
};
const docs = (): string[] => readdirSync(fromRoot('docs')).filter((n) => n.endsWith('.md')).map((n) => `docs/${n}`);

/** Index of `needle` in `text`, failing the test with a readable message when it is missing. */
function at(text: string, needle: string): number {
  const i = text.indexOf(needle);
  expect(i, `missing: ${needle}`).toBeGreaterThanOrEqual(0);
  return i;
}

describe('RM-1 the first screen', () => {
  it('RM-1.1 holds the pitch, the problem, one install and one scan line, the three demos, the judges line and the Kiro headline, in that order', () => {
    const s = firstScreen();
    const order = [
      at(s, '# Exorcist 98'),
      at(s, '**The 90s antivirus, resurrected for AI coding agents.**'),
      at(s, 'AI coding agents obey what they read'),
      at(s, 'npx -y @exorcist-98/cli init --kiro'),
      at(s, 'npx -y @exorcist-98/cli scan .'),
      at(s, '/?demo=haunted'),
      at(s, '/?demo=rug-pull'),
      at(s, '/?open=tamper'),
      at(s, 'docs/media/rug-pull-demo.gif'),
      at(s, '(docs/JUDGES.md)'),
      at(s, '## Built with Kiro'),
    ];
    expect(order).toEqual([...order].sort((a, b) => a - b));
    // One install line for Kiro on the first screen.
    expect(s.split('init --kiro').length - 1).toBe(1);
  });

  it('RM-1.2 has no changelog list and no long feature list', () => {
    const s = firstScreen();
    for (const word of ['What changed lately', 'New in 0.', 'Ouija', 'detonation', 'canary', 'lockfile', 'Touch ID']) expect(s, word).not.toContain(word);
  });

  it('RM-1.3 keeps the sections below it in the brief order', () => {
    const heads = [...README().matchAll(/^## (.+)$/gm)].map((m) => m[1] ?? '');
    const want = ['What it protects you from', 'Measured', 'Install', 'Windows and Linux', 'Run it locally', 'Where the detail is'];
    const idx = want.map((h) => heads.indexOf(h));
    for (const [k, i] of idx.entries()) expect(i, want[k]).toBeGreaterThanOrEqual(0);
    expect(idx).toEqual([...idx].sort((a, b) => a - b));
    expect(heads.indexOf('Built with Kiro')).toBeLessThan(idx[0] ?? -1);
  });

  it('RM-1.4 the changelog list and the feature list are moved below "Where the detail is", not deleted', () => {
    const r = README();
    const detail = at(r, '## Where the detail is');
    for (const word of ['What changed lately', 'New in 0.3.3 to 0.3.9', 'New in 0.3.1', 'New in 0.3.0', 'New in 0.2.0', 'canary traps', 'a team lockfile', 'Ouija', 'detonation']) {
      expect(at(r, word), word).toBeGreaterThan(detail);
    }
  });

  it('RM-1.5 the README is at most 115 lines', () => {
    expect(README().replace(/\n$/, '').split('\n').length).toBeLessThanOrEqual(115);
  });
});

describe('RM-2 the Kiro headline', () => {
  const headline = (): string[] => {
    const s = firstScreen().split('\n');
    const i = s.indexOf('## Built with Kiro');
    return s.slice(i + 1).filter((l) => l.trim() !== '');
  };
  it('RM-2.1 is three lines', () => {
    expect(headline().length).toBe(3);
  });
  it('RM-2.2 the first line counts the Kiro specs with facts markers', () => {
    const l = headline()[0] ?? '';
    for (const k of ['kiroSpecs', 'specs', 'kiroIdeSpecs', 'kiroCliSpecs']) expect(l).toContain(`<!--f:${k}-->`);
    expect(l).toContain('Kiro IDE');
    expect(l).toContain('Kiro CLI');
    expect(l).toContain('headless');
  });
  it('RM-2.3 the second line names the attack study and the exorcise workflow', () => {
    const l = headline()[1] ?? '';
    expect(l).toContain('pre-registered');
    expect(l).toContain('`exorcise`');
  });
  it('RM-2.4 the third line says the hooks guarded Kiro, cites the two log dates and links HOW_KIRO.md', () => {
    const l = headline()[2] ?? '';
    expect(l).toContain("Exorcist 98's own hooks guarded Kiro while it built Exorcist 98");
    expect(l).toContain('2026-11-30');
    expect(l).toContain('2026-12-02');
    expect(l).toContain('(docs/KIRO_LOG.md)');
    expect(l).toContain('(docs/HOW_KIRO.md)');
  });
});

describe('RM-3 Kiro spec counts in the documents', () => {
  it('RM-3.5 the counts are facts markers, not hand-written numbers', () => {
    const handWritten = [/\b33 of (?:the )?/, /\b15 in Kiro IDE/, /\b18 in Kiro CLI/, /\b18 more in Kiro/, /\bThe first 15 were/, /\bThe next 18 were/, /most of the specs, 33/];
    const bad: string[] = [];
    for (const d of ['README.md', 'docs/SUBMISSION.md', 'docs/JUDGES.md', 'docs/BLOG.md']) {
      const t = read(d);
      for (const re of handWritten) if (re.test(t)) bad.push(`${d}: ${re}`);
      expect(t, d).toContain('<!--f:kiroSpecs-->');
    }
    expect(bad).toEqual([]);
  });
  it('RM-3.6 how-kiro.ts reads the counts from the web copy of facts.json', () => {
    const src = read('apps/web/src/lib/how-kiro.ts');
    expect(src).toMatch(/from '\.\/facts\.json'/);
    expect(src).not.toMatch(/\b33 of 44\b|\b15 in Kiro IDE\b|\b18 in Kiro CLI\b/);
  });
});

describe('RM-4 stale and movable references', () => {
  // Historical records that may name the removed command on purpose: the limitations list says it was
  // removed, the changelog and the Kiro log describe what happened when.
  // docs/REFERENCE.md was fixed outside Kiro (its on-access read timed out under load), so nothing is excluded now.
  const HOOK_BLOCKED = new Set<string>();
  const HISTORY = new Set(['docs/KNOWN_LIMITATIONS.md', 'docs/CHANGELOG.md', 'docs/KIRO_LOG.md']);
  it('RM-4.1 no current document tells the reader to run `exorcist approve session`', () => {
    const bad = ['README.md', ...docs()].filter((d) => !HISTORY.has(d) && !HOOK_BLOCKED.has(d) && /exorcist approve session/.test(read(d)));
    expect(bad).toEqual([]);
    const r = README();
    expect(r).toContain('stays refused');
  });
  it('RM-4.2 every GitHub Action line names the tag of the current version', () => {
    const version = (JSON.parse(read('packages/cli/package.json')) as { version: string }).version;
    const bad: string[] = [];
    let seen = 0;
    for (const d of ['README.md', ...docs()].filter((d) => !HOOK_BLOCKED.has(d))) {
      for (const m of read(d).matchAll(/uses: pranavsaji\/exorcist-98@([^\s`|)]+)/g)) {
        seen++;
        if (m[1] !== `v${version}`) bad.push(`${d}: @${m[1] ?? ''}`);
      }
    }
    expect(seen).toBeGreaterThan(0);
    expect(bad).toEqual([]);
  });
});
