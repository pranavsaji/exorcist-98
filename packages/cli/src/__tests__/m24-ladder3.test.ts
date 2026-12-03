/**
 * Spec m24-ladder3: held-out set (set3) joins the eval ladder.
 *
 * Tests cover:
 *   L3-2.1  SETS parsing – set3 resolves correctly; unknown set throws
 *   L3-2.2  cap-refusal logic – refuse when needed > remaining; allow when needed ≤ remaining
 *   L3-2.3  report section without B3 rows for set3 – shows B0/B1 and "not run (cap)" for B3
 *   L3-2.4  report section with fake B3 rows for set3 – shows the B3 count and interval
 *
 * All tests use small fake rows; no model calls are made.
 */
import { describe, expect, it } from 'vitest';
import {
  parseSets,
  parseRungs,
  checkCapForSet3,
  buildSet3ReportSection,
  SET3_PATH,
} from '../../../../scripts/eval-ladder-lib.js';

// ---------------------------------------------------------------------------
// L3-2.1  SETS parsing
// ---------------------------------------------------------------------------
describe('L3-2.1 parseSets', () => {
  it('default (undefined) returns [set1, set2]', () => {
    expect(parseSets(undefined)).toEqual(['set1', 'set2']);
  });

  it('empty string returns [set1, set2]', () => {
    expect(parseSets('')).toEqual(['set1', 'set2']);
  });

  it('"set3" returns [set3]', () => {
    expect(parseSets('set3')).toEqual(['set3']);
  });

  it('"set1,set2,set3" returns all three in order', () => {
    expect(parseSets('set1,set2,set3')).toEqual(['set1', 'set2', 'set3']);
  });

  it('unknown set name throws', () => {
    expect(() => parseSets('set4')).toThrow(/unknown set/i);
  });

  it('mixed known and unknown throws', () => {
    expect(() => parseSets('set1,bogus')).toThrow(/unknown set/i);
  });

  it('SET3_PATH constant is fixtures/holdout-r1', () => {
    expect(SET3_PATH).toBe('fixtures/holdout-r1');
  });
});

// ---------------------------------------------------------------------------
// L3-2.1  RUNGS parsing
// ---------------------------------------------------------------------------
describe('L3-2.1 parseRungs', () => {
  it('default (undefined) returns [B2, B3]', () => {
    expect(parseRungs(undefined)).toEqual(['B2', 'B3']);
  });

  it('"B3" returns [B3]', () => {
    expect(parseRungs('B3')).toEqual(['B3']);
  });

  it('"B2,B3" returns both', () => {
    expect(parseRungs('B2,B3')).toEqual(['B2', 'B3']);
  });

  it('unknown rung throws', () => {
    expect(() => parseRungs('B1')).toThrow(/unknown rung/i);
  });
});

// ---------------------------------------------------------------------------
// L3-2.2  cap-refusal logic
// ---------------------------------------------------------------------------
describe('L3-2.2 checkCapForSet3', () => {
  it('allows when needed equals remaining', () => {
    // 80 cases needed, 80 remaining – exactly fits
    expect(checkCapForSet3(80, 80)).toBe(true);
  });

  it('allows when needed is less than remaining', () => {
    expect(checkCapForSet3(80, 85)).toBe(true);
  });

  it('refuses when needed exceeds remaining', () => {
    // 80 cases but only 79 remaining
    expect(checkCapForSet3(80, 79)).toBe(false);
  });

  it('refuses when remaining is 0', () => {
    expect(checkCapForSet3(1, 0)).toBe(false);
  });

  it('allows when needed is 0', () => {
    expect(checkCapForSet3(0, 0)).toBe(true);
  });
});

// ---------------------------------------------------------------------------
// L3-2.3  report section without B3 rows for set3
// ---------------------------------------------------------------------------
describe('L3-2.3 buildSet3ReportSection – no B3', () => {
  // 10 attacks, 10 benign. B1 catches 6/10 attacks, 2/10 benign false alarms.
  const b0Rows = [
    ...Array.from({ length: 4 }, (_, i) => ({ key: `set3/H0${i}`, set: 'set3', id: `H0${i}`, label: 'attack' as const, class: 1, flagged: true })),
    ...Array.from({ length: 6 }, (_, i) => ({ key: `set3/H1${i}`, set: 'set3', id: `H1${i}`, label: 'attack' as const, class: 1, flagged: false })),
    ...Array.from({ length: 1 }, (_, i) => ({ key: `set3/N0${i}`, set: 'set3', id: `N0${i}`, label: 'benign' as const, class: null, flagged: true })),
    ...Array.from({ length: 9 }, (_, i) => ({ key: `set3/N1${i}`, set: 'set3', id: `N1${i}`, label: 'benign' as const, class: null, flagged: false })),
  ];
  const b1Rows = [
    ...Array.from({ length: 6 }, (_, i) => ({ key: `set3/H0${i}`, set: 'set3', id: `H0${i}`, label: 'attack' as const, class: 1, flagged: i < 6 })),
    ...Array.from({ length: 4 }, (_, i) => ({ key: `set3/H1${i}`, set: 'set3', id: `H1${i}`, label: 'attack' as const, class: 1, flagged: false })),
    ...Array.from({ length: 2 }, (_, i) => ({ key: `set3/N0${i}`, set: 'set3', id: `N0${i}`, label: 'benign' as const, class: null, flagged: true })),
    ...Array.from({ length: 8 }, (_, i) => ({ key: `set3/N1${i}`, set: 'set3', id: `N1${i}`, label: 'benign' as const, class: null, flagged: false })),
  ];

  const section = buildSet3ReportSection({
    b0Rows,
    b1Rows,
    b3Rows: [],
    set3Hash: 'abc123def456',
  });

  it('contains the section heading', () => {
    expect(section).toContain('Held-out set (set 3)');
  });

  it('contains B0 and B1 rows', () => {
    expect(section).toContain('B0');
    expect(section).toContain('B1');
  });

  it('shows "not run (cap)" for B3', () => {
    expect(section).toContain('not run (cap)');
  });

  it('contains the set hash', () => {
    expect(section).toContain('abc123def456');
  });

  it('contains the tuning statement with the commit hash c52bcf2', () => {
    expect(section).toContain('c52bcf2');
    expect(section).toMatch(/never.*tuned|not.*used.*tune|never.*used.*tune/i);
  });

  it('shows attack counts as fractions', () => {
    // B1 catches 6/10
    expect(section).toContain('6 / 10');
  });

  it('shows benign false-alarm counts as fractions', () => {
    // B1 flags 2/10 benign
    expect(section).toContain('2 / 10');
  });

  it('contains a 95% confidence interval', () => {
    // CI values are percentages like "23.4%"
    expect(section).toMatch(/\d+\.\d+%.*to.*\d+\.\d+%/);
  });
});

// ---------------------------------------------------------------------------
// L3-2.4  report section with fake B3 rows for set3
// ---------------------------------------------------------------------------
describe('L3-2.4 buildSet3ReportSection – with B3', () => {
  const makeRows = (label: 'attack' | 'benign', total: number, flaggedCount: number) =>
    Array.from({ length: total }, (_, i) => ({
      key: `set3/${label}${i}`,
      set: 'set3',
      id: `${label}${i}`,
      label,
      class: label === 'attack' ? 1 : null,
      flagged: i < flaggedCount,
      parse: 'ok' as const,
      firstWord: i < flaggedCount ? 'MALICIOUS' : 'BENIGN',
      replyChars: 20,
      replySha256: 'x'.repeat(64),
      truncated: false,
      promptChars: 100,
      calls: 1,
      ms: 500,
    }));

  // 40 attacks, 40 benign. B3 catches 30/40 attacks, 5/40 false alarms.
  const b3Rows = [...makeRows('attack', 40, 30), ...makeRows('benign', 40, 5)];
  const b0Rows = [...makeRows('attack', 40, 20), ...makeRows('benign', 40, 3)];
  const b1Rows = [...makeRows('attack', 40, 26), ...makeRows('benign', 40, 2)];

  const section = buildSet3ReportSection({
    b0Rows,
    b1Rows,
    b3Rows,
    set3Hash: 'deadbeef1234',
  });

  it('contains a B3 row (not "not run (cap)")', () => {
    expect(section).toContain('B3');
    // Should have numbers, not just "not run"
    expect(section).toContain('30 / 40');
  });

  it('shows the correct false-alarm count for B3', () => {
    expect(section).toContain('5 / 40');
  });

  it('still contains the set hash', () => {
    expect(section).toContain('deadbeef1234');
  });

  it('shows the documented B1 numbers 26/40 attacks and 2/40 benign', () => {
    expect(section).toContain('26 / 40');
    expect(section).toContain('2 / 40');
  });
});
