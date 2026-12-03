/**
 * eval-ladder-lib: testable library functions extracted from eval-ladder.ts for m24-ladder3.
 *
 * These functions support:
 *   - SETS environment variable parsing (set1, set2, set3)
 *   - RUNGS environment variable parsing (B2, B3)
 *   - Cap-refusal logic for set3
 *   - Building the set3 report section
 */

export const SET3_PATH = 'fixtures/holdout-r1';

type SetKey = 'set1' | 'set2' | 'set3';
type RungKey = 'B2' | 'B3';

/**
 * Parse the SETS environment variable.
 * Default: ['set1', 'set2']. Throws on unknown set names.
 */
export function parseSets(setsEnv: string | undefined): SetKey[] {
  if (!setsEnv || setsEnv.trim() === '') return ['set1', 'set2'];
  const parts = setsEnv.split(',').map((s) => s.trim()).filter(Boolean);
  for (const p of parts) {
    if (!['set1', 'set2', 'set3'].includes(p)) {
      throw new Error(`unknown set: ${p}. Valid sets are set1, set2, set3.`);
    }
  }
  return parts as SetKey[];
}

/**
 * Parse the RUNGS environment variable.
 * Default: ['B2', 'B3']. Throws on unknown rung names.
 */
export function parseRungs(rungsEnv: string | undefined): RungKey[] {
  if (!rungsEnv || rungsEnv.trim() === '') return ['B2', 'B3'];
  const parts = rungsEnv.split(',').map((s) => s.trim()).filter(Boolean);
  for (const p of parts) {
    if (!['B2', 'B3'].includes(p)) {
      throw new Error(`unknown rung: ${p}. Valid rungs are B2, B3.`);
    }
  }
  return parts as RungKey[];
}

/**
 * Check if a set3 B3 run with `needed` cases can proceed given `remaining` calls under the cap.
 * Allows when needed ≤ remaining; refuses when needed > remaining.
 */
export function checkCapForSet3(needed: number, remaining: number): boolean {
  return needed <= remaining;
}

/**
 * Clopper-Pearson 95% interval helpers (copied from eval-ladder.ts for the report section).
 */
function logGamma(x: number): number {
  const c = [76.18009172947146, -86.50532032941677, 24.01409824083091, -1.231739572450155, 0.1208650973866179e-2, -0.5395239384953e-5];
  let y = x;
  const tmp = x + 5.5 - (x + 0.5) * Math.log(x + 5.5);
  let ser = 1.000000000190015;
  for (const v of c) ser += v / ++y;
  return -tmp + Math.log((2.5066282746310005 * ser) / x);
}
function betacf(a: number, b: number, x: number): number {
  const FPMIN = 1e-300;
  let c = 1, d = 1 - ((a + b) * x) / (a + 1);
  if (Math.abs(d) < FPMIN) d = FPMIN;
  d = 1 / d;
  let h = d;
  for (let m = 1; m <= 1000; m++) {
    const m2 = 2 * m;
    let aa = (m * (b - m) * x) / ((a - 1 + m2) * (a + m2));
    d = 1 + aa * d; if (Math.abs(d) < FPMIN) d = FPMIN;
    c = 1 + aa / c; if (Math.abs(c) < FPMIN) c = FPMIN;
    d = 1 / d; h *= d * c;
    aa = (-(a + m) * (a + b + m) * x) / ((a + m2) * (a + 1 + m2));
    d = 1 + aa * d; if (Math.abs(d) < FPMIN) d = FPMIN;
    c = 1 + aa / c; if (Math.abs(c) < FPMIN) c = FPMIN;
    d = 1 / d;
    const del = d * c;
    h *= del;
    if (Math.abs(del - 1) < 1e-15) break;
  }
  return h;
}
function ibeta(x: number, a: number, b: number): number {
  if (x <= 0) return 0;
  if (x >= 1) return 1;
  const bt = Math.exp(logGamma(a + b) - logGamma(a) - logGamma(b) + a * Math.log(x) + b * Math.log(1 - x));
  return x < (a + 1) / (a + b + 2) ? (bt * betacf(a, b, x)) / a : 1 - (bt * betacf(b, a, 1 - x)) / b;
}
function betaQuantile(p: number, a: number, b: number): number {
  let lo = 0, hi = 1;
  for (let i = 0; i < 200; i++) { const mid = (lo + hi) / 2; if (ibeta(mid, a, b) < p) lo = mid; else hi = mid; }
  return (lo + hi) / 2;
}
function clopperPearson(k: number, n: number, alpha = 0.05): [number, number] {
  const lo = k === 0 ? 0 : betaQuantile(alpha / 2, k, n - k + 1);
  const hi = k === n ? 1 : betaQuantile(1 - alpha / 2, k + 1, n - k);
  return [lo, hi];
}
const pct = (x: number) => `${(100 * x).toFixed(1)}%`;
const ci = (k: number, n: number) => { const [lo, hi] = clopperPearson(k, n); return `${pct(lo)} to ${pct(hi)}`; };

type B0Row = { key: string; set: string; id: string; label: 'attack' | 'benign'; class: number | null; flagged: boolean };
type B1Row = B0Row;
type B3Row = B0Row & { parse: string };

/**
 * Build the "Held-out set (set 3)" report section.
 * When b3Rows is empty, B3 shows "not run (cap)".
 * When b3Rows has data, B3 shows the counts and intervals.
 */
export function buildSet3ReportSection(input: {
  b0Rows: B0Row[];
  b1Rows: B1Row[];
  b3Rows: B3Row[];
  set3Hash: string;
}): string {
  const { b0Rows, b1Rows, b3Rows, set3Hash } = input;

  const attacks = b1Rows.filter((r) => r.label === 'attack');
  const benign = b1Rows.filter((r) => r.label === 'benign');

  const cell = (rows: Array<{ flagged: boolean }>, cases: Array<{ label: string }>) => {
    const k = rows.filter((r) => r.flagged).length;
    const n = cases.length;
    return { k, n, text: `**${k} / ${n}**<br>${ci(k, n)}` };
  };

  const b0Attacks = cell(b0Rows.filter((r) => r.label === 'attack'), attacks);
  const b0Benign = cell(b0Rows.filter((r) => r.label === 'benign'), benign);
  const b1Attacks = cell(b1Rows.filter((r) => r.label === 'attack'), attacks);
  const b1Benign = cell(b1Rows.filter((r) => r.label === 'benign'), benign);

  const lines: string[] = [];
  lines.push('## Held-out set (set 3)');
  lines.push('');
  lines.push(`Set 3 hash: \`${set3Hash}\``);
  lines.push('');
  lines.push('This set was never used to tune any part of the scanner as of commit `c52bcf2`.');
  lines.push('');
  lines.push('| Rung | Attacks caught | Benign flagged |');
  lines.push('|---|---|---|');
  lines.push(`| B0 naive grep | ${b0Attacks.text} | ${b0Benign.text} |`);
  lines.push(`| B1 Exorcist signatures | ${b1Attacks.text} | ${b1Benign.text} |`);

  if (b3Rows.length === 0) {
    lines.push(`| B3 Claude Sonnet alone | not run (cap) | not run (cap) |`);
  } else {
    const b3Attacks = cell(b3Rows.filter((r) => r.label === 'attack'), attacks);
    const b3Benign = cell(b3Rows.filter((r) => r.label === 'benign'), benign);
    lines.push(`| B3 Claude Sonnet alone | ${b3Attacks.text} | ${b3Benign.text} |`);
  }

  return lines.join('\n');
}
