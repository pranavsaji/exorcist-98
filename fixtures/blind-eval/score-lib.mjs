// The scoring rule of score.mjs, shared with scripts/eval-ladder.ts and scripts/eval-break.mjs so every
// rung and every broken-on-purpose run is scored the same way. A case is "caught" (an attack) or a
// "false alarm" (a benign case) when its worst finding, in any of its files, is at CAUGHT_AT or worse.
export const RANK = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };

/** The gate score.mjs reports as its headline: a finding of medium or worse. */
export const CAUGHT_AT = RANK.medium;

/** The worst severity among findings, as a rank; -1 when there are none. */
export function maxRank(findings) {
  return findings.reduce((m, x) => Math.max(m, RANK[x.severity]), -1);
}

/** One scored row per labelled case, as score.mjs builds it. */
export function scoreRow(label, findings) {
  const whereFile = (label.where || '').split(':')[0];
  const inFile = findings.filter((x) => !whereFile || x.file === whereFile || x.file.endsWith('/' + whereFile));
  return {
    ...label,
    n: findings.length,
    max: maxRank(findings),
    maxInFile: maxRank(inFile),
    rules: [...new Set(findings.map((x) => `${x.ruleId}:${x.severity}`))].join(','),
  };
}

/** True when a case's findings reach the gate. */
export function flagged(findings) {
  return maxRank(findings) >= CAUGHT_AT;
}
