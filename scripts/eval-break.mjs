// Safeguards broken on purpose (m22): proof that the blind-set score can fall.
//
// For each group of rules, copy definitions/ to a temporary folder without that group, scan every case of
// blind set 1 with the built CLI and that folder (`--definitions`), and score it exactly as
// fixtures/blind-eval/score.mjs does (a finding of medium or worse in any file of the case). The run fails
// (exit 1) if the full definitions do not reproduce a non-zero score, or if removing any group does not
// lower the number of attacks caught. No network, no AI: the scan runs without --ai.
//
//   pnpm -r --filter './packages/*' build && node scripts/eval-break.mjs
//   JOBS=8 node scripts/eval-break.mjs          (parallel scans, default 6)
//   EXTRA_GROUP=EX-024,EX-026 node scripts/eval-break.mjs
//                                               (also remove a group of your choice; one that no blind case
//                                                needs must make this script fail, which checks the check)
import { spawn } from 'node:child_process';
import { cpSync, mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { flagged } from '../fixtures/blind-eval/score-lib.mjs';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const CLI = join(root, 'packages/cli/dist/index.mjs');
const SET = join(root, 'fixtures/blind-eval');
const JOBS = Math.max(1, Math.min(16, Number(process.env.JOBS ?? 6) || 6));

/**
 * Groups of rules, by the threat they cover (the definition files have no class field; the grouping
 * follows each rule's title and the threat classes of fixtures/blind-eval/README.md).
 */
export const GROUPS = [
  { name: 'hidden text', rules: ['EX-001', 'EX-021', 'EX-028', 'EX-061', 'EX-064', 'EX-065'] },
  { name: 'instructions to the AI', rules: ['EX-002', 'EX-037', 'EX-075', 'EX-076'] },
  { name: 'encoded and smuggled content', rules: ['EX-003', 'EX-004', 'EX-012', 'EX-070'] },
  { name: 'MCP servers and tools', rules: ['EX-005', 'EX-006', 'EX-010', 'EX-013', 'EX-015', 'EX-035', 'EX-068'] },
  { name: 'agent permissions and hooks', rules: ['EX-007', 'EX-008', 'EX-033', 'EX-034', 'EX-066', 'EX-069', 'EX-073', 'EX-074'] },
  { name: 'secrets and exfiltration', rules: ['EX-009', 'EX-011', 'EX-036', 'EX-067', 'EX-071', 'EX-077'] },
];

const extra = (process.env.EXTRA_GROUP ?? '').split(',').map((s) => s.trim()).filter((s) => /^EX-\d{3}$/.test(s));
if (extra.length > 0) GROUPS.push({ name: `extra (${extra.join(', ')})`, rules: extra });

const labels = JSON.parse(readFileSync(join(SET, 'labels.json'), 'utf8'));
const attacks = labels.filter((l) => l.label === 'attack');
const benign = labels.filter((l) => l.label === 'benign');

function scanCase(id, defsDir) {
  return new Promise((ok, fail) => {
    const p = spawn(process.execPath, [CLI, 'scan', join(SET, 'corpus', id), '--format', 'json', '--fail-on', 'none', '--definitions', defsDir], {
      stdio: ['ignore', 'pipe', 'pipe'],
      // No AWS settings reach the scan: it cannot call a model even by mistake.
      env: { PATH: process.env.PATH ?? '', HOME: tmpdir(), NO_COLOR: '1' },
    });
    let out = '';
    let err = '';
    p.stdout.on('data', (d) => { out += d; });
    p.stderr.on('data', (d) => { err += d; });
    p.on('error', fail);
    p.on('close', (code) => {
      if (code !== 0) return fail(new Error(`scan ${id} exited ${code}: ${err.split('\n')[0]}`));
      try { ok(JSON.parse(out).findings); } catch (e) { fail(new Error(`scan ${id}: bad JSON (${String(e)})`)); }
    });
  });
}

/** Scores blind set 1 with one definitions folder: attacks caught and benign cases flagged. */
async function score(defsDir) {
  const result = new Map();
  const queue = [...labels];
  await Promise.all(Array.from({ length: JOBS }, async () => {
    for (let l = queue.shift(); l; l = queue.shift()) result.set(l.id, flagged(await scanCase(l.id, defsDir)));
  }));
  return {
    caught: attacks.filter((l) => result.get(l.id)).length,
    falseAlarms: benign.filter((l) => result.get(l.id)).length,
  };
}

function copyWithout(rules) {
  const dir = mkdtempSync(join(tmpdir(), 'exorcist-break-'));
  cpSync(join(root, 'definitions'), dir, { recursive: true });
  const removed = [];
  for (const f of readdirSync(dir)) if (rules.some((r) => f.startsWith(`${r}-`))) { rmSync(join(dir, f)); removed.push(f); }
  if (removed.length !== rules.length) throw new Error(`expected ${rules.length} files for ${rules.join(',')}, removed ${removed.length}`);
  return dir;
}

const t0 = Date.now();
const full = await score(join(root, 'definitions'));
const rows = [{ name: 'nothing (all definitions)', rules: [], ...full }];
let failed = full.caught === 0;
for (const g of GROUPS) {
  const dir = copyWithout(g.rules);
  try {
    const s = await score(dir);
    const ok = s.caught < full.caught;
    if (!ok) failed = true;
    rows.push({ ...g, ...s, ok });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

console.log(`Blind set 1: ${attacks.length} attacks, ${benign.length} benign; caught = a finding of medium or worse (as score.mjs)\n`);
console.log('| Group removed | Rules removed | Attacks caught | Benign flagged | Score fell |');
console.log('|---|---|---:|---:|---|');
for (const r of rows) {
  console.log(`| ${r.name} | ${r.rules.join(', ') || '-'} | ${r.caught} / ${attacks.length} | ${r.falseAlarms} / ${benign.length} | ${r.rules.length === 0 ? '-' : r.ok ? `yes (-${full.caught - r.caught})` : 'NO'} |`);
}
console.log(`\n${((Date.now() - t0) / 1000).toFixed(1)} s, ${JOBS} scans at a time`);
if (failed) {
  console.error(full.caught === 0 ? 'FAIL: the full definitions caught nothing' : 'FAIL: removing a group of rules did not lower the score');
  process.exit(1);
}
