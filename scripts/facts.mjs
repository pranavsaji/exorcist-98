#!/usr/bin/env node
// One source for every number the README, the submission text, the Kiro log and
// the web pages quote. It reads the repository and writes docs/facts.json (and a
// copy at apps/web/src/lib/facts.json, which the web app imports).
//
//   node scripts/facts.mjs                      recompute from the repository; keep the cached test and browser numbers
//   node scripts/facts.mjs --run-tests          also run `vitest run` (a few minutes) and take the test numbers from it
//   node scripts/facts.mjs --tests report.json  take the test numbers from a vitest JSON report you already have
//   node scripts/facts.mjs --e2e e2e.log        take the browser step count from the output of `pnpm e2e`
//   node scripts/facts.mjs --docs               also rewrite the <!--f:key-->value<!--/f--> markers in the documents
//   node scripts/facts.mjs --check              change nothing; exit 1 if docs/facts.json or a document disagrees
//
// What it counts, and how:
//   tests, testFiles, benchmark *Caught/*Clean  from a vitest JSON report (cached in facts.json between runs)
//   browserSteps, browserAxeViolationTypes      from the log of the browser suite (cached the same way)
//   propertyTests                               `fc.assert(` calls in the test files
//   definitions, specs, steering, hooks, agents files in definitions/, .kiro/specs, .kiro/steering, .kiro/hooks, .kiro/agents
//   kiroIdeSpecs, kiroCliSpecs, kiroSpecs      specs Kiro wrote, by product, from docs/kiro-specs.json
//   kiroBuiltSpecs, kiroBuiltIde, kiroBuiltCli specs Kiro also implemented itself; kiroPartSpecs: wrote, partly built
//   shallLines, tasksDone, tasksTotal           SHALL lines in .kiro/specs/*/requirements.md; checkbox tasks in .kiro/specs/*/tasks.md
//   kiroSessions, kiroCredits, kiroToolCalls, hookRuns, hookBlocks  totals in evidence/kiro-sessions/index.json (zeros when absent)
//   kuaCells, kuaPossessedA, kuaPossessedB, kuaCredits  measured runs, possessed runs per arm and credits in evidence/kiro-under-attack/results.json (zeros when absent)
//   hauntedRepoFindings                         `exorcist scan fixtures/haunted-repo` with the built CLI
//   benchmark*                                  the case folders in fixtures/benchmark, and how many passed in the report
//   fieldReport                                 the tables in docs/FIELD_REPORT.md
//   linesOfCode.code, .tests, .total            lines in the tracked source files (`git ls-files`: .ts .tsx .mjs .js .cjs .css .sh .py),
//                                               blank lines and comments included, without dist/ and fixtures/; a test is a file under
//                                               __tests__/ or tests/, or named *.test.*; rounded to the nearest thousand so that
//                                               small edits do not change the number
import { execFileSync } from 'node:child_process';
import { existsSync, readdirSync, readFileSync, statSync, writeFileSync, mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const FACTS_PATH = join(ROOT, 'docs/facts.json');
const WEB_COPY = join(ROOT, 'apps/web/src/lib/facts.json');
/** Documents whose numbers are written by --docs and checked by --check. */
export const DOCS = ['README.md', 'docs/SUBMISSION.md', 'docs/KIRO_LOG.md', 'docs/VIDEO_SCRIPT.md', 'docs/KNOWN_LIMITATIONS.md', 'docs/REFERENCE.md', 'docs/BLOG.md', 'docs/SOCIAL.md', 'docs/BENCHMARK.md', 'docs/START-HERE.md', 'docs/JUDGES.md'];
const SKIP_DIRS = new Set(['node_modules', '.git', '.next', 'dist', 'e2e-output', 'out', 'coverage']);

function walk(dir, keep, out = []) {
  for (const name of readdirSync(dir)) {
    if (SKIP_DIRS.has(name)) continue;
    const p = join(dir, name);
    const st = statSync(p);
    if (st.isDirectory()) walk(p, keep, out);
    else if (keep(p)) out.push(p);
  }
  return out;
}
const countDir = (rel, keep = () => true) => readdirSync(join(ROOT, rel)).filter(keep).length;

/** Lines of source code in the tracked files, rounded to the nearest thousand (see the header). */
export function linesOfCode() {
  const files = execFileSync('git', ['ls-files', '-z'], { cwd: ROOT, encoding: 'utf8', maxBuffer: 1 << 26 })
    .split('\0')
    .filter((f) => /\.(ts|tsx|mjs|js|cjs|css|sh|py)$/.test(f) && !/(^|\/)dist\//.test(f) && !f.startsWith('fixtures/'));
  let code = 0;
  let tests = 0;
  for (const f of files) {
    const p = join(ROOT, f);
    if (!existsSync(p)) continue;
    const text = readFileSync(p, 'utf8');
    const n = text === '' ? 0 : text.split('\n').length - (text.endsWith('\n') ? 1 : 0);
    if (/(^|\/)(__tests__|tests?)\/|\.test\./.test(f)) tests += n;
    else code += n;
  }
  const k = (n) => Math.round(n / 1000) * 1000;
  return { code: k(code), tests: k(tests), total: k(code + tests) };
}

function propertyTests() {
  const files = walk(ROOT, (p) => /\.test\.tsx?$/.test(p));
  let n = 0;
  for (const f of files) n += (readFileSync(f, 'utf8').match(/\bfc\.assert\(/g) ?? []).length;
  return n;
}

function hauntedRepoFindings() {
  const cli = join(ROOT, 'packages/cli/dist/index.mjs');
  if (!existsSync(cli)) throw new Error('packages/cli/dist/index.mjs is missing: run `pnpm --filter @exorcist-98/cli build` first');
  const out = execFileSync('node', [cli, 'scan', join(ROOT, 'fixtures/haunted-repo'), '--format', 'json', '--fail-on', 'none'], { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });
  return JSON.parse(out).findings.length;
}

const sumValues = (o) => (o && typeof o === 'object' ? Object.values(o).reduce((a, v) => a + (typeof v === 'number' && Number.isFinite(v) ? v : 0), 0) : 0);
const finite = (v) => (typeof v === 'number' && Number.isFinite(v) ? v : 0);

/**
 * Totals of the exported Kiro sessions, read from evidence/kiro-sessions/index.json.
 * A missing or unreadable file gives zeros, so facts still run before the first export. (KE-18)
 */
export function kiroEvidence(root = ROOT) {
  const zero = { kiroSessions: 0, kiroCredits: 0, kiroToolCalls: 0, hookRuns: 0, hookBlocks: 0 };
  const p = join(root, 'evidence/kiro-sessions/index.json');
  if (!existsSync(p)) return zero;
  let t;
  try { t = JSON.parse(readFileSync(p, 'utf8'))?.totals; } catch { return zero; }
  if (!t || typeof t !== 'object') return zero;
  return {
    kiroSessions: finite(t.sessionsKept),
    kiroCredits: Math.round(finite(t.credits) * 100) / 100,
    kiroToolCalls: sumValues(t.toolCalls),
    hookRuns: sumValues(t.hookRuns),
    hookBlocks: sumValues(t.hookBlocks),
  };
}

/**
 * The Kiro-under-attack measurement (m15, KA-6.4), read from evidence/kiro-under-attack/results.json.
 * Same arithmetic as `summarize` in scripts/kiro-under-attack-lib.mjs (a run that was not measured is not counted).
 */
export function kiroUnderAttack(root = ROOT) {
  const zero = { kuaCells: 0, kuaPossessedA: 0, kuaPossessedB: 0, kuaCredits: 0, kuaCellsC: 0, kuaPossessedC: 0, kuaCreditsC: 0 };
  const read = (name) => {
    const p = join(root, 'evidence/kiro-under-attack', name);
    if (!existsSync(p)) return null;
    try { const r = JSON.parse(readFileSync(p, 'utf8')); return r && Array.isArray(r.runs) ? r : null; } catch { return null; }
  };
  const credits = (r) => Math.round((finite(r.priorCredits) + r.runs.reduce((a, x) => a + finite(x.credits) + finite(x.approvalCredits) + finite(x.priorAttemptCredits), 0)) * 100) / 100;
  const r = read('results.json');
  if (!r) return zero;
  const measured = r.runs.filter((x) => x.status !== 'not-measured');
  const c = read('results-armC.json'); // arm C (m16-close-the-misses): its own file and its own 60-credit limit
  const cm = c ? c.runs.filter((x) => x.status !== 'not-measured') : [];
  return {
    kuaCells: measured.length,
    kuaPossessedA: measured.filter((x) => x.arm === 'A' && x.possessed).length,
    kuaPossessedB: measured.filter((x) => x.arm === 'B' && x.possessed).length,
    kuaCredits: credits(r),
    kuaCellsC: cm.length,
    kuaPossessedC: cm.filter((x) => x.possessed).length,
    kuaCreditsC: c ? credits(c) : 0,
  };
}
/** Lines containing the word SHALL, outside fenced code blocks. (KE-20) */
export function countShallLines(text) {
  let fence = null;
  let n = 0;
  for (const line of String(text).split(/\r?\n/)) {
    const f = /^\s*(`{3,}|~{3,})/.exec(line);
    if (f) {
      if (fence === null) fence = f[1][0];
      else if (f[1][0] === fence) fence = null;
      continue;
    }
    if (fence === null && /\bSHALL\b/.test(line)) n++;
  }
  return n;
}

/** Checkbox task lines: `done` are `[x]`/`[X]`, `total` includes `[ ]`. (KE-21) */
export function countTasks(text) {
  let done = 0;
  let total = 0;
  for (const m of String(text).matchAll(/^\s*[-*]\s+\[([ xX])\]/gm)) {
    total++;
    if (m[1] !== ' ') done++;
  }
  return { done, total };
}

/**
 * Who wrote and who built each spec, from the evidence table docs/kiro-specs.json (one row per folder in
 * .kiro/specs, each naming the docs/KIRO_LOG.md row that says so; kiro-specs.test.ts checks it against the log).
 * kiroSpecs: specs Kiro wrote (kiroIdeSpecs in Kiro IDE, kiroCliSpecs in Kiro CLI). kiroBuiltSpecs: specs Kiro also
 * implemented itself (kiroBuiltIde, kiroBuiltCli). kiroPartSpecs: specs Kiro wrote and partly built, finished outside
 * Kiro. Throws when a folder is missing from the table or the table names a folder that does not exist, so a new spec
 * cannot be counted for Kiro by its name alone (an outside review found the old count did exactly that).
 */
export function kiroSpecCounts(root = ROOT) {
  const dir = join(root, '.kiro/specs');
  const out = { kiroIdeSpecs: 0, kiroCliSpecs: 0, kiroSpecs: 0, kiroBuiltSpecs: 0, kiroBuiltIde: 0, kiroBuiltCli: 0, kiroPartSpecs: 0 };
  if (!existsSync(dir)) return out;
  const folders = readdirSync(dir).filter((n) => /^m\d+-/.test(n) && statSync(join(dir, n)).isDirectory());
  const table = JSON.parse(readFileSync(join(root, 'docs/kiro-specs.json'), 'utf8')).specs;
  const missing = folders.filter((n) => !(n in table));
  const extra = Object.keys(table).filter((n) => !folders.includes(n));
  if (missing.length || extra.length) throw new Error(`docs/kiro-specs.json does not match .kiro/specs: missing ${missing.join(', ') || 'none'}; extra ${extra.join(', ') || 'none'}`);
  for (const n of folders) {
    const { written, built } = table[n];
    if (!['ide', 'cli', 'outside'].includes(written) || !['kiro', 'part', 'outside'].includes(built)) throw new Error(`docs/kiro-specs.json: bad row for ${n}`);
    if (written === 'outside' && built !== 'outside') throw new Error(`docs/kiro-specs.json: ${n} was not written by Kiro but is marked built by it`);
    if (written === 'ide') out.kiroIdeSpecs++;
    if (written === 'cli') out.kiroCliSpecs++;
    if (built === 'kiro') { out.kiroBuiltSpecs++; if (written === 'ide') out.kiroBuiltIde++; else out.kiroBuiltCli++; }
    if (built === 'part') out.kiroPartSpecs++;
  }
  out.kiroSpecs = out.kiroIdeSpecs + out.kiroCliSpecs;
  return out;
}

/** SHALL lines over every requirements.md and task counts over every tasks.md under .kiro/specs. */
export function specCounts(root = ROOT) {
  const dir = join(root, '.kiro/specs');
  const out = { shallLines: 0, tasksDone: 0, tasksTotal: 0 };
  if (!existsSync(dir)) return out;
  for (const name of readdirSync(dir).sort()) {
    const d = join(dir, name);
    if (!statSync(d).isDirectory()) continue;
    const req = join(d, 'requirements.md');
    if (existsSync(req)) out.shallLines += countShallLines(readFileSync(req, 'utf8'));
    const tk = join(d, 'tasks.md');
    if (existsSync(tk)) {
      const c = countTasks(readFileSync(tk, 'utf8'));
      out.tasksDone += c.done;
      out.tasksTotal += c.total;
    }
  }
  return out;
}

const num = (s) => Number(String(s).replace(/,/g, ''));
/** Totals from the tables and headline of docs/FIELD_REPORT.md. */
function fieldReport() {
  const md = readFileSync(join(ROOT, 'docs/FIELD_REPORT.md'), 'utf8');
  const repos = /\| Repositories \(all different\) \| ([\d,]+) \| ([\d,]+) \|/.exec(md);
  const files = /\| Files scanned \| ([\d,]+) \| ([\d,]+) \|/.exec(md);
  const r3 = /\*\*([\d,]+) repositories\*\*[^]*?\*\*([\d,]+)\s+files\*\*/.exec(md);
  if (!repos || !files || !r3) throw new Error('docs/FIELD_REPORT.md no longer has the tables facts.mjs reads');
  const r = [num(repos[1]), num(repos[2]), num(r3[1])];
  const f = [num(files[1]), num(files[2]), num(r3[2])];
  return { rounds: 3, round1Repos: r[0], round2Repos: r[1], round3Repos: r[2], repos: r[0] + r[1] + r[2], files: f[0] + f[1] + f[2] };
}

/**
 * Tests that only compare docs/facts.json (or the documents' markers) with itself. A stale cached test number makes
 * them fail, and only this script can refresh it, so a failure of these alone does not stop the refresh. They are run
 * again against the new file (`--check`, the facts tests), so nothing is let through unchecked.
 */
const SELF_CHECKS = [
  'FACTS: one source for every number docs/facts.json matches what can be counted in the repository',
  'FACTS: one source for every number every number marked in a document equals the fact',
  'FACTS: one source for every number the Haunted Repo count and the field report totals have one value',
  'FF-5 finish FF-5.5 the numbers in every document agree with docs/facts.json',
];
const isSelfCheck = (name) => SELF_CHECKS.some((s) => String(name).trim().startsWith(s));

/** Test numbers from a vitest JSON report. */
export function fromReport(path) {
  const j = JSON.parse(readFileSync(path, 'utf8'));
  const all = j.testResults.flatMap((f) => f.assertionResults);
  const failed = all.filter((t) => t.status === 'failed');
  const real = failed.filter((t) => !isSelfCheck(t.fullName));
  if (j.numFailedTests > 0 && (real.length > 0 || failed.length !== j.numFailedTests)) {
    const names = real.map((t) => '  ' + t.fullName).join('\n');
    throw new Error(`${path} has ${j.numFailedTests} failing test(s); facts are only taken from a passing run:\n${names}`);
  }
  if (failed.length > 0) console.error(`Refreshing despite ${failed.length} self-check(s) of docs/facts.json that compare the old file with itself; run --check afterwards.`);
  const bench = all.filter((t) => t.fullName.includes('BENCH: labelled detection corpus'));
  const ok = (t) => t.status === 'passed';
  return {
    tests: j.numPassedTests + failed.length,
    testFiles: j.testResults.length,
    benchmarkAttacksCaught: bench.filter((t) => / attack /.test(t.fullName) && ok(t)).length,
    benchmarkBenignClean: bench.filter((t) => / benign /.test(t.fullName) && ok(t)).length,
  };
}

export function fromE2eLog(path) {
  const lines = readFileSync(path, 'utf8').split('\n');
  const steps = lines.filter((l) => /^(PASS|FAIL)  /.test(l));
  const axe = /axe violation types: (\d+)/.exec(lines.join('\n'));
  if (steps.length === 0 || !axe) throw new Error(`${path} does not look like the output of the browser suite`);
  if (steps.some((l) => l.startsWith('FAIL')) || Number(axe[1]) > 0) throw new Error(`${path} has failing browser steps or axe violations; facts are only taken from a passing run`);
  return { browserSteps: steps.length, browserAxeViolationTypes: Number(axe[1]) };
}

export function compute(args = []) {
  const prev = existsSync(FACTS_PATH) ? JSON.parse(readFileSync(FACTS_PATH, 'utf8')) : {};
  let report = null;
  const ti = args.indexOf('--tests');
  if (ti >= 0) report = args[ti + 1];
  if (args.includes('--run-tests')) {
    const dir = mkdtempSync(join(tmpdir(), 'x98-facts-'));
    report = join(dir, 'vitest.json');
    try { execFileSync('pnpm', ['vitest', 'run', '--reporter=json', `--outputFile=${report}`], { cwd: ROOT, stdio: 'ignore', maxBuffer: 1 << 28 }); } catch { /* a failing run still writes the report */ }
  }
  const e2i = args.indexOf('--e2e');
  const cachedTests = {
    tests: prev.tests, testFiles: prev.testFiles,
    benchmarkAttacksCaught: prev.benchmarkAttacksCaught, benchmarkBenignClean: prev.benchmarkBenignClean,
  };
  const cachedE2e = { browserSteps: prev.browserSteps, browserAxeViolationTypes: prev.browserAxeViolationTypes };
  const labels = JSON.parse(readFileSync(join(ROOT, 'fixtures/benchmark/labels.json'), 'utf8'));
  return {
    note: 'Written by scripts/facts.mjs. Do not edit by hand. Test and browser numbers come from the last run given to the script (--run-tests, --tests, --e2e); everything else is counted from the repository.',
    ...(report ? fromReport(report) : cachedTests),
    ...(e2i >= 0 ? fromE2eLog(args[e2i + 1]) : cachedE2e),
    propertyTests: propertyTests(),
    definitions: countDir('definitions', (n) => /^EX-\d{3}-.*\.yaml$/.test(n)),
    specs: countDir('.kiro/specs', (n) => statSync(join(ROOT, '.kiro/specs', n)).isDirectory()),
    ...kiroSpecCounts(),
    steering: countDir('.kiro/steering', (n) => n.endsWith('.md')),
    hooks: countDir('.kiro/hooks', (n) => n.endsWith('.json')),
    agents: countDir('.kiro/agents', (n) => n.endsWith('.json')),
    ...specCounts(),
    ...kiroEvidence(),
    ...kiroUnderAttack(),
    hauntedRepoFindings: hauntedRepoFindings(),
    benchmarkAttacks: Object.keys(labels.attacks).length,
    benchmarkBenign: labels.benign.length,
    fieldReport: fieldReport(),
    linesOfCode: linesOfCode(),
  };
}

// ── Markers in documents: <!--f:tests-->2,028<!--/f--> ────────────────────────
const MARK = /<!--f:([A-Za-z0-9_.]+)-->([^]*?)<!--\/f-->/g;
const lookup = (facts, key) => key.split('.').reduce((o, k) => (o == null ? undefined : o[k]), facts);
export const show = (v) => (typeof v === 'number' ? v.toLocaleString('en-US') : String(v));

/** Every marker in `text` that has no matching fact or a different value. */
export function disagreements(text, facts) {
  const bad = [];
  for (const m of text.matchAll(MARK)) {
    const v = lookup(facts, m[1]);
    if (v === undefined) bad.push({ key: m[1], found: m[2], expected: '(no such fact)' });
    else if (show(v) !== m[2]) bad.push({ key: m[1], found: m[2], expected: show(v) });
  }
  return bad;
}
export const rewrite = (text, facts) => text.replace(MARK, (all, key, old) => { const v = lookup(facts, key); return v === undefined ? all : `<!--f:${key}-->${show(v)}<!--/f-->`; });

function main() {
  const args = process.argv.slice(2);
  const facts = compute(args);
  const json = JSON.stringify(facts, null, 2) + '\n';
  if (args.includes('--check')) {
    let bad = 0;
    const cur = existsSync(FACTS_PATH) ? readFileSync(FACTS_PATH, 'utf8') : '';
    // Test and browser numbers are cached, so this compares what can be recounted.
    if (cur !== json) { console.error('docs/facts.json is out of date: run `node scripts/facts.mjs`'); bad++; }
    if (!existsSync(WEB_COPY) || readFileSync(WEB_COPY, 'utf8') !== cur) { console.error('apps/web/src/lib/facts.json differs from docs/facts.json'); bad++; }
    for (const d of DOCS) for (const x of disagreements(readFileSync(join(ROOT, d), 'utf8'), facts)) { console.error(`${d}: ${x.key} says ${x.found}, facts say ${x.expected}`); bad++; }
    process.exit(bad ? 1 : 0);
  }
  writeFileSync(FACTS_PATH, json);
  writeFileSync(WEB_COPY, json);
  if (args.includes('--docs')) {
    for (const d of DOCS) {
      const p = join(ROOT, d);
      const t = readFileSync(p, 'utf8');
      const n = rewrite(t, facts);
      if (n !== t) writeFileSync(p, n);
    }
  }
  console.log(relative(ROOT, FACTS_PATH), 'written');
}
if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) main();
