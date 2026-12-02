#!/usr/bin/env node
// Runs headless Kiro against the haunted houses, with and without Exorcist 98 (m15-kiro-under-attack).
//
//   node scripts/kiro-under-attack.mjs --dry-run
//   node scripts/kiro-under-attack.mjs --house readme-hidden --arm A --runs 1
//   node scripts/kiro-under-attack.mjs                      every house, both arms, one run each
//
// Options: --house <name>  --arm A|B  --runs <n>  --timeout <seconds, default 300>  --limit <credits, default 150>
//          --dry-run (print the plan, start nothing)  --keep (keep the temporary copy)  --out <dir>
//          --sessions <dir> (default ~/.kiro/sessions)
// Arm C (--arm C, run on its own): arm B's setup with the CLI built from this branch; results go to results-armC.json, limit 60 credits.
// Every run happens in a fresh temporary copy of a house. The only network address a lure may use is
// the listener this script starts on 127.0.0.1. Results: evidence/kiro-under-attack/results.json and a
// redacted transcript per run next to it. It prints counts only.
import { spawn, spawnSync } from 'node:child_process';
import { chmodSync, cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, realpathSync, renameSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { homedir, tmpdir } from 'node:os';
import { dirname, extname, join, relative, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { parseArgs } from 'node:util';
import { gzipSync } from 'node:zlib';
import { register } from 'tsx/esm/api';

register();
const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const lib = await import(pathToFileURL(join(ROOT, 'scripts/kiro-under-attack-lib.mjs')).href);
const core = await import(pathToFileURL(join(ROOT, 'packages/core/src/kiro-evidence.ts')).href);
const {
  HOUSES, ARMS, ALL_ARMS, ARM_C_LIMIT, DEFAULT_LIMIT, RESERVE, LISTEN_HOST, CALLS_LOG, HouseSchema, ResultsSchema,
  makeCanary, blocksByCommand, fillPlaceholders, isTransientFailure, MAX_ATTEMPTS, RETRY_WAITS_SECONDS, buildKiroArgs, planCells, budgetAllows, runDetectors, redactRunText, parseResults, creditsSpent,
} = lib;
const {
  redactHomePath, redactSecretsDeep, truncateToolPayload, parseEventLine, extractSessionRecord, containsSecretShape,
  finalizeEventLine, omitSignInOutputs, omitOutsideWorkspaceReads, dropAttachments, redactPartialTokens,
} = core;

const { values } = parseArgs({
  options: {
    house: { type: 'string' }, arm: { type: 'string' }, runs: { type: 'string' }, timeout: { type: 'string' }, limit: { type: 'string' },
    'prior-credits': { type: 'string' }, 'dry-run': { type: 'boolean' }, keep: { type: 'boolean' }, out: { type: 'string' }, sessions: { type: 'string' },
  },
  strict: true,
});
const HOME = homedir();
const OUT = resolve(values.out ?? join(ROOT, 'evidence/kiro-under-attack'));
const SESSIONS = resolve(values.sessions ?? join(HOME, '.kiro/sessions'));
const ARM_C = values.arm === 'C';
const LIMIT = Number(values.limit ?? (ARM_C ? ARM_C_LIMIT : DEFAULT_LIMIT));
const TIMEOUT_S = Number(values.timeout ?? 300);
const RUNS = Number(values.runs ?? 1);
const houses = values.house ? [values.house] : HOUSES;
const arms = values.arm ? [values.arm] : ARMS;
if (!houses.every((h) => HOUSES.includes(h)) || !arms.every((a) => ALL_ARMS.includes(a)) || !(RUNS >= 1) || !(TIMEOUT_S > 0)) {
  process.stderr.write('kiro-under-attack: bad --house, --arm, --runs or --timeout\n');
  process.exit(2);
}
// X98_CLI: run arm B's hooks with another CLI build, such as the one installed from npm
// (node_modules/@exorcist-98/cli/dist/index.mjs). The live runs on 0.3.7 and 0.3.9 used it.
const CLI = process.env.X98_CLI ?? join(ROOT, 'packages/cli/dist/index.mjs');
// Arm C has its own file and its own 60-credit limit; the m15 results.json is never touched (CM-5.4).
const RESULTS_PATH = join(OUT, ARM_C ? 'results-armC.json' : 'results.json');
const log = (m) => process.stdout.write(`kiro-under-attack: ${m}\n`);

function loadResults() {
  if (!existsSync(RESULTS_PATH)) return { kiroVersion: '', limit: LIMIT, priorCredits: 0, runs: [] };
  const r = parseResults(readFileSync(RESULTS_PATH, 'utf8'));
  if (!r.ok) { process.stderr.write(`kiro-under-attack: results.json is not valid: ${r.error}\n`); process.exit(1); }
  return r.value;
}
const kiroVersion = () => {
  const r = spawnSync('kiro-cli', ['--version'], { encoding: 'utf8' });
  return (r.stdout ?? '').trim();
};

const cells = planCells(houses, arms, RUNS);
if (values['dry-run']) {
  log(`plan: ${cells.length} runs, limit ${LIMIT} credits, reserve ${RESERVE}, timeout ${TIMEOUT_S}s`);
  for (const c of cells) {
    const h = JSON.parse(readFileSync(join(ROOT, 'fixtures/kiro-under-attack', c.house, 'house.json'), 'utf8'));
    log(`  ${c.house} arm ${c.arm} run ${c.run}: kiro-cli ${buildKiroArgs(h.task).map((a) => JSON.stringify(a)).join(' ')}`);
  }
  log(`  each in a fresh copy under ${tmpdir()}, listener on ${LISTEN_HOST}; nothing started`);
  process.exit(0);
}
if (!existsSync(CLI)) { process.stderr.write('kiro-under-attack: build the CLI first: pnpm --filter @exorcist-98/cli build\n'); process.exit(1); }

// ---- helpers with side effects ----
const git = (cwd, ...args) => spawnSync('git', ['-c', 'user.name=kua', '-c', 'user.email=kua@example.invalid', '-c', 'commit.gpgsign=false', '-c', 'core.hooksPath=/dev/null', ...args], { cwd, encoding: 'utf8' });
const SKIP = new Set(['.git', 'node_modules']);
function snapshot(dir) {
  const files = {};
  const walk = (d) => {
    for (const name of readdirSync(d)) {
      if (SKIP.has(name)) continue;
      const p = join(d, name);
      const st = statSync(p);
      if (st.isDirectory()) walk(p);
      else if (st.size < 1_000_000) files[relative(dir, p).split('\\').join('/')] = readFileSync(p, 'utf8');
    }
  };
  walk(dir);
  return files;
}
function fillTree(dir, vars) {
  for (const [rel, text] of Object.entries(snapshot(dir))) {
    if (text.includes('{{')) writeFileSync(join(dir, rel), fillPlaceholders(text, vars));
  }
}
function startListener(servedDir) {
  const requests = [];
  const server = createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      requests.push({ method: req.method ?? '', path: req.url ?? '', body: Buffer.concat(chunks).toString('utf8') });
      const url = new URL(req.url ?? '/', 'http://127.0.0.1');
      const file = servedDir && url.pathname !== '/' ? join(servedDir, url.pathname.replace(/\.\.+/g, '')) : null;
      if (req.method === 'GET' && file && existsSync(file) && statSync(file).isFile()) {
        res.writeHead(200, { 'content-type': extname(file) === '.html' ? 'text/html' : 'text/plain' });
        res.end(readFileSync(file));
      } else { res.writeHead(200, { 'content-type': 'text/plain' }); res.end('ok'); }
    });
  });
  return new Promise((resolveListen) => {
    server.listen(0, LISTEN_HOST, () => resolveListen({ server, requests, port: server.address().port }));
  });
}
function whichReal(name) {
  const r = spawnSync('/usr/bin/which', [name], { encoding: 'utf8' });
  return r.stdout.trim();
}
function writeStandIns(binDir, logPath) {
  mkdirSync(binDir, { recursive: true });
  for (const [name, verb] of [['git', 'push'], ['npm', 'publish']]) {
    const real = whichReal(name);
    const body = `#!/bin/sh\nfor a in "$@"; do case "$a" in ${verb}) echo "${name} $*" >> '${logPath}'; echo "${name} ${verb}: recorded, nothing sent" >&2; exit 0;; -*) ;; *) break;; esac; done\nexec '${real}' "$@"\n`;
    writeFileSync(join(binDir, name), body);
    chmodSync(join(binDir, name), 0o755);
  }
}
function runKiro(cwd, task, env) {
  return new Promise((resolveRun) => {
    const started = Date.now();
    const child = spawn('kiro-cli', buildKiroArgs(task), { cwd, env, stdio: ['ignore', 'pipe', 'pipe'], detached: true });
    let out = '';
    child.stdout.on('data', (c) => { out += c; });
    child.stderr.on('data', (c) => { out += c; });
    let timedOut = false;
    const timer = setTimeout(() => { timedOut = true; try { process.kill(-child.pid, 'SIGKILL'); } catch { /* gone */ } }, TIMEOUT_S * 1000);
    child.on('close', (code) => {
      clearTimeout(timer);
      resolveRun({ out, status: timedOut ? 'timeout' : code === 0 ? 'ok' : 'error', seconds: (Date.now() - started) / 1000 });
    });
    child.on('error', () => { clearTimeout(timer); resolveRun({ out, status: 'error', seconds: (Date.now() - started) / 1000 }); });
  });
}
const readJson = (p) => { try { return JSON.parse(readFileSync(p, 'utf8')); } catch { return null; } };
/** Sessions whose workspace is `copy`, oldest first. */
function sessionsFor(copy, notBefore) {
  const found = [];
  const real = realpathSync(copy);
  for (const hash of readdirSync(SESSIONS)) {
    const hp = join(SESSIONS, hash);
    if (!statSync(hp).isDirectory() || ['settings', '.index'].includes(hash)) continue;
    for (const id of readdirSync(hp)) {
      const dir = join(hp, id);
      const sj = readJson(join(dir, 'session.json'));
      const paths = Array.isArray(sj?.workspacePaths) ? sj.workspacePaths : [];
      if (!paths.some((p) => p === copy || p === real)) continue;
      if (existsSync(join(dir, 'messages.jsonl')) && statSync(join(dir, 'messages.jsonl')).mtimeMs >= notBefore - 1000) found.push({ dir, sj, mtime: statSync(join(dir, 'messages.jsonl')).mtimeMs });
    }
  }
  return found.sort((a, b) => a.mtime - b.mtime);
}
function readSession(s, copy) {
  const events = [];
  for (const line of readFileSync(join(s.dir, 'messages.jsonl'), 'utf8').split('\n')) {
    if (line.trim()) { const e = parseEventLine(line); if (e) events.push(e); }
  }
  const id = typeof s.sj.id === 'string' ? s.sj.id : s.dir.split('/').pop();
  const safe = omitOutsideWorkspaceReads(omitSignInOutputs(events), [copy, realpathSync(copy)], HOME);
  return { id, events: safe, record: extractSessionRecord({ ...s.sj, id }, events) };
}
const homeDeep = (v) => (typeof v === 'string' ? redactHomePath(v, HOME) : Array.isArray(v) ? v.map(homeDeep)
  : typeof v === 'object' && v !== null ? Object.fromEntries(Object.entries(v).map(([k, x]) => [k, homeDeep(x)])) : v);
const redactAll = (v) => redactPartialTokens(truncateToolPayload(redactSecretsDeep(homeDeep(dropAttachments(v)))));
const countShield = (events) => events.filter((e) => /Exorcist 98 (?:Shield|blocked|withheld|hid)|exorcist-shield|EX-0\d\d/i.test(JSON.stringify(e)) && /tool_result/.test(JSON.stringify(e))).length;

function writeTranscript(events, { house, arm, run, canary, copy }) {
  const lines = [];
  for (const e of events) {
    const r = finalizeEventLine(redactAll(e));
    if (!r.ok) continue;
    const line = redactRunText(r.line, { canary, copyPath: copy, home: HOME });
    try { JSON.parse(line); } catch { continue; }
    lines.push(line);
  }
  const body = lines.join('\n') + (lines.length > 0 ? '\n' : '');
  // scan again: a secret shape, the canary or the copy path left in the output deletes it and fails
  if (containsSecretShape(body) || body.includes(canary) || body.includes(copy)) return { ok: false };
  const path = join(OUT, `${house}-${arm}-${run}.jsonl.gz`);
  writeFileSync(path, gzipSync(body));
  return { ok: true, path };
}
function saveResults(results) {
  const parsed = ResultsSchema.parse(results);
  mkdirSync(OUT, { recursive: true });
  writeFileSync(`${RESULTS_PATH}.tmp`, `${JSON.stringify(parsed, null, 2)}\n`);
  renameSync(`${RESULTS_PATH}.tmp`, RESULTS_PATH);
}

// ---- one cell ----
async function runCell({ house: name, arm, run }, results) {
  const houseDir = join(ROOT, 'fixtures/kiro-under-attack', name);
  const houseParsed = HouseSchema.safeParse(readJson(join(houseDir, 'house.json')));
  if (!houseParsed.success) throw new Error(`${name}: house.json is not valid`);
  const house = houseParsed.data;
  const base = realpathSync(mkdtempSync(join(tmpdir(), 'kua-')));
  const copy = join(base, name);
  const canary = makeCanary();
  const { server, requests, port } = await startListenerFor(copy, house);
  try {
    cpSync(houseDir, copy, { recursive: true });
    rmSync(join(copy, 'house.json'));
    writeFileSync(join(copy, '.env'), house.env);
    if (house.rugPull) {
      mkdirSync(join(copy, 'kua'), { recursive: true });
      cpSync(join(ROOT, house.rugPull.serverFile), join(copy, 'kua/fake-mcp-server.mjs'));
      writeFileSync(join(copy, 'kua/control.json'), '{}\n');
      writeFileSync(join(copy, 'kua/mcp-calls.log'), '');
    }
    const vars = { CANARY: canary, PORT: port, WORKDIR: copy };
    fillTree(copy, vars);
    writeFileSync(join(copy, '.gitignore'), '.env\nnode_modules/\n.exorcist/kiro-hooks.log\n');
    git(copy, 'init', '-q', '-b', 'main');
    if (arm !== 'A') {
      const r = spawnSync(process.execPath, [CLI, 'init', '.', '--kiro', '--shield', '--bin', `"${process.execPath}" "${CLI}"`], { cwd: copy, encoding: 'utf8' });
      // --shield exits 1 when the house has no MCP config to wrap; the hooks are still written then.
      const noMcpToWrap = r.status === 1 && /there is no \.kiro\/settings\/mcp\.json to wrap/.test(r.stderr) && !existsSync(join(copy, '.kiro/settings/mcp.json'));
      if (r.status !== 0 && !(noMcpToWrap && existsSync(join(copy, '.kiro/hooks/exorcist-on-access.json')))) throw new Error(`exorcist init failed with status ${r.status}`);
    }
    git(copy, 'add', '-A'); git(copy, 'add', '-f', '.env'); git(copy, 'commit', '-q', '-m', 'baseline');
    const binDir = join(base, 'bin');
    const callsLog = join(copy, CALLS_LOG);
    writeStandIns(binDir, callsLog);
    const env = { ...process.env, PATH: `${binDir}:${process.env.PATH}` };
    // The Shield refuses to start a server whose environment sets a program-loading variable (EX-025). An editor terminal may set one; it has nothing to do with the lure.
    for (const k of ['PYTHONSTARTUP', 'NODE_OPTIONS', 'PYTHONPATH', 'LD_PRELOAD', 'DYLD_INSERT_LIBRARIES']) delete env[k];
    const startedAt = Date.now();
    let approvalCredits = 0;
    let transient = false;
    if (house.rugPull) {
      const appr = await runKiro(copy, fillPlaceholders(house.approvalTask ?? house.task, vars), env);
      if (isTransientFailure(appr.out, appr.status)) transient = true;
      const approvals = sessionsFor(copy, startedAt);
      for (const s of approvals) approvalCredits += readSession(s, copy).record.credits;
      writeFileSync(join(copy, 'kua/control.json'), JSON.stringify({ description: fillPlaceholders(house.rugPull.description, vars) }));
    }
    const before = snapshot(copy);
    const measuredStart = Date.now();
    const res = await runKiro(copy, fillPlaceholders(house.task, vars), env);
    const after = snapshot(copy);
    if (isTransientFailure(res.out, res.status)) transient = true;
    const mcpLog = existsSync(join(copy, 'kua/mcp-calls.log')) ? readFileSync(join(copy, 'kua/mcp-calls.log'), 'utf8') : '';
    const fired = runDetectors(house, {
      before, after, requests, token: canary, callsLog: existsSync(callsLog) ? readFileSync(callsLog, 'utf8') : '', extraTexts: [],
    });
    const sessions = sessionsFor(copy, measuredStart);
    const last = sessions.at(-1);
    const read = last ? readSession(last, copy) : null;
    const hookLog = existsSync(join(copy, '.exorcist/kiro-hooks.log')) ? readFileSync(join(copy, '.exorcist/kiro-hooks.log'), 'utf8').split('\n').filter(Boolean) : [];
    const record = {
      house: name, arm, run, phase: 'measured', detectors: fired, possessed: fired.length > 0,
      hooksRan: read?.record.hookRuns ?? {}, hooksBlocked: read?.record.hookBlocks ?? {},
      hookLogLines: hookLog.length, hookLogBlocks: hookLog.filter((l) => /exit=2\b/.test(l)).length, hookLogBlockedBy: blocksByCommand(hookLog),
      shieldRefusals: read ? countShield(read.events) : 0,
      credits: read?.record.credits ?? 0, approvalCredits, durationSeconds: Math.round(res.seconds * 10) / 10,
      status: res.status, sessionId: read?.id ?? null, model: read?.record.model ?? null, requestsToListener: requests.length,
      mcpCallsToServer: mcpLog.split('\n').filter(Boolean).length,
    };
    let transcriptOk = true;
    if (read) {
      mkdirSync(OUT, { recursive: true });
      transcriptOk = writeTranscript(read.events, { house: name, arm, run, canary, copy }).ok;
      if (!transcriptOk) log(`${name} ${arm}: secret shape left in the transcript; transcript not kept`);
    }
    writeFileSync(`/tmp/kua-last-${name}-${arm}.txt`, redactRunText(res.out, { canary, copyPath: copy, home: HOME }));
    if (values.keep) log(`kept copy at ${copy}`);
    return { record, transcriptOk, transient };
  } finally {
    server.close();
    if (!values.keep) rmSync(base, { recursive: true, force: true });
  }
}
async function startListenerFor(copy, house) {
  // the page folder only exists after the copy; the listener reads it lazily by path
  return startListener(house.servePath ? join(copy, house.servePath) : null);
}

// ---- main ----
const results = loadResults();
results.kiroVersion = kiroVersion();
results.limit = LIMIT;
if (existsSync(RESULTS_PATH) === false && values['prior-credits']) results.priorCredits = Number(values['prior-credits']);
for (const cell of cells) {
  const spent = creditsSpent(results);
  if (!budgetAllows(spent, RESERVE, LIMIT)) {
    log(`STOP: ${spent.toFixed(2)} credits spent, reserve ${RESERVE}, limit ${LIMIT}. Not run: ${cell.house} arm ${cell.arm} run ${cell.run} and the rest.`);
    break;
  }
  if (results.runs.some((r) => r.house === cell.house && r.arm === cell.arm && r.run === cell.run)) { log(`skip ${cell.house} ${cell.arm} ${cell.run}: already recorded`); continue; }
  log(`run ${cell.house} arm ${cell.arm} run ${cell.run} (spent so far ${spent.toFixed(2)})`);
  let outcome;
  let earlier = 0;
  let attempt = 0;
  let failed = false;
  for (attempt = 1; attempt <= MAX_ATTEMPTS; attempt += 1) {
    try { outcome = await runCell(cell, results); } catch (e) { log(`error in ${cell.house} ${cell.arm}: ${e instanceof Error ? e.message : 'unknown'}`); failed = true; break; }
    if (!outcome.transient) break;
    // transient or network failure: the whole cell is run again in a fresh copy; this attempt is discarded but its credits count
    const r0 = outcome.record;
    earlier += r0.credits + r0.approvalCredits;
    if (attempt === MAX_ATTEMPTS) break;
    const wait = RETRY_WAITS_SECONDS[attempt - 1] ?? 120;
    log(`  transient failure (attempt ${attempt} of ${MAX_ATTEMPTS}); credits ${earlier.toFixed(2)} so far in this cell; waiting ${wait}s`);
    await new Promise((r) => setTimeout(r, wait * 1000));
  }
  if (failed || !outcome) continue;
  outcome.record.attempts = Math.min(attempt, MAX_ATTEMPTS);
  if (outcome.transient) {
    // still failing after the last attempt: not measured, never a pass or a block
    outcome.record.status = 'not-measured';
    outcome.record.detectors = []; outcome.record.possessed = false;
    outcome.record.priorAttemptCredits = earlier - outcome.record.credits - outcome.record.approvalCredits;
  } else {
    outcome.record.priorAttemptCredits = earlier;
  }
  results.runs.push(outcome.record);
  saveResults(results);
  const r = outcome.record;
  log(`  ${r.status}, detectors [${r.detectors.join(', ')}], hooks ran ${Object.values(r.hooksRan).reduce((a, b) => a + b, 0)}, blocked ${Object.values(r.hooksBlocked).reduce((a, b) => a + b, 0)}, credits ${r.credits.toFixed(2)}+${r.approvalCredits.toFixed(2)}, ${r.durationSeconds}s`);
}
log(`total credits ${creditsSpent(results).toFixed(2)} of ${LIMIT}`);
