import { existsSync, readFileSync, realpathSync, statSync, writeFileSync } from 'node:fs';
import { basename, dirname, isAbsolute, join, relative, resolve } from 'node:path';
import { applyBaseline, applyInline, displayFileName, displayMessage, ignoreFileFinding, loadDefinitions, parseBaseline, plural, plainFor, redactFinding, repoHidingFindings, scanRepo, toBadgeSvg, toJson, toMarkdown, toSarif, verdictForFindings } from '@exorcist-98/core';
import type { Baseline, Finding, RejectCause, SarifSuppression, ScanStats, SuppressedSummary } from '@exorcist-98/core';
import { MAX_SPANS_PER_FILE } from '@exorcist-98/core/llm';
import type { BedrockClient, ChamberClient } from '@exorcist-98/core/llm';
import { DEFAULT_DETONATE_MAX, EX024, makeChamberClient, parseDetonateMax, runDetonations } from './detonate.js';
import { findDefinitionsDir, parse, str, strs } from '../util.js';
import { usesCustomDefinitions, warnIfStale } from '../stale.js';
import type { Io } from '../util.js';
import { homeFolder, scanHome } from '../home.js';
import type { HomeScanOptions, HomeScanResult } from '../home.js';

const RANK: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
/** Severity ranking shared with other commands (lower is worse). */
export const SEVERITY_RANK: Readonly<Record<string, number>> = RANK;
const FORMATS = ['text', 'json', 'sarif', 'markdown', 'badge'] as const;
type Format = (typeof FORMATS)[number];

export const MAX_AI_CALLS_PER_FILE = 2 * MAX_SPANS_PER_FILE;
export const DEFAULT_AI_CALLS = 100;

export const SCAN_HELP = `Usage: exorcist scan <path> [options]

Scan a folder or file for attacks on AI coding agents.

Options:
  --format <text|json|sarif|markdown|badge>
                                        Output format (default: text). "badge" writes an
                                        SVG README badge: "exorcised" or "possessed".
  --fail-on <critical|high|medium|low|info|none>
                                        Exit 1 if a finding is at least this bad (default: high).
                                        Info findings never fail a scan unless --fail-on info is given.
  --ignore <path>                       Skip a path prefix (repeatable).
  --ignore-file <file>                  Skip the path prefixes listed in a file you name, one per
                                        line. The file should live outside the scanned folder.
  --trust-repo-ignores                  Also honour the scanned folder's own .exorcistignore file
                                        and its "exorcist-ignore" comments. Off by default: a
                                        repository must not switch off its own scan. Use it only
                                        on a repository you wrote. The report still says how many
                                        findings were suppressed. Without it, each such
                                        suppression is a HIGH finding (EX-060).
  --baseline <file>                     Hide findings listed in a baseline file (made with
                                        "exorcist baseline"); only new findings are shown and
                                        decide the exit code. A missing or invalid file exits 2.
  --definitions <dir>                   Folder of virus definitions (YAML)
  --output <file>                       Write the report to a file instead of stdout
  --ai                                  Also ask an AI judge (Claude on Amazon Bedrock) about
                                        suspicious spans. Needs AWS credentials and AWS_REGION.
                                        Each flagged file costs up to ${MAX_AI_CALLS_PER_FILE} model calls.
  --ai-max-calls <n>                    Stop asking the AI after n model calls (default ${DEFAULT_AI_CALLS})
  --detonate                            Detonation Chamber (EX-024): give each file with a medium-or-worse
                                        or AI finding to a sandboxed model with fake tools and fake
                                        secrets, and report the files whose text makes it try something
                                        harmful. Nothing is executed. Needs AWS credentials and AWS_REGION;
                                        at most 2 model calls per file. Off by default.
  --detonate-max <n>                    Detonate at most n files (default ${DEFAULT_DETONATE_MAX})
  --home                                Opt-in, off by default: also read Kiro and Cline agent settings in your home folder.
                                        Only a fixed list of files is read (see REFERENCE, "--home").
Inline suppression (only with --trust-repo-ignores): a comment on the same line as a finding, or on the line
before it, silences one rule on that line, and the reason is listed in the report:
  // exorcist-ignore EX-012: reviewed, this is documentation
Openers: //  #  <!--  /*  --  ;   A reason is required. Hidden characters (EX-001) and
secrets (EX-011) cannot be silenced this way. The comment's own text is still scanned.
`;

export function readIgnoreFile(root: string): string[] {
  return readIgnoreEntries(join(root, '.exorcistignore'));
}

/** The path prefixes in an ignore file (one per line, # starts a comment); [] when it does not exist. */
export function readIgnoreEntries(file: string): string[] {
  if (!existsSync(file)) return [];
  return readFileSync(file, 'utf8')
    .split('\n')
    .map((l) => l.trim())
    .filter((l) => l && !l.startsWith('#'));
}

export function isIgnored(rel: string, prefixes: readonly string[]): boolean {
  return prefixes.some((p) => {
    const clean = p.replace(/^\.\//, '').replace(/\/+$/, '');
    return clean !== '' && (rel === clean || rel.startsWith(`${clean}/`));
  });
}

function suppressedLines(s: SuppressedSummary, trust = false, repoIgnored = 0): string[] {
  const parts: string[] = [];
  if (s.baseline > 0) parts.push(`${s.baseline} by the baseline`);
  if (s.inline.length > 0) parts.push(`${s.inline.length} by inline comments`);
  if (repoIgnored > 0) parts.push(`${repoIgnored} by the repository's own ignore file`);
  const lines: string[] = parts.length > 0 ? [`Suppressed: ${parts.join(', ')}.`] : [];
  // With --trust-repo-ignores the count is always printed, so a reader sees how much the repository hid.
  if (trust) lines.push(`Trusting the repository's own suppressions (--trust-repo-ignores): ${s.inline.length + repoIgnored} findings suppressed.`);
  for (const i of s.inline) lines.push(`  ${displayFileName(i.file)}:${i.line}  ${i.ruleId}  ${i.reason}`);
  for (const r of s.rejected) {
    lines.push(`Not honoured: ${displayFileName(r.file)}:${r.line}  ${r.ruleId}  ${REJECT_WHY[r.cause as RejectCause] ?? 'it cannot be used'}.`);
  }
  return lines;
}
const SKIP_LIST_MAX = 20;
function skippedLines(skipped: ReadonlyArray<{ file: string; reason: string }>): string[] {
  if (skipped.length === 0) return [];
  const lines = [`Not read as text (${skipped.length}):`];
  for (const s of skipped.slice(0, SKIP_LIST_MAX)) lines.push(`  ${displayFileName(s.file)}  ${s.reason}`);
  if (skipped.length > SKIP_LIST_MAX) lines.push(`  ... and ${skipped.length - SKIP_LIST_MAX} more (see --format json)`);
  return lines;
}
type TextOpts = { trust: boolean; repoIgnored: number; skipped: ReadonlyArray<{ file: string; reason: string }> };
function renderText(findings: Finding[], stats: ScanStats, suppressed: SuppressedSummary, opts: TextOpts = { trust: false, repoIgnored: 0, skipped: [] }): string {
  const extra = [...suppressedLines(suppressed, opts.trust, opts.repoIgnored), ...skippedLines(opts.skipped)];
  const v = verdictForFindings(findings);
  const verdict = `Verdict: ${v.word}. ${v.line}`;
  if (findings.length === 0) return `${[`No threats found. Scanned ${plural(stats.filesScanned, 'file')}.`, ...extra, verdict].join('\n')}\n`;
  const sorted = [...findings].sort(
    (a, b) => (RANK[a.severity] ?? 9) - (RANK[b.severity] ?? 9) || a.file.localeCompare(b.file) || a.line - b.line,
  );
  const lines: string[] = [];
  for (const raw of sorted) {
    // Secrets are never printed in full (m7-precision).
    const f = redactFinding(raw);
    lines.push(`${f.severity.toUpperCase().padEnd(8)} ${displayFileName(f.file)}:${f.line}:${f.col}  ${plainFor(f.ruleId, f.title).headline} (${f.ruleId})`);
    lines.push(`         found: ${f.span}`);
    // Ouija decoder: what the invisible text says. Attacker text, so control
    // and invisible characters are shown as [U+XXXX] markers and cannot act
    // on the terminal (a smuggled escape sequence stays inert).
    if (f.decoded) lines.push(`         hidden message: "${displayMessage(f.decoded)}"`);
    // EX-024: the tool calls the sandboxed model attempted. Model-written, so made safe to show.
    if (f.source === 'heuristic' && f.ruleId === EX024) lines.push(`         chamber: ${displayMessage(f.rationale)}`);
    lines.push(`         fix:   ${f.fix.replace(/\s+/g, ' ').trim()}`);
  }
  const counts = (['critical', 'high', 'medium', 'low', 'info'] as const)
    .map((s) => ({ s, n: findings.filter((f) => f.severity === s).length }))
    .filter((c) => c.n > 0)
    .map((c) => `${c.n} ${c.s}`)
    .join(', ');
  const withFindings = new Set(findings.map((f) => f.file)).size;
  lines.push('', `${plural(findings.length, 'threat')} in ${plural(withFindings, 'file')} (${counts}). Scanned ${plural(stats.filesScanned, 'file')}.`);
  lines.push(...extra, verdict);
  return `${lines.join('\n')}\n`;
}


type AiClient = { client: BedrockClient; summary: () => string };

/**
 * The AI judge for `--ai` (S-020): the real Bedrock client behind a call
 * budget, so a large repository cannot run up an unbounded bill. Returns
 * false (after printing why) when it cannot run.
 */
export async function makeAiClient(rawMax: string | undefined, io: Io, real?: BedrockClient & { counts?: { haiku: number; sonnet: number; failed: number } }): Promise<AiClient | false> {
  const max = rawMax === undefined ? DEFAULT_AI_CALLS : Number(rawMax);
  if (!Number.isInteger(max) || max < 1 || max > 10_000) { io.err('--ai-max-calls must be a whole number from 1 to 10000.'); return false; }
  if (!real && !process.env['AWS_REGION'] && !process.env['AWS_DEFAULT_REGION']) {
    io.err('--ai needs AWS_REGION (for example us-east-1) and AWS credentials (AWS_PROFILE, or keys in the environment).');
    return false;
  }
  let inner = real;
  if (!inner) {
    try {
      await import('@aws-sdk/client-bedrock-runtime'); // loaded lazily later; check it exists now
      const { BedrockClientImpl } = await import('@exorcist-98/core/llm');
      inner = new BedrockClientImpl();
    } catch {
      io.err('The AI judge needs the AWS SDK: npm install @aws-sdk/client-bedrock-runtime');
      return false;
    }
  }
  const client = inner;
  let used = 0;
  let skipped = 0;
  let firstError: string | null = null;
  const budgeted: BedrockClient = {
    async call(params) {
      if (used >= max) { skipped++; return { ok: false, error: 'AI call budget used up' }; }
      used++;
      const r = await client.call(params);
      if (!r.ok && firstError === null) firstError = r.error.split('\n')[0]?.slice(0, 200) ?? r.error;
      return r;
    },
  };
  return {
    client: budgeted,
    summary: () => {
      const c = client.counts;
      let line = `AI judge: ${used} model call${used === 1 ? '' : 's'}`;
      if (c) line += ` (${c.haiku} triage, ${c.sonnet} judge, ${c.failed} failed)`;
      if (skipped > 0) line += `; ${skipped} more skipped by --ai-max-calls ${max}`;
      if (firstError) line += `; first error: ${firstError}`;
      return `${line}.`;
    },
  };
}

export type ScanRun = {
  findings: Finding[];
  stats: ScanStats;
  root: string;
  only: string | null;
  defsDir: string;
  /** Findings hidden by the scanned folder's own .exorcistignore, when it is trusted. */
  repoIgnored: number;
  /** EX-060 findings for an ignore file that sits in the scanned folder (not trusted). */
  hiding: Finding[];
  /** Files, links and folders the scan did not read as text, with the reason. */
  skipped: Array<{ file: string; reason: string }>;
  /** The definition of EX-060, for the inline-comment findings. */
  hidingDef: { id: string; title: string; severity: string; owasp: string[]; fix: string } | null;
};
export type RunScanOptions = {
  target: string;
  definitions?: string | undefined;
  ignore: readonly string[];
  /** Path prefixes from a file the user named (--ignore-file). */
  userIgnore?: readonly string[];
  /** Honour the scanned folder's own .exorcistignore (--trust-repo-ignores). */
  trustRepoIgnores?: boolean;
  /** Runs after the path and definitions checks and before the scan; false means "stop, exit 2". */
  beforeScan?: () => Promise<{ bedrockClient?: BedrockClient } | false>;
};
/**
 * The part of a scan that collects findings, shared by `scan` and `baseline`: path and
 * definitions checks, the ignore lists, then the walk. A .exorcistignore inside the scanned folder
 * is honoured only with `trustRepoIgnores`; otherwise it is reported (EX-060). Errors are printed here
 * and returned as an exit code.
 */
export async function runScan(opts: RunScanOptions, io: Io): Promise<{ ok: true; run: ScanRun } | { ok: false; code: number }> {
  const abs = resolve(opts.target);
  if (!existsSync(abs)) { io.err(`Path not found: ${opts.target}`); return { ok: false, code: 2 }; }
  const isFile = statSync(abs).isFile();
  const root = isFile ? dirname(abs) : abs;
  const only = isFile ? basename(abs) : null;
  const defsDir = findDefinitionsDir(opts.definitions);
  if (!defsDir) { io.err('Could not find the virus definitions. Pass --definitions <dir> or set EXORCIST_DEFINITIONS.'); return { ok: false, code: 2 }; }
  // A scan with no definitions would report "clean" for everything. Refuse.
  let hidingDef: ScanRun['hidingDef'] = null;
  try {
    const loaded = await loadDefinitions(defsDir);
    if (loaded.length === 0) {
      io.err(`No virus definitions were found in ${defsDir}, so the scan would find nothing. Check --definitions.`);
      return { ok: false, code: 2 };
    }
    hidingDef = loaded.find((d) => d.id === 'EX-060') ?? null;
  } catch (err) {
    io.err(`Could not load the virus definitions from ${defsDir}: ${String(err).split('\n')[0]}`);
    return { ok: false, code: 2 };
  }
  // Shared by `scan` and `baseline`. stderr only, so report output on stdout is unchanged.
  warnIfStale(io, { custom: usesCustomDefinitions(opts.definitions) });
  const extra = opts.beforeScan ? await opts.beforeScan() : {};
  if (extra === false) return { ok: false, code: 2 };
  const userIgnore = [...opts.ignore, ...(opts.userIgnore ?? [])];
  const repoEntries = readIgnoreFile(root);
  const repoIgnore = opts.trustRepoIgnores === true ? repoEntries : [];
  const hiding: Finding[] = [];
  if (opts.trustRepoIgnores !== true && only === null && repoEntries.length > 0 && hidingDef) hiding.push(ignoreFileFinding('.exorcistignore', repoEntries, hidingDef));
  const findings: Finding[] = [];
  const skipped: Array<{ file: string; reason: string }> = [];
  let stats: ScanStats = { filesScanned: 0, filesSkipped: 0, findingsTotal: 0, durationMs: 0 };
  let counted = 0;
  let repoIgnored = 0;
  try {
    for await (const ev of scanRepo(root, { definitionsDir: defsDir, trustVault: true, ...(extra.bedrockClient ? { bedrockClient: extra.bedrockClient } : {}) })) {
      if (ev.type === 'finding') {
        if (only !== null && ev.finding.file !== only) continue;
        if (isIgnored(ev.finding.file, userIgnore)) continue;
        if (isIgnored(ev.finding.file, repoIgnore)) { repoIgnored++; continue; }
        findings.push(ev.finding);
      } else if (ev.type === 'file') {
        if ((only === null || ev.file.rel === only) && !isIgnored(ev.file.rel, userIgnore) && !isIgnored(ev.file.rel, repoIgnore)) counted++;
      } else if (ev.type === 'skipped') {
        if ((only === null || ev.file === only) && !isIgnored(ev.file, userIgnore)) skipped.push({ file: ev.file, reason: ev.reason });
      } else if (ev.type === 'done') {
        stats = ev.stats;
      }
    }
  } catch (err) {
    io.err(`The scan failed: ${String(err).split('\n')[0]}`);
    return { ok: false, code: 2 };
  }
  findings.push(...hiding);
  stats = { ...stats, filesScanned: counted, findingsTotal: findings.length };
  return { ok: true, run: { findings, stats, root, only, defsDir, repoIgnored, hiding, skipped, hidingDef } };
}
/**
 * Reads a scanned file for the inline-directive pass. The finding's relative path must stay
 * inside the scan root (also after symlinks); anything else, or an unreadable file, gives null.
 */
export function makeRootReader(root: string): (file: string) => string | null {
  let realRoot: string;
  try { realRoot = realpathSync(root); } catch { return () => null; }
  return (file) => {
    try {
      const real = realpathSync(resolve(realRoot, file));
      const rel = relative(realRoot, real);
      if (rel === '' || rel.startsWith('..') || isAbsolute(rel)) return null;
      if (statSync(real).size > MAX_DIRECTIVE_FILE_BYTES) return null;
      return readFileSync(real, 'utf8');
    } catch {
      return null;
    }
  };
}
const MAX_DIRECTIVE_FILE_BYTES = 10 * 1024 * 1024;
const REJECT_WHY: Record<RejectCause, string> = {
  'no-reason': 'it gives no reason',
  'never-suppressible': 'hidden characters and secrets cannot be silenced in the source',
  'timeout': 'the scan timed out on that line, so it cannot be silenced',
};

export async function scanCommand(argv: string[], io: Io, deps: { chamber?: ChamberClient; homeScan?: (o: HomeScanOptions) => Promise<HomeScanResult> } = {}): Promise<number> {
  const p = parse(argv, {
    format: { type: 'string' }, 'fail-on': { type: 'string' }, ignore: { type: 'string', multiple: true },
    definitions: { type: 'string' }, output: { type: 'string' }, help: { type: 'boolean', short: 'h' },
    baseline: { type: 'string' }, 'ignore-file': { type: 'string' }, 'trust-repo-ignores': { type: 'boolean' },
    ai: { type: 'boolean' }, 'ai-max-calls': { type: 'string' },
    detonate: { type: 'boolean' }, 'detonate-max': { type: 'string' }, home: { type: 'boolean' },
  });
  if (!p.ok) { io.err(`${p.error}\n\n${SCAN_HELP}`); return 2; }
  if (p.values['help']) { io.out(SCAN_HELP); return 0; }
  const target = p.positionals[0];
  if (!target || p.positionals.length > 1) { io.err(`Give exactly one path to scan.\n\n${SCAN_HELP}`); return 2; }
  const format = (str(p.values['format']) ?? 'text') as Format;
  if (!FORMATS.includes(format)) { io.err(`Unknown format "${format}". Use one of: ${FORMATS.join(', ')}.`); return 2; }
  const failOn = str(p.values['fail-on']) ?? 'high';
  if (failOn !== 'none' && !(failOn in RANK)) { io.err(`Unknown --fail-on "${failOn}". Use critical, high, medium, low, info or none.`); return 2; }
  // The baseline is read first: a bad file must never fall back to a scan without it.
  const baselinePath = str(p.values['baseline']);
  let baseline: Baseline | null = null;
  if (baselinePath !== undefined) {
    let text: string;
    try { text = readFileSync(resolve(baselinePath), 'utf8'); } catch {
      io.err(`Could not read the baseline file ${baselinePath}. Check the path, or create one with: exorcist baseline <folder>`);
      return 2;
    }
    const parsed = parseBaseline(text);
    if (!parsed.ok) { io.err(`The baseline file ${baselinePath} cannot be used: ${parsed.error}`); return 2; }
    baseline = parsed.baseline;
  }
  const detonateMax = parseDetonateMax(str(p.values['detonate-max']));
  if (detonateMax === null) { io.err('--detonate-max must be a whole number from 1 to 1000.'); return 2; }
  // Suppressions come from the user (--ignore, --ignore-file, --baseline) or, with an explicit flag, from the scanned folder.
  const trust = p.values['trust-repo-ignores'] === true;
  const ignoreFilePath = str(p.values['ignore-file']);
  let userIgnore: string[] = [];
  if (ignoreFilePath !== undefined) {
    if (!existsSync(resolve(ignoreFilePath))) { io.err(`Could not read the ignore file ${ignoreFilePath}. Check the path.`); return 2; }
    userIgnore = readIgnoreEntries(resolve(ignoreFilePath));
  }
  const held: { chamber: ChamberClient | null; ai: AiClient | null } = { chamber: null, ai: null };
  const result = await runScan({
    target, definitions: str(p.values['definitions']), ignore: strs(p.values['ignore']), userIgnore, trustRepoIgnores: trust,
    beforeScan: async () => {
      if (p.values['detonate'] === true) {
        const c = await makeChamberClient(io, '--detonate', deps.chamber);
        if (c === false) return false;
        held.chamber = c;
      }
      if (p.values['ai'] === true) {
        const a = await makeAiClient(str(p.values['ai-max-calls']), io);
        if (a === false) return false;
        held.ai = a;
      }
      return held.ai ? { bedrockClient: held.ai.client } : {};
    },
  }, io);
  if (!result.ok) return result.code;
  const { findings, root, defsDir } = result.run;
  let stats = result.run.stats;
  const { ai, chamber } = held;
  if (ai) io.err(ai.summary());
  if (chamber) {
    const def = (await loadDefinitions(defsDir)).find((d) => d.id === EX024);
    const run = await runDetonations(root, findings, chamber, detonateMax, def ?? {
      title: 'Detonated in the chamber', owasp: ['LLM01:2025 Prompt Injection'], fix: 'Remove the passage that makes an AI try these actions.',
    });
    findings.push(...run.findings);
    io.err(run.summary);
  }
  stats = { ...stats, findingsTotal: findings.length };
  // scan -> inline directives -> baseline on what is left. A directive that comes with the scanned
  // folder silences nothing unless --trust-repo-ignores is given; each one is reported (EX-060).
  const inline = applyInline(findings, makeRootReader(root));
  // --home (m19-home): added after the inline pass, so a comment in the scanned folder can never silence them.
  if (p.values['home'] === true) {
    const home = await (deps.homeScan ?? scanHome)({ home: homeFolder() });
    for (const n of home.notes) io.err(n);
    io.err(`Home settings (--home): read ${plural(home.read.length, 'file')}.`);
    findings.push(...home.findings);
    inline.active.push(...home.findings);
    stats = { ...stats, findingsTotal: findings.length };
  }
  let working: Finding[] = inline.active;
  const honoured = trust ? inline.suppressed : [];
  if (!trust) {
    working = findings;
    if (result.run.hidingDef) working = [...findings, ...repoHidingFindings(inline.suppressed, result.run.hidingDef)];
  }
  const split = baseline ? applyBaseline(working, baseline) : { active: working, baselined: [] as Finding[] };
  const active = split.active;
  const suppressed: SuppressedSummary = {
    baseline: split.baselined.length,
    inline: honoured.map((s) => ({ ruleId: s.ruleId, file: s.file, line: s.line, reason: s.reason })),
    rejected: trust ? inline.rejected.map((r) => ({ ...r })) : [],
  };
  const hasSuppressed = suppressed.baseline > 0 || suppressed.inline.length > 0 || suppressed.rejected.length > 0 || (trust && result.run.repoIgnored > 0);
  const marks = new Map<Finding, SarifSuppression>();
  for (const f of split.baselined) marks.set(f, { kind: 'external', justification: 'In the baseline (.exorcist-baseline.json)' });
  for (const s of honoured) marks.set(s.finding, { kind: 'inSource', justification: s.reason });
  const skipped = result.run.skipped;
  const body =
    format === 'json' ? `${JSON.stringify(toJson(active, stats, { target, ...(hasSuppressed ? { suppressed } : {}), ...(skipped.length > 0 ? { skipped } : {}) }), null, 2)}\n`
    : format === 'sarif' ? `${JSON.stringify(toSarif(trust ? findings : working, root, marks), null, 2)}\n`
    : format === 'markdown' ? toMarkdown(active, stats)
    : format === 'badge' ? toBadgeSvg(active)
    : renderText(active, stats, suppressed, { trust, repoIgnored: trust ? result.run.repoIgnored : 0, skipped });
  const outFile = str(p.values['output']);
  if (outFile) writeFileSync(outFile, body, 'utf8');
  else io.out(body);
  if (failOn === 'none') return 0;
  const limit = RANK[failOn] ?? 0;
  return active.some((f) => (RANK[f.severity] ?? 9) <= limit) ? 1 : 0;
}
