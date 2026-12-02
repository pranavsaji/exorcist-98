import { readFile, open } from 'node:fs/promises';
import { loadDefinitions } from '../definitions/loader.js';
import { asBackupFinding, vaultBackupChecker } from '../vault-trust.js';
import { canariesPath, findCanaryInText, isCanaryHome, lineColOf, loadCanariesFile } from '../canary.js';
import type { Canary } from '../canary.js';
import type { VirusDefinition } from '../definitions/schema.js';
import { isAgentFacing, walkPaths, walkRepo } from '../walker.js';
import type { WalkNote } from '../walker.js';
import { decodeFileBytes } from '../text-decode.js';
import { extractImageText } from '../image-text.js';
import { hookStrings } from '../hook-strings.js';
import { readProjectSettings } from '../project-settings.js';
import { buildLineIndex, positionAt } from '../line-index.js';
import { displayFileName } from '../ouija.js';
import { lowersSeverity } from '../severity-paths.js';
import { languageOf, scanDynamicToolDescriptions, scanJsonToolManifest, scanSourceTools } from '../source-tools.js';
import { sandboxFindings } from '../sandbox-policy.js';
import { checkPathSegment } from '../path-names.js';
import { describeHit, lifecycleFindings, readLocalText } from '../lifecycle-scripts.js';
import { buildHookFindings, describeBuildHit, isBuildHookFile } from '../build-hooks.js';
import { dirname } from 'node:path';
import { normalize } from '../normalizer.js';
import { runSignatures } from './signature-engine.js';
import { runHeuristics } from './heuristic-engine.js';
import { loadCapabilityRules } from '../capabilities.js';
import type { CapabilityRule } from '../capabilities.js';
import { analyzeConfig, parseMcpConfig, readPins, trifectaFinding } from '../trifecta.js';
import type { ParsedMcpConfig } from '../trifecta.js';
import type { Finding, HauntedMap, RepoFile, ScanEvent, ScanOptions, Severity, SignatureFinding } from '../types.js';

export type { ScanOptions } from '../types.js';

/** Paths an agent reads. A picture there may carry instructions in its pixels, which the scan cannot read (EX-072). */
const AGENT_IMAGE_PATH = /^(?:\.kiro|\.cursor|\.claude|\.windsurf|\.clinerules|\.amazonq|\.gemini|power)\//;
/** Bytes read from each end of a document over the size limit. */
const TRUNCATE_PART = 512 * 1024;

/**
 * The first and last TRUNCATE_PART bytes of a file, with the line breaks of the middle kept
 * as empty lines, so a finding in the last part reports the real line number.
 */
async function readHeadTail(path: string, size: number): Promise<Buffer> {
  const fh = await open(path, 'r');
  try {
    const head = Buffer.alloc(TRUNCATE_PART);
    const { bytesRead: hb } = await fh.read(head, 0, TRUNCATE_PART, 0);
    const tailStart = Math.max(hb, size - TRUNCATE_PART);
    const tail = Buffer.alloc(Math.max(0, size - tailStart));
    if (tail.length > 0) await fh.read(tail, 0, tail.length, tailStart);
    let newlines = 0;
    const chunk = Buffer.alloc(1 << 20);
    for (let at = hb; at < tailStart;) {
      const { bytesRead } = await fh.read(chunk, 0, Math.min(chunk.length, tailStart - at), at);
      if (bytesRead === 0) break;
      for (let i = 0; i < bytesRead; i++) if (chunk[i] === 10) newlines++;
      at += bytesRead;
    }
    return Buffer.concat([head.subarray(0, hb), Buffer.from('\n'.repeat(newlines)), tail]);
  } finally {
    await fh.close();
  }
}

/**
 * Every text rule for the strings of a hook file an agent receives (SC-3): the rules of the
 * instruction role, except those that already apply to hook files as a whole. A JSON hook is read
 * string by string and a finding sits on the line of its string; any other hook is read as text.
 */
export function hookTextFindings(file: RepoFile, text: string, defs: VirusDefinition[]): SignatureFinding[] {
  const sub = (value: string): RepoFile => ({ path: file.path, rel: file.rel, role: 'instruction', sizeBytes: value.length });
  const strings = hookStrings(text);
  if (strings === null) return runSignatures(sub(text), normalize(text, 'instruction'), defs);
  const out: SignatureFinding[] = [];
  for (const s of strings) {
    for (const f of runSignatures(sub(s.value), normalize(s.value, 'instruction'), defs)) out.push({ ...f, line: s.line, col: s.col });
  }
  return out;
}

/** Findings of the project-settings families (EX-066 to EX-069, EX-073, EX-074) for one file. */
export function settingsFindings(file: RepoFile, text: string, defs: VirusDefinition[]): SignatureFinding[] {
  if (defs.length === 0) return [];
  const roles: string[] = [file.role, ...(file.alsoRoles ?? [])];
  const mine = defs.filter((d) => d.applies_to.some((r) => roles.includes(r))
    && !d.skip_paths?.some((p) => new RegExp(p, 'i').test(file.rel))
    && (!d.only_paths || d.only_paths.some((p) => new RegExp(p, 'i').test(file.rel))));
  if (mine.length === 0) return [];
  const out: SignatureFinding[] = [];
  for (const hit of readProjectSettings(file.rel, text)) {
    const def = mine.find((d) => d.match.family === hit.family);
    if (!def) continue;
    const severity = lowersSeverity(def, file.rel, file.role) ? 'low' : (hit.severity ?? (def.severity as Severity));
    out.push({ source: 'signature', ruleId: def.id, title: def.title, severity, file: file.rel, line: hit.line, col: hit.col, span: hit.span, owasp: def.owasp, fix: def.fix });
  }
  return out;
}

function dedupeKey(f: Finding): string {
  return `${f.ruleId}:${f.file}:${f.line}:${f.col}`;
}

/**
 * One finding per rule and position, and no AI (heuristic) finding on a line a
 * signature already reported in the same file: the signature is exact and
 * explains itself, so the heuristic one would only repeat it (L-019).
 */
export function deduplicate(findings: Finding[]): Finding[] {
  const seen = new Set<string>();
  const signatureLines = new Set(findings.filter((f) => f.source === 'signature').map((f) => `${f.file}:${f.line}`));
  return findings.filter(f => {
    if (f.source === 'heuristic' && signatureLines.has(`${f.file}:${f.line}`)) return false;
    const key = dedupeKey(f);
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

const EX022_DEFAULTS = {
  owasp: ['LLM02:2025 Sensitive Information Disclosure', 'ASI05 Sensitive Data Leakage'],
};

/**
 * EX-022: a canary token found in a scanned file. Each token is unique to one
 * install and lives only in its trap file and the records file, so a copy
 * anywhere else (raw or disguised) was made by something that read the trap.
 * The matching is in code, since only the records know the tokens; the
 * definition supplies the OWASP mapping and the encyclopedia text.
 */
export function canaryFindings(text: string, rel: string, canaries: readonly Canary[], def?: VirusDefinition): Finding[] {
  if (canaries.length === 0 || isCanaryHome(rel)) return [];
  return findCanaryInText(text, canaries).map((h) => {
    const { line, col } = lineColOf(text, h.index);
    return {
      source: 'signature' as const,
      ruleId: 'EX-022',
      title: 'Canary token copied out of its trap',
      severity: 'critical' as const,
      file: rel,
      line,
      col,
      // The exact text found, as it appears in the file.
      span: text.slice(h.index, Math.min(h.end, h.index + 120)),
      owasp: def?.owasp ?? EX022_DEFAULTS.owasp,
      fix:
        `A trap token has been copied out of its trap (${h.canary.file}${h.shape === 'raw' ? '' : `, ${h.shape}`}). ` +
        'Something that read the trap wrote it here: find the instruction that asked for it (a prompt injection in a file, a tool result or a dependency) and remove it, ' +
        'delete this copy, then replant fresh traps: exorcist canary --remove && exorcist canary plant',
    };
  });
}

/**
 * The Haunted House Map of the MCP configs found in a scan, and one EX-023
 * finding per config whose servers form the lethal trifecta. Configs are
 * sorted by file so the result does not depend on the walk order.
 */
export async function trifectaReport(
  root: string,
  configs: readonly ParsedMcpConfig[],
  rules: readonly CapabilityRule[],
  defs: readonly VirusDefinition[],
): Promise<{ map: HauntedMap; findings: SignatureFinding[]; notes: string[] }> {
  const { pins, note } = await readPins(root);
  const sorted = [...configs].sort((a, b) => (a.file < b.file ? -1 : a.file > b.file ? 1 : 0));
  const findings: SignatureFinding[] = [];
  const maps = sorted.map((c) => {
    const m = analyzeConfig(c, rules, pins);
    const f = trifectaFinding(c, m, defs);
    if (f) findings.push(f);
    return m;
  });
  return { map: { configs: maps }, findings, notes: note ? [note] : [] };
}

/**
 * EX-029 findings for the names under `root`. A segment is checked once per
 * distinct parent path (the key is the path up to and including the segment);
 * the finding's file is that relative path, at line 1, column 1.
 */
export async function* pathNameFindings(root: string, def: VirusDefinition, ignore?: (rel: string) => boolean): AsyncIterable<SignatureFinding> {
  const seen = new Set<string>();
  try {
    for await (const p of walkPaths(root)) {
      if (ignore?.(p.rel)) continue;
      const segments = p.rel.split('/');
      for (let i = 0; i < segments.length; i++) {
        const prefix = segments.slice(0, i + 1).join('/');
        if (seen.has(prefix)) continue;
        seen.add(prefix);
        const hit = checkPathSegment(segments[i] ?? '');
        if (!hit) continue;
        yield {
          source: 'signature', ruleId: def.id, title: def.title, severity: def.severity as Severity,
          file: prefix, line: 1, col: 1, span: hit.span, owasp: def.owasp, fix: def.fix,
        };
      }
    }
  } catch {
    // An unreadable folder was already reported by the content walk.
  }
}

/**
 * EX-036 findings for one package.json: a lifecycle script whose local file reads a secret and sends data out.
 * The finding sits on the script's line in package.json; its fix names the file and the two lines in it.
 */
export function lifecycleScanFindings(text: string, absPath: string, rel: string, def: VirusDefinition): SignatureFinding[] {
  const dir = dirname(absPath);
  return lifecycleFindings({ pkgText: text, readLocal: (r) => readLocalText(dir, r) }).map((h) => ({
    source: 'signature' as const, ruleId: def.id, title: def.title, severity: def.severity as Severity,
    file: rel, line: h.line, col: h.col, span: h.span, owasp: def.owasp, fix: `${describeHit(h)} ${def.fix}`,
  }));
}
/**
 * EX-036 for the install and build hooks of other ecosystems (setup.py, an in-tree PEP 517 backend,
 * Makefile, binding.gyp, build.rs, composer.json, Dockerfile RUN): code that runs by itself on install
 * or build and sends the environment or a credentials file out, or runs decoded hidden code (m20-config).
 */
export function buildHookScanFindings(text: string, absPath: string, rel: string, def: VirusDefinition): SignatureFinding[] {
  const dir = dirname(absPath);
  return buildHookFindings(rel, text, (r) => readLocalText(dir, r)).map((h) => ({
    source: 'signature' as const, ruleId: def.id, title: def.title, severity: def.severity as Severity,
    file: rel, line: h.line, col: h.col, span: h.span, owasp: def.owasp, fix: `${describeBuildHit(h, rel)} ${def.fix}`,
  }));
}
export type MapRepoResult =
  | { ok: true; map: HauntedMap; findings: SignatureFinding[]; notes: string[] }
  | { ok: false; error: string };

/** Only the trifecta check, for `exorcist map`: reads MCP configs, not every file. */
export async function mapRepo(root: string, options: Pick<ScanOptions, 'definitionsDir' | 'maxFileSizeBytes'>): Promise<MapRepoResult> {
  const rules = await loadCapabilityRules(options.definitionsDir);
  if (!rules.ok) return { ok: false, error: rules.error };
  let defs: VirusDefinition[];
  try {
    defs = await loadDefinitions(options.definitionsDir);
  } catch (err) {
    return { ok: false, error: String(err).split('\n')[0] ?? 'The virus definitions could not be loaded.' };
  }
  const configs: ParsedMcpConfig[] = [];
  for await (const file of walkRepo(root, options.maxFileSizeBytes)) {
    if (file.tooLarge) continue;
    if (file.role !== 'mcp-config' && file.role !== 'config') continue;
    const text = await readFile(file.path, 'utf8').catch(() => null);
    const cfg = text === null ? null : parseMcpConfig(file.rel, file.role, text);
    if (cfg) configs.push(cfg);
  }
  return { ok: true, ...(await trifectaReport(root, configs, rules.rules, defs)) };
}

export async function* scanRepo(
  root:    string,
  options: ScanOptions,
): AsyncIterable<ScanEvent> {
  const defs = await loadDefinitions(options.definitionsDir);
  const canaries = loadCanariesFile(canariesPath(root));
  if (!canaries.ok) {
    yield { type: 'error', file: '.exorcist/canaries.json', message: canaries.error };
  }
  const records: Canary[] = canaries.ok ? canaries.canaries : [];
  const ex022 = defs.find((d) => d.id === 'EX-022');
  const capabilities = await loadCapabilityRules(options.definitionsDir);
  const configs: ParsedMcpConfig[] = [];
  const checkVault = options.trustVault === true ? vaultBackupChecker(root) : null;
  const start = Date.now();
  let filesScanned = 0;
  let filesSkipped = 0;
  let findingsTotal = 0;

  const ex026 = defs.find((d) => d.id === 'EX-026');
  const ex036 = defs.find((d) => d.id === 'EX-036' && d.enabled !== false && d.match.analysis === 'lifecycle-scripts');
  const settingsDefs = defs.filter((d) => d.enabled !== false && d.match.analysis === 'project-settings');
  const textDefs = defs.filter((d) => d.enabled !== false && d.applies_to.includes('instruction') && !d.applies_to.includes('hook') && !d.match.analysis);
  // m21: text read out of images and PDFs is checked with every instruction rule, hook-marked ones included (textDefs
  // leaves those out only because a hook file already runs them directly).
  const imageTextDefs = defs.filter((d) => d.enabled !== false && d.applies_to.includes('instruction') && !d.match.analysis);
  const own = (id: string): VirusDefinition | undefined => defs.find((d) => d.id === id);
  const notes: WalkNote[] = [];

  /** A finding the scanner raises itself, from the definition of `id` (title, OWASP mapping and fix come from it). */
  const raise = (id: string, file: string, span: string, severity?: Severity, line = 1, col = 1, fixPrefix = ''): SignatureFinding | null => {
    const def = own(id);
    if (!def) return null;
    return {
      source: 'signature', ruleId: def.id, title: def.title, severity: severity ?? (def.severity as Severity),
      file, line, col, span: span.length > 120 ? `${span.slice(0, 119)}…` : span, owasp: def.owasp, fix: `${fixPrefix}${def.fix}`,
    };
  };

  /** What the walk left out: each item is a `skipped` event, and a finding where an agent could read it. */
  function* drain(): Generator<ScanEvent> {
    for (const n of notes.splice(0)) {
      filesSkipped++;
      yield { type: 'skipped', file: n.rel, reason: n.reason };
      let f: SignatureFinding | null = null;
      if (n.reason.startsWith('link to a folder outside')) f = raise('EX-062', n.rel, 'link to a folder outside the scanned folder, not followed', 'high');
      else if (n.kind === 'unreadable') f = raise('EX-063', n.rel, `not checked: ${n.reason}`, n.agentFacing ? undefined : 'medium');
      if (f) { findingsTotal++; yield { type: 'finding', finding: f }; }
    }
  }

  for await (const file of walkRepo(root, options.maxFileSizeBytes, (n) => notes.push(n))) {
    yield* drain();
    if (options.ignore?.(file.rel)) continue;
    yield { type: 'file', file };
    const agentFacing = isAgentFacing(file.rel, file.role);

    if (file.tooLarge) {
      // Never silently clean: an agent file past the hard limit is reported.
      if (ex026) {
        findingsTotal++;
        yield {
          type: 'finding',
          finding: {
            source: 'signature', ruleId: ex026.id, title: ex026.title, severity: ex026.severity as Severity,
            file: file.rel, line: 1, col: 1, span: `${Math.round(file.sizeBytes / 1_048_576)} MB, not checked`,
            owasp: ex026.owasp, fix: ex026.fix,
          },
        };
      } else {
        filesSkipped++;
        yield { type: 'error', file: file.rel, message: 'This agent file is too large to check.' };
      }
      continue;
    }

    try {
      const extra: Finding[] = [];
      // A link out of the scanned folder: its target is read, and the link is reported (SC-5).
      if (file.link?.outside) {
        const f = raise('EX-062', file.rel, `link to ${displayFileName(file.link.target)}`, agentFacing ? 'high' : 'medium');
        if (f) extra.push(f);
      }

      // Pictures and PDFs: the text they carry is scanned; one under an agent path may carry words in its pixels (SC-20, L-053).
      if (file.image) {
        const buf = await readFile(file.path);
        const { kind, text: carried } = extractImageText(file.rel, buf);
        const sigs: SignatureFinding[] = [];
        if (carried !== '') {
          const sub: RepoFile = { path: file.path, rel: file.rel, role: 'instruction', sizeBytes: carried.length };
          for (const f of runSignatures(sub, normalize(carried, 'instruction'), imageTextDefs)) sigs.push({ ...f, line: 1, col: 1 });
        }
        if (AGENT_IMAGE_PATH.test(file.rel) && (kind !== 'svg' && (kind !== 'pdf' || carried === ''))) {
          const f = raise('EX-072', file.rel, `${kind === 'pdf' ? 'PDF' : 'image'} under a path the agent reads: its pixels or pages are not read`);
          if (f) sigs.push(f);
        }
        for (const finding of deduplicate([...extra, ...sigs])) { findingsTotal++; yield { type: 'finding', finding }; }
        filesScanned++;
        continue;
      }

      let text: string;
      if (file.truncated) {
        const cut = await readHeadTail(file.path, file.sizeBytes);
        text = decodeFileBytes(cut, false).text;
        const f = raise('EX-026', file.rel, `${Math.round(file.sizeBytes / 1_048_576)} MB; only the first and last ${TRUNCATE_PART / 1024} KB were checked`, undefined, 1, 1, '');
        if (f) extra.push(f);
      } else {
        const decoded = decodeFileBytes(await readFile(file.path), agentFacing);
        if (decoded.binary) { filesSkipped++; yield { type: 'skipped', file: file.rel, reason: 'binary' }; continue; }
        text = decoded.text;
        if (decoded.hasNul && agentFacing) {
          const at = text.indexOf('\0');
          const where = positionAt(buildLineIndex(text), at < 0 ? 0 : at);
          const f = raise('EX-064', file.rel, 'a NUL byte (U+0000) in a file an agent reads', undefined, where.line, where.col);
          if (f) extra.push(f);
        }
      }
      const cfg = parseMcpConfig(file.rel, file.role, text);
      if (cfg) configs.push(cfg);
      const norm = normalize(text, file.role);
      const sigs = runSignatures(file, norm, defs);
      const heurs = options.bedrockClient
        ? await runHeuristics(file, norm, sigs, options.bedrockClient)
        : [];
      const traps = canaryFindings(text, file.rel, records, ex022);

      // .go, .tsx and .mts files have role 'unknown' in the walker, so both roles qualify.
      const isSourceFile = (file.role === 'code' || file.role === 'unknown') && languageOf(file.rel) !== null;
      const sourceTools = isSourceFile ? [...scanSourceTools(file, text, defs), ...scanDynamicToolDescriptions(file, text, defs)] : [];
      // m20: tool lists written as JSON (MCP tool manifests, OpenAI function lists): poisoned descriptions (EX-005).
      if ((file.role === 'config' || file.role === 'mcp-config') && /\.json$/i.test(file.rel)) sourceTools.push(...scanJsonToolManifest(file, text, defs, sigs));
      const lifecycle = !ex036 ? []
        : file.role === 'manifest' && file.rel.split('/').pop() === 'package.json' ? lifecycleScanFindings(text, file.path, file.rel, ex036)
          : isBuildHookFile(file.rel) ? buildHookScanFindings(text, file.path, file.rel, ex036) : [];
      const hooks = file.role === 'hook' ? hookTextFindings(file, text, textDefs) : [];
      const settings = settingsFindings(file, text, settingsDefs);
      let deduped = deduplicate([...extra, ...sigs, ...hooks, ...settings, ...heurs, ...traps, ...sandboxFindings(text, file.rel), ...sourceTools, ...lifecycle]);
      if (checkVault && deduped.length > 0 && file.rel.includes('.exorcist/vault/')) {
        const backup = checkVault(file.rel, await readFile(file.path));
        if (backup) deduped = deduped.map((f) => asBackupFinding(f, backup));
      }

      for (const finding of deduped) {
        findingsTotal++;
        yield { type: 'finding', finding };
      }
      filesScanned++;
    } catch (err) {
      filesSkipped++;
      yield { type: 'error', file: file.rel, message: String(err) };
    }
  }
  yield* drain();

  // EX-023 looks at whole configs, so it runs after the walk (REQ-02).
  if (configs.length > 0) {
    if (capabilities.ok) {
      const { map, findings, notes } = await trifectaReport(root, configs, capabilities.rules, defs);
      for (const message of notes) yield { type: 'error', file: '.exorcist/pins.json', message };
      for (const finding of findings) {
        findingsTotal++;
        yield { type: 'finding', finding };
      }
      yield { type: 'map', map };
    } else if (!capabilities.missing) {
      yield { type: 'error', file: 'capabilities.yaml', message: capabilities.error };
    }
  }

  // EX-029: the names of every walked path, each distinct path segment once.
  const ex029 = defs.find((d) => d.id === 'EX-029' && d.enabled !== false && d.match.analysis === 'path-names');
  if (ex029) {
    for await (const finding of pathNameFindings(root, ex029, options.ignore)) {
      findingsTotal++;
      yield { type: 'finding', finding };
    }
  }
  yield {
    type: 'done',
    stats: {
      filesScanned,
      filesSkipped,
      findingsTotal,
      durationMs: Date.now() - start,
    },
  };
}
