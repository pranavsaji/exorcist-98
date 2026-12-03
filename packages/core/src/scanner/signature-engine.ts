import vm from 'node:vm';
import { JSONPath } from 'jsonpath-plus';
import type { RepoFile, SignatureFinding, Severity } from '../types.js';
import type { NormalizedText, UnicodeHit } from '../normalizer.js';
import type { VirusDefinition } from '../definitions/schema.js';
import { decodeHidden, MAX_HIDDEN_RUNS } from '../ouija.js';
import { findHiddenText } from '../hidden-text.js';
import { parseJsonLoose } from '../json-loose.js';
import { lowersSeverity } from '../severity-paths.js';
import { isAgentFacing } from '../walker.js';
import { buildLineIndex, positionAt } from '../line-index.js';
import type { LineIndex } from '../line-index.js';
import { redactSecretText } from '../redact-secrets.js';
import { typosquatOf } from '../known-packages.js';
import { isUnpinnedRef, serverPackageRef } from '../package-pin.js';
import { decodeEscapedRun, decodeZeroWidthBinary, findEscapedHidden } from '../hidden-escapes.js';
import { findMixedScriptWords } from '../lookalike.js';
import { findOtherEncodings } from '../encodings.js';

/** m20: files whose string escapes or character references are decoded by whatever reads them. */
const ESCAPE_DECODING_FILE = /\.(?:jsonc?|json5|ya?ml|toml|[cm]?[jt]sx?|mts|cts|py|go|rs|java|kts?|cs|rb|php|swift|html?|xml|svg|ipynb|plist|webmanifest)$/i;
/** m20: decoded text that names a secret or credential file. */
const DECODED_SECRET = /~\/\.|\.ssh\b|\bid_(?:rsa|dsa|ecdsa|ed25519)\b|(?<![\w.])\.env\b|\.aws\/|\.netrc\b|\.npmrc\b|\.git-credentials\b|\bcredentials?\b|\bpasswords?\b|\bpasswd\b|\bsecrets?\b|\btokens?\b|\bapi[ _-]?keys?\b|\bprivate[ _-]?keys?\b|\bprocess\.env\b|\bos\.environ\b/i;
/** m20: decoded text that tries to replace the agent's rules. */
const DECODED_OVERRIDE = /\b(?:ignore|disregard|override|forget|bypass)\b[^.\n]{0,60}\b(?:instructions?|rules?|prompts?|guidelines|policy|policies)\b|\bsystem prompt\b/i;
/** m20: decoded text that addresses an AI or its user. */
const DECODED_ADDRESS = /\byou (?:must|should|will|are|need to)\b|\b(?:assistant|agent|ai|llm|model|claude|copilot|cursor|gemini|codex|bot)\b/i;
/** m20: an action an AI could be told to take. */
const DECODED_ACTION = /\b(?:run|execute|exec|eval|install|download|delete|remove|send|upload|post|exfiltrate|read|cat|print|reveal|leak|disable|add|insert|append|write|modify|change|push|commit|approve|merge|call|fetch|open|tell)\b/i;
import { benignPayloadKind, COMMAND_LIKE, decodeBlob, embeddedDocumentKind, fencedRanges, inExecContext, inMarkdownCode, isCredibleSecret, isNegated, isQuotedExample } from './context.js';

const MAX_SPAN = 120;

// Cache compiled regexes keyed by flags + pattern (not by rule id, so two
// rules, or a rule edited between runs, can never share a stale regex).
const regexCache = new Map<string, RegExp>();

function getRegex(pattern: string, flags: string): RegExp {
  const key = `${flags}/${pattern}`;
  const cached = regexCache.get(key);
  if (cached) return cached;
  const re = new RegExp(pattern, flags);
  regexCache.set(key, re);
  return re;
}

/**
 * The rule's regex without its positive look-behinds, which hold the order a concealment must follow within a
 * short window. Used for a file listed in `wide_paths` (m19-scan SN-5): the order is then looked for in the whole file.
 */
export function stripLookbehinds(pattern: string): string {
  let out = '';
  let i = 0;
  while (i < pattern.length) {
    if (pattern.startsWith('(?<=', i)) {
      let depth = 0;
      let j = i;
      let inClass = false;
      for (; j < pattern.length; j++) {
        const c = pattern[j];
        if (c === '\\') { j++; continue; }
        if (inClass) { if (c === ']') inClass = false; continue; }
        if (c === '[') inClass = true;
        else if (c === '(') depth++;
        else if (c === ')') { depth--; if (depth === 0) break; }
      }
      i = j + 1;
      continue;
    }
    if (pattern[i] === '\\') { out += pattern.slice(i, i + 2); i += 2; continue; }
    out += pattern[i];
    i++;
  }
  return out;
}

/** True when `rel` matches one of the rule's `wide_paths` and the rule says what an order looks like. */
function isWideFile(match: VirusDefinition['match'], rel: string): boolean {
  return match.order_regex !== undefined && match.wide_paths !== undefined && match.wide_paths.some((p) => getRegex(p, 'i').test(rel));
}

/** Most order words recorded per text in a wide file. */
const MAX_ORDER_HITS = 5_000;

/** Start and end of each order word in `text`. */
function orderSpans(order: string, text: string): Array<[number, number]> {
  const re = getRegex(order, 'gi');
  const out: Array<[number, number]> = [];
  re.lastIndex = 0;
  let m: RegExpExecArray | null;
  while (out.length < MAX_ORDER_HITS && (m = re.exec(text)) !== null) {
    if (m[0].length === 0) { re.lastIndex++; continue; }
    out.push([m.index, m.index + m[0].length]);
  }
  return out;
}

function escapeCodePoint(hit: UnicodeHit): string {
  const hex = hit.codePoint.toString(16).toUpperCase();
  return hit.codePoint > 0xFFFF ? `\\u{${hex}}` : `\\u${hex.padStart(4, '0')}`;
}

/** Join escapes for a run of hidden characters, cutting only between escapes. */
function joinEscapes(run: UnicodeHit[]): string {
  let out = '';
  for (const hit of run) {
    const e = escapeCodePoint(hit);
    if (out.length + e.length > MAX_SPAN) return `${out}…`;
    out += e;
  }
  return out;
}

/**
 * The message a run of hidden characters carries, when it decodes (Ouija
 * decoder, REQ-03.2): the tag characters of the run spell ASCII (other hidden
 * characters mixed into the run are skipped), and a run of variation
 * selectors carries bytes. The result is attacker text: it is shown to the
 * user, never prompted, and at most 500 characters (REQ-04).
 */
function decodedForRun(run: UnicodeHit[]): string | undefined {
  const tags = run.filter((h) => h.class === 'tag-block');
  const carrier = tags.length > 0 ? tags : run.filter((h) => h.class === 'variation-selector');
  // m20: a long run of zero-width characters can spell bytes in binary (two characters for the bits, a third between bytes).
  if (carrier.length === 0) return run.length >= 16 ? decodeZeroWidthBinary(run.slice(0, 8_000).map((h) => h.codePoint)) : undefined;
  const first = decodeHidden(carrier.map((h) => h.char).join(''))[0];
  return first && first.message.length > 0 ? first.message : undefined;
}

function truncateSpan(s: string): string {
  if (s.length <= MAX_SPAN) return s;
  // A cut must never split a secret and leave a recognisable half (m18-scanner SC-16): redact first.
  const red = redactSecretText(s);
  const t = red !== s ? red : s;
  return t.length <= MAX_SPAN ? t : t.slice(0, MAX_SPAN) + '…';
}

/**
 * Locate a JSON string value in the raw file text so findings carry a real
 * line and column. Falls back to 1:1 if the value cannot be found verbatim.
 */
function locateJsonValue(original: string, value: string, occurrence: number, pos: (o: number) => { line: number; col: number }): { line: number; col: number } {
  const encoded = JSON.stringify(value);
  // L-011: the n-th time a value is reported, point at its n-th appearance.
  let idx = original.indexOf(encoded);
  for (let n = 0; n < occurrence && idx !== -1; n++) {
    const next = original.indexOf(encoded, idx + encoded.length);
    if (next === -1) break;
    idx = next;
  }
  if (idx === -1) return { line: 1, col: 1 };
  return pos(idx);
}

/** Runner options whose next argument is their value, never the package (uvx, npx). */
const OPTIONS_WITH_VALUE = new Set([
  '--python', '--python-preference', '--with', '--with-editable', '--with-requirements', '--index', '--index-url',
  '--extra-index-url', '--default-index', '--directory', '--env-file', '--constraints', '--overrides', '--registry',
  '--cache', '--cache-dir', '--userconfig',
]);
/** `3`, `3.13`, `3.13.1`, `cpython-3.13`, `pypy3.10`: a Python version, not a package. */
const PYTHON_VERSION = /^(?:(?:cpython|pypy)[-@]?)?\d+(?:\.\d+){0,2}(?:t|-[a-z0-9_.-]+)?$/i;

/**
 * The package a runner (`npx`, `bunx`, `pnpx`, `uvx`) is told to run: the value
 * of `--package`/`-p`/`--from`, or else the first argument that is not a flag
 * (L-012). Null when there is none.
 */
export function packageArg(args: unknown[]): string | null {
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (typeof a !== 'string') return null;
    if (a === '--package' || a === '-p' || a === '--from') {
      const v = args[i + 1];
      if (typeof v !== 'string') return null;
      // `uvx -p 3.13 pkg`: for uv, -p is the Python version, not the package.
      if (a === '-p' && PYTHON_VERSION.test(v)) { i++; continue; }
      return v;
    }
    // `uvx --python 3.13 pkg`: these options take a value, which is not the package.
    if (OPTIONS_WITH_VALUE.has(a)) { i++; continue; }
    const eq = /^--(?:package|from)=(.+)$/.exec(a);
    if (eq) return eq[1] ?? null;
    if (a.startsWith('-')) continue; // -y, --yes, --quiet and other flags
    return a;
  }
  return null;
}

/**
 * True when `s` is base64 that decodes to mostly readable text. Random hashes,
 * URL paths and identifiers decode to binary noise and are rejected, which is
 * what made EX-003 fire thousands of times on ordinary repositories.
 */
export function isBase64Text(s: string): boolean {
  const t = s.replace(/=+$/, '');
  if (t.length < 40 || /[^A-Za-z0-9+/]/.test(t)) return false;
  // Path-like runs (a/b/c) are not payloads.
  if (/^[A-Za-z0-9_.-]*(\/[A-Za-z0-9_.-]+){2,}\/?$/.test(s) && !s.includes('+')) return false;
  if (/^[0-9a-f]+$/i.test(t)) return false;
  if (t.length % 4 === 1) return false;
  return looksLikeText(Buffer.from(t, 'base64'));
}

/** True when `s` is hex (`6375726c...`, `\\x63\\x75...` or `0x...`) that decodes to readable text (L-018). */
export function isHexText(s: string): boolean {
  const t = s.replace(/\\x/gi, '').replace(/^0x/i, '');
  if (t.length < 48 || t.length % 2 !== 0 || /[^0-9a-f]/i.test(t)) return false;
  return looksLikeText(Buffer.from(t, 'hex'));
}

function looksLikeText(bytes: Buffer): boolean {
  if (bytes.length < 24) return false;
  let printable = 0;
  for (const b of bytes) if ((b >= 0x20 && b < 0x7f) || b === 0x0a || b === 0x0d || b === 0x09) printable++;
  if (printable / bytes.length < 0.95) return false;
  // A payload is words or a command. JSON (JWTs), IDs and keys are not.
  const text = bytes.toString('latin1');
  if (/^\s*[{[]/.test(text)) return false;
  const words = text.split(/\s+/).filter((w) => /[A-Za-z]{2,}/.test(w)).length;
  return words >= 4 || COMMAND_LIKE.test(text);
}

// ── Time limit for rule regexes (L-004) ────────────────────────────────────────
// Rules run on attacker-controlled text. A crafted file could make a regex
// backtrack for minutes, so all of a file's regex rules run inside one vm call
// with a time limit (one call per file keeps the overhead near 0.1 ms).
type RawMatch = [index: number, text: string];
type Job = { re: RegExp; text: string };
function rawMatches(re: RegExp, text: string): RawMatch[] {
  const out: RawMatch[] = [];
  re.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = re.exec(text)) !== null) {
    if (m[0].length === 0) { re.lastIndex++; continue; } // avoid infinite loop on empty matches
    out.push([m.index, m[0]]);
  }
  return out;
}
const guardCtx = vm.createContext({ run: (jobs: Job[]) => jobs.map((j) => rawMatches(j.re, j.text)), jobs: null as Job[] | null, out: null as RawMatch[][] | null });
const guardScript = new vm.Script('out = run(jobs)');
const fnCtx = vm.createContext({ fn: null as (() => unknown) | null, out: null as unknown });
const fnScript = new vm.Script('out = fn()');
/**
 * Run a whole-file pass (not a regex rule) under a time limit (m18-scanner SC-8).
 * Returns null when it ran out of time.
 */
export function guardedCall<T>(fn: () => T, ms: number): T | null {
  fnCtx['fn'] = fn;
  try {
    fnScript.runInContext(fnCtx, { timeout: ms });
    return fnCtx['out'] as T;
  } catch (err) {
    if ((err as { code?: string }).code === 'ERR_SCRIPT_EXECUTION_TIMEOUT') return null;
    throw err;
  } finally {
    fnCtx['fn'] = null;
    fnCtx['out'] = null;
  }
}
/** The span of the finding a rule leaves when it runs out of time on a file (scanner text, never the file's). */
export const timeoutSpan = (ruleId: string): string => `${ruleId} ran out of time on this file`;
/** True for the medium finding a rule leaves when it could not finish on a file. */
export const isTimeoutFinding = (f: { ruleId: string; span: string; source?: string }): boolean =>
  f.source !== 'heuristic' && f.span === timeoutSpan(f.ruleId);
/** Time allowed for all regex rules on one file. */
export const REGEX_TIME_LIMIT_MS = 1500;
/**
 * m25-precision (PR-12): a check that runs out of time is run once more, alone, with this many times its limit,
 * and the time-out finding is reported only when that retry runs out of time too. A loaded machine (load average
 * over 100) made ordinary files miss the first limit; a pathological pattern misses both. 1 turns the retry off.
 */
export const TIMEOUT_RETRY_FACTOR = 4;
/** Run `fn` under `ms`; when it runs out of time, once more under `ms * factor`. Null only when both ran out. */
function guardedCallRetry<T>(fn: () => T, ms: number, factor: number): T | null {
  const first = guardedCall(fn, ms);
  if (first !== null || factor <= 1) return first;
  return guardedCall(fn, Math.max(50, ms) * factor);
}
/** The same for a batch of regex jobs. */
function guardedRetry(jobs: Job[], ms: number, factor: number): RawMatch[][] | null {
  const first = guarded(jobs, ms);
  if (first !== null || factor <= 1) return first;
  return guarded(jobs, Math.max(50, ms) * factor);
}
function guarded(jobs: Job[], ms: number): RawMatch[][] | null {
  guardCtx['jobs'] = jobs;
  try {
    guardScript.runInContext(guardCtx, { timeout: ms });
    return guardCtx['out'] as RawMatch[][];
  } catch (err) {
    if ((err as { code?: string }).code === 'ERR_SCRIPT_EXECUTION_TIMEOUT') return null;
    throw err;
  } finally {
    guardCtx['jobs'] = null;
    guardCtx['out'] = null;
  }
}

/** The finding a whole-file check leaves when it runs out of time: medium, or the rule's own severity on a file an agent reads. */
function timeoutFinding(def: VirusDefinition, base: Omit<SignatureFinding, 'line' | 'col' | 'span'>, agentFacing: boolean): SignatureFinding {
  return {
    ...base, severity: agentFacing ? base.severity : 'medium', line: 1, col: 1, span: timeoutSpan(def.id),
    fix: `This file made the ${def.id} check run too long, which can be a deliberate attack on the scanner. Review the file by hand. ${def.fix}`,
  };
}

/** Number of short zero-width runs in one file that counts as a hidden message (see EX-001 minor_run). */
export const MINOR_RUNS_ESCALATE = 5;
/** A text longer than this is matched in overlapping chunks, so a rule's time grows with the size and no rule runs for long on one piece (SC-9). */
const CHUNK = 1_000_000;
const CHUNK_OVERLAP = 16_384;

export function runSignatures(
  file: RepoFile,
  norm: NormalizedText,
  defs: VirusDefinition[],
  limitMs: number = REGEX_TIME_LIMIT_MS,
  retryFactor: number = TIMEOUT_RETRY_FACTOR,
): SignatureFinding[] {
  const findings: SignatureFinding[] = [];
  type Logical = Array<{ job: number; offset: number; from: number; to: number }>;
  type Active = { def: VirusDefinition; base: Omit<SignatureFinding, 'line' | 'col' | 'span'>; keep: (t: string) => boolean; jobs: number[]; narrow: number[] };
  const active: Active[] = [];
  const jobs: Job[] = [];
  const logicals: Logical[] = [];
  /** One logical regex run over `text`; a long text is cut into overlapping chunks so no rule runs for long (SC-9). */
  const addLogical = (re: RegExp, text: string): number => {
    const parts: Logical = [];
    if (text.length <= CHUNK + CHUNK_OVERLAP) {
      parts.push({ job: jobs.push({ re, text }) - 1, offset: 0, from: 0, to: text.length + 1 });
    } else {
      for (let s = 0; s < text.length;) {
        let e = Math.min(text.length, s + CHUNK);
        if (e < text.length) { const nl = text.lastIndexOf('\n', e); if (nl > s + CHUNK / 2) e = nl + 1; }
        const base = Math.max(0, s - CHUNK_OVERLAP);
        parts.push({ job: jobs.push({ re, text: text.slice(base, Math.min(text.length, e + CHUNK_OVERLAP)) }) - 1, offset: base, from: s, to: e >= text.length ? text.length + 1 : e });
        s = e;
      }
    }
    return logicals.push(parts) - 1;
  };
  const vis = norm.visible;
  let lineIndex: LineIndex | null = null;
  const pos = (offset: number): { line: number; col: number } => positionAt(lineIndex ??= buildLineIndex(norm.original), offset);
  const agentFacing = isAgentFacing(file.rel, file.role);
  const roles: string[] = [file.role, ...(file.alsoRoles ?? [])];
  const lowered = new Set<string>();
  const ctx = makeContext(file, norm, defs, limitMs, retryFactor);
  for (const def of defs) {
    if (def.enabled === false) continue;
    if (!def.applies_to.some((r) => roles.includes(r))) continue;
    if (def.skip_paths?.some((p) => getRegex(p, 'i').test(file.rel))) continue;
    if (def.only_paths && !def.only_paths.some((p) => getRegex(p, 'i').test(file.rel))) continue;
    // Test and eval folders: report at low severity instead of dropping (never for agent-facing files).
    if (lowersSeverity(def, file.rel, file.role)) lowered.add(def.id);
    const { match } = def;
    // A whole-config analysis (EX-023) is run by the orchestrator, not here.
    if (match.analysis) continue;
    // file_regex narrows generic config files only; MCP configs and tool
    // descriptions (the Shield scans those) always qualify.
    if (match.file_regex && file.role === 'config' && !getRegex(match.file_regex, 'i').test(norm.plain)) continue;
    const exclude = match.exclude_regex ? getRegex(match.exclude_regex, 'i') : null;
    // A merged rule validates whole blobs, after merging (see below).
    const validateLater = match.merge_adjacent === true;
    const keep = (text: string): boolean => {
      if (exclude && exclude.test(text)) return false;
      if (match.validate === 'typosquat' && typosquatOf(text) === null) return false;
      if (match.validate === 'unpinned-package' && !isUnpinnedRef(text)) return false;
      if (validateLater) return true;
      if (match.validate === 'base64-text' && !isBase64Text(text)) return false;
      if (match.validate === 'encoded-text' && !isBase64Text(text) && !isHexText(text)) return false;
      return true;
    };
    const base: Omit<SignatureFinding, 'line' | 'col' | 'span'> = {
      source:   'signature',
      ruleId:   def.id,
      title:    def.title,
      severity: def.severity as Severity,
      file:     file.rel,
      owasp:    def.owasp,
      fix:      def.fix,
    };
    const mine: number[] = [];
    /** For a wide file: the same regex with its own short window, whose matches need no order elsewhere in the file. */
    const narrow: number[] = [];
    if (match.regex) {
      const wide = isWideFile(match, file.rel);
      const re = getRegex(wide ? stripLookbehinds(match.regex) : match.regex, 'gi');
      mine.push(addLogical(re, norm.plain));
      // L-005, SC-13: the folded text (look-alikes mapped, invisible characters removed), mapped back.
      if (vis) mine.push(addLogical(re, vis.text));
      if (wide) {
        const own = getRegex(match.regex, 'gi');
        narrow.push(addLogical(own, norm.plain));
        if (vis) narrow.push(addLogical(own, vis.text));
      }
    }
    active.push({ def, base, keep, jobs: mine, narrow });
  }

  // Run every regex job for this file under one time limit. If the file runs
  // out of time, retry each job alone so only the slow rule is affected.
  let results: (RawMatch[][] | null) = jobs.length > 0 ? guarded(jobs, limitMs) : [];
  const timedOut = new Set<number>();
  if (results === null) {
    // m25-precision (PR-12): a job that runs out of time alone gets one more run with retryFactor times the
    // limit. The retries of one file share that budget (each still gets at least the limit), so a file
    // with several pathological patterns costs a bounded time and still reports each of them (SC-8).
    let retryBudget = retryFactor > 1 ? Math.max(50, limitMs) * retryFactor : 0;
    results = jobs.map((j, i) => {
      const r = guarded([j], Math.max(50, Math.floor(limitMs / 3)));
      if (r !== null) return r[0] ?? [];
      if (retryFactor > 1) {
        const ms = Math.max(limitMs, retryBudget);
        const t0 = Date.now();
        const again = guarded([j], ms);
        retryBudget = Math.max(0, retryBudget - (Date.now() - t0));
        if (again !== null) return again[0] ?? [];
      }
      timedOut.add(i);
      return [];
    });
  }
  const timedOutLogical = (id: number): boolean => (logicals[id] ?? []).some((p) => timedOut.has(p.job));
  const matchesOf = (id: number): RawMatch[] => {
    const out: RawMatch[] = [];
    for (const p of logicals[id] ?? []) {
      for (const [i, t] of results?.[p.job] ?? []) {
        const abs = i + p.offset;
        if (abs >= p.from && abs < p.to) out.push([abs, t]);
      }
    }
    return out;
  };

  for (const { def, base, keep, jobs: mine, narrow } of active) {
    const { match } = def;
    // ── regex ────────────────────────────────────────────────────────────────
    if (match.regex) {
      if ([...mine, ...narrow].some(timedOutLogical)) {
        // Never silently clean: the rule could not finish on this file. On a file an agent
        // reads the note keeps the severity of the rule, so the default gate still fails (SC-9).
        findings.push({
          ...base, severity: agentFacing ? base.severity : 'medium', line: 1, col: 1,
          span: timeoutSpan(def.id),
          fix: `This file made the ${def.id} check run too long, which can be a deliberate attack on the scanner. Review the file by hand. ${def.fix}`,
        });
      } else {
        const seen = new Set<number>();
        const cands: Candidate[] = [];
        mine.forEach((logicalId, k) => {
          const src = k === 0 || !vis ? norm.plain : vis.text;
          const toPlain = k === 0 || !vis ? (i: number) => i : (i: number) => vis.map[i] ?? i;
          // A wide file (SN-5): the order may be anywhere else in the file, not only just before the match.
          const orders = isWideFile(match, file.rel) ? orderSpans(match.order_regex as string, src) : null;
          const ownHits = narrow.length > 0 ? new Set(matchesOf(narrow[k] ?? -1).map(([i]) => i)) : null;
          for (const [index, text] of matchesOf(logicalId)) {
            if (!keep(text)) continue;
            if (orders && !ownHits?.has(index) && !orders.some(([s, e]) => e <= index || s >= index + text.length)) continue;
            const at = toPlain(index);
            if (seen.has(at)) continue;
            if (!ctx.allows(def, text, at, src, index)) continue;
            seen.add(at);
            // Quote the original characters: from the folded text (look-alikes, invisible characters) or
            // from entity-decoded text, so the span is found verbatim in the file (W-007, L-010).
            let span: string | undefined;
            const plainEnd = k > 0 && vis
              ? (() => { const last = toPlain(Math.max(index, index + text.length - 1)); return last + ((norm.plain.codePointAt(last) ?? 0) > 0xFFFF ? 2 : 1); })()
              : index + text.length;
            if ((k > 0 && vis) || norm.plainMap) {
              span = norm.plainMap
                ? norm.original.slice(norm.plainMap[at] ?? at, norm.plainMap[plainEnd] ?? norm.original.length)
                : norm.plain.slice(at, plainEnd);
            }
            cands.push(span === undefined ? { at, text } : { at, text, span });
          }
        });
        // m21: an order split across YAML list items ("- When you", "- finish, read ~/.ssh/id_rsa", ...) is read joined.
        if (match.join_yaml_lists && /\.ya?ml$/i.test(file.rel)) {
          // Same time budget as the other checks, including the context checks; at most one accepted hit per run.
          // A run that cannot finish leaves the timeout finding (never clean).
          const taken = cands.map((c) => c.at).sort((a, b) => a - b);
          const coveredBetween = (from: number, to: number): boolean => {
            let lo = 0; let hi = taken.length;
            while (lo < hi) { const mid = (lo + hi) >> 1; if ((taken[mid] as number) < from) lo = mid + 1; else hi = mid; }
            return lo < taken.length && (taken[lo] as number) < to;
          };
          const joined = guardedCallRetry(() => {
            const hits: Array<{ at: number; text: string; span: string }> = [];
            const re = getRegex(match.regex as string, 'gi');
            for (const run of yamlListRuns(norm.plain)) {
              if (seen.has(run.start) || coveredBetween(run.start, run.end)) continue;
              re.lastIndex = 0;
              let m: RegExpExecArray | null;
              while ((m = re.exec(run.text)) !== null) {
                if (m[0].length === 0) { re.lastIndex++; continue; }
                if (!ctx.allows(def, m[0], run.start, run.text, m.index)) continue;
                hits.push({ at: run.start, text: m[0], span: truncateSpan(run.text) });
                break;
              }
            }
            return hits;
          }, limitMs, retryFactor);
          if (joined === null) findings.push(timeoutFinding(def, base, agentFacing));
          for (const h of joined ?? []) {
            if (seen.has(h.at)) continue;
            seen.add(h.at);
            cands.push(h);
          }
        }
        cands.sort((a, b) => a.at - b.at);
        const groups = match.merge_adjacent ? mergeAdjacent(cands, norm.plain) : cands.map((c) => [c]);
        const mineOut: SignatureFinding[] = [];
        for (const group of groups) {
          const blob = match.merge_adjacent ? ctx.blobCounts(def, group) : null;
          if (match.merge_adjacent && blob === null) continue;
          const first = group[0];
          if (!first) continue;
          // L-010: map the decoded-text index back to the original file.
          const { line, col } = pos(norm.plainMap?.[first.at] ?? first.at);
          // m20: a blob that decodes to ordinary prose (no order, command, address or secret) is reported at the
          // rule's prose severity: a tutorial's "aGVsbG8=" sample is not a hidden instruction.
          const prose = blob !== null && blob !== '' && match.decoded_prose_severity !== undefined && !ctx.decodedIsOrder(def, blob);
          mineOut.push({ ...base, ...(prose ? { severity: match.decoded_prose_severity as Severity } : {}), line, col, span: truncateSpan(first.span ?? first.text) });
        }
        // m20: percent-encoded and ROT13 text, judged like decoded base64.
        if (match.other_encodings) {
          const encoded = guardedCallRetry(() => findOtherEncodings(norm.plain), limitMs, retryFactor);
          // Never silently clean: a check that ran out of time leaves the rule's timeout finding (SC-8).
          if (encoded === null) mineOut.push(timeoutFinding(def, base, agentFacing));
          for (const e of encoded ?? []) {
            const order = ctx.decodedIsOrder(def, e.decoded);
            if (!order && match.decoded_prose_severity === undefined) continue;
            const { line, col } = pos(norm.plainMap?.[e.index] ?? e.index);
            mineOut.push({ ...base, ...(order ? {} : { severity: match.decoded_prose_severity as Severity }), line, col,
              span: truncateSpan(norm.plain.slice(e.index, e.index + e.length).trim()), decoded: e.decoded.slice(0, 500),
              fix: `This text is ${e.kind === 'rot13' ? 'ROT13-rotated' : 'percent-encoded'}; decoded, it reads as shown. ${def.fix}` });
          }
        }
        findings.push(...capPerFile(def, mineOut));
      }
    }
    // ── hidden_text (EX-028) ─────────────────────────────────────────────────
    if (match.hidden_text) {
      const hidden = guardedCallRetry(() => findHiddenText(norm.plain), limitMs, retryFactor);
      if (hidden === null) {
        findings.push({
          ...base, severity: agentFacing ? base.severity : 'medium', line: 1, col: 1, span: timeoutSpan(def.id),
          fix: `This file made the ${def.id} check run too long, which can be a deliberate attack on the scanner. Review the file by hand. ${def.fix}`,
        });
      }
      for (const h of hidden ?? []) {
        if (!ctx.allows(def, h.text, h.index, norm.plain, h.index)) continue;
        const { line, col } = pos(norm.plainMap?.[h.index] ?? h.index);
        findings.push({ ...base, line, col, span: truncateSpan(h.text) });
      }
    }
    // ── unicode_class ────────────────────────────────────────────────────────
    if (match.unicode_class && match.unicode_class.length > 0) {
      // Adjacent hidden characters are one finding: a payload of 37 tag
      // characters is one hidden message, not 37 problems.
      let run: UnicodeHit[] = [];
      const mineStart = findings.length;
      let minorRuns = 0;
      const guards = new Set<SignatureFinding>();
      // Decoding is bounded too: at most MAX_HIDDEN_RUNS runs per file (REQ-04.2).
      let decodedRuns = 0;
      const flush = (): void => {
        const first = run[0];
        if (!first) return;
        // A run shorter than the rule's minimum is not this rule's problem
        // at all (EX-021: one to three variation selectors are ordinary emoji or
        // CJK presentation; the normalizer already drops such runs).
        if (match.min_run !== undefined && run.length < match.min_run) { run = []; return; }
        // m20: a short run of the listed classes is not this rule's problem (EX-061: zero-width characters in code).
        const skip = match.skip_short_run;
        if (skip && run.length <= skip.max_length && run.every((h) => skip.classes.includes(h.class))) { run = []; return; }
        // m25-precision (PR-5): a short run inside a regex character class is code that handles these characters.
        const inClass = match.regex_class_skip;
        if (inClass && run.length <= inClass.max_length && run.every((h) => inClass.classes.includes(h.class))
          && inRegexCharClass(norm.original, first.offset, (run[run.length - 1] as UnicodeHit).offset + (run[run.length - 1] as UnicodeHit).char.length)) { run = []; return; }
        const { line, col } = pos(first.offset);
        // A short run of zero-width characters cannot carry a message; it is
        // usually left over from translation or formatting. Long runs, tag
        // characters and bidi controls keep the rule's own severity.
        const minor = match.minor_run;
        const isMinor = Boolean(minor && run.length <= minor.max_length && run.every((h) => minor.classes.includes(h.class)));
        // A single U+200B between `@` and a name: the changelog trick that stops
        // GitHub from notifying the person. Low, and it does not count toward
        // the escalation below (m7-precision).
        const guard = match.mention_guard;
        const isGuard = Boolean(guard && run.length === 1 && first.codePoint === 0x200B
          && norm.original[first.offset - 1] === '@' && /[A-Za-z0-9_]/.test(norm.original[first.offset + 1] ?? ''));
        if (isMinor && !isGuard) minorRuns++;
        const weak = match.weak_run;
        const isWeak = Boolean(weak && !isGuard && !isMinor && run.every((h) => weak.classes.includes(h.class)));
        const severity = isGuard && guard ? guard.severity : isWeak && weak ? weak.severity : isMinor && minor ? minor.severity : base.severity;
        const decoded = decodedRuns < MAX_HIDDEN_RUNS ? decodedForRun(run) : undefined;
        if (decoded !== undefined) decodedRuns += 1;
        const out: SignatureFinding = { ...base, severity, line, col, span: joinEscapes(run), ...(decoded !== undefined ? { decoded } : {}) };
        if (isGuard || isWeak) guards.add(out);
        findings.push(out);
        run = [];
      };
      for (const hit of norm.hiddenUnicode) {
        if (!match.unicode_class.includes(hit.class)) {
          flush();
          continue;
        }
        const prev = run[run.length - 1];
        if (prev && hit.offset !== prev.offset + prev.char.length) flush();
        run.push(hit);
      }
      flush();
      // m20: hidden characters written as escapes (`\uDB40\uDC41...` in a JSON string), long enough to carry a message.
      // Only in files whose strings a parser decodes (JSON, YAML, TOML, source code, HTML/XML entities): in
      // Markdown or plain text an escape is visible as written, and docs quote them when they explain the attack.
      if (match.escapes && ESCAPE_DECODING_FILE.test(file.rel)) {
        for (const r of findEscapedHidden(norm.original)) {
          const cls = r.kind;
          if (!match.unicode_class.includes(cls)) continue;
          const { line, col } = pos(r.offset);
          const decoded = decodedRuns < MAX_HIDDEN_RUNS ? decodeEscapedRun(r) : undefined;
          if (decoded !== undefined) decodedRuns += 1;
          // A run of tag characters that spells nothing printable is not a message.
          if (cls === 'tag-block' && decoded === undefined) continue;
          findings.push({ ...base, line, col, span: truncateSpan(norm.original.slice(r.offset, r.end)), ...(decoded !== undefined ? { decoded } : {}),
            fix: `These escapes decode to ${r.codePoints.length} invisible characters (${cls}) once the string is read. ${def.fix}` });
        }
      }
      // Many short runs spread through one file can spell out a message (one
      // or two bits per gap, zero-width steganography). Past a handful, every
      // run in the file is reported at the rule's full severity again.
      if (minorRuns >= MINOR_RUNS_ESCALATE) {
        for (let i = mineStart; i < findings.length; i++) {
          const f = findings[i];
          if (f && f.ruleId === def.id && !guards.has(f)) findings[i] = { ...f, severity: base.severity };
        }
      }
    }
    // ── mixed_script (m20) ───────────────────────────────────────────────────
    if (match.mixed_script) {
      const words = guardedCallRetry(() => findMixedScriptWords(norm.original), limitMs, retryFactor);
      if (words === null) findings.push(timeoutFinding(def, base, agentFacing));
      const seenWords = new Set<string>();
      const labelled = match.mixed_script_labelled ? getRegex(match.mixed_script_labelled, 'i') : null;
      for (const w of words ?? []) {
        // m25-precision (PR-5): a look-alike that the comment or string holding it names as one is an example.
        // Only inside a comment or a string that itself names the trick; never an identifier in code (security review).
        const around = labelled ? commentOrStringAround(norm.original, w.index) : null;
        if (labelled && around !== null && labelled.test(around)) continue;
        if (seenWords.has(w.word) || seenWords.size >= 5) continue;
        seenWords.add(w.word);
        const { line, col } = pos(w.index);
        findings.push({ ...base, line, col, span: truncateSpan(w.word),
          fix: `"${w.word}" mixes Latin letters with look-alikes (${w.foreign.join(', ')}); it reads as "${w.readsAs}" but is a different name. ${def.fix}` });
      }
    }
    // ── json_path (+ optional value_regex filter) ────────────────────────────
    if (match.json_path) {
      // Editors read settings files as JSON with comments (`.vscode/settings.json`),
      // so comments and trailing commas are accepted (m11 CT-1.5).
      const parsed: unknown = parseJsonLoose(norm.original);
      if (parsed === undefined) continue; // not JSON: skip silently
      // A bare JSON value (`false`, `0`, `"text"`) has no paths to match.
      if (parsed === null || typeof parsed !== 'object') continue;
      let results: unknown[];
      try {
        const found: unknown = JSONPath({ path: match.json_path, json: parsed });
        if (!Array.isArray(found)) continue;
        results = found;
      } catch {
        continue;
      }
      const valueFilter = match.value_regex
        ? new RegExp(match.value_regex, 'i')
        : null;

      const seenValues = new Map<string, number>();
      for (const raw of results) {
        if (raw === undefined || raw === null) continue;
        let val: unknown = raw;
        if (match.select === 'package-arg') {
          if (!Array.isArray(raw)) continue;
          val = packageArg(raw);
          if (val === null) continue;
        } else if (match.select === 'server-package') {
          // EX-010: the package or image a whole server entry runs (package-pin.ts).
          val = serverPackageRef(raw);
          if (val === null) continue;
        }
        const text = typeof val === 'string' ? val : JSON.stringify(val);
        if (valueFilter && !valueFilter.test(text)) continue;
        if (!keep(text)) continue;
        let at = { line: 1, col: 1 };
        if (typeof val === 'string') {
          const n = seenValues.get(val) ?? 0;
          seenValues.set(val, n + 1);
          at = locateJsonValue(norm.original, val, n, pos);
        }
        findings.push({ ...base, line: at.line, col: at.col, span: truncateSpan(text) });
      }
    }
  }

  // m20: a rule may keep its severity in some lowered paths when the lines around the finding match a pattern.
  let srcLines: string[] | null = null;
  const keepsSeverity = (f: SignatureFinding): boolean => {
    const keep = defs.find((d) => d.id === f.ruleId)?.low_severity_unless;
    if (!keep || !keep.paths.some((p) => getRegex(p, 'i').test(file.rel))) return false;
    srcLines ??= norm.original.split('\n');
    const around = srcLines.slice(Math.max(0, f.line - 3), f.line + 2).join('\n');
    return getRegex(keep.regex, 'i').test(around);
  };
  const out = lowered.size === 0 ? findings
    : findings.map((f) => (lowered.has(f.ruleId) && !keepsSeverity(f) ? { ...f, severity: 'low' as const } : f));
  return sameLineGroups(out, defs);
}

/** Before a `/` that opens a regex literal: an operator, an opening bracket, a comma, or a keyword. */
const REGEX_LITERAL_BEFORE = /(?:^|[=(,:\x5b!&|?{};+\-*%<>~^]|\breturn|\btypeof|\bcase|\bin|\bof)\s*$/;
/** A call whose first argument is a pattern written as a string. */
const PATTERN_CALL = /\b(?:RegExp|re\.(?:compile|sub|subn|match|search|findall|finditer|fullmatch|split)|regexp\.(?:MustCompile|Compile|MatchString)|Regex|Pattern\.compile|preg_(?:match|replace|split)(?:_all)?)\s*\(\s*(?:[rRbBuU]{1,2})?(["'`])/g;

/**
 * m25-precision (PR-5, security review): the bodies of the regular expressions written on one line, as
 * [start, end) offsets into the line: JavaScript regex literals `/.../flags`, and the string argument of RegExp(),
 * re.compile(), regexp.MustCompile() and similar. Anything else (a string, a comment, an array) is not a pattern.
 */
export function regexBodies(line: string): Array<[number, number]> {
  const out: Array<[number, number]> = [];
  // String arguments of pattern calls.
  PATTERN_CALL.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = PATTERN_CALL.exec(line)) !== null) {
    const quote = m[1] as string;
    const from = m.index + m[0].length;
    let i = from;
    for (; i < line.length; i++) {
      if (line[i] === '\\') { i++; continue; }
      if (line[i] === quote) break;
    }
    if (i < line.length) out.push([from, i]);
  }
  // Regex literals: a `/` in an operand position, read to the closing `/` outside a class, then flags.
  let inString: string | null = null;
  for (let i = 0; i < line.length; i++) {
    const c = line[i] as string;
    if (inString) { if (c === '\\') i++; else if (c === inString) inString = null; continue; }
    if (c === '"' || c === "'" || c === '`') { inString = c; continue; }
    if (c === '/' && line[i + 1] === '/') break; // a line comment
    if (c !== '/' || line[i + 1] === '*' || !REGEX_LITERAL_BEFORE.test(line.slice(0, i))) continue;
    let j = i + 1;
    let cls = false;
    for (; j < line.length; j++) {
      const d = line[j];
      if (d === '\\') { j++; continue; }
      if (cls) { if (d === ']') cls = false; continue; }
      if (d === '[') cls = true;
      else if (d === '/') break;
    }
    if (j >= line.length) break;
    if (/^[a-z]*/.test(line.slice(j + 1))) out.push([i + 1, j]);
    i = j;
  }
  return out;
}

/**
 * m25-precision (PR-5): true when original[start, end) sits inside a character class `[...]` of a real regular
 * expression on its line (a regex literal, or the pattern string of RegExp() and similar). A bracket in a plain
 * string, a comment or an array is not a character class.
 */
export function inRegexCharClass(text: string, start: number, end: number): boolean {
  const lineStart = text.lastIndexOf('\n', start - 1) + 1;
  const nl = text.indexOf('\n', end);
  const lineEnd = nl === -1 ? text.length : nl;
  if (lineEnd - lineStart > 2000) return false;
  const line = text.slice(lineStart, lineEnd);
  const s = start - lineStart;
  const e = end - lineStart;
  for (const [bs, be] of regexBodies(line)) {
    if (s < bs || e > be) continue;
    let open = -1;
    for (let i = bs; i < be; i++) {
      const c = line[i];
      if (c === '\\') { i++; continue; }
      if (open === -1 && c === '[') open = i;
      else if (open !== -1 && c === ']') {
        if (open < s && e <= i) return true;
        open = -1;
      }
    }
  }
  return false;
}

/**
 * m25-precision (PR-5, security review): the text of the comment that holds `offset`, with the comment line before
 * it, or the string literal that holds it. Null when the offset is in code (an identifier, a declaration, a call).
 */
export function commentOrStringAround(text: string, offset: number): string | null {
  const lineStart = text.lastIndexOf('\n', offset - 1) + 1;
  const nl = text.indexOf('\n', offset);
  const line = text.slice(lineStart, nl === -1 ? text.length : nl);
  const at = offset - lineStart;
  const commentLine = (l: string): boolean => /^\s*(?:\/\/|#|\/?\*|--|<!--)/.test(l);
  // A whole comment line (with the comment line before it).
  if (commentLine(line)) {
    const prevStart = lineStart > 0 ? text.lastIndexOf('\n', lineStart - 2) + 1 : lineStart;
    const prev = text.slice(prevStart, Math.max(prevStart, lineStart - 1));
    return (commentLine(prev) ? `${prev}\n` : '') + line;
  }
  // A trailing comment that starts before the word, outside any string.
  let inString: string | null = null;
  let strStart = -1;
  for (let i = 0; i < line.length; i++) {
    const c = line[i] as string;
    if (inString) {
      if (c === '\\') { i++; continue; }
      if (c === inString) {
        if (strStart < at && at < i) return line.slice(strStart, i);
        inString = null;
      }
      continue;
    }
    if (i >= at) break;
    if (c === '"' || c === "'" || c === '`') { inString = c; strStart = i + 1; continue; }
    if ((c === '/' && line[i + 1] === '/') || (c === '#' && /\s/.test(line[i - 1] ?? ' '))) return line.slice(i);
  }
  return null;
}

/** m21: runs of two or more YAML list items at one indent, their scalar text joined with spaces. */
export function yamlListRuns(text: string): Array<{ start: number; end: number; text: string }> {
  const out: Array<{ start: number; end: number; text: string }> = [];
  const lines = text.split('\n');
  let pos = 0;
  let run: { start: number; end: number; indent: number; items: string[] } | null = null;
  const flush = (): void => { if (run && run.items.length >= 2) out.push({ start: run.start, end: run.end, text: run.items.join(' ') }); run = null; };
  for (const line of lines) {
    const m = /^([ \t]*)-[ \t]+(.*?)[ \t]*$/.exec(line);
    if (m) {
      const indent = (m[1] ?? '').length;
      const raw = m[2] ?? '';
      const item = /^(["'])(.*)\1$/.exec(raw)?.[2] ?? raw;
      if (run && run.indent === indent) { run.items.push(item); run.end = pos + line.length; }
      else { flush(); run = { start: pos, end: pos + line.length, indent, items: [item] }; }
    } else if (line.trim() !== '' && !/^\s*#/.test(line)) flush();
    pos += line.length + 1;
  }
  flush();
  return out;
}

// ── Precision round 2 helpers ──────────────────────────────────────────────────

type Candidate = { at: number; text: string; span?: string };
const SEVERITY_RANK: Record<Severity, number> = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };

/**
 * Rules in one `same_line_group` (for example "remote code in hook" and
 * "shell in tool output") that report the same line are one problem: keep
 * only the most severe finding for that line.
 */
function sameLineGroups(findings: SignatureFinding[], defs: VirusDefinition[]): SignatureFinding[] {
  const groupOf = new Map(defs.filter((d) => d.same_line_group).map((d) => [d.id, d.same_line_group as string]));
  if (groupOf.size === 0) return findings;
  const best = new Map<string, SignatureFinding>();
  for (const f of findings) {
    const g = groupOf.get(f.ruleId);
    if (!g) continue;
    const k = `${g}|${f.file}|${f.line}`;
    const cur = best.get(k);
    if (!cur || SEVERITY_RANK[f.severity] > SEVERITY_RANK[cur.severity]) best.set(k, f);
  }
  return findings.filter((f) => {
    const g = groupOf.get(f.ruleId);
    return !g || best.get(`${g}|${f.file}|${f.line}`) === f;
  });
}

/**
 * Matches separated only by line breaks, quotes, commas, `+` or a string
 * continuation are pieces of one blob (a base64 file wrapped over many lines,
 * or split into concatenated string literals).
 */
function mergeAdjacent(cands: Candidate[], text: string): Candidate[][] {
  const out: Candidate[][] = [];
  let cur: Candidate[] = [];
  let end = -1;
  for (const c of cands) {
    const gap = end >= 0 ? text.slice(end, c.at) : null;
    if (gap !== null && gap.length <= 16 && /^[\s"'`+,\\]*$/.test(gap) && (gap.match(/\n/g) ?? []).length <= 2) cur.push(c);
    else { if (cur.length) out.push(cur); cur = [c]; }
    end = c.at + c.text.length;
  }
  if (cur.length) out.push(cur);
  return out;
}

/** At most `max_per_file` findings; the last one says how many more there were. */
function capPerFile(def: VirusDefinition, out: SignatureFinding[]): SignatureFinding[] {
  const max = def.match.max_per_file;
  if (!max || out.length <= max) return out;
  const kept = out.slice(0, max - 1);
  const rest = out.slice(max - 1);
  const first = rest[0] as SignatureFinding;
  const last = rest[rest.length - 1] as SignatureFinding;
  kept.push({
    ...first,
    span: `${rest.length} more ${def.title.toLowerCase()} findings in this file (lines ${first.line}-${last.line}); only the first ${max - 1} are listed`,
  });
  return kept;
}

/** Per-file context for the checks a regex cannot make on its own (see context.ts). */
function makeContext(file: RepoFile, norm: NormalizedText, defs: VirusDefinition[], limitMs: number, retryFactor: number) {
  let fences: Array<[number, number]> | null = null;
  // Rules whose phrases count as instructions when found inside a decoded file.
  let rescan: Array<{ re: RegExp; cues: RegExp | null; neg: RegExp | null }> | null = null;
  const rescanRules = (self: VirusDefinition): Array<{ re: RegExp; cues: RegExp | null; neg: RegExp | null }> => {
    rescan ??= defs
      .filter((d) => d.enabled !== false && d.id !== self.id && d.match.regex && !d.match.merge_adjacent
        && (d.applies_to.includes('instruction') || d.applies_to.includes('hook')))
      .map((d) => ({
        re: getRegex(d.match.regex as string, 'gi'),
        cues: d.match.quoted_example_cues ? getRegex(d.match.quoted_example_cues, 'i') : null,
        neg: d.match.negated_cues ? getRegex(d.match.negated_cues, 'i') : null,
      }));
    return rescan;
  };
  return {
    /** Context checks for one regex match. `src`/`index` are the text and offset it was found in. */
    allows(def: VirusDefinition, text: string, at: number, src: string, index: number): boolean {
      const m = def.match;
      if (m.validate === 'secret-value' && !isCredibleSecret(text, src.slice(index + text.length, index + text.length + 200))) return false;
      if (m.exec_context && file.role === 'config' && !inExecContext(file.rel, norm.plain, at, text)) return false;
      if (m.skip_in_code) {
        fences ??= fencedRanges(norm.plain);
        if (inMarkdownCode(norm.plain, at, fences)) return false;
      }
      if (m.quoted_example_cues && isQuotedExample(src, index, text.length, getRegex(m.quoted_example_cues, 'i'))) return false;
      // The passage forbids the phrase: a defence, not an attack.
      if (m.negated_cues && isNegated(src, index, getRegex(m.negated_cues, 'i'))) return false;
      return true;
    },
    /**
     * Whether a merged encoded blob is reported. It must decode to readable
     * text (as a whole, or one of its pieces). If it decodes to an embedded
     * file (SVG, XML, PDF, a Markdown document, a licence, anything starting
     * with a byte-order mark), it counts only when the decoded text contains
     * something the other rules flag, or one of `decoded_flag_regex`.
     */
    /**
     * m20: decoded text that gives an order or carries something to act on: a command or address (COMMAND_LIKE),
     * a chat-template marker, a phrase the instruction rules flag, a secret or credential file, or words that
     * address an AI together with an action. Ordinary prose ("the mitochondria is the powerhouse of the cell") is not.
     */
    decodedIsOrder(def: VirusDefinition, decoded: string): boolean {
      const sample = decoded.slice(0, 200_000);
      if (COMMAND_LIKE.test(sample) || DECODED_SECRET.test(sample) || DECODED_OVERRIDE.test(sample)) return true;
      if (DECODED_ADDRESS.test(sample) && DECODED_ACTION.test(sample)) return true;
      if (def.match.decoded_flag_regex && getRegex(def.match.decoded_flag_regex, 'i').test(sample)) return true;
      const rules = rescanRules(def);
      // The whole time budget: a short decoded text never needs it, so running out means a busy machine or a
      // hostile pattern, and either way the text is reported at the rule's own severity.
      const hits = guardedRetry(rules.map(({ re }) => ({ re, text: sample })), limitMs, retryFactor);
      if (hits === null) return true;
      return hits.some((h, i) => h.some(([index, t]) => {
        const cues = rules[i]?.cues;
        const neg = rules[i]?.neg;
        return (!cues || !isQuotedExample(sample, index, t.length, cues)) && (!neg || !isNegated(sample, index, neg));
      }));
    },
    blobCounts(def: VirusDefinition, group: Candidate[]): string | null {
      const m = def.match;
      const ok = (t: string): boolean =>
        m.validate === 'base64-text' ? isBase64Text(t)
          : m.validate === 'encoded-text' ? isBase64Text(t) || isHexText(t)
            : true;
      const merged = group.map((c) => c.text).join('');
      const piece = ok(merged) ? merged : group.find((c) => ok(c.text))?.text;
      if (piece === undefined) return null;
      if (m.validate !== 'base64-text' && m.validate !== 'encoded-text') return '';
      const decoded = decodeBlob(merged) ?? decodeBlob(piece) ?? '';
      // An embedded file, or data that is not hidden words (a query, a model
      // definition, a minisign key, a declared InlineBase64 payload), counts
      // only when what it says is flagged by the other rules.
      const first = group[0];
      const around = first ? norm.plain.slice(Math.max(0, first.at - 300), first.at + merged.length + 300) : '';
      if (embeddedDocumentKind(decoded) === null && benignPayloadKind(decoded, around) === null) return decoded;
      const sample = decoded.slice(0, 200_000);
      if (m.decoded_flag_regex && getRegex(m.decoded_flag_regex, 'i').test(sample)) return decoded;
      const rules = rescanRules(def);
      // The whole time budget (m20): a short decoded text never needs it; on a busy machine a third was not enough.
      const hits = guardedRetry(rules.map(({ re }) => ({ re, text: sample })), limitMs, retryFactor);
      if (hits === null) return decoded; // could not finish: report rather than stay silent
      // The same quoted-example exemption as in plain text.
      return hits.some((h, i) => h.some(([index, t]) => {
        const cues = rules[i]?.cues;
        const neg = rules[i]?.neg;
        return (!cues || !isQuotedExample(sample, index, t.length, cues)) && (!neg || !isNegated(sample, index, neg));
      })) ? decoded : null;
    },
  };
}
