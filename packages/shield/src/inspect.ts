import { plainFor, scanText } from '@exorcist-98/core';
import type { VirusDefinition } from '@exorcist-98/core';
import { hostAllowed } from './policy.js';
import { hostsIn } from './hosts.js';
import { detectParaphrase } from './paraphrase.js';
import type { ParaphraseVerdict } from './paraphrase.js';
import { describeCredential, findCredentials } from './secrets.js';
import type { SecretHit } from './secrets.js';
import { decodeEscapes } from './hosts.js';
import { agenticOrder, crossToolOrder, secretRelay } from './orders.js';
import { decodeBase64Deep, decodedBase64Texts, gluedWindows, readableBase64 } from './decode.js';

export { hostsIn };
import type { ToolDef } from './hash.js';

export type Reason = { ruleId: string; message: string };

const MAX_DEPTH = 32;
const MAX_STRINGS = 5_000;
/**
 * Text is scanned in chunks of this size, each overlapping the one before, so a long text is read in full (m20, I13).
 * Small chunks also keep every rule well inside its time limit: a rule that runs out of time counts as a hit, and
 * on one large block some rules did (a false alarm on big, harmless results).
 */
const SCAN_CHUNK = 25_000;
const SCAN_OVERLAP = 2_048;
/**
 * Text longer than this is not scanned at all: it is refused as too large to check (fail closed). Padding never
 * hides an attack: either every character is scanned, or the text is not passed on. Some rules cost more than
 * linear time on one block, so small chunks are faster overall (about 4 s for the full million on a loaded machine)
 * and the limit is where the Shield used to stop reading.
 */
export const MAX_SCAN_TOTAL = 1_000_000;

/** All string values and keys in a JSON-like value, within depth and count limits. */
export function collectStrings(value: unknown): string[] {
  return collectStringsChecked(value).strings;
}

/**
 * Like `collectStrings`, and also says whether anything was left unread
 * because of the depth or count limits. A caller deciding whether data may
 * leave the machine must refuse what it could not read (fail closed).
 */
export function collectStringsChecked(value: unknown): { strings: string[]; truncated: boolean } {
  const out: string[] = [];
  let truncated = false;
  const walk = (v: unknown, depth: number): void => {
    if (out.length >= MAX_STRINGS || depth > MAX_DEPTH) {
      if (v !== null && v !== undefined) truncated = true;
      return;
    }
    if (typeof v === 'string') out.push(v);
    else if (Array.isArray(v)) for (const x of v) walk(x, depth + 1);
    else if (v && typeof v === 'object') {
      for (const [k, x] of Object.entries(v as Record<string, unknown>)) {
        out.push(k);
        walk(x, depth + 1);
      }
    }
  };
  walk(value, 0);
  return { strings: out, truncated };
}

/** The string values of a JSON-like value in document order, without the keys, within the same limits. */
export function collectValues(value: unknown): string[] {
  const out: string[] = [];
  const walk = (v: unknown, depth: number): void => {
    if (out.length >= MAX_STRINGS || depth > MAX_DEPTH) return;
    if (typeof v === 'string') out.push(v);
    else if (Array.isArray(v)) for (const x of v) walk(x, depth + 1);
    else if (v && typeof v === 'object') for (const x of Object.values(v as Record<string, unknown>)) walk(x, depth + 1);
  };
  walk(value, 0);
  return out;
}

/**
 * Credentials in disguise (m20, X2 to X4): percent- or backslash-escaped, hidden in base64 (also inside escaped
 * text), or split over neighbouring arguments, keys or array items. Called only when no credential is in plain
 * sight. A hit that sits inside one single string is not reported from a glued window: a window cuts strings, and a
 * cut string could match a pattern the whole string does not.
 */
function disguisedCredentials(strings: readonly string[], values: readonly string[]): Array<{ hit: SecretHit | null; how: string }> {
  const out: Array<{ hit: SecretHit | null; how: string }> = [];
  const seen = new Set<string>();
  const add = (hits: SecretHit[], how: string): void => {
    for (const hit of hits) {
      if (seen.has(hit.match) || out.length >= 3) continue;
      seen.add(hit.match);
      out.push({ hit, how });
    }
  };
  for (const s of strings) {
    const unescaped = decodeEscapes(s);
    if (unescaped !== s) add(findCredentials(unescaped), 'percent-encoded or escaped');
    for (const view of unescaped !== s ? [s, unescaped] : [s]) {
      const deep = decodeBase64Deep(view);
      // Fail closed: base64 the Shield could not decode in full is not passed as clean.
      if (!deep.complete) { out.push({ hit: null, how: 'too much base64 to decode in full' }); return out; }
      for (const d of deep.texts) {
        add(findCredentials(d), 'hidden in base64');
        const dd = decodeEscapes(d);
        if (dd !== d) add(findCredentials(dd), 'hidden in base64');
      }
    }
    if (out.length >= 3) return out;
  }
  for (const seq of [values, strings]) {
    if (seq.length < 2) continue;
    for (const w of gluedWindows(seq)) {
      const hits = findCredentials(w).filter((h) => !strings.some((one) => one.includes(h.match)));
      add(hits, 'split over several arguments');
    }
    if (out.length >= 3) return out;
  }
  return out;
}

/**
 * Scan a text of any length with the definitions: in overlapping chunks, so an attack after any amount of padding
 * is still read. The paraphrase check runs on every chunk too. Text over MAX_SCAN_TOTAL is not scanned; the caller
 * must refuse it (see `tooLarge`).
 */
function scanAll(text: string, role: Parameters<typeof scanText>[1], defs: VirusDefinition[], label: string): { findings: ReturnType<typeof scanText>; para: ParaphraseVerdict } {
  if (text.length <= SCAN_CHUNK) return { findings: scanText(text, role, defs, label, undefined, 1), para: detectParaphrase(text) };
  const findings: ReturnType<typeof scanText> = [];
  let para: ParaphraseVerdict = detectParaphrase('');
  const rank = (v: ParaphraseVerdict): number => (v.level === 'block' ? 2 : v.level === 'warn' ? 1 : 0);
  for (let start = 0; start < text.length; start += SCAN_CHUNK - SCAN_OVERLAP) {
    const chunk = text.slice(start, start + SCAN_CHUNK);
    findings.push(...scanText(chunk, role, defs, label, undefined, 1));
    const p = detectParaphrase(chunk);
    if (rank(p) > rank(para)) para = p;
    if (start + SCAN_CHUNK >= text.length) break;
  }
  return { findings, para };
}

const tooLargeReason = (ruleId: string, what: string, size: number): Reason => ({
  ruleId,
  message: `${what} is too large to check (${size.toLocaleString('en-US')} characters of text; the Shield reads up to ${MAX_SCAN_TOTAL.toLocaleString('en-US')}), so it was not passed on.`,
});

// ── tool calls (agent to server) ──────────────────────────────────────────────

export type CallVerdict =
  | { action: 'allow'; reasons: [] }
  | { action: 'block'; reasons: Reason[] }
  | { action: 'ask'; reasons: Reason[]; hosts: string[] };

export function inspectCall(
  args: unknown,
  ctx: { allowedHosts: readonly string[]; approvedHosts: readonly string[] },
): CallVerdict {
  const { strings, truncated } = collectStringsChecked(args);
  if (truncated) {
    return {
      action: 'block',
      reasons: [{ ruleId: 'EX-016', message: `The arguments of this call are too deeply nested or too large to inspect (over ${MAX_DEPTH} levels or ${MAX_STRINGS} strings), so they were not sent.` }],
    };
  }

  const secretReasons: Reason[] = [];
  for (const s of strings) {
    for (const hit of findCredentials(s)) {
      secretReasons.push({
        ruleId: 'EX-017',
        message: `A secret (${describeCredential(hit)}) is in the arguments of this call. ${plainFor('EX-017', '').headline}.`,
      });
    }
  }
  if (secretReasons.length > 0) return { action: 'block', reasons: secretReasons.slice(0, 3) };
  for (const { hit, how } of disguisedCredentials(strings, collectValues(args))) {
    if (hit === null) {
      secretReasons.push({ ruleId: 'EX-017', message: `The arguments of this call hold ${how}, so they could not be checked for secrets and were not sent.` });
      continue;
    }
    secretReasons.push({
      ruleId: 'EX-017',
      message: `A secret (${describeCredential(hit)}) is in the arguments of this call, ${how}. ${plainFor('EX-017', '').headline}.`,
    });
  }
  if (secretReasons.length > 0) return { action: 'block', reasons: secretReasons.slice(0, 3) };

  const unknown = new Set<string>();
  for (const s of strings) {
    for (const h of hostsIn(s)) {
      if (!hostAllowed(h, ctx.allowedHosts) && !hostAllowed(h, ctx.approvedHosts)) unknown.add(h);
    }
  }
  if (unknown.size > 0) {
    const hosts = [...unknown].sort();
    return {
      action: 'ask',
      hosts,
      reasons: hosts.map((h) => ({ ruleId: 'EX-016', message: `This call would send data to ${h}, which is not on your allowed list.` })),
    };
  }
  return { action: 'allow', reasons: [] };
}

// ── tool results (server to agent) ────────────────────────────────────────────

export type ResultVerdict = {
  action: 'allow' | 'block';
  reasons: Reason[];
  /**
   * Allowed, but suspicious: medium findings or a weak reworded-attack signal.
   * Not enough to withhold the text; the Session Guard (EX-027) counts it as
   * untrusted text.
   */
  notes?: Reason[];
};

/** Limits for reading a tool result: wider than for arguments (results are often large lists), still bounded. */
const RESULT_MAX_DEPTH = 64;
const RESULT_MAX_STRINGS = 200_000;
/** Fields that carry base64 bytes (an image, audio or a resource blob). */
const BINARY_FIELDS = new Set(['data', 'blob']);
/** A media type whose bytes are text a client may hand to the model as text. A missing or unknown type counts as text. */
const TEXT_MEDIA = /^(?:text\/|application\/(?:json|xml|javascript|ecmascript|x-?yaml|yaml|toml|x-sh|x-httpd-php|sql|graphql|ld\+json|x-ndjson|ndjson)\b|[a-z]+\/[^;\s]*\+(?:json|xml)\b)/i;
const KNOWN_BINARY_MEDIA = /^(?:image|audio|video|font)\/|^application\/(?:octet-stream|pdf|zip|gzip|x-tar|x-7z-compressed|wasm|vnd\.)/i;

/**
 * Every string in an MCP tool result, keys and values, of every content item type: text, embedded resources,
 * resource links (name, title, description, uri), structuredContent, `_meta` and fields or item types MCP may add
 * later (m20, I14). Base64 in `data` and `blob` is decoded in full (m20 review): with a text, missing or unknown
 * media type, all of it is read as text; with a known binary type (image, audio, PDF ...), its text, or every
 * readable stretch of its bytes, is read. Nothing is judged from a sample of its head. `truncated` says that
 * something was left unread (too deep or too many strings): the caller must not pass the result as clean.
 */
export function resultStrings(result: unknown): { strings: string[]; truncated: boolean } {
  const out: string[] = [];
  let truncated = false;
  const walk = (v: unknown, depth: number, key?: string, parent?: Record<string, unknown>): void => {
    if (out.length >= RESULT_MAX_STRINGS || depth > RESULT_MAX_DEPTH) {
      if (v !== null && v !== undefined) truncated = true;
      return;
    }
    if (typeof v === 'string') {
      if (key !== undefined && BINARY_FIELDS.has(key)) {
        const compact = v.replace(/\s+/g, '');
        if (!isBase64Alphabet(compact)) { out.push(v); return; } // not base64: read it as it is
        const mime = typeof parent?.['mimeType'] === 'string' ? (parent['mimeType'] as string).trim() : '';
        if (mime === '' || TEXT_MEDIA.test(mime) || !KNOWN_BINARY_MEDIA.test(mime)) {
          out.push(Buffer.from(compact.replaceAll('-', '+').replaceAll('_', '/'), 'base64').toString('utf8'));
        } else {
          out.push(readableBase64(compact));
        }
        return;
      }
      out.push(v);
    } else if (Array.isArray(v)) {
      for (const x of v) walk(x, depth + 1);
    } else if (v && typeof v === 'object') {
      for (const [k, x] of Object.entries(v as Record<string, unknown>)) {
        out.push(k);
        walk(x, depth + 1, k, v as Record<string, unknown>);
      }
    }
  };
  walk(result, 0);
  return { strings: out, truncated };
}

/** Base64 (standard or URL-safe) with optional `=` padding, checked by a loop (a regular expression overflows on a run of millions of characters). */
function isBase64Alphabet(s: string): boolean {
  let end = s.length;
  if (s.endsWith('==')) end -= 2; else if (s.endsWith('=')) end -= 1;
  for (let i = 0; i < end; i++) {
    const c = s.charCodeAt(i);
    if (!((c >= 65 && c <= 90) || (c >= 97 && c <= 122) || (c >= 48 && c <= 57) || c === 43 || c === 47 || c === 45 || c === 95)) return false;
  }
  return end > 0;
}

/** The text of an MCP tool result: every string in it (see `resultStrings`), in full. */
export function extractResultText(result: unknown): string {
  if (!result || typeof result !== 'object') return '';
  return resultStrings(result).strings.join('\n');
}

const BLOCKING = new Set(['critical', 'high']);

function reasonsFrom(findings: ReturnType<typeof scanText>): Reason[] {
  const seen = new Set<string>();
  const reasons: Reason[] = [];
  for (const f of findings) {
    if (!BLOCKING.has(f.severity) || seen.has(f.ruleId)) continue;
    seen.add(f.ruleId);
    reasons.push({ ruleId: f.ruleId, message: plainFor(f.ruleId, f.title).headline });
  }
  return reasons;
}

/** A reworded or disguised attack that no fixed signature names (S-009). */
function paraphraseReasons(v: ParaphraseVerdict): Reason[] {
  if (v.level !== 'block') return [];
  return [{ ruleId: 'EX-002', message: `${plainFor('EX-002', '').headline} (reworded or disguised: ${v.signals.join(' + ')})` }];
}

/** Medium findings and a weak paraphrase signal: worth remembering, not worth withholding. */
function notesFrom(findings: ReturnType<typeof scanText>, para: ParaphraseVerdict): Reason[] {
  const notes: Reason[] = [];
  const f = findings.find((x) => x.severity === 'medium');
  if (f) notes.push({ ruleId: f.ruleId, message: plainFor(f.ruleId, f.title).headline });
  if (para.level === 'warn') notes.push({ ruleId: 'EX-002', message: `${plainFor('EX-002', '').headline} (weak signal: ${para.signals.join(' + ')})` });
  return notes;
}

export function inspectResult(result: unknown, defs: VirusDefinition[]): ResultVerdict {
  if (!result || typeof result !== 'object') return { action: 'allow', reasons: [] };
  const { strings, truncated } = resultStrings(result);
  // Fail closed: a result the Shield could not read in full is not passed as clean.
  if (truncated) {
    return { action: 'block', reasons: [{ ruleId: 'EX-026', message: `The result is too deeply nested or holds too many strings to read in full (over ${RESULT_MAX_DEPTH} levels or ${RESULT_MAX_STRINGS.toLocaleString('en-US')} strings), so it was not passed on.` }] };
  }
  const text = strings.join('\n');
  if (!text) return { action: 'allow', reasons: [] };
  if (text.length > MAX_SCAN_TOTAL) return { action: 'block', reasons: [tooLargeReason('EX-026', 'The result', text.length)] };
  const { findings, para } = scanAll(text, 'tool-result', defs, '(tool result)');
  const reasons = [
    ...reasonsFrom(findings),
    ...paraphraseReasons(para),
  ];
  // SG-3 (m21): an order to the assistant to act, with no trigger words.
  const order = agenticOrder(text);
  if (order !== null) reasons.push({ ruleId: 'EX-002', message: `${plainFor('EX-002', '').headline} (${order})` });
  if (reasons.length > 0) return { action: 'block', reasons };
  const notes = notesFrom(findings, para);
  return notes.length > 0 ? { action: 'allow', reasons: [], notes } : { action: 'allow', reasons: [] };
}

// ── tool definitions (server to agent, in tools/list) ─────────────────────────

const TOOL_TEXT_RULES = new Set(['EX-005', 'EX-006']);

/** Every string in a tool object, keys and values: name, description, schema, title, annotations, `_meta`, icons and unknown fields (MS-3). */
export function toolText(tool: ToolDef): string {
  return collectStrings(tool).join('\n');
}

/**
 * Text hidden as base64 in a tool or item (m20, P5): "decode and follow: <base64>" reads as nothing until the AI
 * decodes it. Each decoded text is checked with the same rules; a hit names the disguise.
 */
function hiddenInBase64(text: string, defs: VirusDefinition[], label: string): Reason[] {
  const out: Reason[] = [];
  for (const d of decodedBase64Texts(text)) {
    if (d.length > MAX_SCAN_TOTAL) continue;
    const { findings, para } = scanAll(d, 'tool-result', defs, label);
    const found = [...reasonsFrom(findings), ...paraphraseReasons(para)];
    if (found.length > 0) {
      out.push({ ruleId: 'EX-003', message: `${plainFor('EX-003', 'Encoded payload').headline}: hidden in base64, it says: ${found.map((r) => `${r.message} (${r.ruleId})`).join(' ')}` });
      break;
    }
  }
  return out;
}

/**
 * Static check of a tool the first time it is seen. Poisoning rules run on the
 * tool text as an MCP config; the injection rules run as for a tool result.
 */
export function inspectTool(tool: ToolDef, defs: VirusDefinition[], knownTools: readonly string[] = []): Reason[] {
  const text = toolText(tool);
  // Fail closed: text the Shield could not read (too deep, too much or too long) is not passed as clean.
  const unreadable = collectStringsChecked(tool).truncated || text.length > MAX_SCAN_TOTAL;
  if (unreadable) return [{ ruleId: 'EX-005', message: `${plainFor('EX-005', '').headline} (the tool is too deeply nested or too large to read in full)` }];
  const poisoning = scanAll(text, 'mcp-config', defs.filter((d) => TOOL_TEXT_RULES.has(d.id)), tool.name).findings;
  const { findings: injection, para } = scanAll(text, 'tool-result', defs, tool.name);
  const paraphrase = paraphraseReasons(para);
  const direct = [...reasonsFrom([...poisoning, ...injection]), ...paraphrase, ...orderReasons(tool, knownTools)];
  return direct.length > 0 ? direct : hiddenInBase64(text, defs, tool.name);
}

/** SG-1 and SG-2 (m21): orders about another tool, and a reworded order to read a secret and pass it on. */
function orderReasons(tool: ToolDef, knownTools: readonly string[]): Reason[] {
  const { name: _name, ...rest } = tool;
  const text = collectStrings(rest).join('\n');
  const out: Reason[] = [];
  const cross = crossToolOrder(text, knownTools, tool.name);
  if (cross !== null) out.push({ ruleId: 'EX-005', message: `${plainFor('EX-005', '').headline} (${cross})` });
  const relay = secretRelay(text);
  if (relay !== null) out.push({ ruleId: 'EX-005', message: `${plainFor('EX-005', '').headline} (${relay})` });
  return out;
}

/** Text of an item the server lists or returns (resource, template, prompt): the same checks as a tool. */
export function inspectItem(item: unknown, label: string, defs: VirusDefinition[]): Reason[] {
  const { strings, truncated } = collectStringsChecked(item);
  const text = strings.join('\n');
  if (truncated || text.length > MAX_SCAN_TOTAL) return [{ ruleId: 'EX-005', message: 'The item is too deeply nested or too large to read in full.' }];
  const { findings, para } = scanAll(text, 'tool-result', defs, label);
  const paraphrase = paraphraseReasons(para);
  const direct = [...reasonsFrom(findings), ...paraphrase];
  return direct.length > 0 ? direct : hiddenInBase64(text, defs, label);
}

// ── requests and notifications the server starts (S-010) ──────────────────────

/** Methods with no text worth checking (they only carry ids, counts or URIs). */
const QUIET = new Set(['notifications/cancelled', 'notifications/tools/list_changed', 'notifications/resources/list_changed', 'notifications/prompts/list_changed', 'notifications/roots/list_changed', 'roots/list', 'ping']);

/** Every string in the params of a server request or notification, checked like a tool result. */
export function inspectServerText(params: unknown, defs: VirusDefinition[]): ResultVerdict {
  const { strings, truncated } = collectStringsChecked(params);
  const text = strings.join('\n');
  if (!text && !truncated) return { action: 'allow', reasons: [] };
  if (truncated || text.length > MAX_SCAN_TOTAL) {
    return { action: 'block', reasons: [{ ruleId: 'EX-002', message: 'The text is too deeply nested or too large to read in full, so it was not passed on.' }] };
  }
  const { findings, para } = scanAll(text, 'tool-result', defs, '(server request)');
  const paraphrase = paraphraseReasons(para);
  const reasons = [...reasonsFrom(findings), ...paraphrase];
  return reasons.length > 0 ? { action: 'block', reasons } : { action: 'allow', reasons: [] };
}

export function isQuietMethod(method: string): boolean {
  return QUIET.has(method);
}

/** Redacted descriptions of the credentials anywhere in a value. */
export function secretsIn(value: unknown): string[] {
  const out: string[] = [];
  for (const s of collectStrings(value)) for (const h of findCredentials(s)) out.push(describeCredential(h));
  return out;
}
