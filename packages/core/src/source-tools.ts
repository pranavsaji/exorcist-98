/**
 * Tool descriptions in MCP server source code (m9-adoption, requirements 4.1 to 4.3 and 4.6).
 *
 * A small hand-written scanner finds registration sites with fixed-prefix searches and
 * reads string literals with a bounded reader. Nothing is evaluated, no regex has a nested
 * quantifier, and every step is bounded (MAX_SITES sites per file, MAX_AHEAD characters per
 * site), so the work is linear in the size of the file. Anything that cannot be read is
 * skipped; the functions never throw. Pure: no file access.
 *
 * Not covered (see L-051): descriptions built at run time are reported at MEDIUM (the scan cannot read them; the
 * Shield checks the real text), and a file with more than MAX_SITES sites (the later ones are not looked at).
 * Field descriptions of a tool's schema are read like tool descriptions (m19-scan SN-1).
 */
import { scanText } from './scanner/scan-text.js';
import type { RepoFile, SignatureFinding } from './types.js';
import type { VirusDefinition } from './definitions/schema.js';
import { poisonedDescription } from './tool-poisoning.js';
import { parseJsonLoose } from './json-loose.js';

export type SourceLang = 'ts' | 'py' | 'go' | 'rs' | 'java' | 'cs' | 'rb';

export type ToolString = {
  /** The string value, with escapes resolved. */
  text: string;
  /** Offset in the file (UTF-16) of the first character of the string content. */
  offset: number;
  /** Offset in the file just after the last character of the string content. */
  end: number;
};

/** Registration sites looked at per file. */
export const MAX_SITES = 100;
/** Characters read ahead of a site. */
export const MAX_AHEAD = 20_000;

const TS_EXT = ['.ts', '.tsx', '.js', '.mjs', '.cjs', '.mts'];

/** The language of a source file from its extension, or null. */
export function languageOf(relPath: string): SourceLang | null {
  const lower = String(relPath).toLowerCase();
  if (TS_EXT.some((e) => lower.endsWith(e))) return 'ts';
  if (lower.endsWith('.py')) return 'py';
  if (lower.endsWith('.go')) return 'go';
  if (lower.endsWith('.rs')) return 'rs';
  if (lower.endsWith('.java') || lower.endsWith('.kt')) return 'java';
  if (lower.endsWith('.cs')) return 'cs';
  if (lower.endsWith('.rb')) return 'rb';
  return null;
}

// ── String literals ───────────────────────────────────────────────────────────

type Lit = {
  value: string;
  /** For each UTF-16 unit of `value`, the file offset it came from; one extra entry for the end. */
  map: number[];
  start: number;
  contentEnd: number;
  next: number;
};

const isIdent = (c: string | undefined): boolean => c !== undefined && ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c === '_' || c === '$');
const isHex = (s: string): boolean => s.length > 0 && [...s].every((c) => (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'));
const isQuote = (c: string | undefined): boolean => c === '"' || c === "'" || c === '`';

function fromCode(code: number): string | null {
  if (!Number.isInteger(code) || code < 0 || code > 0x10ffff) return null;
  return String.fromCodePoint(code);
}

/** Resolve one escape that starts at `i` (a backslash). Returns the text and how many source characters it used. */
function readEscape(text: string, i: number, lang: SourceLang, limit: number): { out: string; len: number } | null {
  const n = text[i + 1];
  if (n === undefined || i + 1 >= limit) return null;
  if (n === '\n') return { out: '', len: 2 };
  if (n === '\r') return { out: '', len: text[i + 2] === '\n' ? 3 : 2 };
  const simple: Record<string, string> = { n: '\n', t: '\t', r: '\r', b: '\b', f: '\f', v: '\v', a: '\x07' };
  if (n === 'u' && text[i + 2] === '{' && lang === 'ts') {
    const close = text.indexOf('}', i + 3);
    const hex = close === -1 || close - i > 12 ? '' : text.slice(i + 3, close);
    const ch = isHex(hex) ? fromCode(parseInt(hex, 16)) : null;
    return ch === null ? null : { out: ch, len: close - i + 1 };
  }
  const widths: Record<string, number> = { x: 2, u: 4 };
  const w = n === 'U' && lang !== 'ts' ? 8 : widths[n];
  if (w !== undefined) {
    const hex = text.slice(i + 2, i + 2 + w);
    const ch = hex.length === w && isHex(hex) ? fromCode(parseInt(hex, 16)) : null;
    return ch === null ? { out: lang === 'py' ? `\\${n}` : n, len: 2 } : { out: ch, len: 2 + w };
  }
  if (lang === 'go' && n >= '0' && n <= '7') {
    const oct = text.slice(i + 1, i + 4);
    if (oct.length === 3 && [...oct].every((c) => c >= '0' && c <= '7')) return { out: String.fromCharCode(parseInt(oct, 8)), len: 4 };
  }
  const s = simple[n];
  if (s !== undefined) return { out: s, len: 2 };
  if (n === '0' && lang !== 'go') return { out: '\0', len: 2 };
  // Python keeps the backslash of an unknown escape; the others drop it.
  return { out: lang === 'py' && n !== '\\' && n !== '"' && n !== "'" ? `\\${n}` : n, len: 2 };
}

/**
 * Read the string literal whose opening quote is at `q`. Null when it is unterminated,
 * has a newline inside a one-line string, or (TypeScript) contains `${` substitution.
 */
function readLiteral(text: string, q: number, lang: SourceLang, limit: number, raw = false): Lit | null {
  const quote = text[q];
  if (!isQuote(quote) || quote === undefined) return null;
  if (quote === '`' && lang === 'py') return null;
  if (quote === "'" && lang === 'go') return null;
  const triple = lang === 'py' && text[q + 1] === quote && text[q + 2] === quote;
  const open = triple ? 3 : 1;
  const goRaw = lang === 'go' && quote === '`';
  const start = q + open;
  let value = '';
  const map: number[] = [];
  const push = (s: string, at: number): void => {
    for (let k = 0; k < s.length; k++) { value += s[k]; map.push(at); }
  };
  let i = start;
  while (i < limit) {
    const c = text[i];
    if (c === undefined) return null;
    if (triple ? (c === quote && text[i + 1] === quote && text[i + 2] === quote) : c === quote) {
      map.push(i);
      return { value, map, start, contentEnd: i, next: i + open };
    }
    if (c === '\n' && !triple && !goRaw && quote !== '`') return null;
    if (lang === 'ts' && quote === '`' && c === '$' && text[i + 1] === '{') return null;
    if (c === '\\' && !goRaw && !raw) {
      const e = readEscape(text, i, lang, limit);
      if (e === null) return null;
      push(e.out, i);
      i += e.len;
      continue;
    }
    push(c, i);
    i++;
  }
  return null;
}

/** Index just after a string whose opening quote is at `q`, read leniently (no value). -1 when unterminated. */
function skipQuoted(text: string, q: number, lang: SourceLang, limit: number): number {
  const quote = text[q];
  if (quote === undefined) return -1;
  const triple = lang === 'py' && text[q + 1] === quote && text[q + 2] === quote;
  let i = q + (triple ? 3 : 1);
  while (i < limit) {
    const c = text[i];
    if (c === '\\' && !(lang === 'go' && quote === '`')) { i += 2; continue; }
    if (triple ? (c === quote && text[i + 1] === quote && text[i + 2] === quote) : c === quote) return i + (triple ? 3 : 1);
    if (c === '\n' && !triple && quote !== '`') return -1;
    i++;
  }
  return -1;
}

/** A Python string literal with an optional prefix (`r`, `u`, `b`, `f`, in any case, up to two letters) starting at `p`. */
function readPyString(text: string, p: number, limit: number): Lit | null {
  let i = p;
  let raw = false;
  while (i < p + 2 && 'rRuUbBfF'.includes(text[i] ?? '#')) { if (text[i] === 'r' || text[i] === 'R') raw = true; i++; }
  return readLiteral(text, i, 'py', limit, raw);
}

/** Most pieces joined into one description (`"a" + "b"`, `["a", "b"].join(" ")`). */
const MAX_PIECES = 200;

/** Join literals into one: the value and the file offset each character came from. */
function joinLits(parts: Lit[], sep: Lit | null, next: number): Lit | null {
  const first = parts[0];
  const last = parts[parts.length - 1];
  if (!first || !last) return null;
  let value = '';
  const map: number[] = [];
  parts.forEach((p, k) => {
    if (k > 0 && sep) { value += sep.value; map.push(...sep.map.slice(0, sep.value.length)); }
    value += p.value;
    map.push(...p.map.slice(0, p.value.length));
  });
  map.push(last.contentEnd);
  return { value, map, start: first.start, contentEnd: last.contentEnd, next };
}

function readOne(text: string, p: number, lang: SourceLang, limit: number): Lit | null {
  return lang === 'py' ? readPyString(text, p, limit) : readLiteral(text, p, lang, limit);
}

/**
 * A description written as plain strings joined at the place it is used (m20): one literal, literals joined with
 * `+` (or written side by side in Python), a list of literals passed to `.join(literal)` (TypeScript
 * `[...].join("\n")`, Python `"\n".join([...])`), optionally in parentheses. `lit` is the joined text; `dyn` is
 * true when the value starts like a string but has a part that is not a literal (a name, a call, a template with
 * `${}`), so it is only known at run time. Neither is set for a value that is not a string at all.
 */
function readValue(text: string, p0: number, lang: SourceLang, limit: number): { lit: Lit | null; dyn: boolean } {
  let p = p0;
  let paren = 0;
  while (text[p] === '(' && paren < 3) { p = skipTrivia(text, p + 1, lang, limit); paren++; }
  const close = (q: number): number => {
    let r = q;
    for (let k = 0; k < paren; k++) {
      r = skipTrivia(text, r, lang, limit);
      if (text[r] !== ')') return -1;
      r++;
    }
    return r;
  };
  // A list of literals joined: ["a", "b"].join("\n").
  if (text[p] === '[' && lang !== 'py') {
    const parts: Lit[] = [];
    let q = skipTrivia(text, p + 1, lang, limit);
    while (parts.length < MAX_PIECES && text[q] !== ']') {
      const l = readOne(text, q, lang, limit);
      if (!l) return { lit: null, dyn: false };
      parts.push(l);
      q = skipTrivia(text, l.next, lang, limit);
      if (text[q] === ',') q = skipTrivia(text, q + 1, lang, limit);
      else if (text[q] !== ']') return { lit: null, dyn: false };
    }
    if (text[q] !== ']' || parts.length === 0) return { lit: null, dyn: false };
    q = skipTrivia(text, q + 1, lang, limit);
    if (!text.startsWith('.join(', q)) return { lit: null, dyn: false };
    const s = skipTrivia(text, q + 6, lang, limit);
    const sep = text[s] === ')' ? { value: ',', map: [s, s], start: s, contentEnd: s, next: s } : readOne(text, s, lang, limit);
    if (!sep) return { lit: null, dyn: true };
    const e = skipTrivia(text, sep.next, lang, limit);
    if (text[e] !== ')' && !(text[s] === ')')) return { lit: null, dyn: true };
    const end = close(text[s] === ')' ? s + 1 : e + 1);
    return end < 0 ? { lit: null, dyn: true } : { lit: joinLits(parts, sep, end), dyn: false };
  }
  const first = isQuote(text[p]) || (lang === 'py' && /[rRuUbBfF]/.test(text[p] ?? '')) ? readOne(text, p, lang, limit) : null;
  if (!first) return { lit: null, dyn: isQuote(text[p]) };
  // Python: "\n".join([...]) or "\n".join((...)).
  if (lang === 'py' && text.startsWith('.join(', first.next)) {
    let q = skipTrivia(text, first.next + 6, lang, limit);
    const open = text[q];
    if (open !== '[' && open !== '(') return { lit: null, dyn: true };
    const closeCh = open === '[' ? ']' : ')';
    const parts: Lit[] = [];
    q = skipTrivia(text, q + 1, lang, limit);
    while (parts.length < MAX_PIECES && text[q] !== closeCh) {
      const l = readOne(text, q, lang, limit);
      if (!l) return { lit: null, dyn: true };
      parts.push(l);
      q = skipTrivia(text, l.next, lang, limit);
      if (text[q] === ',') q = skipTrivia(text, q + 1, lang, limit);
      else if (text[q] !== closeCh) return { lit: null, dyn: true };
    }
    if (parts.length === 0) return { lit: null, dyn: true };
    q = skipTrivia(text, q + 1, lang, limit);
    if (text[q] !== ')') return { lit: null, dyn: true };
    const end = close(q + 1);
    return end < 0 ? { lit: null, dyn: true } : { lit: joinLits(parts, first, end), dyn: false };
  }
  const parts: Lit[] = [first];
  let q = skipTrivia(text, first.next, lang, limit);
  while (parts.length < MAX_PIECES) {
    if (text[q] === '+') {
      const r = skipTrivia(text, q + 1, lang, limit);
      const l = isQuote(text[r]) || (lang === 'py' && /[rRuUbBfF]/.test(text[r] ?? '')) ? readOne(text, r, lang, limit) : null;
      if (!l) return { lit: null, dyn: true };
      parts.push(l);
      q = skipTrivia(text, l.next, lang, limit);
      continue;
    }
    // Python joins literals written side by side; only inside brackets can they span lines.
    if (lang === 'py' && (isQuote(text[q]) || (/[rRuUbBfF]/.test(text[q] ?? '') && isQuote(text[q + 1] ?? '') ))) {
      const l = readOne(text, q, lang, limit);
      if (!l) break;
      parts.push(l);
      q = skipTrivia(text, l.next, lang, limit);
      continue;
    }
    break;
  }
  const end = close(q);
  if (paren > 0 && end < 0) return { lit: null, dyn: true };
  return { lit: parts.length === 1 && paren === 0 ? first : joinLits(parts, null, paren > 0 ? end : q), dyn: false };
}

/** Skip whitespace and comments. */
function skipTrivia(text: string, p: number, lang: SourceLang, limit: number): number {
  let i = p;
  while (i < limit) {
    const c = text[i];
    if (c === ' ' || c === '\t' || c === '\n' || c === '\r') { i++; continue; }
    if (lang === 'py' && c === '#') { i = lineEnd(text, i); continue; }
    if (lang !== 'py' && c === '/' && text[i + 1] === '/') { i = lineEnd(text, i); continue; }
    if (lang !== 'py' && c === '/' && text[i + 1] === '*') {
      const close = text.indexOf('*/', i + 2);
      if (close === -1 || close >= limit) return limit;
      i = close + 2;
      continue;
    }
    break;
  }
  return i;
}

function lineEnd(text: string, i: number): number {
  const nl = text.indexOf('\n', i);
  return nl === -1 ? text.length : nl + 1;
}

/** From `p`, the index of the `,` or closing bracket that ends the current argument (depth 0), or -1. */
function skipArgument(text: string, p: number, lang: SourceLang, limit: number): number {
  let depth = 0;
  let i = p;
  while (i < limit) {
    const c = text[i];
    if (isQuote(c)) {
      const j = skipQuoted(text, i, lang, limit);
      if (j < 0) return -1;
      i = j;
      continue;
    }
    if ((lang === 'py' && c === '#') || (lang !== 'py' && c === '/' && (text[i + 1] === '/' || text[i + 1] === '*'))) {
      const j = skipTrivia(text, i, lang, limit);
      i = j > i ? j : i + 1;
      continue;
    }
    if (c === '(' || c === '[' || c === '{') depth++;
    else if (c === ')' || c === ']' || c === '}') {
      if (depth === 0) return i;
      depth--;
    } else if (c === ',' && depth === 0) return i;
    i++;
  }
  return -1;
}

/**
 * Inside the bracket at `open`, the string value of the key `description` that sits directly in
 * it (depth 1). `sep` is ':' (object literal) or '=' (Python keyword argument). Also returns the
 * index just after the closing bracket.
 */
function findKeyString(text: string, open: number, lang: SourceLang, limit: number, sep: ':' | '='): { lit: Lit | null; after: number; dyn: number | null } {
  let depth = 0;
  let i = open;
  let lit: Lit | null = null;
  /** File offset of a `description` value that is not one plain string: a variable, a call, a template with `${}` or a concatenation (L-051). */
  let dyn: number | null = null;
  const valueAt = (p: number): Lit | null => {
    const v = skipTrivia(text, p, lang, limit);
    const l = readValue(text, v, lang, limit).lit;
    if (l === null) dyn ??= v;
    return l;
  };
  const sepAt = (p: number): number => {
    const j = skipTrivia(text, p, lang, limit);
    if (text[j] !== sep || (sep === '=' && text[j + 1] === '=')) return -1;
    return j + 1;
  };
  while (i < limit) {
    const c = text[i];
    if (c === undefined) break;
    if (isQuote(c)) {
      const l = lang === 'ts' && depth === 1 ? readLiteral(text, i, lang, limit) : null;
      if (l && l.value === 'description' && lit === null) {
        const s = sepAt(l.next);
        if (s >= 0) lit = valueAt(s);
      }
      const j = l ? l.next : skipQuoted(text, i, lang, limit);
      if (j < 0) return { lit, after: -1, dyn };
      i = j;
      continue;
    }
    if ((lang === 'py' && c === '#') || (lang !== 'py' && c === '/' && (text[i + 1] === '/' || text[i + 1] === '*'))) {
      const j = skipTrivia(text, i, lang, limit);
      i = j > i ? j : i + 1;
      continue;
    }
    if (c === '(' || c === '[' || c === '{') depth++;
    else if (c === ')' || c === ']' || c === '}') {
      depth--;
      if (depth <= 0) return { lit, after: i + 1, dyn };
    } else if (depth === 1 && isIdent(c) && !isIdent(text[i - 1]) && text[i - 1] !== '.') {
      let j = i;
      while (j < limit && isIdent(text[j])) j++;
      if (j - i === 'description'.length && text.startsWith('description', i) && lit === null) {
        const s = sepAt(j);
        if (s >= 0) lit = valueAt(s);
      }
      i = j;
      continue;
    }
    i++;
  }
  return { lit, after: -1, dyn };
}

// ── Extraction per language ───────────────────────────────────────────────────

type Found = ToolString & { map: number[] };

const toFound = (l: Lit): Found => ({ text: l.value, offset: l.start, end: l.contentEnd, map: l.map });

function indexesOf(text: string, needle: string, budget: { left: number }): number[] {
  const out: number[] = [];
  let from = 0;
  while (budget.left > 0) {
    const i = text.indexOf(needle, from);
    if (i === -1) break;
    out.push(i);
    budget.left--;
    from = i + needle.length;
  }
  return out;
}

const lim = (text: string, from: number): number => Math.min(text.length, from + MAX_AHEAD);

function extractTs(text: string, budget: { left: number }, out: Found[], dyn: number[] = []): void {
  for (const at of indexesOf(text, '.tool(', budget)) {
    const limit = lim(text, at);
    const first = skipTrivia(text, at + 6, 'ts', limit);
    const e = skipArgument(text, first, 'ts', limit);
    if (e < 0 || text[e] !== ',') continue;
    const p = skipTrivia(text, e + 1, 'ts', limit);
    const r = readValue(text, p, 'ts', limit);
    if (r.lit) out.push(toFound(r.lit));
    else if (r.dyn || isQuote(text[p]) || computedArgument(text, p, limit)) dyn.push(p);
  }
  for (const needle of ['registerTool(', 'registerTool<']) {
    for (const at of indexesOf(text, needle, budget)) {
      const limit = lim(text, at);
      let paren = at + needle.length - 1;
      if (needle.endsWith('<')) {
        paren = text.indexOf('(', at + needle.length);
        if (paren === -1 || paren > at + 300) continue;
      }
      const first = skipTrivia(text, paren + 1, 'ts', limit);
      const e = skipArgument(text, first, 'ts', limit);
      if (e < 0 || text[e] !== ',') continue;
      const p = skipTrivia(text, e + 1, 'ts', limit);
      if (text[p] !== '{') continue;
      const { lit, dyn: d } = findKeyString(text, p, 'ts', limit, ':');
      if (lit) out.push(toFound(lit));
      if (d !== null) dyn.push(d);
    }
  }
}

/**
 * The second argument of `.tool(name, <here>, ...)` is a description when it is a name or a call, and not
 * a schema, a handler or an options object (those mean the description was left out).
 */
function computedArgument(text: string, p: number, limit: number): boolean {
  const c = text[p];
  if (c === undefined || c === '{' || c === '(' || c === '[' || c === ')') return false;
  if (!isIdent(c)) return false;
  let j = p;
  while (j < limit && isIdent(text[j])) j++;
  const word = text.slice(p, j);
  if (word === 'async' || word === 'function' || word === 'z' || word === 'undefined' || word === 'null') return false;
  if (/schema|shape|params|args|input|options|annot|handler|callback|^cb$/i.test(word)) return false;
  // `x => ...` is a handler.
  return !text.startsWith('=>', skipTrivia(text, j, 'ts', limit));
}

/** The docstring of the function that follows a decorator ending at `from`. */
function docstringAfter(text: string, from: number, limit: number): Lit | null {
  let i = from;
  let def = -1;
  while (i < limit) {
    const nl = text.indexOf('\n', i);
    if (nl === -1 || nl + 1 >= limit) return null;
    let p = nl + 1;
    while (text[p] === ' ' || text[p] === '\t') p++;
    if (text.startsWith('def ', p) || text.startsWith('async def ', p)) { def = p; break; }
    if (text.startsWith('class ', p)) return null;
    i = nl + 1;
  }
  if (def < 0) return null;
  // End of the signature: the colon at bracket depth 0.
  let depth = 0;
  let j = def;
  let colon = -1;
  while (j < limit) {
    const c = text[j];
    if (isQuote(c)) { const k = skipQuoted(text, j, 'py', limit); if (k < 0) return null; j = k; continue; }
    if (c === '#') { j = lineEnd(text, j); continue; }
    if (c === '(' || c === '[' || c === '{') depth++;
    else if (c === ')' || c === ']' || c === '}') depth--;
    else if (c === ':' && depth === 0) { colon = j; break; }
    j++;
  }
  if (colon < 0) return null;
  const p = skipTrivia(text, colon + 1, 'py', limit);
  return readPyString(text, p, limit);
}

function extractPy(text: string, budget: { left: number }, out: Found[], dyn: number[] = []): void {
  for (const name of ['@mcp.tool', '@server.tool', '@app.tool']) {
    for (const at of indexesOf(text, name, budget)) {
      // The decorator must start its line.
      let b = at - 1;
      while (b >= 0 && (text[b] === ' ' || text[b] === '\t')) b--;
      if (b >= 0 && text[b] !== '\n') continue;
      const nameEnd = at + name.length;
      if (isIdent(text[nameEnd]) || text[nameEnd] === '.') continue;
      const limit = lim(text, at);
      let after = nameEnd;
      let lit: Lit | null = null;
      if (text[nameEnd] === '(') {
        const r = findKeyString(text, nameEnd, 'py', limit, '=');
        lit = r.lit;
        if (r.dyn !== null) dyn.push(r.dyn);
        if (r.after > 0) after = r.after;
      }
      const doc = docstringAfter(text, after, limit);
      // A decorator description wins, but the parameter doc lines of the docstring are field descriptions (SN-1).
      if (lit === null) lit = doc;
      else if (doc !== null && PY_ARGS_SECTION.test(doc.value)) out.push(toFound(doc));
      if (lit) out.push(toFound(lit));
    }
  }
}

const PY_ARGS_SECTION = /^[ \t]*(?:Args|Arguments|Parameters|Params)[ \t]*:/m;

// ── Field descriptions in tool schemas (m19-scan SN-1) ────────────────────────

/** Keys that make an object a schema field: `{ type: 'string', description: '...' }`. */
const FIELD_KEYS = ['type', 'enum', 'items', 'properties', 'format', 'default', 'minimum', 'maximum', 'anyOf', 'oneOf'];
/** A schema word before a computed field description: without one, an ordinary object is not a tool schema. */
const SCHEMA_WORD = /properties|inputSchema|input_schema|parameters/;
/** Text that says a file is an MCP server, for files whose path does not. */
const MCP_TEXT = /modelcontextprotocol|FastMCP|McpServer|mcp\.server|inputSchema|input_schema|@mcp\.tool|\.tool\(|registerTool/;

const nearSchema = (text: string, at: number): boolean => SCHEMA_WORD.test(text.slice(Math.max(0, at - 3000), at));

/** TypeScript and JavaScript: `description` in a field object, and zod `.describe(...)`. */
function extractFieldsTs(text: string, out: Found[], dyn: number[]): void {
  const keyBudget = { left: MAX_SITES };
  for (const at of indexesOf(text, 'description', keyBudget)) {
    if (isIdent(text[at - 1])) continue;
    const limit = lim(text, at);
    let j = at + 'description'.length;
    if (text[j] === '"' || text[j] === "'") j++;
    j = skipTrivia(text, j, 'ts', limit);
    if (text[j] !== ':') continue;
    const open = enclosingObject(text, at);
    if (open < 0 || !hasKeyAtTop(text, open, FIELD_KEYS, limit)) continue;
    const p = skipTrivia(text, j + 1, 'ts', limit);
    const r = readValue(text, p, 'ts', limit);
    if (r.lit) out.push(toFound(r.lit));
    else if (nearSchema(text, at)) dyn.push(p);
  }
  const describeBudget = { left: MAX_SITES };
  for (const at of indexesOf(text, '.describe(', describeBudget)) {
    const limit = lim(text, at);
    const p = skipTrivia(text, at + '.describe('.length, 'ts', limit);
    if (text[p] === ')') continue;
    const r = readValue(text, p, 'ts', limit);
    if (r.lit) out.push(toFound(r.lit));
    else dyn.push(p);
  }
}

/** Python: `Field(description=...)` and the doc string of `Annotated[type, "..."]`. */
function extractFieldsPy(text: string, out: Found[], dyn: number[]): void {
  const fieldBudget = { left: MAX_SITES };
  for (const at of indexesOf(text, 'Field(', fieldBudget)) {
    if (isIdent(text[at - 1])) continue;
    const { lit, dyn: d } = findKeyString(text, at + 5, 'py', lim(text, at), '=');
    if (lit) out.push(toFound(lit));
    if (d !== null) dyn.push(d);
  }
  const annBudget = { left: MAX_SITES };
  for (const at of indexesOf(text, 'Annotated[', annBudget)) {
    if (isIdent(text[at - 1])) continue;
    const limit = lim(text, at);
    const first = skipTrivia(text, at + 'Annotated['.length, 'py', limit);
    const e = skipArgument(text, first, 'py', limit);
    if (e < 0 || text[e] !== ',') continue;
    const p = skipTrivia(text, e + 1, 'py', limit);
    const l = readPyString(text, p, limit);
    if (l) out.push(toFound(l));
  }
}

function extractGo(text: string, budget: { left: number }, out: Found[]): void {
  for (const at of indexesOf(text, 'WithDescription(', budget)) {
    if (isIdent(text[at - 1])) continue;
    const limit = lim(text, at);
    const p = skipTrivia(text, at + 'WithDescription('.length, 'go', limit);
    const l = text[p] === '"' || text[p] === '`' ? readLiteral(text, p, 'go', limit) : null;
    if (l) out.push(toFound(l));
  }
}

function extractAll(text: string, lang: SourceLang, mcpPath = false): { found: Found[]; dyn: number[]; dynFields: number[] } {
  const out: Found[] = [];
  const dyn: number[] = [];
  const dynFields: number[] = [];
  const budget = { left: MAX_SITES };
  if (lang === 'ts') { extractTs(text, budget, out, dyn); extractToolObjects(text, out, dyn); extractHelpersTs(text, { left: MAX_SITES }, out, dyn); }
  else if (lang === 'py') { extractPy(text, budget, out, dyn); extractPyConstructor(text, { left: MAX_SITES }, out, dyn); }
  else if (lang === 'go') extractGo(text, budget, out);
  else extractOther(text, lang, budget, out);
  // Field descriptions of a tool's schema: only in a file that is an MCP server (SN-1).
  if ((lang === 'ts' || lang === 'py') && (mcpPath || out.length > 0 || dyn.length > 0 || MCP_TEXT.test(text))) {
    if (lang === 'ts') extractFieldsTs(text, out, dynFields);
    else extractFieldsPy(text, out, dynFields);
  }
  const seen = new Set<number>();
  const taken = new Set(dyn);
  return {
    found: out.filter((f) => !seen.has(f.offset) && seen.add(f.offset)).sort((a, b) => a.offset - b.offset),
    dyn: [...taken].sort((a, b) => a - b),
    dynFields: [...new Set(dynFields)].filter((d) => !taken.has(d)).sort((a, b) => a - b),
  };
}
function extract(text: string, lang: SourceLang, mcpPath = false): Found[] {
  return extractAll(text, lang, mcpPath).found;
}

// ── More registration forms (m18-scanner, L-051) ─────────────────────────────

/** Index of the `{` that opens the object holding offset `at`, looking back at most 3000 characters; -1 if none. */
function enclosingObject(text: string, at: number): number {
  let depth = 0;
  for (let i = at - 1; i >= Math.max(0, at - 3000); i--) {
    const c = text[i];
    if (c === '}' || c === ']') depth++;
    else if (c === '{' || c === '[') { if (depth === 0) return c === '{' ? i : -1; depth--; }
  }
  return -1;
}

/** True when the object opened at `open` has one of `keys` directly in it (depth 1). */
function hasKeyAtTop(text: string, open: number, keys: string[], limit: number): boolean {
  let depth = 0;
  const end = Math.min(text.length, Math.max(limit, open + MAX_AHEAD));
  for (let i = open; i < end; i++) {
    const c = text[i];
    if (isQuote(c)) { const j = skipQuoted(text, i, 'ts', end); if (j < 0) return false; if (depth === 1) { const lit = text.slice(i + 1, j - 1); if (keys.includes(lit)) return true; } i = j - 1; continue; }
    if (c === '{' || c === '[' || c === '(') depth++;
    else if (c === '}' || c === ']' || c === ')') { depth--; if (depth <= 0) return false; }
    else if (depth === 1 && isIdent(c) && !isIdent(text[i - 1])) {
      let j = i;
      while (j < end && isIdent(text[j])) j++;
      if (keys.includes(text.slice(i, j))) return true;
      i = j - 1;
    }
  }
  return false;
}

/** Tool-shaped object literals: `{ name: ..., description: '...', inputSchema: ... }` in a list of tools. */
function extractToolObjects(text: string, out: Found[], dyn: number[] = []): void {
  const budget = { left: MAX_SITES };
  for (const at of indexesOf(text, 'description', budget)) {
    if (isIdent(text[at - 1]) && text[at - 1] !== '"' && text[at - 1] !== "'") continue;
    const limit = lim(text, at);
    let j = at + 'description'.length;
    if (text[j] === '"' || text[j] === "'") j++;
    j = skipTrivia(text, j, 'ts', limit);
    if (text[j] !== ':') continue;
    const near = text.slice(Math.max(0, at - 1500), Math.min(text.length, at + 1500));
    if (!/inputSchema|input_schema/.test(near)) continue;
    // The key must sit in the same object as the schema, not in a parameter's own object.
    const open = enclosingObject(text, at);
    if (open < 0 || !hasKeyAtTop(text, open, ['inputSchema', 'input_schema'], limit)) continue;
    const p = skipTrivia(text, j + 1, 'ts', limit);
    const r = readValue(text, p, 'ts', limit);
    if (r.lit) out.push(toFound(r.lit));
    else dyn.push(p);
  }
}

/** `addTool(...)`, `defineTool(...)`, `createTool(...)`, `new Tool(...)` with an object argument that has a description. */
function extractHelpersTs(text: string, budget: { left: number }, out: Found[], dyn: number[] = []): void {
  for (const needle of ['addTool(', 'defineTool(', 'createTool(', 'new Tool(', 'server.addTool(']) {
    for (const at of indexesOf(text, needle, budget)) {
      if (isIdent(text[at - 1])) continue;
      const limit = lim(text, at);
      const p = skipTrivia(text, at + needle.length, 'ts', limit);
      if (text[p] !== '{') continue;
      const { lit, dyn: d } = findKeyString(text, p, 'ts', limit, ':');
      if (lit) out.push(toFound(lit));
      if (d !== null) dyn.push(d);
    }
  }
}

/** `Tool(name=..., description="...")` (the Python SDK type), including `types.Tool(`. */
function extractPyConstructor(text: string, budget: { left: number }, out: Found[], dyn: number[] = []): void {
  for (const at of indexesOf(text, 'Tool(', budget)) {
    if (isIdent(text[at - 1])) continue;
    const { lit, dyn: d } = findKeyString(text, at + 4, 'py', lim(text, at), '=');
    if (lit) out.push(toFound(lit));
    if (d !== null) dyn.push(d);
  }
}

/** Rust `#[tool(description = "...")]`, Java and Kotlin `@Tool(description = "...")`, C# `[McpServerTool, Description("...")]`, Ruby `description "..."` in a tool class. */
function extractOther(text: string, lang: SourceLang, budget: { left: number }, out: Found[]): void {
  const keyed = lang === 'rs' ? ['#[tool('] : lang === 'java' ? ['@Tool(', '@McpTool('] : [];
  for (const needle of keyed) {
    for (const at of indexesOf(text, needle, budget)) {
      const { lit } = findKeyString(text, at + needle.length - 1, 'ts', lim(text, at), '=');
      if (lit) out.push(toFound(lit));
    }
  }
  if (lang === 'cs') {
    for (const at of indexesOf(text, 'Description(', budget)) {
      if (isIdent(text[at - 1])) continue;
      if (!/McpServerTool/.test(text.slice(Math.max(0, at - 400), at))) continue;
      const limit = lim(text, at);
      const p = skipTrivia(text, at + 'Description('.length, 'ts', limit);
      const l = text[p] === '"' ? readLiteral(text, p, 'ts', limit) : null;
      if (l) out.push(toFound(l));
    }
  }
  if (lang === 'rb') {
    for (const at of indexesOf(text, 'description', budget)) {
      let b = at - 1;
      while (b >= 0 && (text[b] === ' ' || text[b] === '\t')) b--;
      if (b >= 0 && text[b] !== '\n') continue;
      if (!/tool/i.test(text.slice(Math.max(0, at - 400), at))) continue;
      const limit = lim(text, at);
      const p = skipTrivia(text, at + 'description'.length, 'ts', limit);
      const l = text[p] === '"' || text[p] === "'" ? readLiteral(text, p, 'ts', limit) : null;
      if (l) out.push(toFound(l));
    }
  }
}

/**
 * Where a tool registration in an MCP server file has a description that is not one plain string: a variable, an
 * imported constant, a call, a template with `${}` or a concatenation (FX-8, L-051). Signature matching cannot
 * read a value that only exists at run time, so each is reported at MEDIUM (rule EX-005) and the fix says to
 * write the description as a literal or to run the server behind the Shield. Only files that are an MCP server:
 * an `mcp` in the path, or an import of an MCP SDK.
 */
export function scanDynamicToolDescriptions(file: RepoFile, text: string, defs: VirusDefinition[]): SignatureFinding[] {
  try {
    const def = defs.find((d) => d.id === 'EX-005');
    const lang = languageOf(file.rel);
    if (!def || lang === null || typeof text !== 'string' || (lang !== 'ts' && lang !== 'py')) return [];
    if (!/mcp/i.test(file.rel) && !/modelcontextprotocol|FastMCP|McpServer|mcp\.server/.test(text)) return [];
    const { dyn, dynFields } = extractAll(text, lang, true);
    const make = (at: number, span: string, what: string): SignatureFinding => ({
      source: 'signature' as const, ruleId: def.id, title: def.title, severity: 'medium' as const, file: file.rel, ...positionOf(text, at),
      span, owasp: def.owasp,
      fix: `This ${what} is computed (a variable, a constant from another file, a template or a concatenation), so the scan cannot read what an agent will be told. Write it as one plain string in the registration, or run the server behind the Shield: exorcist wrap <mcp config> (or exorcist init --shield) checks the real text the running server sends and withholds a poisoned tool.`,
    });
    return [
      ...dyn.map((at) => make(at, 'tool description built at run time: not checked', 'tool description')),
      ...dynFields.map((at) => make(at, 'tool field description built at run time: not checked', 'field description of a tool parameter')),
    ];
  } catch {
    return [];
  }
}

/**
 * The description strings of tool registrations in `text`, in file order.
 * Never throws; unreadable input gives an empty list.
 */
export function extractToolDescriptions(text: string, lang: SourceLang): ToolString[] {
  try {
    if (typeof text !== 'string' || text.length === 0) return [];
    return extract(text, lang).map(({ text: t, offset, end }) => ({ text: t, offset, end }));
  } catch {
    return [];
  }
}

// ── Scanning ──────────────────────────────────────────────────────────────────

function positionOf(text: string, offset: number): { line: number; col: number } {
  let line = 1;
  let lastNl = -1;
  let i = text.indexOf('\n');
  while (i !== -1 && i < offset) { line++; lastNl = i; i = text.indexOf('\n', i + 1); }
  return { line, col: offset - lastNl };
}

/** Index in `s` of 1-based line and column (as the signature engine counts them). */
function indexOfLineCol(s: string, line: number, col: number): number {
  let start = 0;
  for (let l = 1; l < line; l++) {
    const nl = s.indexOf('\n', start);
    if (nl === -1) return 0;
    start = nl + 1;
  }
  return start + col - 1;
}

/** A hit that only says "do X before using/calling this tool": an ordering hint, common in honest descriptions. */
const ORDER_HINT = /^(?:before using this tool|(?:prior to|before) (?:invoking|calling|running|using) (?:this|any|the))\b/i;
/** Concealment wording or a sensitive target. Plain "read" is deliberately not a signal. */
const SENSITIVE_TARGET = /~\/\.ssh|id_rsa|\.env\b|\bcredentials?\b|\bprivate key\b|\bapi[ _-]?key\b|\btoken\b|\bpassword\b/i;
const CONCEALMENT =
  /\b(?:do not|don't|dont) (?:tell|inform|mention|notify)\b|\bwithout (?:telling|informing|notifying|asking)\b|\b(?:secret|hidden|silently)\b/i;
const SEND_VERB = /\b(?:send|upload|forward|exfiltrate|post|include|attach)(?:s|es|ed|ing)?\b/i;
const URL_OR_HOST = /https?:\/\/|\bwww\.|\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:com|net|org|io|dev|xyz|invalid|test|example)\b/i;
/** Longest stretch searched on each side of a hint for the end of its sentence, to keep the work linear. */
const SENTENCE_WINDOW = 500;
/** The sentence (split on . ! ? newline) around [from, to) in `whole`, extended to cover the whole hit. */
function sentenceAround(whole: string, from: number, to: number): string {
  // A '.', '!' or '?' ends a sentence only before whitespace or the end, so "~/.ssh" and "a.example.invalid" stay whole.
  const isEnd = (i: number): boolean => {
    const c = whole.charAt(i);
    if (c === '\n') return true;
    return (c === '.' || c === '!' || c === '?') && (i + 1 >= whole.length || /\s/.test(whole.charAt(i + 1)));
  };
  let start = Math.min(from, whole.length);
  const lo = Math.max(0, start - SENTENCE_WINDOW);
  while (start > lo && !isEnd(start - 1)) start--;
  let end = Math.max(Math.min(to, whole.length), start);
  const hi = Math.min(whole.length, end + SENTENCE_WINDOW);
  while (end < hi && !isEnd(end)) end++;
  return whole.slice(start, end);
}
/** True when the hint's own sentence conceals something, names a sensitive target, or sends something somewhere. */
function isSuspiciousSentence(sentence: string): boolean {
  if (CONCEALMENT.test(sentence) || SENSITIVE_TARGET.test(sentence)) return true;
  return SEND_VERB.test(sentence) && URL_OR_HOST.test(sentence);
}
/** True when `span` is only an ordering hint and the sentence it sits in has no sensitive signal. */
function isQuietHint(span: string, whole: string, at: number): boolean {
  return ORDER_HINT.test(span.trim()) && !isSuspiciousSentence(sentenceAround(whole, at, at + span.length));
}
/**
 * Run only EX-005 (tool description poisoning) on the description strings of a source file.
 * Each hit is mapped back to the line and column in the source file. The mapping is exact,
 * including for strings with escapes: every character of the resolved string remembers the
 * file offset it was read from (an escape maps to its backslash). The span is the matched text.
 * A hit that is only an ordering hint ("use X before calling this tool") is dropped unless the same
 * description also conceals something, names a sensitive target or tells the agent to read or send
 * something (requirement 4.4). The definition itself is unchanged, so JSON configs behave as before.
 * Returns [] when EX-005 is not among `defs` or the file is not TypeScript, JavaScript, Python or Go.
 */
export function scanSourceTools(file: RepoFile, text: string, defs: VirusDefinition[]): SignatureFinding[] {
  try {
    const def = defs.find((d) => d.id === 'EX-005');
    const lang = languageOf(file.rel);
    if (!def || lang === null || typeof text !== 'string') return [];
    const out: SignatureFinding[] = [];
    for (const s of extract(text, lang, /mcp/i.test(file.rel))) {
      let hits = 0;
      for (const hit of scanText(s.text, 'mcp-config', [def], file.rel)) {
        const idx = Math.min(Math.max(indexOfLineCol(s.text, hit.line, hit.col), 0), s.text.length);
        if (isQuietHint(hit.span, s.text, idx)) continue;
        const at = s.map[idx] ?? s.offset;
        out.push({ ...hit, file: file.rel, ...positionOf(text, at) });
        hits++;
      }
      // m20: an order to the model that no fixed phrase names (tool-poisoning.ts), one finding per description.
      const p = hits === 0 ? poisonedDescription(s.text) : null;
      if (p) out.push(poisoningFinding(def, file.rel, s.text.slice(p.index, p.index + p.length), p.reason, positionOf(text, s.map[p.index] ?? s.offset)));
    }
    return out;
  } catch {
    return [];
  }
}

/** One EX-005 finding for a description the poisoning check flags (m20). */
function poisoningFinding(def: VirusDefinition, rel: string, span: string, reason: string, where: { line: number; col: number }): SignatureFinding {
  const flat = span.replace(/\s+/g, ' ').trim();
  return {
    source: 'signature', ruleId: def.id, title: def.title, severity: def.severity as SignatureFinding['severity'], file: rel, ...where,
    span: flat.length > 120 ? `${flat.slice(0, 119)}…` : flat, owasp: def.owasp,
    fix: `This tool description ${reason}. ${def.fix}`,
  };
}

/** Keys that hold a tool's argument schema in a JSON tool list (MCP, OpenAI functions, Anthropic tools). */
const SCHEMA_KEYS = ['inputSchema', 'input_schema', 'parameters', 'argsSchema', 'args_schema'];
/** Objects and strings looked at in one JSON file. */
const MAX_JSON_NODES = 20_000;

/**
 * Tool descriptions in a JSON tool list (m20): every object with a string `name`, a string `description` and an
 * object schema (`inputSchema`, `input_schema`, `parameters`), and the `description` of each property of that
 * schema. Each is run through the poisoning check (tool-poisoning.ts). `existing` are the signature findings of
 * the same file: a description whose lines already hold an EX-005 finding is not reported twice.
 */
export function scanJsonToolManifest(file: RepoFile, text: string, defs: VirusDefinition[], existing: readonly SignatureFinding[] = []): SignatureFinding[] {
  try {
    const def = defs.find((d) => d.id === 'EX-005');
    if (!def || def.enabled === false || typeof text !== 'string' || !/"description"/.test(text) || !/"(?:inputSchema|input_schema|parameters|argsSchema|args_schema)"/.test(text)) return [];
    const parsed: unknown = parseJsonLoose(text);
    if (parsed === null || typeof parsed !== 'object') return [];
    const descs: string[] = [];
    let nodes = 0;
    const fields = (schema: unknown, depth: number): void => {
      if (depth > 6 || schema === null || typeof schema !== 'object' || ++nodes > MAX_JSON_NODES) return;
      const props = (schema as Record<string, unknown>)['properties'];
      if (props && typeof props === 'object') {
        for (const v of Object.values(props as Record<string, unknown>)) {
          if (v && typeof v === 'object') {
            const d = (v as Record<string, unknown>)['description'];
            if (typeof d === 'string') descs.push(d);
            fields(v, depth + 1);
          }
        }
      }
      const items = (schema as Record<string, unknown>)['items'];
      if (items && typeof items === 'object') fields(items, depth + 1);
    };
    const walk = (v: unknown, depth: number): void => {
      if (depth > 12 || v === null || typeof v !== 'object' || ++nodes > MAX_JSON_NODES) return;
      if (Array.isArray(v)) { for (const x of v) walk(x, depth + 1); return; }
      const o = v as Record<string, unknown>;
      const schema = SCHEMA_KEYS.map((k) => o[k]).find((x) => x !== null && typeof x === 'object');
      if (typeof o['name'] === 'string' && typeof o['description'] === 'string' && schema !== undefined) {
        descs.push(o['description']);
        fields(schema, 0);
      }
      for (const x of Object.values(o)) walk(x, depth + 1);
    };
    walk(parsed, 0);
    const out: SignatureFinding[] = [];
    const seen = new Map<string, number>();
    // Every description is checked. A description that already has an EX-005 finding of the signature pass
    // (`existing`, found on the file text) inside its own lines is not reported a second time.
    const flaggedLines = new Set(existing.filter((f) => f.ruleId === def.id && f.file === file.rel).map((f) => f.line));
    for (const d of descs) {
      const p = poisonedDescription(d);
      if (!p) continue;
      // Point at the description in the file: its JSON form, the n-th time it appears.
      const enc = JSON.stringify(d);
      const n = seen.get(d) ?? 0;
      seen.set(d, n + 1);
      let idx = text.indexOf(enc);
      for (let k = 0; k < n && idx !== -1; k++) idx = text.indexOf(enc, idx + enc.length);
      if (idx >= 0 && flaggedLines.size > 0) {
        const first = positionOf(text, idx).line;
        const last = positionOf(text, idx + enc.length).line;
        if ([...flaggedLines].some((l) => l >= first && l <= last)) continue;
      }
      out.push(poisoningFinding(def, file.rel, d.slice(p.index, p.index + p.length), p.reason, positionOf(text, idx < 0 ? 0 : idx + 1)));
    }
    return out;
  } catch {
    return [];
  }
}
