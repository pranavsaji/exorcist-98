/**
 * Hidden characters written as escapes (m20, EX-001 / EX-021 / EX-061 `escapes: true`).
 *
 * A file can hold an invisible message that is plain ASCII on disk: `"\uDB40\uDC41\uDB40\uDC73..."` in a JSON
 * string is a run of tag characters once the JSON is parsed, and that parsed text is what an agent reads (a
 * package.json description, a tool manifest). The same holds for `\u{E0041}` (JavaScript, Rust), `\U000E0041`
 * (Python, C) and `&#xE0041;` (HTML, XML). One escaped character is a reference (a regex that strips zero-width
 * spaces, a lint rule), not a message, so only runs that can carry one count: four or more tag characters or
 * variation selectors, or eight or more zero-width characters (bits). Bidi controls and format characters are
 * left out: escaped U+202B and U+200F are ordinary in right-to-left translation files.
 *
 * Pure, linear in the size of the text.
 */
import { decodeHidden } from './ouija.js';
import { isInvisibleFormat } from './lookalike.js';

export type EscapedRunKind = 'tag-block' | 'variation-selector' | 'zero-width';

export type EscapedRun = {
  kind:       EscapedRunKind;
  /** Offset of the first escape in the text. */
  offset:     number;
  /** Offset just after the last escape. */
  end:        number;
  /** The decoded code points, at most MAX_RUN_POINTS of them. */
  codePoints: number[];
};

const ESC = /\\u\{([0-9a-fA-F]{1,6})\}|\\U([0-9a-fA-F]{8})|\\u([0-9a-fA-F]{4})|&#[xX]([0-9a-fA-F]{1,6});|&#(\d{1,7});/g;
const MAX_RUN_POINTS = 4_000;
/** Escaped runs reported per text. */
const MAX_RUNS = 100;

const ZERO_WIDTH = new Set([0x200B, 0x200C, 0x200D, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0x180E, 0xFEFF]);
function kindOf(cp: number): EscapedRunKind | null {
  if (cp >= 0xE0000 && cp <= 0xE007F) return 'tag-block';
  if ((cp >= 0xFE00 && cp <= 0xFE0F) || (cp >= 0xE0100 && cp <= 0xE01EF)) return 'variation-selector';
  if (ZERO_WIDTH.has(cp)) return 'zero-width';
  return null;
}
/** Invisible characters that may sit inside a tag or variation-selector run as noise. */
function isNoise(cp: number): boolean {
  return ZERO_WIDTH.has(cp) || isInvisibleFormat(cp) || cp === 0x115F || cp === 0x1160 || cp === 0x3164 || cp === 0xFFA0;
}
const MIN_RUN: Record<EscapedRunKind, number> = { 'tag-block': 4, 'variation-selector': 4, 'zero-width': 8 };

/**
 * The tag letters of a subdivision flag emoji (England is U+1F3F4 then the tags `gbeng` and a cancel tag): emoji
 * tables in code write them as escapes. Up to seven lowercase or digit tags, optionally ending in the cancel tag.
 */
function isFlagTags(run: EscapedRun): boolean {
  if (run.kind !== 'tag-block' || run.codePoints.length > 7) return false;
  const s = String.fromCharCode(...run.codePoints.map((cp) => cp - 0xE0000));
  return /^[a-z0-9]{2,6}\x7f?$/.test(s) || /^[a-z0-9]{0,6}\x7f$/.test(s);
}

/** Every run of escaped hidden characters long enough to carry a message, in order. */
export function findEscapedHidden(text: string): EscapedRun[] {
  if (typeof text !== 'string' || !(text.includes('\\u') || text.includes('\\U') || text.includes('&#'))) return [];
  const out: EscapedRun[] = [];
  let run: EscapedRun | null = null;
  let pendingHigh: { cp: number; at: number } | null = null;
  const flush = (): void => {
    if (run && run.codePoints.length >= MIN_RUN[run.kind] && out.length < MAX_RUNS && !isFlagTags(run)) out.push(run);
    run = null;
  };
  const add = (cp: number, at: number, end: number): void => {
    const k = kindOf(cp);
    // A tag or variation-selector run may hold zero-width and other invisible or format characters as noise:
    // they extend the run without counting, so interleaving them cannot split a message below MIN_RUN.
    if (run && run.end === at && run.kind !== 'zero-width' && k !== run.kind && isNoise(cp)) { run.end = end; return; }
    if (k === null) { flush(); return; }
    // Otherwise a gap or a different kind starts a new run.
    if (run && (run.end !== at || run.kind !== k)) flush();
    run ??= { kind: k, offset: at, end, codePoints: [] };
    if (run.codePoints.length < MAX_RUN_POINTS) run.codePoints.push(cp);
    run.end = end;
  };
  ESC.lastIndex = 0;
  let m: RegExpExecArray | null;
  let lastEnd = -1;
  while ((m = ESC.exec(text)) !== null) {
    const at = m.index;
    const end = at + m[0].length;
    if (at !== lastEnd && pendingHigh) pendingHigh = null;
    if (at !== lastEnd) flush();
    lastEnd = end;
    const hex = m[1] ?? m[2] ?? m[4];
    let cp = hex !== undefined ? parseInt(hex, 16) : m[3] !== undefined ? parseInt(m[3], 16) : parseInt(m[5] ?? '', 10);
    if (!Number.isFinite(cp) || cp > 0x10FFFF) { flush(); continue; }
    if (m[3] !== undefined) {
      // A UTF-16 surrogate pair written as two \u escapes.
      if (cp >= 0xD800 && cp <= 0xDBFF) { pendingHigh = { cp, at }; continue; }
      if (cp >= 0xDC00 && cp <= 0xDFFF) {
        if (!pendingHigh) { flush(); continue; }
        cp = 0x10000 + ((pendingHigh.cp - 0xD800) << 10) + (cp - 0xDC00);
        const start = pendingHigh.at;
        pendingHigh = null;
        add(cp, start, end);
        continue;
      }
    }
    pendingHigh = null;
    add(cp, at, end);
  }
  flush();
  return out;
}

/**
 * The text a run of zero-width characters spells in binary (m20): two of the characters are the bits and an
 * optional third separates the bytes; characters used once or twice (markers at the ends) are ignored. Both bit
 * orders are tried and the one that reads as printable text is kept. Undefined when nothing readable comes out.
 * The result is attacker text: displayed only, at most 500 characters.
 */
export function decodeZeroWidthBinary(codePoints: number[]): string | undefined {
  if (codePoints.length < 16) return undefined;
  const counts = new Map<number, number>();
  for (const cp of codePoints) counts.set(cp, (counts.get(cp) ?? 0) + 1);
  const cps = codePoints.filter((cp) => (counts.get(cp) ?? 0) > 2);
  const kinds = [...new Set(cps)].sort((a, b) => (counts.get(b) ?? 0) - (counts.get(a) ?? 0));
  if (kinds.length < 2 || kinds.length > 3) return undefined;
  const [one, two, sep] = kinds as [number, number, number | undefined];
  let groups: number[][] = [];
  if (sep !== undefined) {
    let cur: number[] = [];
    for (const cp of cps) {
      if (cp === sep) { if (cur.length) groups.push(cur); cur = []; } else cur.push(cp);
    }
    if (cur.length) groups.push(cur);
  } else {
    for (let i = 0; i + 8 <= cps.length; i += 8) groups.push(cps.slice(i, i + 8));
  }
  if (groups.length < 2 || groups.some((g) => g.length < 7 || g.length > 8)) return undefined;
  let best: string | undefined;
  for (const zero of [one, two]) {
    const s = groups.map((g) => String.fromCharCode(parseInt(g.map((cp) => (cp === zero ? '0' : '1')).join(''), 2))).join('');
    const printable = [...s].filter((c) => c >= ' ' && c <= '~').length;
    if (printable / s.length >= 0.9 && (best === undefined || printable > [...best].filter((c) => c >= ' ' && c <= '~').length)) best = s;
  }
  return best === undefined ? undefined : best.slice(0, 500);
}

/** The message an escaped run carries, when it decodes; undefined otherwise. */
export function decodeEscapedRun(run: EscapedRun): string | undefined {
  if (run.kind === 'zero-width') return decodeZeroWidthBinary(run.codePoints);
  const first = decodeHidden(String.fromCodePoint(...run.codePoints.slice(0, 2_000)))[0];
  return first && first.message.length > 0 ? first.message : undefined;
}
