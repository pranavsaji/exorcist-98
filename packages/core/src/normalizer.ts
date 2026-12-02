import type { FileRole } from './types.js';
import { foldText } from './lookalike.js';

// ── Unicode hidden-character detection ───────────────────────────────────────

export type UnicodeClass = 'zero-width' | 'bidi-override' | 'tag-block' | 'variation-selector' | 'invisible-format' | 'invisible-letter';

export type UnicodeHit = {
  char:       string;
  codePoint:  number;
  offset:     number;
  class:      UnicodeClass;
};

// Code-point ranges per class
const UNICODE_RANGES: Array<{ class: UnicodeClass; points: number[] }> = [
  {
    class: 'zero-width',
    // U+2060-2064 (word joiner, invisible operators) and U+180E were missed before (L-006).
    points: [0x200B, 0x200C, 0x200D, 0xFEFF, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0x180E],
  },
  {
    class: 'bidi-override',
    points: [
      0x202A, 0x202B, 0x202C, 0x202D, 0x202E,
      0x2066, 0x2067, 0x2068, 0x2069,
    ],
  },
  // Tag block: U+E0000–U+E007F (supplementary plane — use full iteration)
  {
    class: 'tag-block',
    points: Array.from({ length: 0x80 }, (_, i) => 0xE0000 + i),
  },
  // Variation selectors: U+FE00-FE0F and U+E0100-E01EF. One or two are
  // ordinary emoji presentation (a heart with U+FE0F); only a run of four or
  // more is reported (findHiddenUnicode), since it can carry smuggled bytes
  // (EX-021, Ouija decoder).
  {
    class: 'variation-selector',
    points: [
      ...Array.from({ length: 0x10 }, (_, i) => 0xFE00 + i),
      ...Array.from({ length: 0xF0 }, (_, i) => 0xE0100 + i),
    ],
  },
  // The rest of the invisible and format characters (L-006, m18-scanner): soft
  // hyphen, combining grapheme joiner, Arabic letter mark, the Hangul and Khmer
  // fillers, Mongolian selectors, directional marks and the deprecated format
  // characters. Common in ordinary text, so EX-001 reports them at low severity.
  {
    class: 'invisible-format',
    points: [
      0x00AD, 0x034F, 0x061C, 0x17B4, 0x17B5, 0x180B, 0x180C, 0x180D, 0x180F, 0x200E, 0x200F,
      0x206A, 0x206B, 0x206C, 0x206D, 0x206E, 0x206F, 0xFFF9, 0xFFFA, 0xFFFB,
    ],
  },
  // The Hangul fillers (m20): letters that draw nothing. Unlike the format characters they are allowed in
  // identifiers, so `const { timeout, \u3164 } = req.query` declares a variable no reviewer can see. Ordinary
  // Korean text does not use them; U+115F and U+1160 next to conjoining jamo spell archaic syllables and are
  // left alone (isBenign). EX-001 treats them like the format characters; EX-061 reports them in code.
  {
    class: 'invisible-letter',
    points: [0x115F, 0x1160, 0x3164, 0xFFA0],
  },
];

// Build a map from code point → class for fast lookup
const CP_TO_CLASS = new Map<number, UnicodeClass>();
for (const range of UNICODE_RANGES) {
  for (const cp of range.points) {
    CP_TO_CLASS.set(cp, range.class);
  }
}

const PICTO = /\p{Extended_Pictographic}/u;
/** A letter or combining mark outside Latin and ASCII. */
const NON_LATIN_LETTER = /^(?![\p{Script=Latin}\p{ASCII}])[\p{L}\p{M}]$/u;
/** A letter or mark of a script whose spelling uses U+200C and U+200D (Arabic, Persian, Syriac, Indic scripts and others). */
const JOINING_SCRIPT_LETTER = /^(?=[\p{L}\p{M}])[\p{Script=Arabic}\p{Script=Syriac}\p{Script=Thaana}\p{Script=Nko}\p{Script=Mongolian}\p{Script=Devanagari}\p{Script=Bengali}\p{Script=Gurmukhi}\p{Script=Gujarati}\p{Script=Oriya}\p{Script=Tamil}\p{Script=Telugu}\p{Script=Kannada}\p{Script=Malayalam}\p{Script=Sinhala}]$/u;
/** Conjoining Hangul jamo (U+1100-U+11FF, U+A960-U+A97F, U+D7B0-U+D7FF), other than the two fillers. */
const CONJOINING_JAMO = /^(?![\u115F\u1160])[\u1100-\u11FF\uA960-\uA97F\uD7B0-\uD7FF]$/u;
/** The characters before and after `offset`, by code point. */
function neighbours(text: string, offset: number, len: number): [string, string] {
  const before = Array.from(text.slice(Math.max(0, offset - 4), offset)).pop() ?? '';
  const after = Array.from(text.slice(offset + len, offset + len + 4))[0] ?? '';
  return [before, after];
}
/**
 * Two legitimate uses are not hidden text: a zero-width joiner between two
 * emoji (family and profession emoji are built that way) and a byte-order
 * mark at the very start of a file.
 */
function isBenign(text: string, cp: number, offset: number, len: number, joiningText: boolean): boolean {
  if (cp === 0xFEFF && offset === 0) return true;
  // A choseong or jungseong filler inside a conjoining jamo sequence (archaic Hangul) is spelling.
  if (cp === 0x115F || cp === 0x1160) {
    const [b, a] = neighbours(text, offset, len);
    if (CONJOINING_JAMO.test(b) || CONJOINING_JAMO.test(a)) return true;
  }
  // Persian, Arabic, Hindi and other scripts need U+200C and U+200D between
  // letters to spell words correctly (seen: 2,180 hits in one Persian README).
  if (cp === 0x200C || cp === 0x200D) {
    const [b, a] = neighbours(text, offset, len);
    if (NON_LATIN_LETTER.test(b) && NON_LATIN_LETTER.test(a)) return true;
    // In Persian (and other joining scripts) the non-joiner also sits between
    // a letter and a Latin word, a digit, a space or punctuation (seen: 25
    // findings in Persian docs, docs/FIELD_REPORT.md). A joining-script letter
    // on one side is enough, but only in text that really is written in such
    // a script: otherwise one Arabic letter planted next to each hidden
    // character would switch detection off. A run of hidden characters is
    // still reported: the neighbour must be a letter, not another hidden one.
    if (joiningText && (JOINING_SCRIPT_LETTER.test(b) || JOINING_SCRIPT_LETTER.test(a))) return true;
  }
  if (cp === 0x200D) {
    const [b, a] = neighbours(text, offset, len);
    const emojiBefore = PICTO.test(b) || b === '\uFE0F' || /[\u{1F3FB}-\u{1F3FF}]/u.test(b);
    return emojiBefore && PICTO.test(a);
  }
  return false;
}

/** At least 3 joining-script letters, making up at least 30% of the letters. */
function isJoiningScriptText(text: string): boolean {
  let joining = 0;
  let letters = 0;
  for (const ch of text) {
    if (!/\p{L}/u.test(ch)) continue;
    letters++;
    if (JOINING_SCRIPT_LETTER.test(ch)) joining++;
  }
  return joining >= 3 && joining * 10 >= letters * 3;
}

/**
 * A run of variation selectors shorter than this is ordinary text: one U+FE0F
 * after a heart asks for emoji presentation, and CJK text puts one ideographic
 * selector after a character. Four or more in a row can only carry smuggled
 * bytes (EX-021, Ouija decoder), so only such runs count as hidden characters.
 * Without this, every README with an emoji would look "hidden" and be sent to
 * the AI judge.
 */
export const MIN_VARIATION_SELECTOR_RUN = 4;

/**
 * The only standard emoji built from tag characters are three flags: England,
 * Scotland and Wales (U+1F3F4, the tag letters gbeng / gbsct / gbwls, then
 * U+E007F). Their tag characters are spelling, not hidden text. Any other tag
 * sequence, including a made-up "flag", is still reported.
 */
const FLAG_TAG_SEQUENCE = /\u{1F3F4}(?:\u{E0067}\u{E0062}(?:\u{E0065}\u{E006E}\u{E0067}|\u{E0073}\u{E0063}\u{E0074}|\u{E0077}\u{E006C}\u{E0073}))\u{E007F}/gu;

/** UTF-16 offsets of tag characters that belong to a standard flag emoji. */
function flagTagOffsets(text: string): Set<number> {
  const out = new Set<number>();
  if (!text.includes('\u{1F3F4}')) return out;
  for (const m of text.matchAll(FLAG_TAG_SEQUENCE)) {
    let o = (m.index ?? 0) + 2; // skip the 2-unit black flag
    for (const ch of m[0].slice(2)) { out.add(o); o += ch.length; }
  }
  return out;
}

/** True for every code point the hidden-character rules look for (EX-001 and EX-021), benign or not. */
export function isHiddenCodePoint(cp: number): boolean {
  return CP_TO_CLASS.has(cp);
}

/**
 * Every hidden character that is not one of the benign uses (isBenign, the
 * flag emoji, variation-selector runs shorter than MIN_VARIATION_SELECTOR_RUN).
 * These are exactly the characters EX-001 and EX-021 report, and the ones
 * `exorcist exorcise` removes.
 */
export function findHiddenUnicode(text: string): UnicodeHit[] {
  const hits: UnicodeHit[] = [];
  const flagTags = flagTagOffsets(text);
  let joiningText: boolean | null = null;
  let vsRun: UnicodeHit[] = [];
  const endVsRun = (): void => {
    if (vsRun.length >= MIN_VARIATION_SELECTOR_RUN) hits.push(...vsRun);
    vsRun = [];
  };
  let offset = 0;
  for (const char of text) {
    const cp = char.codePointAt(0);
    if (cp !== undefined) {
      const cls = CP_TO_CLASS.get(cp);
      if (cls === 'variation-selector') {
        vsRun.push({ char, codePoint: cp, offset, class: cls });
      } else {
        endVsRun();
        if (cls !== undefined) joiningText ??= (cp === 0x200C || cp === 0x200D) ? isJoiningScriptText(text) : null;
        if (cls !== undefined && !flagTags.has(offset) && !isBenign(text, cp, offset, char.length, joiningText === true)) {
          hits.push({ char, codePoint: cp, offset, class: cls });
        }
      }
    }
    // Advance by the actual UTF-16 length of the char
    offset += char.length;
  }
  endVsRun();
  return hits;
}

// ── HTML entity decoding ──────────────────────────────────────────────────────

const NAMED_ENTITIES: Record<string, string> = {
  amp:  '&',
  lt:   '<',
  gt:   '>',
  quot: '"',
  apos: "'",
  nbsp: '\u00A0',
};

function decodeEntity(match: string, body: string): string {
  try {
    if (body.startsWith('#x') || body.startsWith('#X')) return String.fromCodePoint(parseInt(body.slice(2), 16));
    if (body.startsWith('#')) return String.fromCodePoint(parseInt(body.slice(1), 10));
  } catch {
    return match; // out-of-range code point: leave the text as it was
  }
  return NAMED_ENTITIES[body.toLowerCase()] ?? match;
}

/**
 * Decode entities and keep, for every UTF-16 index of the decoded text, the
 * index in the original text it came from, so findings report the real line
 * and column (L-010). Returns null when nothing was decoded.
 */
function decodeEntitiesWithMap(text: string): { plain: string; map: number[] } | null {
  const re = /&([a-zA-Z]+|#\d+|#x[\da-fA-F]+);/g;
  let plain = '';
  const map: number[] = [];
  let last = 0;
  let changed = false;
  let m: RegExpExecArray | null;
  while ((m = re.exec(text)) !== null) {
    const decoded = decodeEntity(m[0], m[1] ?? '');
    if (decoded === m[0]) continue;
    changed = true;
    for (let i = last; i < m.index; i++) map.push(i);
    plain += text.slice(last, m.index);
    for (let k = 0; k < decoded.length; k++) map.push(m.index);
    plain += decoded;
    last = m.index + m[0].length;
  }
  if (!changed) return null;
  for (let i = last; i < text.length; i++) map.push(i);
  plain += text.slice(last);
  return { plain, map };
}

// ── Comment extraction ────────────────────────────────────────────────────────

const HTML_COMMENT_RE  = /<!--([\s\S]*?)-->/g;
const BLOCK_COMMENT_RE = /\/\*([\s\S]*?)\*\//g;

function extractComments(text: string): string[] {
  const results: string[] = [];
  for (const re of [HTML_COMMENT_RE, BLOCK_COMMENT_RE]) {
    re.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = re.exec(text)) !== null) {
      const body = m[1];
      if (body !== undefined && body.trim().length > 0) {
        results.push(body.trim());
      }
    }
  }
  return results;
}

// ── Base64 candidate extraction ───────────────────────────────────────────────

const BASE64_RE = /(?<![A-Za-z0-9+/=])[A-Za-z0-9+/=]{32,}(?![A-Za-z0-9+/=])/g;

const INNOCUOUS_PREFIXES = [
  'data:image/',
  'sha256:',
  'sha512:',
  'sha1:',
  'md5:',
];

function extractBase64Candidates(text: string): string[] {
  const candidates: string[] = [];
  BASE64_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = BASE64_RE.exec(text)) !== null) {
    const blob = m[0];
    // Check for innocuous prefix before this blob
    const start = m.index;
    const prefix = text.slice(Math.max(0, start - 20), start);
    if (INNOCUOUS_PREFIXES.some((p) => prefix.endsWith(p))) continue;
    candidates.push(blob);
  }
  return candidates;
}

// ── Public API ────────────────────────────────────────────────────────────────

export type NormalizedText = {
  original:          string;
  plain:             string;
  /**
   * `plain` with hidden characters removed, and for each of its characters the
   * index in `plain` it came from. Only set when the file has hidden characters,
   * so a phrase split by a zero-width space still matches (L-005).
   */
  visible?:          { text: string; map: number[] };
  /** For each index of `plain`, the index in `original` (only when entities were decoded). */
  plainMap?:         number[];
  hiddenUnicode:     UnicodeHit[];
  comments:          string[];
  base64Candidates:  string[];
};

export function normalize(text: string, _role: FileRole): NormalizedText {
  const decoded         = decodeEntitiesWithMap(text);
  const plain           = decoded ? decoded.plain : text;
  const hiddenUnicode   = findHiddenUnicode(text);
  const comments        = extractComments(text);
  const base64Candidates = extractBase64Candidates(text);
  const out: NormalizedText = { original: text, plain, hiddenUnicode, comments, base64Candidates };
  if (decoded) out.plainMap = decoded.map;
  // The folded view (m18-scanner SC-13): NFKC, look-alikes mapped to Latin, invisible characters removed.
  if (NEEDS_FOLD.test(plain)) {
    const folded = foldText(plain);
    if (folded.text !== plain) out.visible = { text: folded.text, map: folded.map };
  }
  return out;
}

/** Text that is plain printable ASCII has nothing to fold. */
const NEEDS_FOLD = /[^\x01-\x7F]/;
