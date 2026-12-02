/**
 * Look-alike letters and invisible characters (m18-scanner SC-13, L-006).
 *
 * Text rules are matched against a folded copy of the text: NFKC normalised,
 * look-alike letters mapped to Latin, invisible and format characters removed.
 * The fold keeps an index map back to the input, so findings report the
 * position and the span of the original text. Browser-safe: no Node imports.
 */

/** Cyrillic, Greek and other letters that look like Latin ones, mapped to the Latin letter. */
export const CONFUSABLES: Readonly<Record<string, string>> = {
  а: 'a', е: 'e', о: 'o', р: 'p', с: 'c', у: 'y', х: 'x', і: 'i', ј: 'j', ѕ: 's', ԁ: 'd', ɡ: 'g', һ: 'h', ӏ: 'l', ո: 'n', ս: 'u', ν: 'v', ο: 'o', ρ: 'p', τ: 't', α: 'a',
  ε: 'e', ι: 'i', κ: 'k', Α: 'A', Β: 'B', Ε: 'E', Η: 'H', Ι: 'I', Κ: 'K', Μ: 'M', Ν: 'N', Ο: 'O', Ρ: 'P', Τ: 'T', Χ: 'X', А: 'A', В: 'B', Е: 'E', К: 'K', М: 'M', Н: 'H',
  О: 'O', Р: 'P', С: 'C', Т: 'T', Х: 'X',
  // Added in m18-scanner.
  Ѕ: 'S', І: 'I', Ј: 'J', Ү: 'Y', Ζ: 'Z', Υ: 'Y', ɑ: 'a', ɩ: 'l', ԛ: 'q', ԝ: 'w', ѵ: 'v', ʜ: 'H', ᴀ: 'A', ᴇ: 'E', ᴏ: 'O', ᴘ: 'P', ꜱ: 's', ℓ: 'l', ǀ: 'l',
};

/**
 * Invisible and format characters: soft hyphen, combining grapheme joiner,
 * Arabic letter mark, Hangul and Khmer fillers, Mongolian selectors, zero-width
 * and directional marks, the invisible operators, Hangul and halfwidth fillers,
 * byte-order mark, interlinear annotation marks, variation selectors, tag
 * characters, and NUL.
 */
export const INVISIBLE = /[\u0000\u00AD\u034F\u061C\u115F\u1160\u17B4\u17B5\u180B-\u180F\u200B-\u200F\u202A-\u202E\u2060-\u206F\u3164\uFE00-\uFE0F\uFEFF\uFFA0\uFFF9-\uFFFB]|[\u{E0000}-\u{E007F}\u{E0100}-\u{E01EF}]|\p{Cf}/u;

/** Code points in the "format" family (L-006) that are not zero-width, bidi, tag or variation selectors. */
export function isInvisibleFormat(cp: number): boolean {
  return cp === 0x00AD || cp === 0x034F || cp === 0x061C || cp === 0x115F || cp === 0x1160 || cp === 0x17B4 || cp === 0x17B5
    || (cp >= 0x180B && cp <= 0x180D) || cp === 0x180F || cp === 0x200E || cp === 0x200F
    || (cp >= 0x206A && cp <= 0x206F) || cp === 0x3164 || cp === 0xFFA0 || (cp >= 0xFFF9 && cp <= 0xFFFB);
}

export type Folded = { text: string; map: number[] };

/**
 * The text with NFKC applied one character at a time (so the index map is
 * exact), look-alikes mapped to Latin and invisible characters dropped.
 * `map[i]` is the index in `input` of the character that produced folded
 * unit `i`.
 */
export function foldText(input: string): Folded {
  let out = '';
  const map: number[] = [];
  let i = 0;
  for (const ch of input) {
    const at = i;
    i += ch.length;
    if (INVISIBLE.test(ch)) continue;
    const n = ch.length === 1 && ch.charCodeAt(0) < 0x80 ? ch : ch.normalize('NFKC');
    for (const c of n) {
      if (INVISIBLE.test(c)) continue;
      const m = CONFUSABLES[c] ?? c;
      out += m;
      for (let k = 0; k < m.length; k++) map.push(at);
    }
  }
  return { text: out, map };
}

// ── Mixed-script words (m20) ──────────────────────────────────────────────────

export type MixedScriptWord = {
  /** UTF-16 offset of the word in the text. */
  index: number;
  word: string;
  /** The word with its look-alikes mapped to Latin: what a reader takes it for. */
  readsAs: string;
  /** The Cyrillic or Greek look-alikes in it, as `<letter> U+041E`. */
  foreign: string[];
};

/** A text with no Cyrillic or Greek letter has no mixed-script word. */
const HAS_CYRILLIC_GREEK = /[\u0370-\u03FF\u0400-\u052F\u1D00-\u1D7F]/;
/** An identifier-like token: letters, marks, digits, `_` and `$`. One character class, so the scan is linear. */
const TOKEN = /[\p{L}\p{M}\p{N}_$]+/gu;
const LATIN = /\p{Script=Latin}/u;
const CYR_GREEK = /[\p{Script=Cyrillic}\p{Script=Greek}]/u;
/** Mixed-script words reported per text. */
const MAX_MIXED = 50;

/**
 * Words (identifiers, package names) where Cyrillic or Greek look-alike letters stand among Latin ones:
 * `ALLOWED_HOSTS` written with a Cyrillic O (U+041E) shadows the real `ALLOWED_HOSTS`, and a scope written with Cyrillic
 * o (U+043E) passes for `@modelcontextprotocol`.
 * A word is reported only when every Cyrillic or Greek letter in it looks like a Latin one (CONFUSABLES), at least
 * one of them touches a Latin letter, Latin letters are the majority, and the word has four or more letters.
 * Whole words in one script are fine (Russian or Greek text, Greek sigma_x, mu-s or Delta-t in maths code), and so is a Latin
 * typo inside a Russian word (the Latin letter is then the minority).
 */
export function findMixedScriptWords(text: string): MixedScriptWord[] {
  if (typeof text !== 'string' || !HAS_CYRILLIC_GREEK.test(text)) return [];
  const out: MixedScriptWord[] = [];
  TOKEN.lastIndex = 0;
  let m: RegExpExecArray | null;
  while (out.length < MAX_MIXED && (m = TOKEN.exec(text)) !== null) {
    const word = m[0];
    if (!HAS_CYRILLIC_GREEK.test(word)) continue;
    const chars = [...word];
    let latin = 0;
    let foreign = 0;
    let allLookAlike = true;
    let touches = false;
    const found: string[] = [];
    chars.forEach((c, i) => {
      if (LATIN.test(c)) { latin++; return; }
      if (!CYR_GREEK.test(c)) return;
      foreign++;
      if (CONFUSABLES[c] === undefined) { allLookAlike = false; return; }
      if (LATIN.test(chars[i - 1] ?? '') || LATIN.test(chars[i + 1] ?? '')) touches = true;
      const tag = `${c} U+${(c.codePointAt(0) ?? 0).toString(16).toUpperCase().padStart(4, '0')}`;
      if (!found.includes(tag)) found.push(tag);
    });
    if (!allLookAlike || !touches || latin <= foreign || latin + foreign < 4) continue;
    out.push({ index: m.index, word, readsAs: chars.map((c) => CONFUSABLES[c] ?? c).join(''), foreign: found });
  }
  return out;
}
