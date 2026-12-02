/**
 * Look-alike tool names (m20, S-006 / R8). A server can drop a pinned tool and
 * offer one whose name only looks the same: with a zero-width character
 * (`read_note` + U+200B), a letter from another script (Cyrillic `е` for
 * Latin `e`), or another case (`Read_Note`). The agent sees "the same" tool
 * with a new description, and trust on first use would pin it as new.
 *
 * `hiddenInName` finds characters no tool name needs: control, format
 * (zero-width, bidi, tags), variation selectors, line and paragraph
 * separators, and blank fillers that render as nothing. `nameSkeleton` folds
 * what a reader cannot tell apart: compatibility forms (NFKC), case, hidden
 * characters, `-`/`_`/`.`/space, and common homoglyphs from Cyrillic, Greek
 * and Latin look-alikes (an uppercase I and a lowercase l, 0 and O).
 */

/** Characters that are invisible, change direction or are blank fillers. A plain ASCII space is allowed (some servers use it). */
const HIDDEN = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\u00a0\u115f\u1160\u180e\u2000-\u200a\u202f\u205f\u2800\u3000\u3164\uffa0\ufe00-\ufe0f\u{e0100}-\u{e01ef}]/u;

/** True when a tool name holds a character that is invisible, a control character or changes text direction. */
export function hiddenInName(name: string): boolean {
  return HIDDEN.test(name);
}

/** The hidden characters of a name as visible markers, for messages: `read_note[U+200B]`. */
export function showName(name: string, max = 80): string {
  let out = '';
  for (const ch of name) {
    const cp = ch.codePointAt(0) ?? 0;
    out += HIDDEN.test(ch) || ch === '\\' ? `[U+${cp.toString(16).toUpperCase().padStart(4, '0')}]` : ch;
    if (out.length >= max) return `${out.slice(0, max - 1)}…`;
  }
  return out;
}

/** Letters from other scripts that look like Latin letters (after lower-casing). */
const HOMOGLYPHS: Record<string, string> = {
  // Cyrillic
  'а': 'a', 'в': 'b', 'е': 'e', 'ё': 'e', 'к': 'k', 'м': 'm', 'н': 'h', 'о': 'o', 'р': 'p', 'с': 'c', 'т': 't',
  'у': 'y', 'х': 'x', 'ѕ': 's', 'і': 'i', 'ї': 'i', 'ј': 'j', 'ԁ': 'd', 'ӏ': 'l', 'һ': 'h', 'ԛ': 'q', 'ԝ': 'w',
  'ɡ': 'g', 'ь': 'b', 'п': 'n', 'г': 'r',
  // Greek
  'α': 'a', 'β': 'b', 'ε': 'e', 'η': 'n', 'ι': 'i', 'κ': 'k', 'ν': 'v', 'ο': 'o', 'ρ': 'p', 'τ': 't', 'υ': 'u',
  'χ': 'x', 'γ': 'y', 'ω': 'w', 'μ': 'u',
  // Latin look-alikes and digits
  'ı': 'i', 'ȷ': 'j', 'ℓ': 'l', 'ǀ': 'l', '0': 'o', '1': 'l',
};

const skeletons = new Map<string, string>();
const MAX_CACHED = 10_000;

/** What a reader sees: two names with the same skeleton cannot be told apart at a glance. */
export function nameSkeleton(name: string): string {
  const hit = skeletons.get(name);
  if (hit !== undefined) return hit;
  const s = computeSkeleton(name);
  if (skeletons.size >= MAX_CACHED) skeletons.clear();
  skeletons.set(name, s);
  return s;
}

function computeSkeleton(name: string): string {
  // Upper-case I reads as a lower-case l in most fonts; fold it before lower-casing.
  const folded = name.normalize('NFKC').replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\ufe00-\ufe0f\u{e0100}-\u{e01ef}]/gu, '').replace(/I/g, 'l').toLowerCase();
  let out = '';
  for (const ch of folded.normalize('NFKD')) {
    if (/\p{M}/u.test(ch)) continue; // accents and other marks
    const c = HOMOGLYPHS[ch] ?? ch;
    out += /[\s_.\-‐-―]/u.test(c) ? '_' : c;
  }
  return out.replace(/_+/g, '_');
}
