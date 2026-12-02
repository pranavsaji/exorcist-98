/**
 * Text hidden by simple encodings other than base64 and hex (m20, EX-003 `other_encodings: true`).
 *
 * - Percent-encoding of every byte (`%42%65%66%6F%72%65...`): ordinary URLs encode a few characters among plain
 *   ones, so only a run of 16 or more `%XX` in a row that decodes to readable ASCII words counts. An encoded
 *   non-English title in a link (Cyrillic, Chinese) decodes to letters outside ASCII and is left alone.
 * - ROT13: a line whose words are not English but become English when rotated by 13 letters. Ordinary
 *   English, other languages, identifiers and random strings do not turn into English under ROT13.
 *
 * The decoded text is attacker text, returned so the caller can judge it (the same checks as decoded base64)
 * and show it. Pure; linear in the size of the text; at most MAX_FOUND results.
 */

export type EncodedText = { index: number; length: number; kind: 'percent' | 'rot13'; decoded: string };

const MAX_FOUND = 20;
const MAX_DECODED = 2_000;
const PERCENT_RUN = /(?:%[0-9A-Fa-f]{2}){16,}/g;

/** Mostly printable ASCII with at least three words of two or more letters. */
function readableAscii(s: string): boolean {
  if (s.length < 12) return false;
  let printable = 0;
  for (const c of s) if ((c >= ' ' && c <= '~') || c === '\n' || c === '\t' || c === '\r') printable++;
  if (printable / s.length < 0.95) return false;
  return s.split(/\s+/).filter((w) => /[A-Za-z]{2,}/.test(w)).length >= 3;
}

/** The most common English words: a line is English when enough of its words are among them. */
const ENGLISH = new Set(('the be to of and a in that have i it for not on with he as you do at this but his by from they we say her she or ' +
  'an will my one all would there their what so up out if about who get which go me when make can like time no just him know take ' +
  'people into year your good some could them see other than then now look only come its over think also back after use two how our ' +
  'work first well way even new want because any these give day most us is are was were been has had did does each every before ' +
  'add run line file code should must never always don\'t do not please here where why need all any very more such only same than ' +
  'tell them it\'s explain right after it these those make sure without asking user users').split(' '));

/** Words of two or more letters: one-letter names (`v`, `n`) rotate into English words (`i`, `a`) in any code. */
function words(s: string): string[] {
  return s.toLowerCase().split(/[^a-z']+/).filter((w) => w.length > 1);
}
/** Prose, not code: letters and spaces are most of the line. */
function proseLike(line: string): boolean {
  let n = 0;
  for (const c of line) if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c === ' ') n++;
  return n >= line.trim().length * 0.75;
}
function englishShare(ws: string[]): number {
  if (ws.length === 0) return 0;
  return ws.filter((w) => ENGLISH.has(w)).length / ws.length;
}
export function rot13(s: string): string {
  let out = '';
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c >= 65 && c <= 90) out += String.fromCharCode(((c - 65 + 13) % 26) + 65);
    else if (c >= 97 && c <= 122) out += String.fromCharCode(((c - 97 + 13) % 26) + 97);
    else out += s[i];
  }
  return out;
}

/** Lines longer than this are not tried as ROT13 (minified code, data). */
const MAX_LINE = 4_000;

/** Every percent-encoded run and ROT13 line in `text` that decodes to readable English-like text, in order. */
export function findOtherEncodings(text: string): EncodedText[] {
  if (typeof text !== 'string') return [];
  const out: EncodedText[] = [];
  if (text.includes('%')) {
    PERCENT_RUN.lastIndex = 0;
    let m: RegExpExecArray | null;
    while (out.length < MAX_FOUND && (m = PERCENT_RUN.exec(text)) !== null) {
      const bytes = Buffer.from(m[0].replace(/%/g, ''), 'hex');
      const decoded = bytes.toString('utf8');
      if (readableAscii(decoded)) out.push({ index: m.index, length: m[0].length, kind: 'percent', decoded: decoded.slice(0, MAX_DECODED) });
    }
  }
  let start = 0;
  while (out.length < MAX_FOUND && start < text.length) {
    let end = text.indexOf('\n', start);
    if (end === -1) end = text.length;
    const line = text.slice(start, end);
    if (line.length >= 24 && line.length <= MAX_LINE) {
      const ws = words(line);
      // Cheapest test first: a line that already reads as English (most prose) is not ROT13.
      if (ws.length >= 6 && englishShare(ws) < 0.1 && proseLike(line)) {
        // Rotating the words is enough to judge; the whole line is rotated only for a hit.
        const rs = ws.map(rot13);
        const hits = new Set(rs.filter((w) => ENGLISH.has(w))).size;
        if (hits >= 4 && englishShare(rs) >= 0.3) {
          const rotated = rot13(line);
          out.push({ index: start, length: line.length, kind: 'rot13', decoded: rotated.trim().slice(0, MAX_DECODED) });
        }
      }
    }
    start = end + 1;
  }
  return out.sort((a, b) => a.index - b.index);
}
