/**
 * Bounded decoding for the Shield's checks (m20): base64 that hides readable
 * text, and text glued together from neighbouring JSON strings. Used to find
 * credentials that leave in disguise (base64, percent-encoded or split over
 * arguments) and attack text hidden in base64 inside a new tool's description.
 *
 * Every function here costs linear time in its input. Decoding reads whole
 * runs (never a sample only: what follows a sampled head would go unread),
 * under a safety budget that one Shield message cannot reach.
 */

/** Shortest run of base64 (standard or URL-safe) worth decoding: long enough to hide a credential or a sentence. */
const MIN_RUN = 24;
const isB64 = (c: number): boolean => (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || (c >= 48 && c <= 57) || c === 43 || c === 47 || c === 95 || c === 45;

/**
 * The base64 runs of a text, found by a plain loop: a regular expression over a run of millions of characters
 * overflows V8's backtracking stack (a large image is such a run).
 */
function* base64Runs(s: string): Generator<string> {
  let i = 0;
  while (i < s.length) {
    while (i < s.length && !isB64(s.charCodeAt(i))) i++;
    const start = i;
    while (i < s.length && isB64(s.charCodeAt(i))) i++;
    if (i - start >= MIN_RUN) yield s.slice(start, i);
    if (i === start) i++;
  }
}
/**
 * A safety budget on decoded characters per call. A Shield line is at most 16 MB, so its base64 decodes to at most
 * 12 MB (and base64 inside that, once more, to 9 MB): the budget is never reached by one message. If it ever is, the
 * result says so (`complete: false`) and the caller fails closed.
 */
const MAX_DECODED_CHARS = 64_000_000;
/** How much of a decoded run is sampled to decide whether it is text. */
const SAMPLE = 512;
/** Shortest stretch of readable characters kept from bytes that are not text as a whole. */
const MIN_PRINTABLE = 16;

/** True when most of the sample is printable text (letters, digits, punctuation, spaces, line breaks). */
export function looksLikeText(s: string): boolean {
  const sample = s.slice(0, SAMPLE);
  if (sample.length < 8) return false;
  let ok = 0;
  for (const ch of sample) {
    const c = ch.codePointAt(0) ?? 0;
    if (c === 9 || c === 10 || c === 13 || (c >= 0x20 && c < 0x7f) || (c >= 0xa0 && c !== 0xfffd)) ok++;
  }
  return ok / [...sample].length >= 0.9;
}

const printable = (c: number): boolean => c === 9 || c === 10 || c === 13 || (c >= 0x20 && c < 0x7f) || (c >= 0xa0 && c !== 0xfffd);

/**
 * The readable stretches (at least MIN_PRINTABLE characters) of decoded bytes that are not text as a whole, one per
 * line: words hidden after a binary header, or between binary parts, are still read (m20 review). Linear time.
 */
export function printableRuns(decoded: string): string {
  const out: string[] = [];
  let start = -1;
  for (let i = 0; i <= decoded.length; i++) {
    const ok = i < decoded.length && printable(decoded.charCodeAt(i));
    if (ok && start < 0) start = i;
    else if (!ok && start >= 0) {
      if (i - start >= MIN_PRINTABLE) out.push(decoded.slice(start, i));
      start = -1;
    }
  }
  return out.join('\n');
}

/** What a whole base64 run says: its text if it reads as text, otherwise its readable stretches. Never a sample only. */
export function readableBase64(run: string): string {
  const decoded = Buffer.from(run.replaceAll('-', '+').replaceAll('_', '/'), 'base64').toString('utf8');
  return looksLikeText(decoded) ? decoded : printableRuns(decoded);
}

/**
 * The readable texts hidden as base64 in `text`, read in full: every run, every character of it. A run that reads
 * as text at one of the four alignments (it may start mid-word, as in `key<blob>`) is kept whole; otherwise the
 * readable stretches of every alignment are kept. With `depth` 2 (the default), base64 found in what was decoded is
 * opened once more. `complete` is false only if the safety budget ran out (the caller must then fail closed).
 */
export function decodeBase64Deep(text: string, depth = 2): { texts: string[]; complete: boolean } {
  const out: string[] = [];
  let budget = MAX_DECODED_CHARS;
  let complete = true;
  const visit = (t: string, d: number): void => {
    for (const run of base64Runs(t)) {
      if (budget <= 0) { complete = false; return; }
      const std = run.replaceAll('-', '+').replaceAll('_', '/');
      const found: string[] = [];
      for (let off = 0; off < 4 && std.length - off >= MIN_RUN; off++) {
        const decoded = Buffer.from(std.slice(off), 'base64').toString('utf8');
        if (looksLikeText(decoded)) { found.length = 0; found.push(decoded); break; }
        const runs = printableRuns(decoded);
        if (runs) found.push(runs);
      }
      for (const f of found) {
        budget -= f.length;
        out.push(f);
        if (d > 1) visit(f, d - 1);
      }
    }
  };
  visit(text, depth);
  return { texts: out, complete };
}

/** The readable texts hidden as base64 in `text` (see `decodeBase64Deep`). */
export function decodedBase64Texts(text: string, depth = 2): string[] {
  return decodeBase64Deep(text, depth).texts;
}

/** How much of each neighbour a glued window takes. */
const WINDOW_TAIL = 256;
const WINDOW_MAX = 512;

/**
 * Texts made by gluing neighbouring strings together with nothing between
 * them: the end of one string followed by the start of the next ones, up to
 * WINDOW_MAX characters. A value split over two or more fields (or array
 * items) reads whole again in one of these windows.
 */
export function gluedWindows(strings: readonly string[]): string[] {
  const out: string[] = [];
  for (let i = 0; i + 1 < strings.length; i++) {
    let w = (strings[i] ?? '').slice(-WINDOW_TAIL);
    let j = i + 1;
    while (j < strings.length && w.length < WINDOW_MAX) {
      w += (strings[j] ?? '').slice(0, WINDOW_MAX - w.length);
      j++;
    }
    out.push(w);
  }
  return out;
}
