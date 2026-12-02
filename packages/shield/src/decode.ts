/**
 * Bounded decoding for the Shield's checks (m20): base64 that hides readable
 * text, and text glued together from neighbouring JSON strings. Used to find
 * credentials that leave in disguise (base64, percent-encoded or split over
 * arguments) and attack text hidden in base64 inside a new tool's description.
 *
 * Every function here is bounded: a fixed number of runs, a fixed number of
 * decoded characters and a fixed window size, so a large argument or result
 * costs linear time and cannot blow up.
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
/** At most this many runs per text are decoded. */
const MAX_RUNS = 256;
/** At most this many base64 characters of one run are decoded (about 1.5 MB of text). */
const MAX_RUN_CHARS = 2_000_000;
/** At most this many decoded characters per text, over all runs. */
const MAX_DECODED_CHARS = 4_000_000;
/** How much of a decoded run is sampled to decide whether it is text. */
const SAMPLE = 512;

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

function decodeRun(std: string): string | null {
  // 688 base64 characters hold the first 516 bytes: enough to judge the sample.
  const head = Buffer.from(std.slice(0, 688), 'base64').toString('utf8');
  if (!looksLikeText(head)) return null;
  const text = Buffer.from(std.slice(0, MAX_RUN_CHARS), 'base64').toString('utf8');
  return looksLikeText(text) ? text : null;
}

/**
 * The readable texts hidden as base64 in `text`. Each run is tried at the four
 * alignments (the run may start mid-word, as in `key=<blob>`), and only a
 * decoding that reads as text is kept. With `depth` 2 (the default), base64
 * of base64 is opened once more.
 */
export function decodedBase64Texts(text: string, depth = 2): string[] {
  const out: string[] = [];
  let budget = MAX_DECODED_CHARS;
  const visit = (t: string, d: number): void => {
    let runs = 0;
    for (const run of base64Runs(t)) {
      if (++runs > MAX_RUNS || budget <= 0) return;
      const std = run.replaceAll('-', '+').replaceAll('_', '/');
      for (let off = 0; off < 4 && std.length - off >= MIN_RUN; off++) {
        const decoded = decodeRun(std.slice(off));
        if (decoded === null) continue;
        budget -= decoded.length;
        out.push(decoded);
        if (d > 1) visit(decoded, d - 1);
        break;
      }
    }
  };
  visit(text, depth);
  return out;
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
