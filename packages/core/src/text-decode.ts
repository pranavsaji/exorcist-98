/**
 * Decoding file bytes to text (m18-scanner SC-2). UTF-8, UTF-16 and UTF-32 are
 * recognised by byte-order mark or by the pattern of NUL bytes. A file with
 * stray NUL bytes is binary, unless an agent reads it: then it is decoded as
 * UTF-8 with the NULs kept, so the text parts are scanned and the NUL itself
 * can be reported. Pure: never throws.
 */

export type Encoding = 'utf8' | 'utf16le' | 'utf16be' | 'utf32le' | 'utf32be';
export type DecodedFile = { text: string; encoding: Encoding; hasNul: boolean; binary: boolean };

const PROBE = 4096;

function decode32(buf: Buffer, le: boolean, from: number): string {
  let out = '';
  const n = buf.length - ((buf.length - from) % 4);
  for (let i = from; i + 4 <= n; i += 4) {
    const cp = le ? buf.readUInt32LE(i) : buf.readUInt32BE(i);
    out += cp <= 0x10FFFF && !(cp >= 0xD800 && cp <= 0xDFFF) ? String.fromCodePoint(cp) : '\uFFFD';
  }
  return out;
}

function decode16(buf: Buffer, le: boolean, from: number): string {
  const body = Buffer.from(buf.subarray(from, from + ((buf.length - from) & ~1)));
  return (le ? body : body.swap16()).toString('utf16le');
}

function zeroShare(buf: Buffer, n: number, mod: number, rem: number): number {
  let zeros = 0;
  let total = 0;
  for (let i = rem; i < n; i += mod) { total++; if (buf[i] === 0) zeros++; }
  return total === 0 ? 0 : zeros / total;
}

/** Decide the encoding by byte-order mark, then by where the NUL bytes sit. */
function sniff(buf: Buffer): { encoding: Encoding; bomLength: number } | null {
  if (buf.length >= 4 && buf[0] === 0xFF && buf[1] === 0xFE && buf[2] === 0 && buf[3] === 0) return { encoding: 'utf32le', bomLength: 4 };
  if (buf.length >= 4 && buf[0] === 0 && buf[1] === 0 && buf[2] === 0xFE && buf[3] === 0xFF) return { encoding: 'utf32be', bomLength: 4 };
  if (buf.length >= 2 && buf[0] === 0xFF && buf[1] === 0xFE) return { encoding: 'utf16le', bomLength: 2 };
  if (buf.length >= 2 && buf[0] === 0xFE && buf[1] === 0xFF) return { encoding: 'utf16be', bomLength: 2 };
  const n = Math.min(buf.length, PROBE);
  if (n < 4 || !buf.subarray(0, n).includes(0)) return null;
  // UTF-32 of mostly ASCII text: three of every four bytes are zero.
  if (n >= 8) {
    if (zeroShare(buf, n, 4, 1) > 0.9 && zeroShare(buf, n, 4, 2) > 0.9 && zeroShare(buf, n, 4, 3) > 0.9) return { encoding: 'utf32le', bomLength: 0 };
    if (zeroShare(buf, n, 4, 0) > 0.9 && zeroShare(buf, n, 4, 1) > 0.9 && zeroShare(buf, n, 4, 2) > 0.9) return { encoding: 'utf32be', bomLength: 0 };
  }
  const even = zeroShare(buf, n, 2, 0);
  const odd = zeroShare(buf, n, 2, 1);
  if (odd > 0.3 && even < 0.05) return { encoding: 'utf16le', bomLength: 0 };
  if (even > 0.3 && odd < 0.05) return { encoding: 'utf16be', bomLength: 0 };
  return null;
}

/**
 * Bytes to text. `agentFacing` files are never called binary: a stray NUL is
 * kept in the text and `hasNul` is set.
 */
export function decodeFileBytes(buf: Buffer, agentFacing: boolean): DecodedFile {
  const s = sniff(buf);
  if (s) {
    const text = s.encoding === 'utf32le' ? decode32(buf, true, s.bomLength)
      : s.encoding === 'utf32be' ? decode32(buf, false, s.bomLength)
        : decode16(buf, s.encoding === 'utf16le', s.bomLength);
    return { text, encoding: s.encoding, hasNul: text.includes('\0'), binary: false };
  }
  const probe = buf.subarray(0, 512);
  const nulEarly = probe.includes(0);
  const hasNul = nulEarly || buf.includes(0);
  if (!agentFacing && nulEarly) return { text: '', encoding: 'utf8', hasNul: true, binary: true };
  return { text: buf.toString('utf8'), encoding: 'utf8', hasNul, binary: false };
}
