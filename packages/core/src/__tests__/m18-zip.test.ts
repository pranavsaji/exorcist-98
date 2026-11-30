import { describe, expect, it } from 'vitest';
import * as zlib from 'node:zlib';
import { readZip, readZipAsync, DEFAULT_ZIP_LIMITS } from '../remote/zip.js';

type E = { name: string; data: Buffer; badCrc?: boolean; csizeClaim?: number; usizeClaim?: number; raw?: Buffer };

/** A minimal ZIP writer (deflate only) with knobs for the hostile shapes. */
function makeZip(entries: E[]): Buffer {
  const locals: Buffer[] = [];
  const cens: Buffer[] = [];
  let off = 0;
  for (const e of entries) {
    const comp = e.raw ?? zlib.deflateRawSync(e.data, { level: 9 });
    const name = Buffer.from(e.name, 'utf8');
    const crc = e.badCrc ? 0xdeadbeef : (zlib as unknown as { crc32: (b: Buffer) => number }).crc32(e.data) >>> 0;
    const csize = e.csizeClaim ?? comp.length;
    const usize = e.usizeClaim ?? e.data.length;
    const loc = Buffer.alloc(30);
    loc.writeUInt32LE(0x04034b50, 0); loc.writeUInt16LE(8, 8); loc.writeUInt32LE(crc, 14);
    loc.writeUInt32LE(csize, 18); loc.writeUInt32LE(usize, 22); loc.writeUInt16LE(name.length, 26);
    locals.push(loc, name, comp);
    const cen = Buffer.alloc(46);
    cen.writeUInt32LE(0x02014b50, 0); cen.writeUInt16LE(8, 10); cen.writeUInt32LE(crc, 16);
    cen.writeUInt32LE(csize, 20); cen.writeUInt32LE(usize, 24); cen.writeUInt16LE(name.length, 28);
    cen.writeUInt32LE((0o100644 << 16) >>> 0, 38); cen.writeUInt32LE(off, 42);
    cens.push(cen, name);
    off += 30 + name.length + comp.length;
  }
  const cd = Buffer.concat(cens);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0); end.writeUInt16LE(entries.length, 8); end.writeUInt16LE(entries.length, 10);
  end.writeUInt32LE(cd.length, 12); end.writeUInt32LE(off, 16);
  return Buffer.concat([...locals, cd, end]);
}

/** One deflated 1 MB file that `n` central-directory entries all point at, each with a wrong CRC. */
function overlapZip(n: number): Buffer {
  const plain = Buffer.alloc(1024 * 1024, 0x61);
  const comp = zlib.deflateRawSync(plain, { level: 9 });
  const loc = Buffer.alloc(30);
  loc.writeUInt32LE(0x04034b50, 0); loc.writeUInt16LE(8, 8); loc.writeUInt32LE(comp.length, 18); loc.writeUInt32LE(plain.length, 22); loc.writeUInt16LE(1, 26);
  const local = Buffer.concat([loc, Buffer.from('a'), comp]);
  const cens: Buffer[] = [];
  for (let i = 0; i < n; i++) {
    const name = Buffer.from(i.toString(36));
    const cen = Buffer.alloc(46);
    cen.writeUInt32LE(0x02014b50, 0); cen.writeUInt16LE(8, 10); cen.writeUInt32LE(0xdeadbeef, 16);
    cen.writeUInt32LE(comp.length, 20); cen.writeUInt32LE(plain.length, 24); cen.writeUInt16LE(name.length, 28);
    cen.writeUInt32LE((0o100644 << 16) >>> 0, 38); cen.writeUInt32LE(0, 42);
    cens.push(cen, name);
  }
  const cd = Buffer.concat(cens);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0); end.writeUInt16LE(n, 8); end.writeUInt16LE(n, 10); end.writeUInt32LE(cd.length, 12); end.writeUInt32LE(local.length, 16);
  return Buffer.concat([local, cd, end]);
}
const t = (s: string) => Buffer.from(s, 'utf8');

describe('WB-1: zip CPU amplification', () => {
  it('WB-1 the 20,000-entry overlapping archive is refused fast, before any inflate', () => {
    const zip = overlapZip(20_000);
    const t0 = Date.now();
    const r = readZip(zip);
    expect(r.ok).toBe(false);
    expect(Date.now() - t0).toBeLessThan(500);
  });

  it('WB-1 the async reader refuses it too, with a short event-loop stall', async () => {
    const zip = overlapZip(20_000);
    let maxGap = 0;
    let last = Date.now();
    const iv = setInterval(() => { const n = Date.now(); maxGap = Math.max(maxGap, n - last); last = n; }, 10);
    const t0 = Date.now();
    const r = await readZipAsync(zip);
    clearInterval(iv);
    expect(r.ok).toBe(false);
    expect(Date.now() - t0).toBeLessThan(500);
    expect(maxGap).toBeLessThan(250);
  });

  it('WB-1 two entries with the same local offset are refused', () => {
    const one = makeZip([{ name: 'a.md', data: t('hello') }]);
    // Duplicate the central-directory record by building a zip with two entries and pointing both at 0.
    const two = makeZip([{ name: 'a.md', data: t('hello') }, { name: 'b.md', data: t('world') }]);
    const eocd = two.length - 22;
    const cdOffset = two.readUInt32LE(eocd + 16);
    const second = cdOffset + 46 + 4; // start of the second record
    two.writeUInt32LE(0, second + 42);
    expect(readZip(one).ok).toBe(true);
    expect(readZip(two).ok).toBe(false);
  });

  it('WB-1 an entry whose data range runs over the next entry is refused', () => {
    const a = zlib.deflateRawSync(t('first file'));
    const b = zlib.deflateRawSync(t('second file'));
    const r = readZip(makeZip([
      { name: 'a.md', data: t('first file'), csizeClaim: a.length + 30 + 4 + b.length },
      { name: 'b.md', data: t('second file') },
    ]));
    expect(r.ok).toBe(false);
  });

  it('WB-1 bytes inflated for entries that are skipped later still count toward the cap', () => {
    // Distinct 1 MB bodies, every CRC wrong, so each entry is skipped after it is inflated.
    const entries: E[] = [];
    for (let i = 0; i < 6; i++) entries.push({ name: `f${i}.txt`, data: Buffer.concat([Buffer.alloc(1024 * 1024 - 8, 0x62), t(`${i}`.padStart(8, '0'))]), badCrc: true });
    const zip = makeZip(entries);
    const r = readZip(zip, { ...DEFAULT_ZIP_LIMITS, maxUnpackedBytes: 3 * 1024 * 1024 });
    expect(r.ok).toBe(false);
    expect(r.ok === false && r.error).toMatch(/unpacked/);
  });

  it('WB-1 an entry that declares more than the per-file cap is skipped, not inflated', () => {
    // The body is not valid deflate data: if it were inflated the entry would still be skipped, but never counted.
    const zip = makeZip([
      { name: 'huge.bin', data: t('x'), usizeClaim: 5 * 1024 * 1024, raw: Buffer.from([1, 2, 3]) },
      { name: 'ok.md', data: t('fine') },
    ]);
    const r = readZip(zip);
    expect(r.ok && r.entries.map((e) => e.path)).toEqual(['ok.md']);
    expect(r.ok && r.skipped).toBe(1);
  });

  it('WB-1 the async reader gives the same answer as the sync one and yields between entries', async () => {
    const entries: E[] = [];
    for (let i = 0; i < 60; i++) entries.push({ name: `d/f${i}.md`, data: t(`file number ${i} `.repeat(50)) });
    const zip = makeZip(entries);
    let ticks = 0;
    let live = true;
    const loop = (): void => { ticks++; if (live) setImmediate(loop); };
    setImmediate(loop);
    const a = await readZipAsync(zip);
    live = false;
    const s = readZip(zip);
    expect(a.ok && s.ok && a.entries.map((e) => e.path)).toEqual(s.ok ? s.entries.map((e) => e.path) : []);
    expect(ticks).toBeGreaterThanOrEqual(10);
  });

  it('WB-1 an ordinary archive with many small files still unpacks', () => {
    const entries: E[] = [];
    for (let i = 0; i < 200; i++) entries.push({ name: `f${i}.md`, data: t(`n${i}`) });
    const r = readZip(makeZip(entries));
    expect(r.ok && r.entries.length).toBe(200);
  });
});
