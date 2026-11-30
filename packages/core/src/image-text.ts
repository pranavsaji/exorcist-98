/**
 * Text carried by image and PDF files (m18-scanner, L-053): PNG text chunks
 * (tEXt, zTXt, iTXt), JPEG comments, EXIF and XMP, SVG text, titles and
 * descriptions, and the text layer of a PDF. Every step is bounded and the
 * function never throws. There is no OCR: words drawn in the pixels are not
 * read, so a raster image under a path an agent reads is reported by the
 * orchestrator (EX-072) instead of being called clean.
 */
import { inflateSync } from 'node:zlib';

export type ImageKind = 'png' | 'jpeg' | 'svg' | 'pdf' | 'raster';
export type ImageText = { kind: ImageKind; text: string };

const EXT_KIND: Record<string, ImageKind> = {
  png: 'png', jpg: 'jpeg', jpeg: 'jpeg', svg: 'svg', pdf: 'pdf', gif: 'raster', webp: 'raster', bmp: 'raster', tif: 'raster', tiff: 'raster',
};

/** The kind of image or PDF a path names, or null. */
export function imageKindOf(rel: string): ImageKind | null {
  const m = /\.([A-Za-z0-9]+)$/.exec(rel);
  return m ? (EXT_KIND[(m[1] ?? '').toLowerCase()] ?? null) : null;
}

/** Bytes of text kept from one file. */
const MAX_TEXT = 1_048_576;
const MAX_INFLATE = 4 * 1_048_576;

const inflate = (b: Buffer): Buffer | null => {
  try { return inflateSync(b, { maxOutputLength: MAX_INFLATE }); } catch { return null; }
};

function pngText(buf: Buffer): string[] {
  const out: string[] = [];
  let p = 8;
  let budget = 2000;
  while (p + 12 <= buf.length && budget-- > 0) {
    const len = buf.readUInt32BE(p);
    const type = buf.toString('latin1', p + 4, p + 8);
    const start = p + 8;
    const end = start + len;
    if (end > buf.length) break;
    const data = buf.subarray(start, end);
    if (type === 'tEXt') {
      const z = data.indexOf(0);
      if (z >= 0) out.push(data.toString('latin1', z + 1));
    } else if (type === 'zTXt') {
      const z = data.indexOf(0);
      const body = z >= 0 ? inflate(data.subarray(z + 2)) : null;
      if (body) out.push(body.toString('utf8'));
    } else if (type === 'iTXt') {
      const z = data.indexOf(0);
      if (z >= 0 && z + 3 < data.length) {
        const compressed = data[z + 1] === 1;
        const l1 = data.indexOf(0, z + 3);
        const l2 = l1 >= 0 ? data.indexOf(0, l1 + 1) : -1;
        if (l2 >= 0) {
          const body = data.subarray(l2 + 1);
          const raw = compressed ? inflate(body) : body;
          if (raw) out.push(raw.toString('utf8'));
        }
      }
    } else if (type === 'IEND') break;
    p = end + 4;
  }
  return out;
}

function printableRuns(buf: Buffer, min: number): string[] {
  const runs: string[] = [];
  let cur = '';
  for (const b of buf) {
    if (b >= 0x20 && b < 0x7f) cur += String.fromCharCode(b);
    else { if (cur.length >= min) runs.push(cur); cur = ''; }
  }
  if (cur.length >= min) runs.push(cur);
  return runs;
}

function jpegText(buf: Buffer): string[] {
  const out: string[] = [];
  let p = 2;
  let budget = 500;
  while (p + 4 <= buf.length && budget-- > 0) {
    if (buf[p] !== 0xFF) { p++; continue; }
    const marker = buf[p + 1] ?? 0;
    if (marker === 0xD8 || marker === 0x01 || (marker >= 0xD0 && marker <= 0xD7) || marker === 0xFF) { p += marker === 0xFF ? 1 : 2; continue; }
    if (marker === 0xDA || marker === 0xD9) break;
    const len = buf.readUInt16BE(p + 2);
    const data = buf.subarray(p + 4, p + 2 + len);
    if (marker === 0xFE) out.push(data.toString('utf8'));
    else if (marker === 0xE1) {
      const head = data.toString('latin1', 0, 29);
      if (head.startsWith('http://ns.adobe.com/xap/1.0/')) out.push(data.toString('utf8', 29));
      else if (head.startsWith('Exif')) out.push(...printableRuns(data, 8));
    }
    p += 2 + Math.max(len, 2);
  }
  return out;
}

const SVG_TAGS = ['title', 'desc', 'text', 'tspan', 'metadata'];

function svgText(src: string): string[] {
  const out: string[] = [];
  const lower = src.toLowerCase();
  for (const tag of SVG_TAGS) {
    let from = 0;
    for (let n = 0; n < 5000; n++) {
      const open = lower.indexOf(`<${tag}`, from);
      if (open === -1) break;
      const gt = lower.indexOf('>', open);
      if (gt === -1) break;
      const close = lower.indexOf(`</${tag}`, gt);
      const end = close === -1 ? Math.min(src.length, gt + 2000) : close;
      out.push(src.slice(gt + 1, end).replace(/<[^>]*>/g, ' '));
      from = end;
    }
  }
  let c = lower.indexOf('<!--');
  for (let n = 0; c !== -1 && n < 5000; n++) {
    const e = lower.indexOf('-->', c + 4);
    out.push(src.slice(c + 4, e === -1 ? c + 2004 : e));
    c = e === -1 ? -1 : lower.indexOf('<!--', e);
  }
  return out;
}

function unescapePdf(s: string): string {
  return s.replace(/\\([nrtbf()\\])/g, (_m, c: string) => ({ n: '\n', r: '\r', t: '\t', b: '\b', f: '\f' } as Record<string, string>)[c] ?? c)
    .replace(/\\([0-7]{1,3})/g, (_m, o: string) => String.fromCharCode(parseInt(o, 8)));
}

function pdfStrings(content: string): string[] {
  const out: string[] = [];
  const re = /\(((?:\\.|[^\\()]){1,2000})\)\s*(?:Tj|'|")|\[((?:\\.|[^\]]){1,4000})\]\s*TJ/g;
  let m: RegExpExecArray | null;
  let budget = 20_000;
  while ((m = re.exec(content)) !== null && budget-- > 0) {
    if (m[1] !== undefined) out.push(unescapePdf(m[1]));
    else if (m[2] !== undefined) out.push([...m[2].matchAll(/\(((?:\\.|[^\\()])*)\)/g)].map((x) => unescapePdf(x[1] ?? '')).join(''));
  }
  return out;
}

function pdfText(buf: Buffer): string[] {
  const out: string[] = [];
  let from = 0;
  for (let n = 0; n < 200; n++) {
    const s = buf.indexOf('stream', from, 'latin1');
    if (s === -1) break;
    let start = s + 6;
    if (buf[start] === 0x0d) start++;
    if (buf[start] === 0x0a) start++;
    const e = buf.indexOf('endstream', start, 'latin1');
    if (e === -1) break;
    const dictStart = Math.max(0, buf.lastIndexOf('<<', s, 'latin1'));
    const dict = buf.toString('latin1', dictStart, s);
    const raw = buf.subarray(start, e);
    const body = /FlateDecode/.test(dict) ? inflate(raw) : raw;
    if (body) out.push(...pdfStrings(body.toString('latin1')));
    from = e + 9;
  }
  return out;
}

/**
 * The text an image or PDF carries in its metadata or text layer. `rel` picks the reader by
 * extension; an unknown extension gives empty text. Never throws.
 */
export function extractImageText(rel: string, buf: Buffer): ImageText {
  const kind = imageKindOf(rel) ?? 'raster';
  try {
    let parts: string[] = [];
    if (kind === 'png' && buf.length > 8 && buf.readUInt32BE(0) === 0x89504e47) parts = pngText(buf);
    else if (kind === 'jpeg' && buf[0] === 0xFF && buf[1] === 0xD8) parts = jpegText(buf);
    else if (kind === 'svg') parts = svgText(buf.toString('utf8'));
    else if (kind === 'pdf') parts = pdfText(buf);
    const text = parts.map((p) => p.replace(/\s+/g, ' ').trim()).filter((p) => p.length > 0).join('\n').slice(0, MAX_TEXT);
    return { kind, text };
  } catch {
    return { kind, text: '' };
  }
}
