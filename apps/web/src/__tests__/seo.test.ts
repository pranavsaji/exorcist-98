import { describe, it, expect, afterEach } from 'vitest';
import robots from '@/app/robots';
import sitemap from '@/app/sitemap';
import { listDefinitions } from '@/lib/encyclopedia';
import { DEFAULT_SITE_URL, parseSiteUrl, siteUrl } from '@/lib/site';

const saved = process.env.NEXT_PUBLIC_SITE_URL;
afterEach(() => {
  if (saved === undefined) delete process.env.NEXT_PUBLIC_SITE_URL;
  else process.env.NEXT_PUBLIC_SITE_URL = saved;
});

describe('robots (RS-1, RS-6)', () => {
  it('disallows /api/ and points at the sitemap', () => {
    const r = robots();
    const base = siteUrl();
    expect(r.sitemap).toBe(`${base}/sitemap.xml`);
    expect(r.host).toBe(base);
    const rules = Array.isArray(r.rules) ? r.rules : [r.rules];
    expect(rules[0]?.userAgent).toBe('*');
    expect(rules[0]?.allow).toBe('/');
    expect(rules[0]?.disallow).toBe('/api/');
  });
});

describe('sitemap (RS-2, RS-6)', () => {
  it('has the four pages and one entry per definition', async () => {
    const base = siteUrl();
    const entries = await sitemap();
    const urls = entries.map((e) => e.url);
    for (const p of ['/', '/product', '/how-kiro', '/encyclopedia']) {
      expect(urls).toContain(`${base}${p}`);
    }
    const defs = await listDefinitions();
    expect(defs.length).toBeGreaterThan(0);
    const defUrls = urls.filter((u) => u.startsWith(`${base}/encyclopedia/`));
    expect(defUrls.sort()).toEqual(defs.map((d) => `${base}/encyclopedia/${d.id}`).sort());
    expect(new Set(urls).size).toBe(urls.length);
    expect(urls.length).toBe(4 + defs.length);
  });

  it('only has URLs under the base, with no /api/ or query string', async () => {
    const base = siteUrl();
    for (const e of await sitemap()) {
      expect(e.url.startsWith(base)).toBe(true);
      expect(e.url).not.toContain('/api/');
      expect(e.url).not.toContain('?');
    }
  });
});

describe('site URL helper (RS-3, RS-6)', () => {
  it('keeps a good https origin and strips a trailing slash', () => {
    expect(parseSiteUrl('https://example.invalid')).toBe('https://example.invalid');
    expect(parseSiteUrl('https://example.invalid/')).toBe('https://example.invalid');
    process.env.NEXT_PUBLIC_SITE_URL = 'https://example.invalid/';
    expect(siteUrl()).toBe('https://example.invalid');
  });

  it.each([
    ['http URL', 'http://example.invalid'],
    ['URL with a path', 'https://example.invalid/docs'],
    ['URL with credentials', 'https://user:pw@example.invalid'],
    ['URL with a query', 'https://example.invalid?a=1'],
    ['not a URL', 'nonsense'],
    ['empty', ''],
  ])('falls back for %s', (_name, value) => {
    expect(parseSiteUrl(value)).toBeNull();
    process.env.NEXT_PUBLIC_SITE_URL = value;
    expect(siteUrl()).toBe(DEFAULT_SITE_URL);
  });

  it('falls back when unset', () => {
    delete process.env.NEXT_PUBLIC_SITE_URL;
    expect(siteUrl()).toBe(DEFAULT_SITE_URL);
  });
});
