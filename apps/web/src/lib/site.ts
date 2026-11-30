export const DEFAULT_SITE_URL = 'https://exorcist-98.vercel.app';

/**
 * Returns a plain https origin (no path, query, fragment or credentials) with
 * no trailing slash, or null when the value is not one.
 */
export function parseSiteUrl(value: string | undefined): string | null {
  if (!value) return null;
  const trimmed = value.trim().replace(/\/+$/, '');
  let url: URL;
  try {
    url = new URL(trimmed);
  } catch {
    return null;
  }
  if (url.protocol !== 'https:') return null;
  if (url.username || url.password) return null;
  if (url.search || url.hash) return null;
  if (url.pathname !== '/') return null;
  if (trimmed.includes('?') || trimmed.includes('#')) return null;
  return url.origin;
}

/** The public base URL, from NEXT_PUBLIC_SITE_URL when valid, else the default. */
export function siteUrl(): string {
  return parseSiteUrl(process.env.NEXT_PUBLIC_SITE_URL) ?? DEFAULT_SITE_URL;
}
