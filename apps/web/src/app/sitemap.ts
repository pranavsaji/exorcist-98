import type { MetadataRoute } from 'next';
import { listDefinitions } from '@/lib/encyclopedia';
import { siteUrl } from '@/lib/site';

export default async function sitemap(): Promise<MetadataRoute.Sitemap> {
  const base = siteUrl();
  const pages = ['/', '/product', '/how-kiro', '/encyclopedia'];
  const defs = await listDefinitions();
  const paths = [...pages, ...defs.map((d) => `/encyclopedia/${d.id}`)];
  return paths.map((p) => ({ url: p === '/' ? `${base}/` : `${base}${p}` }));
}
