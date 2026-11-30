import { NextResponse } from 'next/server';
import type { NextRequest } from 'next/server';
import { buildCsp, makeNonce } from '@/lib/csp';

/**
 * WB-7: a fresh nonce for every page request. The policy goes on the request
 * (so Next adds the nonce to its own scripts and the root layout can read it
 * from `x-nonce`) and on the response (so the browser enforces it).
 */
export function middleware(request: NextRequest): NextResponse {
  const nonce = makeNonce();
  const csp = buildCsp(nonce, process.env.NODE_ENV === 'development');
  const headers = new Headers(request.headers);
  headers.set('x-nonce', nonce);
  headers.set('Content-Security-Policy', csp);
  const response = NextResponse.next({ request: { headers } });
  response.headers.set('Content-Security-Policy', csp);
  return response;
}

export const config = {
  // Pages only: not the API (JSON), static assets, the icon, or the two crawler files.
  matcher: [
    { source: '/((?!api/|_next/static|_next/image|icon.svg|robots.txt|sitemap.xml).*)', missing: [{ type: 'header', key: 'next-router-prefetch' }, { type: 'header', key: 'purpose', value: 'prefetch' }] },
  ],
};
