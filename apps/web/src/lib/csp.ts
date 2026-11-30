/**
 * The Content-Security-Policy of the public site (WB-7). Scripts are allowed
 * by a fresh per-request nonce, so `script-src` needs no 'unsafe-inline'.
 * Next puts the nonce on its own scripts when the request carries this policy;
 * the boot script in the root layout reads it from the `x-nonce` header.
 * `style-src` keeps 'unsafe-inline': React sets style attributes on elements.
 */
export function buildCsp(nonce: string, dev = false): string {
  return [
    "default-src 'self'",
    `script-src 'self' 'nonce-${nonce}' 'strict-dynamic'${dev ? " 'unsafe-eval'" : ''}`,
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data: blob:",
    "font-src 'self' data:",
    "connect-src 'self'",
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    "frame-ancestors 'none'",
  ].join('; ');
}

/** A new nonce: 16 random bytes as base64. */
export function makeNonce(): string {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  let s = '';
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s);
}
