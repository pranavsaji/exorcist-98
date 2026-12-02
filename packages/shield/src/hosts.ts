/**
 * Every network host a tool-call argument could send data to (S-007).
 *
 * Covers: any `scheme://host` (http, https, ftp, ssh, ws, wss, git, ...),
 * protocol-relative `//host/...`, `user@host:path` (scp and git), bare IPv4
 * and bracketed IPv6 addresses, percent- and backslash-escaped forms, and a
 * string that is entirely a hostname (`collect.example.invalid`) when its
 * last label is a known top-level domain. File names such as `readme.md` are
 * not hosts: a bare name must have a host-shaped last label and no path-like
 * neighbours.
 *
 * m20 (X14) adds: a host followed by a path or query with no scheme
 * (`collect.example.com/upload?d=`), e-mail addresses and `mailto:`, and URLs
 * whose host parsers disagree on (`https://127.0.0.1\@other.example.com/`:
 * WHATWG reads 127.0.0.1, Python's urlsplit reads other.example.com). For an
 * ambiguous authority every host-shaped part counts, so the call is checked
 * against all of them (fail closed).
 */
const SCHEME_URL = /\b[a-z][a-z0-9+.-]{1,15}:\/\/(?:[^\s/?#@"'<>\\]*@)?(\[[0-9a-f:.]+\]|[^\s/?#:"'<>\\]+)/gi;
const PROTOCOL_RELATIVE = /(?:^|[\s"'(=])\/\/([a-z0-9-]+(?:\.[a-z0-9-]+)+)(?=[/:?#\s"']|$)/gi;
const SCP_STYLE = /(?:^|[\s"'])[a-z0-9._-]+@([a-z0-9-]+(?:\.[a-z0-9-]+)+):(?!\/\/)/gi;
const IPV4 = /(?<![\d.])((?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3})(?![\d.])/g;
const WHOLE_HOST = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+([a-z]{2,24})(?::\d{1,5})?$/i;
/** A host name at the start of a word, followed by a path, query or fragment: `example.com/upload?d=`. Not after `/`, `.` or `@` (a path part or a file name). */
const HOST_PATH = /(?:^|[\s"'(<=,;|])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+([a-z]{2,24}))(?::\d{1,5})?(?=[/?#])/gi;
/** An e-mail address (also after `mailto:`): the host after the `@`. */
const EMAIL = /(?:^|[^a-z0-9._%+-])[a-z0-9._%+-]{1,64}@((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+([a-z]{2,24}))(?![a-z0-9-])/gi;
/** The authority of a `scheme://` URL as a loose parser sees it: up to the first `/`, `?`, `#` or space; backslashes and `@` stay inside. */
const AUTHORITY = /\b[a-z][a-z0-9+.-]{1,15}:\/\/([^\s/?#"'<>]+)/gi;
const HOST_SHAPED = /^(?:(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}|(?:\d{1,3}\.){3}\d{1,3}|\[[0-9a-f:.]+\])(?::\d{1,5})?$/i;

/**
 * Top-level domains that mark a bare string as a host. Deliberately excludes
 * short TLDs that are also common file extensions (md, sh, py, rs, ts, js, pl,
 * so, co is kept because file extensions never use it).
 */
const HOST_TLDS = new Set([
  'com', 'net', 'org', 'io', 'dev', 'app', 'ai', 'co', 'xyz', 'info', 'biz', 'me', 'us', 'uk', 'de', 'fr', 'ru',
  'cn', 'jp', 'in', 'br', 'top', 'site', 'online', 'cloud', 'tech', 'store', 'live', 'gg', 'tk', 'ml', 'ga', 'cf',
  'cc', 'tv', 'ws', 'su', 'pw', 'link', 'click', 'zip', 'mov', 'invalid', 'example', 'test', 'local', 'internal',
  'onion', 'ngrok', 'fun', 'space', 'website', 'host', 'run', 'page', 'pages', 'workers', 'edu', 'gov', 'mil', 'int',
]);

const MAX_DECODE_ROUNDS = 3;

/** Undo percent- and backslash-escaping, a few rounds deep, so encoded URLs are seen. */
export function decodeEscapes(text: string): string {
  let cur = text;
  for (let i = 0; i < MAX_DECODE_ROUNDS; i++) {
    let next = cur
      .replace(/\\u([0-9a-f]{4})/gi, (_m, h: string) => String.fromCharCode(parseInt(h, 16)))
      .replace(/\\x([0-9a-f]{2})/gi, (_m, h: string) => String.fromCharCode(parseInt(h, 16)));
    try {
      next = decodeURIComponent(next);
    } catch {
      next = next.replace(/%([0-9a-f]{2})/gi, (_m, h: string) => String.fromCharCode(parseInt(h, 16)));
    }
    if (next === cur) break;
    cur = next;
  }
  return cur;
}

function normaliseHost(raw: string): string {
  let h = raw.toLowerCase().replace(/\.+$/, '');
  if (!h.startsWith('[')) h = h.replace(/:\d+$/, '');
  return h;
}

export function hostsIn(text: string): string[] {
  const found = new Set<string>();
  // The WHATWG URL parser (browsers, Node, most HTTP clients) drops ASCII tab, line feed and carriage return
  // anywhere in a URL, so `https://allowed.example<TAB>@evil.example/x` goes to evil.example. Every view is read
  // again with them removed, and a host found in any view counts (fail closed; m20 review).
  const base = [text, decodeEscapes(text)];
  const views = new Set([...base, ...base.map((v) => v.replace(/[\t\n\r]+/g, ''))]);
  for (const view of views) {
    for (const re of [SCHEME_URL, PROTOCOL_RELATIVE, SCP_STYLE]) {
      re.lastIndex = 0;
      for (const m of view.matchAll(re)) {
        const h = normaliseHost(m[1] ?? '');
        if (h && /[a-z0-9]/.test(h)) found.add(h);
      }
    }
    for (const re of [HOST_PATH, EMAIL]) {
      for (const m of view.matchAll(re)) {
        if (HOST_TLDS.has((m[2] ?? '').toLowerCase())) found.add(normaliseHost(m[1] ?? ''));
      }
    }
    // An authority with `@` or a backslash in it means different things to different URL parsers: every
    // host-shaped part of it counts.
    for (const m of view.matchAll(AUTHORITY)) {
      const auth = m[1] ?? '';
      if (!/[@\\]/.test(auth)) continue;
      for (const part of auth.split(/[@\\]+/)) if (HOST_SHAPED.test(part)) found.add(normaliseHost(part));
    }
    IPV4.lastIndex = 0;
    for (const m of view.matchAll(IPV4)) found.add(m[1] ?? '');
    const whole = view.trim();
    const w = WHOLE_HOST.exec(whole);
    if (w && HOST_TLDS.has((w[1] ?? '').toLowerCase())) found.add(normaliseHost(whole));
  }
  found.delete('');
  return [...found];
}
