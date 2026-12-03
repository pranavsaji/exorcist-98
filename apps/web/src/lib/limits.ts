/**
 * Abuse limits for the public scan endpoint (W-003). In memory, per server
 * process: enough for one container. Two limits:
 *
 * - **Per visitor:** a token bucket per client address, separately for GitHub
 *   scans (each downloads a repository), the bundled Haunted Repo, uploads and
 *   Bring Your Own Attack checks.
 * - **At once:** a cap on scans running at the same time, so a burst cannot
 *   fill the disk or the CPU.
 *
 * The client address comes only from a header the host's proxy sets, chosen by
 * platform (m24 QA-1): `x-vercel-forwarded-for` then `x-real-ip` on Vercel,
 * `fly-client-ip` on Fly, or the header named in `EXORCIST_CLIENT_IP_HEADER`.
 * With no known platform, or no such header, every request shares one bucket:
 * stricter, never looser.
 *
 * m18-web (WB-2): an IPv6 visitor is keyed by its /64 and an IPv4-mapped
 * address by its IPv4 address. A full table drops only recovered buckets (each
 * judged by its own policy), least recently used first; a visitor who is
 * still limited is never reset. A new visitor who finds no room shares one
 * stricter overflow bucket.
 */

export type ScanKind = 'github' | 'haunted-repo' | 'upload' | 'byoa' | 'ai' | 'request';

type Policy = { capacity: number; refillPerMs: number };
type Bucket = { tokens: number; updated: number; policy: Policy };

const MINUTE = 60_000;
export const POLICIES: Record<ScanKind, Policy> = {
  // 6 GitHub scans at once, then 1 more every 2 minutes.
  github: { capacity: 6, refillPerMs: 1 / (2 * MINUTE) },
  // The Haunted Repo is local and small: 20 at once, then 1 every 10 seconds.
  'haunted-repo': { capacity: 20, refillPerMs: 1 / 10_000 },
  // Uploaded ZIP files (L-032): like GitHub scans, they unpack to disk.
  upload: { capacity: 6, refillPerMs: 1 / (2 * MINUTE) },
  // Bring Your Own Attack (m5-byoa): in memory and fast, like the Haunted Repo.
  byoa: { capacity: 20, refillPerMs: 1 / 6_000 },
  // The AI judge costs money per check: 3 at once, then 1 every 3 minutes.
  ai: { capacity: 3, refillPerMs: 1 / (3 * MINUTE) },
  // Taken before a request body is read at all (WB-4); the body is at most 2 KB: 100 at once, then 1 a second.
  request: { capacity: 100, refillPerMs: 1 / 1000 },
};
export const MAX_CONCURRENT: Record<ScanKind, number> = { github: 3, 'haunted-repo': 8, upload: 3, byoa: 8, ai: 2, request: 16 };
export const MAX_BUCKETS = 10_000;
/** The key every visitor shares when the table has no room for a new one. */
export const OVERFLOW_KEY = 'overflow';

export type Decision =
  | { ok: true; release: () => void }
  | { ok: false; status: 429 | 503; retryAfterSeconds: number; error: string };

const KINDS: ScanKind[] = ['github', 'haunted-repo', 'upload', 'byoa', 'ai', 'request'];

export function createLimiter(o: { policies?: Partial<Record<ScanKind, Policy>>; maxConcurrent?: Partial<Record<ScanKind, number>>; now?: () => number; maxBuckets?: number } = {}) {
  const policies: Record<ScanKind, Policy> = { ...POLICIES, ...o.policies };
  const maxConcurrent: Record<ScanKind, number> = { ...MAX_CONCURRENT, ...o.maxConcurrent };
  const maxBuckets = o.maxBuckets ?? MAX_BUCKETS;
  const now = o.now ?? (() => Date.now());
  // A Map keeps insertion order; a bucket is re-inserted on every use, so the first entry is the least recently used.
  const buckets = new Map<string, Bucket>();
  const running: Record<ScanKind, number> = Object.fromEntries(KINDS.map((k) => [k, 0])) as Record<ScanKind, number>;

  const refilled = (b: Bucket, t: number): number => Math.min(b.policy.capacity, b.tokens + (t - b.updated) * b.policy.refillPerMs);

  /** Drop every recovered bucket (judged by its own policy). */
  function dropRecovered(t: number): void {
    for (const [k, v] of buckets) if (refilled(v, t) >= v.policy.capacity) buckets.delete(k);
  }

  function take(kind: ScanKind, client: string, p: Policy, t: number): number {
    let key = `${kind}:${client}`;
    let b = buckets.get(key);
    if (!b) {
      if (buckets.size >= maxBuckets) dropRecovered(t);
      // Still no room: every bucket belongs to a visitor who is limited. Never reset one.
      if (buckets.size >= maxBuckets) key = `${kind}:${OVERFLOW_KEY}`;
      b = buckets.get(key);
      if (!b) {
        b = { tokens: p.capacity, updated: t, policy: p };
        buckets.set(key, b);
      }
    }
    buckets.delete(key); // move to the recent end
    buckets.set(key, b);
    b.tokens = refilled(b, t);
    b.updated = t;
    if (b.tokens >= 1) { b.tokens -= 1; return 0; }
    return Math.ceil((1 - b.tokens) / p.refillPerMs / 1000);
  }

  return {
    acquire(kind: ScanKind, client: string): Decision {
      if (running[kind] >= maxConcurrent[kind]) {
        return { ok: false, status: 503, retryAfterSeconds: 15, error: 'The scanner is busy with other scans. Try again in a few seconds.' };
      }
      const wait = take(kind, client, policies[kind], now());
      if (wait > 0) {
        const mins = Math.ceil(wait / 60);
        return {
          ok: false, status: 429, retryAfterSeconds: wait,
          error: kind === 'github'
            ? `You have scanned a lot of repositories in a short time. Try again in ${mins} minute${mins === 1 ? '' : 's'}, or run the Exorcist 98 CLI on your own machine.`
            : kind === 'byoa'
              ? `Too many attacks checked in a short time. Try again in ${wait} seconds.`
              : kind === 'ai'
                ? `The AI judge costs money per check, so each visitor gets a few at a time. Try again in ${mins} minute${mins === 1 ? '' : 's'}, or run exorcist scan --ai with your own AWS account.`
              : `Too many scans in a short time. Try again in ${wait} seconds.`,
        };
      }
      running[kind]++;
      let released = false;
      return { ok: true, release: () => { if (!released) { released = true; running[kind]--; } } };
    },
    /** For tests and diagnostics. */
    running: () => ({ ...running }),
    size: () => buckets.size,
  };
}

/** Parse an IPv6 address into 8 groups, or null. */
function parseIpv6(raw: string): number[] | null {
  let s = raw;
  let tail: number[] = [];
  const dot = s.lastIndexOf('.');
  if (dot !== -1) {
    const colon = s.lastIndexOf(':');
    const v4 = ipv4Octets(s.slice(colon + 1));
    if (!v4) return null;
    tail = [(v4[0]! << 8) | v4[1]!, (v4[2]! << 8) | v4[3]!];
    s = `${s.slice(0, colon + 1)}0:0`; // two placeholder groups, replaced below
  }
  const halves = s.split('::');
  if (halves.length > 2) return null;
  const groups = (part: string): number[] | null => {
    if (part === '') return [];
    const out: number[] = [];
    for (const g of part.split(':')) {
      if (!/^[0-9a-fA-F]{1,4}$/.test(g)) return null;
      out.push(parseInt(g, 16));
    }
    return out;
  };
  const head = groups(halves[0]!);
  const rest = halves.length === 2 ? groups(halves[1]!) : [];
  if (!head || !rest) return null;
  let all: number[];
  if (halves.length === 2) {
    const missing = 8 - head.length - rest.length;
    if (missing < 1) return null;
    all = [...head, ...Array<number>(missing).fill(0), ...rest];
  } else {
    all = head;
  }
  if (all.length !== 8) return null;
  if (tail.length === 2) { all[6] = tail[0]!; all[7] = tail[1]!; }
  return all;
}

function ipv4Octets(raw: string): number[] | null {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(raw);
  if (!m) return null;
  const o = m.slice(1).map(Number);
  return o.every((n) => n <= 255) ? o : null;
}

/** The bucket key for one address: IPv4 as is, IPv4-mapped IPv6 as its IPv4, other IPv6 as its /64. Null when it is not an address. */
export function normalizeClient(raw: string): string | null {
  if (!/^[0-9a-fA-F:.]{2,45}$/.test(raw)) return null;
  const v4 = ipv4Octets(raw);
  if (v4) return v4.join('.');
  const g = parseIpv6(raw);
  if (!g) return null;
  if (g.slice(0, 5).every((x) => x === 0) && g[5] === 0xffff) {
    return [g[6]! >> 8, g[6]! & 255, g[7]! >> 8, g[7]! & 255].join('.');
  }
  return `${g.slice(0, 4).map((x) => x.toString(16)).join(':')}::/64`;
}

/**
 * The headers to read the client address from, by platform (m24 QA-1). A header is trusted only on the platform
 * whose proxy sets it: on another platform any client could send it and pick its own bucket.
 */
export function clientHeaders(env: Record<string, string | undefined>): string[] {
  const override = env['EXORCIST_CLIENT_IP_HEADER'];
  if (override) return [override.toLowerCase()];
  if (env['VERCEL']) return ['x-vercel-forwarded-for', 'x-real-ip'];
  if (env['FLY_APP_NAME']) return ['fly-client-ip'];
  return []; // unknown platform: fail closed
}

/** The client address, from a header the hosting proxy sets. `shared` when there is none (one bucket for everyone). */
export function clientKey(headers: Headers, env: Record<string, string | undefined> = process.env): string {
  for (const name of clientHeaders(env)) {
    const key = normalizeClient(headers.get(name)?.split(',')[0]?.trim() ?? '');
    if (key !== null) return key;
  }
  return 'shared';
}

/** One limiter per server process. */
export const limiter = createLimiter();
