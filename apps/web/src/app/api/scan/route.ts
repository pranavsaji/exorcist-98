import { ScanRequestSchema } from '@/lib/protocol';
import { parseGithubUrl } from '@/lib/github';
import type { ScanTarget } from '@/lib/scan-service';
import { clientKey, limiter } from '@/lib/limits';
import { readCapped } from '@/lib/read-capped';
import { jsonError, scanResponse } from '@/lib/scan-response';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';
export const maxDuration = 120;

/** The largest request body read (WB-4). The longest valid body is a 200-character link in a small object. */
const MAX_BODY_BYTES = 2_048;

export async function POST(request: Request): Promise<Response> {
  // WB-4: the declared size is checked first, a rate-limit slot is taken
  // before any byte is read, and the read itself stops at the cap.
  const declared = Number(request.headers.get('content-length') ?? '0');
  if (declared > MAX_BODY_BYTES) return jsonError(413, 'The request is too large.');
  const client = clientKey(request.headers);
  const early = limiter.acquire('request', client);
  if (!early.ok) return jsonError(early.status, early.error, { 'Retry-After': String(early.retryAfterSeconds) });

  let body: unknown;
  try {
    const bytes = await readCapped(request, MAX_BODY_BYTES);
    if (bytes === null) return jsonError(413, 'The request is too large.');
    body = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes)) as unknown;
  } catch {
    return jsonError(400, 'The request body must be JSON.');
  } finally {
    early.release();
  }
  const parsed = ScanRequestSchema.safeParse(body);
  if (!parsed.success) {
    return jsonError(
      400,
      'Send either { "target": "haunted-repo" } or { "repoUrl": "https://github.com/owner/repo" }.',
    );
  }

  let target: ScanTarget;
  if ('target' in parsed.data) {
    target = { kind: 'haunted-repo', display: 'Haunted Repo' };
  } else {
    const repo = parseGithubUrl(parsed.data.repoUrl);
    if (!repo) {
      return jsonError(400, 'Only public https://github.com/owner/repo links can be scanned.');
    }
    target = {
      kind: 'github', display: `${repo.owner}/${repo.repo}${repo.ref ? `@${repo.ref}` : ''}`, owner: repo.owner, repo: repo.repo,
      ...(repo.ref ? { ref: repo.ref } : {}),
    };
  }

  // W-003: a per-visitor rate limit and a cap on scans running at once.
  const slot = limiter.acquire(target.kind, client);
  if (!slot.ok) return jsonError(slot.status, slot.error, { 'Retry-After': String(slot.retryAfterSeconds) });

  return scanResponse(target, slot.release);
}
