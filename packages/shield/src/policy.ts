import { existsSync, lstatSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { z } from 'zod';
import { getUserKey, signText, userConfigDir, userDirRefusal, verifyText } from './userkey.js';

export const PolicySchema = z
  .object({
    allowedHosts:   z.array(z.string().min(1)).default([]),
    mode:           z.enum(['enforce', 'monitor']).default('enforce'),
    autoQuarantine: z.boolean().default(false),
    /**
     * What happens the first time a tool is seen (S-006). `pin` trusts it and
     * pins its fingerprint (trust on first use). `review` holds it back until
     * `exorcist approve tool <server> <tool>`.
     */
    firstUse:       z.enum(['pin', 'review']).default('pin'),
    /** Show a desktop notification for critical and high alerts (S-012). */
    notify:         z.boolean().default(true),
    /**
     * Before each tool call, re-read the server's tool list and check the
     * tool still matches its pin (S-026). Needed because a client may cache
     * the tool list and never fetch it again, so a changed tool would never
     * be seen otherwise.
     */
    verifyCalls:    z.boolean().default(true),
    /**
     * What happens when the program behind a server changes since it was
     * pinned (S-006): `block` does not start it until `exorcist approve server`,
     * `warn` starts it with an alert, `off` does not pin the program.
     */
    launchPin:      z.enum(['block', 'warn', 'off']).default('block'),
    /**
     * Ask the AI judge (Amazon Bedrock) about every tool description the
     * Shield has not pinned yet, before the agent sees it (S-009). Needs
     * AWS_REGION and AWS credentials. Off by default: it costs money and adds
     * a few seconds to the first tool list.
     */
    aiReview:       z.boolean().default(false),
    /**
     * Path to the canary records (EX-022), absolute or relative to the state
     * folder. Default: `canaries.json` inside the state folder, which is
     * `<project>/.exorcist/canaries.json` where `exorcist canary plant` writes
     * it. `plant` sets this itself when the state folder is somewhere else.
     */
    canaries:       z.string().min(1).optional(),
    /**
     * Session Guard (EX-027): the lethal trifecta, enforced at run time. Once
     * this agent session has really taken in untrusted text AND read private
     * data (on any of its servers), a call that could send data out is:
     * `hold`: held for your answer in an approval prompt, or refused with how
     *   to approve when the client cannot show prompts;
     * `block`: refused, with how to approve;
     * `monitor`: sent, with an alert;
     * `off`: not checked.
     * Default `hold`: it only ever acts after both legs have actually happened,
     * which ordinary use rarely does, and then a single question is cheap next
     * to a leaked key. `mode: monitor` makes it monitor too.
     */
    sessionGuard:   z.enum(['hold', 'block', 'monitor', 'off']).default('hold'),
    /**
     * Who may release a call that Session Guard (EX-027) is holding:
     * `os`: the operating system confirms the owner (Touch ID or login
     *   password on macOS). A forged `cli.json` release no longer works.
     *   Falls back to `terminal` when the OS check is unavailable;
     * `terminal`: a release recorded by `exorcist approve` from a terminal,
     *   as before.
     * Optional with no default: when absent the Shield picks `os` if it is
     * available, else `terminal`. Older Shields reject this key.
     * `notification-code` (m18-fixup3): like absent (OS prompt first), but when there is no
     * OS prompt on a Mac, a one-time code is shown in a desktop notification. The
     * notification database can be read by the person's own user, so this is an explicit
     * opt-in that only the USER-LEVEL policy can set. A project policy, signed or not,
     * that asks for it is ignored with a note.
     */
    sessionRelease: z.enum(['os', 'terminal', 'notification-code']).optional(),
    /**
     * The event log (m19-log, LG-2). `off` stops the Shield writing events after one final event that says so.
     * Only the USER-LEVEL policy can set it: a project policy that sets `events` is ignored with a note, and the
     * environment variable EXORCIST_EVENTS is ignored (an MCP config can set a server's environment).
     */
    events: z.enum(['on', 'off']).optional(),
  })
  .strict();

export type Policy = z.infer<typeof PolicySchema>;

export const DEFAULT_POLICY: Policy = { allowedHosts: [], mode: 'enforce', autoQuarantine: false, firstUse: 'pin', notify: true, verifyCalls: true, launchPin: 'block', aiReview: false, sessionGuard: 'hold' };

export type PolicyResult = { ok: true; policy: Policy; /** Plain-words notes: settings that were ignored, and why (MS-2). */ notes: string[] } | { ok: false; error: string };

export const policySigPath = (policyFile: string): string => policyFile.replace(/\.json$/, '') + '.sig';
const POLICY_DOMAIN = 'exorcist-98:policy:v1';

/** Rank of each value of a setting: a higher rank is a stricter Shield. */
const RANK: { [K in keyof Policy]?: (v: Policy[K]) => number } = {
  mode: (v) => (v === 'enforce' ? 1 : 0),
  sessionGuard: (v) => ({ off: 0, monitor: 1, hold: 2, block: 3 })[v ?? 'hold'],
  launchPin: (v) => ({ off: 0, warn: 1, block: 2 })[v],
  verifyCalls: (v) => (v ? 1 : 0),
  firstUse: (v) => (v === 'review' ? 1 : 0),
  aiReview: (v) => (v ? 1 : 0),
  autoQuarantine: (v) => (v ? 1 : 0),
  notify: (v) => (v ? 1 : 0),
  sessionRelease: (v) => (v === 'os' ? 3 : v === undefined ? 2 : v === 'terminal' ? 1 : 0),
};

/** Sign the policy file as it is now (run by the user, through `exorcist approve policy`). */
export function signPolicyFile(path: string): { ok: true } | { ok: false; error: string } {
  let text: string;
  try { text = readFileSync(path, 'utf8'); } catch { return { ok: false, error: `Could not read ${path}.` }; }
  return signPolicyText(path, text);
}

/**
 * Sign exactly `shown`, the text the person reviewed (FX-3). The file is not read again to decide what to sign:
 * if it was swapped after it was shown, the signature fits the shown text, not the new file, so the new file is
 * not honoured. The file is compared as well, so the person is told.
 */
export function signPolicyText(path: string, shown: string): { ok: true } | { ok: false; error: string } {
  const key = getUserKey({ create: true });
  if (!key.ok) return { ok: false, error: `The policy could not be signed: ${key.error}.` };
  let now: string;
  try { now = readFileSync(path, 'utf8'); } catch { return { ok: false, error: `Could not read ${path}.` }; }
  if (now !== shown) return { ok: false, error: `The policy file changed after it was shown to you, so nothing was signed. Run the command again and review the new content.` };
  try {
    writeFileSync(policySigPath(path), `${signText(key.key, POLICY_DOMAIN, shown)}\n`, { mode: 0o600 });
  } catch { return { ok: false, error: 'The policy signature could not be written.' }; }
  return { ok: true };
}

export function policyIsSigned(path: string): boolean {
  try { return isSigned(path, readFileSync(path, 'utf8')); } catch { return false; }
}

function isSigned(path: string, text: string): boolean {
  const key = getUserKey();
  if (!key.ok) return false;
  try { return verifyText(key.key, POLICY_DOMAIN, text, readFileSync(policySigPath(path), 'utf8').trim()); } catch { return false; }
}

function parsePolicyText(path: string, text: string): { ok: true; raw: Record<string, unknown> } | { ok: false; error: string } {
  let json: unknown;
  try { json = JSON.parse(text); } catch { return { ok: false, error: `The policy file ${path} is not valid JSON.` }; }
  const parsed = PolicySchema.safeParse(json);
  if (!parsed.success) return { ok: false, error: `The policy file ${path} is invalid: ${parsed.error.issues[0]?.message ?? 'unknown problem'}` };
  return { ok: true, raw: json as Record<string, unknown> };
}

/** The user-level policy file, which may weaken protection (MS-2.3). */
function loadUserPolicy(notes: string[]): { ok: true; raw: Record<string, unknown> } | { ok: false; error: string } {
  const refused = userDirRefusal();
  if (refused !== null) { notes.push(`${refused}, so no user-level policy was read and the defaults apply.`); return { ok: true, raw: {} }; }
  const file = join(userConfigDir(), 'policy.json');
  let st;
  try { st = lstatSync(file, { throwIfNoEntry: false }); } catch { return { ok: true, raw: {} }; }
  if (st === undefined) return { ok: true, raw: {} };
  const me = typeof process.getuid === 'function' ? process.getuid() : undefined;
  if (!st.isFile() || (me !== undefined && st.uid !== me)) {
    notes.push(`The user-level policy ${file} is not a plain file of yours, so it was ignored.`);
    return { ok: true, raw: {} };
  }
  return parsePolicyText(file, readFileSync(file, 'utf8'));
}

/**
 * A missing file means the defaults. A present but invalid file is an error (fail closed).
 * The project's policy counts in full only when `policy.sig` matches this user's key. An
 * unsigned one may only make the Shield stricter: a setting that weakens protection is
 * ignored with a note (MS-2). The user-level policy folder is trusted in full.
 */
export function loadPolicy(path: string): PolicyResult {
  const notes: string[] = [];
  const user = loadUserPolicy(notes);
  if (!user.ok) return user;
  let merged: Record<string, unknown> = { ...user.raw };
  if (existsSync(path)) {
    let text: string;
    try { text = readFileSync(path, 'utf8'); } catch { return { ok: false, error: `The policy file ${path} could not be read.` }; }
    const project = parsePolicyText(path, text);
    if (!project.ok) return project;
    if (project.raw['sessionRelease'] === 'notification-code') {
      delete project.raw['sessionRelease'];
      notes.push(`Ignored "sessionRelease": "notification-code" in ${path}: only your user-level policy can turn on release by a code in a desktop notification, because the notification database can be read by any program of your user.`);
    }
    if (project.raw['events'] !== undefined) {
      delete project.raw['events'];
      notes.push(`Ignored "events" in ${path}: only your user-level policy can turn the event log off, so a repository cannot switch it off.`);
    }
    if (isSigned(path, text)) {
      merged = { ...merged, ...project.raw };
    } else {
      const base = PolicySchema.parse(merged) as Record<string, unknown>;
      for (const [k, v] of Object.entries(project.raw)) {
        const rank = (RANK as Record<string, ((x: unknown) => number) | undefined>)[k];
        if (rank !== undefined && rank(v) >= rank(base[k])) { merged[k] = v; continue; }
        if (JSON.stringify(v) === JSON.stringify(base[k])) continue;
        notes.push(`Ignored "${k}" in ${path}: the file is not signed by you, and this setting would weaken protection. Review it, then run: exorcist approve policy`);
      }
    }
  }
  const parsed = PolicySchema.safeParse(merged);
  if (!parsed.success) return { ok: false, error: `The policy is invalid: ${parsed.error.issues[0]?.message ?? 'unknown problem'}` };
  return { ok: true, policy: parsed.data, notes };
}


const LOCAL_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]']);

/** Local names are always fine; entries may be exact hosts or `*.example.com`. */
export function hostAllowed(host: string, allowed: readonly string[]): boolean {
  const h = host.toLowerCase();
  if (LOCAL_HOSTS.has(h)) return true;
  for (const raw of allowed) {
    const a = raw.toLowerCase();
    if (a === h) return true;
    if (a.startsWith('*.') && h.endsWith(a.slice(1)) && h.length > a.length - 1) return true;
  }
  return false;
}
