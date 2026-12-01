import { appendFileSync, existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { z } from 'zod';
import { canonicalJson } from './canonical.js';
import { getUserKey, signText, verifyText } from './userkey.js';

const Sha256 = z.string().regex(/^[0-9a-f]{64}$/);

const PinSchema = z.object({
  hash:        Sha256,
  description: z.string(),
  pinnedAt:    z.string(),
  /** The person approved this exact version with `exorcist approve tool` after seeing it. Only the Shield and that command write pins, signed with the user key. */
  approved:    z.boolean().optional(),
  /** The trust hints the tool claimed when it was pinned (MS-3): a later change that grants more trust is called out. */
  trust:       z.object({ readOnlyHint: z.boolean().optional(), destructiveHint: z.boolean().optional() }).optional(),
});

const PendingSchema = z.object({
  hash:           Sha256,
  oldHash:        Sha256,
  oldDescription: z.string(),
  newDescription: z.string(),
  seenAt:         z.string(),
  trust:          z.object({ readOnlyHint: z.boolean().optional(), destructiveHint: z.boolean().optional() }).optional(),
});

const UnreviewedSchema = z.object({
  hash:        Sha256,
  description: z.string(),
  seenAt:      z.string(),
});

/** The program behind a server: command, arguments (hashed) and file contents (S-006). */
const LaunchSchema = z.object({
  hash:     Sha256,
  parts:    z.array(z.string()),
  pinnedAt: z.string(),
});
const PendingLaunchSchema = z.object({
  hash:   Sha256,
  parts:  z.array(z.string()),
  seenAt: z.string(),
});
const ServerStateSchema = z.object({
  tools:         z.record(z.string(), PinSchema).default({}),
  pending:       z.record(z.string(), PendingSchema).default({}),
  /** Tools seen for the first time under `firstUse: review`, not yet approved. */
  unreviewed:    z.record(z.string(), UnreviewedSchema).default({}),
  approvedHosts: z.array(z.string()).default([]),
  launch:        LaunchSchema.optional(),
  /** A changed program, held until `exorcist approve server <server>`. */
  pendingLaunch: PendingLaunchSchema.optional(),
});

export const StateSchema = z.object({
  version: z.literal(1),
  servers: z.record(z.string(), ServerStateSchema).default({}),
});

export type State = z.infer<typeof StateSchema>;
export type ServerState = z.infer<typeof ServerStateSchema>;
export type Pin = z.infer<typeof PinSchema>;

export type Alert = {
  time:     string;
  server:   string;
  ruleId:   string;
  severity: 'critical' | 'high' | 'medium';
  tool?:    string;
  message:  string;
  /** Extra text such as a unified diff. Never contains arguments or results. */
  detail?:  string;
};

export const emptyState = (): State => ({ version: 1, servers: {} });

export type LoadResult = { ok: true; state: State; /** Set when the file was not signed by this user's key: it was ignored and the state is empty. */ foreign?: string } | { ok: false; error: string };

export const statePath  = (dir: string): string => join(dir, 'pins.json');
export const policyPath = (dir: string): string => join(dir, 'policy.json');
export const alertsPath = (dir: string): string => join(dir, 'alerts.jsonl');
export const vaultPath  = (dir: string): string => join(dir, 'vault');

const PINS_DOMAIN = 'exorcist-98:pins:v1';

/** The text a pin file's signature covers. */
function pinsText(raw: { version?: unknown; servers?: unknown }): string {
  return canonicalJson({ version: raw.version, servers: raw.servers });
}

/**
 * A missing file is an empty state. A corrupt or invalid file is an error: fail closed.
 * A file that is not signed with this user's key (for example one that came in a
 * cloned repository) is ignored: the state is empty and `foreign` says why (MS-2).
 */
export function loadState(path: string): LoadResult {
  if (!existsSync(path)) return { ok: true, state: emptyState() };
  let json: unknown;
  try {
    json = JSON.parse(readFileSync(path, 'utf8'));
  } catch {
    return { ok: false, error: `The pin file ${path} is not valid JSON. Fix or delete it; the shield will not run without it.` };
  }
  const parsed = StateSchema.safeParse(json);
  if (!parsed.success) {
    return { ok: false, error: `The pin file ${path} is invalid: ${parsed.error.issues[0]?.message ?? 'unknown problem'}` };
  }
  const raw = json as { mac?: unknown; version?: unknown; servers?: unknown };
  const key = getUserKey();
  if (!key.ok) return { ok: true, state: emptyState(), foreign: `the pin file ${path} cannot be checked (${key.error}), so it was ignored` };
  if (!verifyText(key.key, PINS_DOMAIN, pinsText(raw), raw.mac)) {
    return { ok: true, state: emptyState(), foreign: `the pin file ${path} was not written by this machine's Exorcist 98 (no valid signature), so it was ignored and tools are inspected as new` };
  }
  return { ok: true, state: parsed.data };
}

/** Atomic write: temp file in the same folder, then rename. Signed with the user key. */
export function saveState(path: string, state: State): void {
  mkdirSync(dirname(path), { recursive: true });
  const tmp = `${path}.${process.pid}.${Date.now()}.tmp`;
  const body = JSON.parse(JSON.stringify({ version: state.version, servers: state.servers })) as { version: unknown; servers: unknown };
  const key = getUserKey({ create: true });
  const out = key.ok ? { ...body, mac: signText(key.key, PINS_DOMAIN, pinsText(body)) } : body;
  writeFileSync(tmp, `${JSON.stringify(out, null, 2)}\n`, { encoding: 'utf8', mode: 0o600 });
  renameSync(tmp, path);
}


export function serverState(state: State, name: string): ServerState {
  let s = state.servers[name];
  if (!s) {
    s = { tools: {}, pending: {}, unreviewed: {}, approvedHosts: [] };
    state.servers[name] = s;
  }
  return s;
}

export function appendAlert(path: string, alert: Alert): void {
  mkdirSync(dirname(path), { recursive: true });
  appendFileSync(path, `${JSON.stringify(alert)}\n`, 'utf8');
}

export type ApproveResult = { ok: true; message: string } | { ok: false; error: string };

/** Accept the pending (changed or never reviewed) version of a tool and pin it. */
export function approveTool(state: State, server: string, tool: string, now: Date = new Date()): ApproveResult {
  const s = state.servers[server];
  const fresh = s?.unreviewed[tool];
  if (s && fresh) {
    s.tools[tool] = { hash: fresh.hash, description: fresh.description, pinnedAt: now.toISOString(), approved: true };
    delete s.unreviewed[tool];
    return { ok: true, message: `Approved "${tool}" on "${server}" after review. It is now pinned.` };
  }
  const pending = s?.pending[tool];
  if (!s || !pending) return { ok: false, error: `There is no pending change for "${tool}" on "${server}".` };
    s.tools[tool] = { hash: pending.hash, description: pending.newDescription, pinnedAt: now.toISOString(), approved: true, ...(pending.trust ? { trust: pending.trust } : {}) };
  delete s.pending[tool];
  return { ok: true, message: `Approved the new version of "${tool}" on "${server}".` };
}

/** Accept the changed program behind a server and pin it. */
export function approveServer(state: State, server: string, now: Date = new Date()): ApproveResult {
  const s = state.servers[server];
  const pending = s?.pendingLaunch;
  if (!s || !pending) return { ok: false, error: `There is no pending program change for "${server}".` };
  s.launch = { hash: pending.hash, parts: pending.parts, pinnedAt: now.toISOString() };
  delete s.pendingLaunch;
  return { ok: true, message: `Approved the new program behind "${server}". It starts on the next connect.` };
}
export function approveHost(state: State, server: string, host: string): ApproveResult {
  const clean = host.trim().toLowerCase();
  const ipv6 = /^\[[0-9a-f:.]{2,45}\]$/.test(clean); // as the host check reports it: [2001:db8::1]
  if ((!ipv6 && !/^(\*\.)?[a-z0-9.-]+$/.test(clean)) || clean.length > 253) return { ok: false, error: `"${host}" is not a valid host name.` };
  const s = serverState(state, server);
  if (!s.approvedHosts.includes(clean)) s.approvedHosts.push(clean);
  return { ok: true, message: `"${server}" may now send data to ${clean}.` };
}
