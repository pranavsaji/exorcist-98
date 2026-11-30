import { createHash, randomBytes } from 'node:crypto';
import { closeSync, constants, copyFileSync, existsSync, fstatSync, lstatSync, mkdirSync, openSync, readFileSync, readdirSync, realpathSync, rmSync, statSync, writeFileSync, writeSync } from 'node:fs';
import { basename, dirname, isAbsolute, join, resolve, sep } from 'node:path';
import { createTwoFilesPatch } from 'diff';
import { z } from 'zod';
import { canonicalJson } from './canonical.js';
import { getUserKey, signText, verifyText } from './userkey.js';

/** A path inside the exorcised folder: relative, no `..`, no backslashes. */
const SafeRel = z.string().min(1).max(1024).refine(
  (p) => !isAbsolute(p) && !p.includes('\\') && !p.includes('\0') && p.split('/').every((seg) => seg !== '' && seg !== '.' && seg !== '..'),
  'unsafe path',
);

const EditedFileSchema = z.object({
  rel:    SafeRel,
  /** sha256 of the original bytes (the backup). */
  sha256: z.string(),
  /** sha256 of what exorcise wrote, so restore can tell later edits apart. */
  after:  z.string(),
});
export type EditedFile = z.infer<typeof EditedFileSchema>;

const EntrySchema = z.object({
  id:         z.string(),
  // 'exorcise': files rewritten by `exorcist exorcise --write`; target is the folder.
  kind:       z.enum(['mcp-server', 'file', 'exorcise']),
  target:     z.string(),
  serverName: z.string().optional(),
  files:      z.array(EditedFileSchema).optional(),
  reason:     z.string(),
  createdAt:  z.string(),
  sha256:     z.string(),
  status:     z.enum(['quarantined', 'restored']),
  /** The project the entry was made for, when the target is inside it (MS-5): a restore must stay inside. */
  root:       z.string().optional(),
  /** Where the target's folder really was when the entry was made, so a symlink put there later is noticed (MS-5). */
  realDir:    z.string().optional(),
  /** HMAC with the user key over every other field (MS-5). Missing or wrong: the entry is not trusted. */
  mac:        z.string().optional(),
});

export type VaultEntry = z.infer<typeof EntrySchema> & {
  /** Set when a manifest is read: true only if it carries a valid signature from this user's key. */
  trusted?: boolean;
};
export type VaultResult<T> = { ok: true; value: T } | { ok: false; error: string };

const sha256 = (data: Buffer | string): string => createHash('sha256').update(data).digest('hex');
const fail = (error: string): { ok: false; error: string } => ({ ok: false, error });

const VAULT_DOMAIN = 'exorcist-98:vault:v1';
const entryText = (e: VaultEntry): string => {
  const { mac: _mac, trusted: _trusted, ...rest } = e;
  return canonicalJson(rest);
};

/**
 * Refuse a state folder or vault folder that is a symlink, is not a folder, or belongs to
 * another user; create what is missing one step at a time, never through a link (MS-5).
 * Everything above the state folder is the user's own path and may contain links (for
 * example /var on macOS).
 */
export function ensureSafeVault(vaultDir: string): string | null {
  const me = typeof process.getuid === 'function' ? process.getuid() : undefined;
  const state = dirname(vaultDir);
  try {
    mkdirSync(dirname(state), { recursive: true });
    for (const d of [state, vaultDir]) {
      const st = lstatSync(d, { throwIfNoEntry: false });
      if (st === undefined) { mkdirSync(d, { mode: 0o700 }); continue; }
      if (st.isSymbolicLink()) return `${d} is a symbolic link, so nothing was written there. Remove the link and try again.`;
      if (!st.isDirectory()) return `${d} is not a folder.`;
      if (me !== undefined && process.platform !== 'win32' && st.uid !== me) return `${d} belongs to another user, so nothing was written there.`;
    }
    return null;
  } catch (e) {
    return `The vault folder could not be prepared (${e instanceof Error ? e.message.split('\n')[0] : 'error'}).`;
  }
}

/** Write a file that must not follow a symlink (the folder was checked above; this guards the last step). */
function writeFileSafe(path: string, text: string): void {
  const fd = openSync(path, constants.O_WRONLY | constants.O_CREAT | constants.O_TRUNC | (constants.O_NOFOLLOW ?? 0), 0o600);
  try {
    if (!fstatSync(fd).isFile()) throw new Error('not a regular file');
    writeSync(fd, text);
  } finally {
    closeSync(fd);
  }
}

const insideDir = (child: string, parent: string): boolean => child === parent || child.startsWith(parent.endsWith(sep) ? parent : parent + sep);

/** The project folder an entry belongs to: the parent of a state folder named `.exorcist`, when the target is inside it. */
function rootFor(vaultDir: string, target: string): string | undefined {
  const state = dirname(vaultDir);
  if (basename(state) !== '.exorcist') return undefined;
  const project = dirname(state);
  return insideDir(resolve(target), resolve(project)) ? resolve(project) : undefined;
}

function realDirOf(target: string): string | undefined {
  try { return realpathSync(dirname(target)); } catch { return undefined; }
}

/** The target's folder is where it was when the entry was made, and still inside the project (MS-5). */
function targetProblem(e: VaultEntry): string | null {
  const dir = e.kind === 'exorcise' ? e.target : dirname(e.target);
  let real: string;
  try { real = realpathSync(existsSync(dir) ? dir : dirname(dir)); } catch { return `${e.target} cannot be resolved.`; }
  if (e.kind !== 'exorcise' && e.realDir !== undefined && realDirOf(e.target) !== e.realDir) return `The folder of ${e.target} is not where it was when this entry was made (a link may have been put there), so nothing was restored.`;
  if (e.root !== undefined) {
    let root: string;
    try { root = realpathSync(e.root); } catch { return `The project folder ${e.root} cannot be resolved.`; }
    if (!insideDir(real, root)) return `${e.target} resolves outside the project ${e.root}, so nothing was restored.`;
  }
  return null;
}

function newId(label: string, now: Date): string {
  const stamp = now.toISOString().replace(/[-:.TZ]/g, '').slice(0, 14);
  const slug = label.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 30) || 'item';
  return `${stamp}-${slug}-${randomBytes(2).toString('hex')}`;
}

function entryDir(vaultDir: string, id: string): string {
  return join(vaultDir, id);
}

function writeManifest(vaultDir: string, e: VaultEntry): void {
  const key = getUserKey({ create: true });
  const { trusted: _t, ...plain } = e;
  const body: VaultEntry = key.ok ? { ...plain, mac: signText(key.key, VAULT_DOMAIN, entryText(plain)) } : plain;
  writeFileSafe(join(entryDir(vaultDir, e.id), 'manifest.json'), `${JSON.stringify(body, null, 2)}\n`);
}

export function listEntries(vaultDir: string): VaultEntry[] {
  if (!existsSync(vaultDir)) return [];
  const key = getUserKey();
  const out: VaultEntry[] = [];
  for (const name of readdirSync(vaultDir)) {
    const file = join(vaultDir, name, 'manifest.json');
    if (!existsSync(file)) continue;
    try {
      const st = lstatSync(file);
      if (!st.isFile()) continue;
      const parsed = EntrySchema.safeParse(JSON.parse(readFileSync(file, 'utf8')));
      if (parsed.success) out.push({ ...parsed.data, trusted: key.ok && verifyText(key.key, VAULT_DOMAIN, entryText(parsed.data), parsed.data.mac) });
    } catch {
      /* skip unreadable manifests */
    }
  }
  return out.sort((a, b) => a.createdAt.localeCompare(b.createdAt));
}

export function getEntry(vaultDir: string, id: string): VaultEntry | null {
  return listEntries(vaultDir).find((e) => e.id === id) ?? null;
}

function activeFor(vaultDir: string, target: string, serverName?: string): VaultEntry | undefined {
  return listEntries(vaultDir).find(
    (e) => e.status === 'quarantined' && e.target === target && e.serverName === serverName,
  );
}

// ── MCP servers ───────────────────────────────────────────────────────────────

type McpConfig = { mcpServers?: Record<string, Record<string, unknown>> } & Record<string, unknown>;

function readConfig(path: string): VaultResult<McpConfig> {
  let text: string;
  try {
    text = readFileSync(path, 'utf8');
  } catch {
    return fail(`Could not read ${path}.`);
  }
  try {
    const json = JSON.parse(text) as unknown;
    if (!json || typeof json !== 'object' || Array.isArray(json)) return fail(`${path} is not a JSON object.`);
    return { ok: true, value: json as McpConfig };
  } catch {
    return fail(`${path} is not valid JSON.`);
  }
}

const writeConfig = (path: string, cfg: McpConfig): void => writeFileSync(path, `${JSON.stringify(cfg, null, 2)}\n`, 'utf8');

/**
 * Disable one MCP server in a config file (sets `disabled: true`) and keep a
 * backup of its original entry. Other servers and other settings are untouched.
 */
export function quarantineServer(o: {
  configPath: string;
  serverName: string;
  reason: string;
  vaultDir: string;
  now?: Date;
}): VaultResult<VaultEntry> {
  const configPath = resolve(o.configPath);
  const cfg = readConfig(configPath);
  if (!cfg.ok) return cfg;
  const entry = cfg.value.mcpServers?.[o.serverName];
  if (!entry) return fail(`There is no MCP server named "${o.serverName}" in ${configPath}.`);
  if (activeFor(o.vaultDir, configPath, o.serverName)) {
    return fail(`"${o.serverName}" is already in the vault. Restore it first or leave it quarantined.`);
  }

  const safe = ensureSafeVault(o.vaultDir);
  if (safe !== null) return fail(safe);

  const now = o.now ?? new Date();
  const id = newId(o.serverName, now);
  const dir = entryDir(o.vaultDir, id);
  mkdirSync(dir, { recursive: true });
  const backup = `${JSON.stringify(entry, null, 2)}\n`;
  writeFileSafe(join(dir, 'entry.json'), backup);

  const root = rootFor(o.vaultDir, configPath);
  const realDir = realDirOf(configPath);
  const e: VaultEntry = {
    id, kind: 'mcp-server', target: configPath, serverName: o.serverName,
    reason: o.reason, createdAt: now.toISOString(), sha256: sha256(backup), status: 'quarantined',
    ...(root ? { root } : {}), ...(realDir ? { realDir } : {}),
  };
  writeManifest(o.vaultDir, e);

  entry['disabled'] = true;
  writeConfig(configPath, cfg.value);
  return { ok: true, value: e };
}

// ── files (hooks, steering, anything) ─────────────────────────────────────────

/** Move a file into the vault. A copy is kept; the original path is emptied. */
export function quarantineFile(o: { filePath: string; reason: string; vaultDir: string; now?: Date }): VaultResult<VaultEntry> {
  const target = resolve(o.filePath);
  if (!existsSync(target) || !statSync(target).isFile()) return fail(`${target} is not a file.`);
  if (activeFor(o.vaultDir, target)) return fail(`${target} is already in the vault.`);
  const safe = ensureSafeVault(o.vaultDir);
  if (safe !== null) return fail(safe);

  const now = o.now ?? new Date();
  const id = newId(basename(target), now);
  const dir = entryDir(o.vaultDir, id);
  mkdirSync(join(dir, 'files'), { recursive: true });
  const stored = join(dir, 'files', basename(target));
  copyFileSync(target, stored);
  const digest = sha256(readFileSync(stored));
  if (digest !== sha256(readFileSync(target))) {
    rmSync(dir, { recursive: true, force: true });
    return fail('The backup did not match the original, so nothing was moved.');
  }
  const root = rootFor(o.vaultDir, target);
  const realDir = realDirOf(target);
  const e: VaultEntry = { id, kind: 'file', target, reason: o.reason, createdAt: now.toISOString(), sha256: digest, status: 'quarantined', ...(root ? { root } : {}), ...(realDir ? { realDir } : {}) };
  writeManifest(o.vaultDir, e);
  rmSync(target);
  return { ok: true, value: e };
}

// ── exorcised files ───────────────────────────────────────────────────────────

/**
 * Back up files and then rewrite them (`exorcist exorcise --write`). Every
 * file's exact bytes are copied into one vault entry and checked by sha256
 * before anything is written, so `restoreEntry` puts every file back exactly.
 * `before` is what the caller read: a file that changed since is refused, and
 * nothing is written.
 */
export function backupAndRewrite(o: {
  root: string;
  files: ReadonlyArray<{ rel: string; before: string; after: string }>;
  reason: string;
  vaultDir: string;
  now?: Date;
}): VaultResult<VaultEntry> {
  const root = resolve(o.root);
  if (o.files.length === 0) return fail('There are no files to change.');
  for (const f of o.files) {
    if (!SafeRel.safeParse(f.rel).success) return fail(`Refusing to write outside ${root}: ${f.rel}`);
    const path = join(root, f.rel);
    if (!existsSync(path)) return fail(`${f.rel} is gone; nothing was changed.`);
    if (sha256(readFileSync(path)) !== sha256(Buffer.from(f.before, 'utf8'))) {
      return fail(`${f.rel} changed since it was scanned; nothing was changed. Run exorcise again.`);
    }
  }
  const safe = ensureSafeVault(o.vaultDir);
  if (safe !== null) return fail(safe);
  const now = o.now ?? new Date();
  const id = newId(`exorcise-${basename(root)}`, now);
  const dir = entryDir(o.vaultDir, id);
  const files: EditedFile[] = [];
  try {
    for (const f of o.files) {
      const stored = join(dir, 'files', f.rel);
      mkdirSync(dirname(stored), { recursive: true });
      copyFileSync(join(root, f.rel), stored);
      const digest = sha256(readFileSync(stored));
      if (digest !== sha256(readFileSync(join(root, f.rel)))) throw new Error('mismatch');
      files.push({ rel: f.rel, sha256: digest, after: sha256(Buffer.from(f.after, 'utf8')) });
    }
  } catch {
    rmSync(dir, { recursive: true, force: true });
    return fail('A backup did not match its original, so nothing was changed.');
  }
  const exRoot = rootFor(o.vaultDir, root);
  const e: VaultEntry = {
    id, kind: 'exorcise', target: root, files, reason: o.reason, createdAt: now.toISOString(),
    sha256: sha256(files.map((f) => `${f.rel}\0${f.sha256}`).join('\n')), status: 'quarantined',
    ...(exRoot ? { root: exRoot } : {}),
  };
  writeManifest(o.vaultDir, e);
  for (const f of o.files) writeFileSync(join(root, f.rel), f.after, 'utf8');
  return { ok: true, value: e };
}

function restoreExorcised(vaultDir: string, e: VaultEntry, force: boolean): VaultResult<null> {
  const files = e.files ?? [];
  const blocked = files.filter((f) => {
    const path = join(e.target, f.rel);
    if (!existsSync(path)) return false;
    const now = sha256(readFileSync(path));
    return now !== f.after && now !== f.sha256;
  });
  if (blocked.length > 0 && !force) {
    return fail(`${blocked.map((f) => f.rel).join(', ')} changed after the exorcism. Use --force to overwrite ${blocked.length === 1 ? 'it' : 'them'} with the backup.`);
  }
  for (const f of files) {
    const stored = join(entryDir(vaultDir, e.id), 'files', f.rel);
    if (sha256(readFileSync(stored)) !== f.sha256) return fail(`The backup of ${f.rel} is damaged (sha256 does not match); nothing was restored.`);
  }
  for (const f of files) {
    const path = join(e.target, f.rel);
    mkdirSync(dirname(path), { recursive: true });
    copyFileSync(join(entryDir(vaultDir, e.id), 'files', f.rel), path);
  }
  return { ok: true, value: null };
}

// ── diff and restore ──────────────────────────────────────────────────────────

function backupFile(vaultDir: string, e: VaultEntry): string {
  return e.kind === 'mcp-server' ? join(entryDir(vaultDir, e.id), 'entry.json') : join(entryDir(vaultDir, e.id), 'files', basename(e.target));
}

/** Unified diff of the backup against the current state of the target. */
export function diffEntry(vaultDir: string, id: string): VaultResult<string> {
  const e = getEntry(vaultDir, id);
  if (!e) return fail(`There is no vault entry "${id}".`);
  if (e.kind === 'exorcise') {
    const parts = (e.files ?? []).map((f) => {
      const path = join(e.target, f.rel);
      const before = readFileSync(join(entryDir(vaultDir, e.id), 'files', f.rel), 'utf8');
      const after = existsSync(path) ? readFileSync(path, 'utf8') : '';
      return createTwoFilesPatch(`${f.rel} (backup)`, `${f.rel} (now)`, before, after, '', '', { context: 3 });
    });
    return { ok: true, value: parts.join('') };
  }
  const before = readFileSync(backupFile(vaultDir, e), 'utf8');
  let after = '';
  if (e.kind === 'mcp-server') {
    const cfg = readConfig(e.target);
    const now = cfg.ok ? cfg.value.mcpServers?.[e.serverName ?? ''] : undefined;
    after = now ? `${JSON.stringify(now, null, 2)}\n` : '';
  } else if (existsSync(e.target)) {
    after = readFileSync(e.target, 'utf8');
  }
  const label = e.kind === 'mcp-server' ? `${e.serverName} in ${basename(e.target)}` : basename(e.target);
  return { ok: true, value: createTwoFilesPatch(`${label} (backup)`, `${label} (now)`, before, after, '', '', { context: 3 }) };
}

/**
 * Put the original back. For an MCP server only the `disabled` flag is
 * restored, so other edits to the config are kept. A file is restored to its
 * original path unless something different is there now (use `force`).
 */
export function restoreEntry(vaultDir: string, id: string, opts: { force?: boolean } = {}): VaultResult<VaultEntry> {
  const e = getEntry(vaultDir, id);
  if (!e) return fail(`There is no vault entry "${id}".`);
  if (e.status === 'restored') return fail(`"${id}" was already restored.`);
  // MS-5: only an entry this machine wrote, for a target that is still where it was, is restored.
  if (e.trusted !== true) return fail(`The vault entry "${id}" was not written by this machine's Exorcist 98 (its signature is missing or wrong), so nothing was restored.`);
  const problem = targetProblem(e);
  if (problem !== null) return fail(problem);
  if (e.kind === 'exorcise') {
    for (const f of e.files ?? []) {
      if (!SafeRel.safeParse(f.rel).success) return fail(`The vault entry lists an unsafe path (${f.rel}), so nothing was restored.`);
    }
  }
  if (e.kind === 'exorcise') {
    const r = restoreExorcised(vaultDir, e, opts.force === true);
    if (!r.ok) return r;
  } else if (e.kind === 'mcp-server') {
    const cfg = readConfig(e.target);
    if (!cfg.ok) return cfg;
    const original = JSON.parse(readFileSync(backupFile(vaultDir, e), 'utf8')) as Record<string, unknown>;
    const servers = (cfg.value.mcpServers ??= {});
    const current = servers[e.serverName ?? ''];
    if (!current) {
      servers[e.serverName ?? ''] = original;
    } else if ('disabled' in original) {
      current['disabled'] = original['disabled'];
    } else {
      delete current['disabled'];
    }
    writeConfig(e.target, cfg.value);
  } else {
    const stored = backupFile(vaultDir, e);
    if (existsSync(e.target) && sha256(readFileSync(e.target)) !== e.sha256 && !opts.force) {
      return fail(`${e.target} exists and is different from the quarantined file. Use --force to overwrite it.`);
    }
    mkdirSync(resolve(e.target, '..'), { recursive: true });
    copyFileSync(stored, e.target);
  }

  const done: VaultEntry = { ...e, status: 'restored' };
  writeManifest(vaultDir, done);
  return { ok: true, value: done };
}
