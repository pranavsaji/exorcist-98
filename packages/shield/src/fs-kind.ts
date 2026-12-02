/**
 * Is a folder on a network file system? (m19-log, LG-1; known limitation S-028)
 *
 * The event log relies on O_APPEND writes and an O_EXCL lock file, which network file systems (NFS, SMB, AFP,
 * WebDAV, sshfs and other FUSE mounts) do not guarantee. `isNetworkFs` answers true, false or null (unknown);
 * the caller treats unknown like network. Every outside call is injectable, so each platform branch is tested
 * with canned answers. Nothing here throws.
 */
import { execFileSync } from 'node:child_process';
import { statfsSync } from 'node:fs';

/** Linux `statfs` magic numbers of network file systems. */
export const NETWORK_FS_MAGIC: ReadonlySet<number> = new Set([
  0x6969,      // NFS
  0x517b,      // SMB
  0xff534d42,  // CIFS
  0xfe534d42,  // SMB2
  0x65735546,  // FUSE (sshfs and others)
  0x00c36400,  // Ceph
  0x01021997,  // 9p
  0x5346414f,  // AFS
  0x73757245,  // Coda
  0x564c,      // NCP
  0x0bd00bd0,  // Lustre
]);

export type DfRun = { status: number | null; stdout: string; stderr: string } | null;

export type FsKindDeps = {
  platform?: NodeJS.Platform;
  /** Linux: the file system type number of a folder. */
  statfs?: (dir: string) => { type: number | bigint };
  /** macOS: run `/bin/df -l <dir>`. */
  df?: (dir: string) => DfRun;
  /** Windows: the DisplayRoot of a drive letter (empty for a local drive), or null on error. */
  powershell?: (letter: string) => string | null;
  /** Windows: the output of `net use` (the mapped network drives), or null on error. */
  netUse?: () => string | null;
};

const cache = new Map<string, boolean | null>();

/** Forget cached answers (tests). */
export function clearFsKindCache(): void {
  cache.clear();
}

/** A UNC path: `\\server\share\...` or `\\?\UNC\server\share\...`. `\\?\C:\...` is a local drive. */
export function isUncPath(p: string): boolean {
  if (/^\\\\\?\\UNC\\/i.test(p)) return true;
  if (/^\\\\[?.]\\/.test(p)) return false;
  return /^\\\\[^\\]/.test(p);
}

/** The drive letter of a Windows path (`C:\x`, `\\?\C:\x`), or null. */
function driveLetter(p: string): string | null {
  const m = /^(?:\\\\[?.]\\)?([A-Za-z]):(?:[\\/]|$)/.exec(p);
  return m ? (m[1] as string).toUpperCase() : null;
}

/**
 * Read the result of `df -l`. Exit 0 with a data line: local (false). Exit 0 with only the header, or
 * "No such file system": not local (true). Anything else: unknown (null).
 */
export function classifyDf(r: DfRun): boolean | null {
  if (r === null) return null;
  if (/No such file system/i.test(`${r.stdout}\n${r.stderr}`)) return true;
  if (r.status !== 0) return null;
  const lines = r.stdout.split('\n').filter((l) => l.trim() !== '');
  if (lines.length >= 2) return false;
  if (lines.length === 1 && /^Filesystem\b/.test(lines[0] as string)) return true;
  return null;
}

function runDf(dir: string): DfRun {
  try {
    const stdout = execFileSync('/bin/df', ['-l', dir], { encoding: 'utf8', timeout: 2000, stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true });
    return { status: 0, stdout, stderr: '' };
  } catch (e) {
    const x = e as { status?: number | null; stdout?: unknown; stderr?: unknown; code?: unknown };
    if (typeof x.status === 'number') return { status: x.status, stdout: String(x.stdout ?? ''), stderr: String(x.stderr ?? '') };
    return null; // timeout, no such program
  }
}

function runPowershell(letter: string): string | null {
  try {
    return execFileSync(systemTool('WindowsPowerShell\\v1.0\\powershell.exe'), ['-NoProfile', '-Command', `(Get-PSDrive -Name ${letter}).DisplayRoot`], { encoding: 'utf8', timeout: 10000, stdio: ['ignore', 'pipe', 'ignore'], windowsHide: true, cwd: systemDir() });
  } catch { return null; }
}

function linux(dir: string, d: FsKindDeps): boolean | null {
  try {
    const t = (d.statfs ?? ((p: string) => statfsSync(p)))(dir).type;
    const n = Number(BigInt(t) & 0xffffffffn);
    return NETWORK_FS_MAGIC.has(n);
  } catch { return null; }
}

function windows(dir: string, d: FsKindDeps): boolean | null {
  if (isUncPath(dir)) return true;
  const letter = driveLetter(dir);
  if (letter === null) return null;
  // m21 (CI on a real Windows runner): PowerShell can take longer than its time limit to start on a cold machine,
  // which made a local drive "unknown" (and so treated as network). `net use` lists the mapped network drives at
  // once; PowerShell is only the fallback when `net use` cannot run (or when a test injects PowerShell alone).
  if (d.powershell === undefined || d.netUse !== undefined) {
    const listed = (d.netUse ?? runNetUse)();
    if (listed !== null) return new RegExp(`(^|\\s)${letter}:`, 'im').test(listed);
  }
  const out = (d.powershell ?? runPowershell)(letter);
  return out === null ? null : out.trim() !== '';
}

/**
 * The Windows system folder (System32), by absolute path: a bare `net` or `powershell` is looked up in the current
 * folder first on Windows, where a project could plant one. `SystemRoot` is used only when it is a plain `X:\Windows`
 * path, because an MCP config can set the Shield's environment.
 */
export function systemDir(env: NodeJS.ProcessEnv = process.env): string {
  const root = env['SystemRoot'] ?? env['windir'] ?? '';
  const safe = /^[A-Za-z]:\\Windows$/i.test(root) ? root : 'C:\\Windows';
  return `${safe}\\System32`;
}
const systemTool = (rel: string): string => `${systemDir()}\\${rel}`;

function runNetUse(): string | null {
  try {
    return execFileSync(systemTool('net.exe'), ['use'], { encoding: 'utf8', timeout: 5000, stdio: ['ignore', 'pipe', 'ignore'], windowsHide: true, cwd: systemDir() });
  } catch { return null; }
}

/** true: network; false: local; null: unknown. Cached per folder for the life of the process. */
export function isNetworkFs(dir: string, deps: FsKindDeps = {}): boolean | null {
  const platform = deps.platform ?? process.platform;
  const key = `${platform}\0${dir}`;
  if (cache.has(key)) return cache.get(key) ?? null;
  let r: boolean | null;
  if (platform === 'linux') r = linux(dir, deps);
  else if (platform === 'darwin') r = classifyDf((deps.df ?? runDf)(dir));
  else if (platform === 'win32') r = windows(dir, deps);
  else r = null;
  cache.set(key, r);
  return r;
}
