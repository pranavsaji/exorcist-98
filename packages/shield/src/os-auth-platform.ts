/**
 * Operating-system release on Linux and Windows (m18-shield, MS-8.4; known limitation S-030).
 *
 * - Linux: polkit. `pkexec` runs a harmless fixed program and the system's own authentication
 *   agent asks the person for their password. Without a graphical agent it fails, and the
 *   Shield then says that no system prompt is available.
 * - Windows: the Windows Hello consent dialog (`UserConsentVerifier`) through PowerShell.
 *
 * These cannot be tried here. What is tested is the choice of method and the exact command
 * lines. Neither has been run on a real Linux or Windows machine.
 *
 * The reason text is untrusted. It never enters a script or an argument: it travels in the
 * environment variable EXORCIST_REASON.
 */
import { spawn } from 'node:child_process';
import { accessSync, constants } from 'node:fs';
import { delimiter, join } from 'node:path';
import type { OsAuth, OsVerdict } from './os-auth.js';
import { blockedReason, macOsAuth } from './os-auth.js';

export type OsMethod = 'macos-touchid' | 'polkit' | 'windows-hello' | 'none';

export const METHOD_NAMES: Record<OsMethod, string> = {
  'macos-touchid': 'Touch ID or login password (macOS)',
  'polkit': 'the system password prompt (polkit, pkexec)',
  'windows-hello': 'Windows Hello (Windows credential prompt)',
  'none': 'none',
};

/** A fixed program that polkit runs after the person authenticates. */
export const POLKIT_PROGRAM = '/usr/bin/true';

export type Command = { file: string; args: string[] };

/** The polkit command line: no text of the call is in it. */
export function polkitCommand(): Command {
  return { file: 'pkexec', args: ['--disable-internal-agent', POLKIT_PROGRAM] };
}

const HELLO_PRELUDE = [
  "$ErrorActionPreference = 'Stop'",
  'Add-Type -AssemblyName System.Runtime.WindowsRuntime',
  '$null = [Windows.Security.Credentials.UI.UserConsentVerifier, Windows.Security.Credentials.UI, ContentType = WindowsRuntime]',
  "$asTask = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object { $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1' })[0]",
  'function Wait-Op($op, $type) { $t = $asTask.MakeGenericMethod($type).Invoke($null, @($op)); $t.Wait(-1) | Out-Null; $t.Result }',
];

/** Prints `yes` or `no`. */
export const WINDOWS_AVAILABLE_SCRIPT = [
  ...HELLO_PRELUDE,
  '$a = Wait-Op ([Windows.Security.Credentials.UI.UserConsentVerifier]::CheckAvailabilityAsync()) ([Windows.Security.Credentials.UI.UserConsentVerifierAvailability])',
  "if ($a -eq 'Available') { 'yes' } else { 'no' }",
].join('\n');

/** Prints `ok`, `denied` or `error`. The reason is read from the environment. */
export const WINDOWS_VERIFY_SCRIPT = [
  ...HELLO_PRELUDE,
  "$reason = $env:EXORCIST_REASON; if (-not $reason) { $reason = 'Release one held call' }",
  '$r = Wait-Op ([Windows.Security.Credentials.UI.UserConsentVerifier]::RequestVerificationAsync($reason)) ([Windows.Security.Credentials.UI.UserConsentVerificationResult])',
  "switch ($r) { 'Verified' { 'ok' } 'Canceled' { 'denied' } 'RetriesExhausted' { 'denied' } default { 'error' } }",
].join('\n');

/** PowerShell with the script as an encoded command, so no quoting can change it. */
export function powershellCommand(script: string): Command {
  return {
    file: 'powershell.exe',
    args: ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-EncodedCommand', Buffer.from(script, 'utf16le').toString('base64')],
  };
}

export type Selection = { method: OsMethod; why?: string };

/**
 * Which system prompt to use here. Pure: the caller says what exists.
 * A test run, a CI run and EXORCIST_OS_AUTH=off always give `none`.
 */
export function selectOsMethod(platform: NodeJS.Platform, env: NodeJS.ProcessEnv, hasCommand: (name: string) => boolean): Selection {
  if (env['VITEST']) return { method: 'none', why: 'this is a test run, so no system prompt is shown' };
  if (env['CI']) return { method: 'none', why: 'this is a CI run, so no system prompt is shown' };
  if (env['EXORCIST_OS_AUTH'] === 'off') return { method: 'none', why: 'OS verification was turned off with EXORCIST_OS_AUTH=off' };
  if (platform === 'darwin') return { method: 'macos-touchid' };
  if (platform === 'linux') {
    if (!hasCommand('pkexec')) return { method: 'none', why: 'pkexec (polkit) is not installed' };
    if (!env['DISPLAY'] && !env['WAYLAND_DISPLAY']) return { method: 'none', why: 'there is no desktop session for a polkit prompt' };
    return { method: 'polkit' };
  }
  if (platform === 'win32') return hasCommand('powershell.exe') ? { method: 'windows-hello' } : { method: 'none', why: 'PowerShell was not found' };
  return { method: 'none', why: 'this operating system has no supported system prompt' };
}

/** Is `name` an executable file in one of the PATH folders? */
export function commandOnPath(name: string, env: NodeJS.ProcessEnv = process.env): boolean {
  for (const dir of (env['PATH'] ?? env['Path'] ?? '').split(delimiter)) {
    if (!dir) continue;
    try { accessSync(join(dir, name), constants.X_OK); return true; } catch { /* try the next folder */ }
  }
  return false;
}

type Run = { kind: 'out'; text: string; code: number } | { kind: 'timeout' } | { kind: 'fail' };
const TIMEOUT_MS = 60_000;

function run(spawnFn: typeof spawn, cmd: Command, env: Record<string, string>, timeoutMs: number): Promise<Run> {
  return new Promise<Run>((resolve) => {
    let done = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const finish = (r: Run): void => { if (done) return; done = true; if (timer !== undefined) clearTimeout(timer); resolve(r); };
    try {
      const proc = spawnFn(cmd.file, cmd.args, { env: env as NodeJS.ProcessEnv, stdio: ['ignore', 'pipe', 'ignore'] });
      let text = '';
      proc.stdout?.on('data', (c: Buffer | string) => { if (text.length < 256) text += c.toString(); });
      proc.on('error', () => finish({ kind: 'fail' }));
      proc.on('close', (code: number | null) => finish({ kind: 'out', text: text.trim(), code: code ?? -1 }));
      timer = setTimeout(() => { try { proc.kill('SIGKILL'); } catch { /* gone */ } finish({ kind: 'timeout' }); }, timeoutMs);
    } catch {
      finish({ kind: 'fail' });
    }
  });
}

export type PlatformAuthOptions = { spawn?: typeof spawn; env?: NodeJS.ProcessEnv; platform?: NodeJS.Platform; hasCommand?: (name: string) => boolean; timeoutMs?: number };

/** Polkit release for Linux. Never throws; failures are verdicts. */
export function polkitAuth(o: PlatformAuthOptions = {}): OsAuth {
  const env = o.env ?? process.env;
  const sel = (): Selection => selectOsMethod(o.platform ?? process.platform, env, o.hasCommand ?? ((n) => commandOnPath(n, env)));
  return {
    method: METHOD_NAMES.polkit,
    async available(): Promise<boolean> { return sel().method === 'polkit'; },
    async verify(): Promise<OsVerdict> {
      if (sel().method !== 'polkit') return 'error';
      const polkitEnv: Record<string, string> = { PATH: '/usr/bin:/bin' };
      for (const k of ['DISPLAY', 'WAYLAND_DISPLAY', 'XDG_RUNTIME_DIR', 'DBUS_SESSION_BUS_ADDRESS']) { const v = env[k]; if (v) polkitEnv[k] = v; }
      const r = await run(o.spawn ?? spawn, polkitCommand(), polkitEnv, o.timeoutMs ?? TIMEOUT_MS);
      if (r.kind === 'timeout') return 'timeout';
      if (r.kind === 'fail') return 'error';
      // pkexec: 0 = authenticated and ran, 126 = the person dismissed or failed authentication, 127 = no agent or not authorized.
      if (r.code === 0) return 'ok';
      return r.code === 126 ? 'denied' : 'error';
    },
  };
}

/** Windows Hello release for Windows. Never throws; failures are verdicts. */
export function windowsHelloAuth(o: PlatformAuthOptions = {}): OsAuth {
  const env = o.env ?? process.env;
  const sel = (): Selection => selectOsMethod(o.platform ?? process.platform, env, o.hasCommand ?? (() => true));
  const childEnv = (reason: string | null): Record<string, string> => {
    const out: Record<string, string> = {};
    if (env['SystemRoot']) out['SystemRoot'] = env['SystemRoot'];
    const path = env['Path'] ?? env['PATH'];
    if (path) out['Path'] = path;
    if (reason !== null) out['EXORCIST_REASON'] = reason;
    return out;
  };
  return {
    method: METHOD_NAMES['windows-hello'],
    async available(): Promise<boolean> {
      if (sel().method !== 'windows-hello') return false;
      const r = await run(o.spawn ?? spawn, powershellCommand(WINDOWS_AVAILABLE_SCRIPT), childEnv(null), o.timeoutMs ?? TIMEOUT_MS);
      return r.kind === 'out' && r.code === 0 && r.text === 'yes';
    },
    async verify(reason: string): Promise<OsVerdict> {
      if (sel().method !== 'windows-hello') return 'error';
      const r = await run(o.spawn ?? spawn, powershellCommand(WINDOWS_VERIFY_SCRIPT), childEnv(reason), o.timeoutMs ?? TIMEOUT_MS);
      if (r.kind === 'timeout') return 'timeout';
      if (r.kind === 'fail' || r.code !== 0) return 'error';
      return r.text === 'ok' ? 'ok' : r.text === 'denied' ? 'denied' : 'error';
    },
  };
}

/** The system prompt for this machine, or one that is never available. */
export function defaultOsAuth(o: PlatformAuthOptions = {}): OsAuth {
  const platform = o.platform ?? process.platform;
  if (platform === 'linux') return polkitAuth(o);
  if (platform === 'win32') return windowsHelloAuth(o);
  const mac = macOsAuth(o.spawn ? { spawn: o.spawn, platform, ...(o.env ? { env: o.env } : {}) } : { platform, ...(o.env ? { env: o.env } : {}) });
  return { ...mac, method: METHOD_NAMES['macos-touchid'], available: async () => blockedReason(o.env ?? process.env, platform) === null && (await mac.available()) };
}
