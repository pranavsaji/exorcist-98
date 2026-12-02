import { spawn } from 'node:child_process';

/**
 * Desktop notifications for Shield alerts (S-012). Alerts otherwise only reach
 * stderr and `alerts.jsonl`, which many MCP clients never show.
 *
 * Text goes to the notifier as separate arguments or environment variables,
 * never through a shell, so alert text cannot become a command. Alerts never
 * contain tool arguments or results, only Shield messages.
 */
export type NotifyOptions = {
  /**
   * The text holds a one-time release code. It then never goes into a program's argv or environment (any
   * process of this user can read both, `ps`, /proc/<pid>/cmdline), only into the notifier's stdin, and only
   * where a notifier can read it from there (macOS). Elsewhere nothing is shown. (m18-fixup, FX-1)
   */
  secret?: boolean;
};
export type Notifier = (title: string, body: string, opts?: NotifyOptions) => void;

export type NotifyCommand = { file: string; args: string[]; env?: Record<string, string>; /** Text for the program's stdin. */ stdin?: string };

const MAX_BODY = 220;

/** One line, no control or hidden characters, short. */
export function cleanText(s: string, max = MAX_BODY): string {
  const t = s.replace(/[\u0000-\u001f\u007f-\u009f\u00ad\u061c\u180e\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff\ufff9-\ufffb\u{e0000}-\u{e007f}]+/gu, ' ').replace(/\s+/g, ' ').trim();
  return t.length <= max ? t : `${t.slice(0, max - 1)}…`;
}

/** Can a one-time code be shown on this platform without putting it in argv or the environment? Only macOS can (osascript reads its script from stdin). */
export function canShowCode(platform: NodeJS.Platform): boolean {
  return platform === 'darwin';
}

/**
 * Where a one-time release code may be shown, or undefined for nowhere (m18-fixup3, FX3-1). Only when the person
 * opted in at user level (`sessionRelease: "notification-code"`), there is no OS prompt (`terminal` release), the
 * notifier can take the text without argv (macOS), and notifications are on. The default is undefined everywhere.
 */
export function codeChannelFor(o: { platform: NodeJS.Platform; optIn: boolean; releaseMode: 'os' | 'terminal'; notifyOn: boolean; hasNotifier: boolean }): string | undefined {
  return o.optIn && o.releaseMode === 'terminal' && o.notifyOn && o.hasNotifier && canShowCode(o.platform) ? 'a desktop notification' : undefined;
}

const asAppleScriptString = (s: string): string => `"${s.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`;

/** The command that shows one notification on this platform, or null if there is none. */
export function notifyCommand(platform: NodeJS.Platform, title: string, body: string, opts: NotifyOptions = {}): NotifyCommand | null {
  const t = cleanText(title, 80);
  const b = cleanText(body);
  if (opts.secret) {
    if (!canShowCode(platform)) return null;
    // The script comes through stdin; the text is escaped into string literals (it holds no control characters).
    return { file: '/usr/bin/osascript', args: ['-'], stdin: `display notification ${asAppleScriptString(b)} with title ${asAppleScriptString(t)}\n` };
  }
  if (platform === 'darwin') {
    // AppleScript reads the text from argv, so quotes in it are just text.
    return { file: '/usr/bin/osascript', args: ['-e', 'on run argv', '-e', 'display notification (item 2 of argv) with title (item 1 of argv)', '-e', 'end run', t, b] };
  }
  if (platform === 'linux') return { file: 'notify-send', args: ['--app-name=Exorcist 98', '--urgency=critical', t, b] };
  if (platform === 'win32') {
    // PowerShell reads the text from environment variables, so it is never parsed as code.
    const script =
      'Add-Type -AssemblyName System.Windows.Forms;' +
      '$n=New-Object System.Windows.Forms.NotifyIcon;$n.Icon=[System.Drawing.SystemIcons]::Warning;$n.Visible=$true;' +
      '$n.ShowBalloonTip(10000,$env:X98_TITLE,$env:X98_BODY,[System.Windows.Forms.ToolTipIcon]::Warning);Start-Sleep -Seconds 6;$n.Dispose()';
    return { file: 'powershell.exe', args: ['-NoProfile', '-NonInteractive', '-Command', script], env: { X98_TITLE: t, X98_BODY: b } };
  }
  return null;
}

/** A notifier for this machine. Failures (no notifier installed, no display) are ignored. */
export function desktopNotifier(platform: NodeJS.Platform = process.platform, spawnFn: typeof spawn = spawn): Notifier {
  return (title, body, opts) => {
    const cmd = notifyCommand(platform, title, body, opts);
    if (!cmd) return;
    try {
      const env: Record<string, string | undefined> = cmd.stdin !== undefined ? { PATH: '/usr/bin:/bin' } : { ...process.env, ...(cmd.env ?? {}) };
      const child = spawnFn(cmd.file, cmd.args, { env: env as unknown as NodeJS.ProcessEnv, windowsHide: true, stdio: [cmd.stdin !== undefined ? 'pipe' : 'ignore', 'ignore', 'ignore'] });
      child.on('error', () => undefined);
      if (cmd.stdin !== undefined) { child.stdin?.on('error', () => undefined); child.stdin?.end(cmd.stdin); }
      const timer = setTimeout(() => { try { child.kill('SIGKILL'); } catch { /* gone */ } }, 10_000);
      timer.unref();
      child.on('close', () => clearTimeout(timer));
      child.unref();
    } catch {
      // Not fatal: the alert is still on stderr and in alerts.jsonl.
    }
  };
}

/**
 * Lets through at most one notification per key per `perKeyMs`, and at most
 * `perWindow` in any `windowMs`, so a burst of alerts is one popup, not fifty.
 */
export function throttle(o: { perKeyMs?: number; windowMs?: number; perWindow?: number; now?: () => number } = {}): (key: string) => boolean {
  const perKeyMs = o.perKeyMs ?? 60_000;
  const windowMs = o.windowMs ?? 60_000;
  const perWindow = o.perWindow ?? 5;
  const now = o.now ?? (() => Date.now());
  const lastByKey = new Map<string, number>();
  const recent: number[] = [];
  return (key) => {
    const t = now();
    while (recent.length > 0 && t - (recent[0] ?? 0) >= windowMs) recent.shift();
    const last = lastByKey.get(key);
    if (last !== undefined && t - last < perKeyMs) return false;
    if (recent.length >= perWindow) return false;
    lastByKey.set(key, t);
    recent.push(t);
    return true;
  };
}
