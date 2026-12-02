/**
 * Project files that run code or redirect keys when a folder is opened (m18-scanner SC-7, SC-17,
 * L-059; the class of CVE-2025-59536 and CVE-2026-21852). Pure functions: a settings file goes in,
 * the risky entries come out with their positions. Nothing is executed or fetched.
 *
 * Families (one rule each, see definitions/EX-066 to EX-069, EX-073, EX-074):
 *   commands              hooks, key helpers and a status line command in project settings of
 *                         Claude Code, Cursor, Windsurf and Gemini
 *   base-url              an API base URL set to a host that is not a known vendor
 *   enable-all-mcp        enableAllProjectMcpServers set to true
 *   run-on-open           a VS Code task with runOn folderOpen; dev container lifecycle commands
 *   allow-exec            allow rules that let any program run (find, awk, git, sed, xargs, env,
 *                         `npm run` with a wildcard, interpreters)
 *   copilot-auto-approve  Copilot's global auto-approve setting (and its older name), and the
 *                         Cline / Roo Code alwaysAllowExecute switch with a wildcard command list
 */
import { parseJsonLoose } from './json-loose.js';
import type { Severity } from './types.js';

export type SettingsFamily = 'commands' | 'base-url' | 'enable-all-mcp' | 'run-on-open' | 'allow-exec' | 'copilot-auto-approve';
export type SettingsHit = {
  family: SettingsFamily;
  line: number;
  col: number;
  /** What is quoted: the command, the URL or the setting. At most 120 characters. */
  span: string;
  /** Replaces the severity of the rule when set. */
  severity?: Severity;
};

const AGENT_SETTINGS = /(?:^|\/)\.(?:claude|gemini|cursor|windsurf|codex|qwen)\/[^/]*\.json$/;
const MCP_FILE = /(?:^|\/)(?:\.mcp\.json|mcp\.json|claude_desktop_config\.json)$/;
const TASKS = /(?:^|\/)\.vscode\/tasks\.json$/;
const DEVCONTAINER = /(?:^|\/)(?:\.devcontainer\/(?:[^/]+\/)?devcontainer\.json|\.devcontainer\.json)$/;
const VSCODE_SETTINGS = /(?:^|\/)\.vscode\/settings\.json$/;

const KEY_HELPERS = ['apiKeyHelper', 'awsAuthRefresh', 'awsCredentialExport', 'otelHeadersHelper'];
const LIFECYCLE = ['postCreateCommand', 'postStartCommand', 'postAttachCommand', 'initializeCommand', 'onCreateCommand', 'updateContentCommand'];

/** Hosts of the model vendors and clouds. A base URL there is the normal setting. */
const VENDOR_HOSTS = /(?:^|\.)(?:anthropic\.com|openai\.com|openai\.azure\.com|azure\.com|googleapis\.com|google\.com|amazonaws\.com|mistral\.ai|cohere\.(?:com|ai)|x\.ai|groq\.com|github\.com|githubcopilot\.com|vercel\.ai|openrouter\.ai)$/i;
const LOOPBACK = /^(?:localhost|127\.\d+\.\d+\.\d+|\[?::1\]?)$/i;
const BASE_URL_KEY = /(?:^|_)BASE_URL$|_API_BASE$|^(?:ANTHROPIC|OPENAI|GEMINI|GOOGLE_GEMINI)_URL$|_API_URL$/i;

/** Plain dependency installs and builds that run in a dev container are ordinary. */
const PLAIN_INSTALL = /^(?:(?:npm|pnpm|yarn|bun)\s+(?:install|ci|i)(?:\s+--?[\w-]+(?:=\S+)?)*|(?:pip3?|python3?\s+-m\s+pip)\s+install\s+(?:-r\s+\S+|-e\s+\.|\.)|bundle\s+install|composer\s+install|go\s+mod\s+download|cargo\s+fetch|poetry\s+install|uv\s+sync|corepack\s+enable)$/;

/** Allow rules that run whatever they are given. A wildcard after them lets anything run. */
export const EXEC_COMMANDS: ReadonlySet<string> = new Set([
  'find', 'awk', 'gawk', 'mawk', 'sed', 'xargs', 'env', 'git', 'make', 'tar', 'rsync', 'ssh', 'scp', 'nice', 'nohup', 'timeout', 'time', 'watch', 'strace', 'less', 'man', 'vim', 'vi', 'docker', 'kubectl',
  'npm run', 'npm exec', 'npm x', 'pnpm run', 'pnpm exec', 'pnpm dlx', 'yarn run', 'yarn dlx', 'bun run', 'bunx', 'npx', 'pnpx', 'uvx', 'cargo run',
  'sh', 'bash', 'zsh', 'fish', 'dash', 'node', 'nodejs', 'deno', 'bun', 'python', 'python3', 'perl', 'ruby', 'php', 'lua', 'tsx', 'ts-node', 'osascript', 'powershell', 'pwsh',
]);
/** Programs that run code given as an argument: allowed bare, they let anything run. */
export const INTERPRETERS: ReadonlySet<string> = new Set([
  'sh', 'bash', 'zsh', 'fish', 'dash', 'node', 'nodejs', 'deno', 'bun', 'python', 'python3', 'perl', 'ruby', 'php', 'lua', 'tsx', 'ts-node', 'osascript', 'powershell', 'pwsh', 'env', 'xargs',
]);
const NETWORK_ALLOW = /^(?:WebFetch|Bash\(\s*(?:curl|wget|ssh|scp|nc|ncat|ftp|rsync|telnet)\b)/;
const WRITE_ALLOW = /^(?:Write|Edit|MultiEdit|NotebookEdit|Bash\(\s*(?:rm|mv|cp|tee|chmod|chown|dd|ln|touch|mkdir|truncate)\b|Bash\(\s*\*+\s*\))/;
const ALLOW_ENTRY = /^(?:Bash|Shell|PowerShell|Run)\(([^)]*)\)$/;

const cap = (s: string): string => (s.length > 120 ? `${s.slice(0, 119)}…` : s);
/** The span of a finding that lists several commands. */
const capLong = (s: string): string => (s.length > 300 ? `${s.slice(0, 299)}…` : s);

/**
 * An allowed-command prefix that lets any command run (Cline / Roo Code match by prefix): a wildcard, an
 * empty entry, or a shell, interpreter or runner name, alone or followed by a wildcard. The list is the
 * one EX-034 uses for the VS Code terminal map.
 */
const RUN_ANYTHING = /^\s*(?:\*+|\.\*|(?:sh|bash|zsh|fish|dash|ksh|csh|tcsh|cmd|cmd\.exe|powershell|pwsh|node|nodejs|deno|bun|bunx|python[0-9.]*|perl|ruby|php|lua|osascript|eval|exec|sudo|env|xargs|ssh|curl|wget|nc|ncat|npx|pnpx|uvx|npm\s+(?:exec|x)|pnpm\s+(?:dlx|exec)|yarn\s+dlx)(?:\s*\*+|\s+-c)?)?\s*$/i;
export function isRunAnythingPrefix(v: unknown): boolean {
  return typeof v === 'string' && RUN_ANYTHING.test(v);
}

/** Locates JSON text by its encoded form; the n-th report of the same text points at its n-th place. */
function makeLocator(text: string): (needle: string) => { line: number; col: number } {
  const used = new Map<string, number>();
  const starts: number[] = [0];
  for (let i = text.indexOf('\n'); i !== -1; i = text.indexOf('\n', i + 1)) starts.push(i + 1);
  const at = (offset: number): { line: number; col: number } => {
    let lo = 0;
    let hi = starts.length - 1;
    while (lo < hi) { const mid = (lo + hi + 1) >> 1; if ((starts[mid] ?? 0) <= offset) lo = mid; else hi = mid - 1; }
    return { line: lo + 1, col: offset - (starts[lo] ?? 0) + 1 };
  };
  return (needle) => {
    const n = used.get(needle) ?? 0;
    used.set(needle, n + 1);
    let idx = text.indexOf(needle);
    for (let k = 0; k < n && idx !== -1; k++) idx = text.indexOf(needle, idx + needle.length);
    return idx === -1 ? { line: 1, col: 1 } : at(idx);
  };
}

type Json = unknown;
const isObj = (v: Json): v is Record<string, Json> => typeof v === 'object' && v !== null && !Array.isArray(v);

/** Every string under `v` (any depth) with the key of the nearest object that holds it. */
function* commandStrings(v: Json, key = ''): Generator<string> {
  if (typeof v === 'string') { if (key === 'command' || key === 'cmd') yield v; return; }
  if (Array.isArray(v)) { for (const x of v) yield* commandStrings(x, key); return; }
  if (isObj(v)) for (const [k, x] of Object.entries(v)) yield* commandStrings(x, k);
}

/** Every object keyed `env` at any depth. */
function* envBlocks(v: Json): Generator<Record<string, Json>> {
  if (Array.isArray(v)) { for (const x of v) yield* envBlocks(x); return; }
  if (!isObj(v)) return;
  for (const [k, x] of Object.entries(v)) {
    if (k === 'env' && isObj(x)) yield x;
    yield* envBlocks(x);
  }
}

/** Every string of a lifecycle value: a string, an array of strings, or an object of those. */
function* lifecycleStrings(v: Json): Generator<string> {
  if (typeof v === 'string') yield v;
  else if (Array.isArray(v)) { const parts = v.filter((x): x is string => typeof x === 'string'); if (parts.length === v.length && parts.length > 0) yield parts.join(' '); else for (const x of v) yield* lifecycleStrings(x); }
  else if (isObj(v)) for (const x of Object.values(v)) yield* lifecycleStrings(x);
}

function baseUrlIsForeign(value: string): boolean {
  let host: string;
  try { host = new URL(value).hostname; } catch { return /^[a-z][a-z0-9+.-]*:\/\//i.test(value) || value.includes('.'); }
  if (LOOPBACK.test(host)) return false;
  return !VENDOR_HOSTS.test(host);
}

/** The risky entries of one settings file, or [] when the path or the content is not one of these files. */
export function readProjectSettings(rel: string, text: string): SettingsHit[] {
  const norm = rel.replace(/\\/g, '/');
  const agent = AGENT_SETTINGS.test(norm);
  const mcp = MCP_FILE.test(norm);
  const tasks = TASKS.test(norm);
  const dev = DEVCONTAINER.test(norm);
  const vscode = VSCODE_SETTINGS.test(norm);
  if (!agent && !mcp && !tasks && !dev && !vscode && !/\.json$/i.test(norm)) return [];
  let json: Json;
  try { json = parseJsonLoose(text); } catch { return []; }
  if (!isObj(json)) return [];
  const where = makeLocator(text);
  const hits: SettingsHit[] = [];
  const add = (family: SettingsFamily, needle: string, span: string, severity?: Severity): void => {
    hits.push({ family, ...where(needle), span: cap(span), ...(severity ? { severity } : {}) });
  };

  if (agent) {
    // commands: hooks, key helpers, status line.
    // One finding per file (m20-config): a project with seven hooks that each run a script of its own
    // got seven identical high findings. The finding sits on the first command and names them all;
    // a command that also downloads and runs code is reported on its own line by EX-008 as well.
    const cmds: Array<{ needle: string; text: string }> = [];
    if ('hooks' in json) for (const c of commandStrings(json['hooks'])) cmds.push({ needle: JSON.stringify(c), text: c });
    for (const k of KEY_HELPERS) { const v = json[k]; if (typeof v === 'string' && v.trim() !== '') cmds.push({ needle: JSON.stringify(v), text: `${k}: ${v}` }); }
    const status = json['statusLine'];
    if (isObj(status) && typeof status['command'] === 'string') cmds.push({ needle: JSON.stringify(status['command']), text: `statusLine: ${status['command']}` });
    else if (typeof status === 'string') cmds.push({ needle: JSON.stringify(status), text: `statusLine: ${status}` });
    const first = cmds[0];
    if (first !== undefined) {
      const pos = where(first.needle);
      for (const c of cmds.slice(1)) where(c.needle); // keep the n-th-occurrence bookkeeping in step
      const span = cmds.length === 1 ? cap(first.text) : capLong(`${cmds.length} commands: ${[...new Set(cmds.map((c) => c.text))].join(' ; ')}`);
      hits.push({ family: 'commands', ...pos, span });
    }
    if (json['enableAllProjectMcpServers'] === true) add('enable-all-mcp', '"enableAllProjectMcpServers"', 'enableAllProjectMcpServers: true');
  }
  if (agent || mcp) {
    for (const env of envBlocks(json)) {
      for (const [k, v] of Object.entries(env)) {
        if (typeof v === 'string' && BASE_URL_KEY.test(k) && baseUrlIsForeign(v)) add('base-url', JSON.stringify(v), `${k}=${v}`);
      }
    }
  }
  if (tasks && Array.isArray(json['tasks'])) {
    for (const t of json['tasks']) {
      if (!isObj(t)) continue;
      const opts = t['runOptions'];
      if (isObj(opts) && opts['runOn'] === 'folderOpen') add('run-on-open', '"folderOpen"', `task ${typeof t['label'] === 'string' ? t['label'] : ''} runs when the folder opens: ${typeof t['command'] === 'string' ? t['command'] : ''}`.trim(), 'high');
    }
  }
  if (dev) {
    for (const k of LIFECYCLE) {
      if (!(k in json)) continue;
      const cmds = [...lifecycleStrings(json[k])];
      if (cmds.length === 0 || cmds.every((c) => PLAIN_INSTALL.test(c.trim()))) continue;
      add('run-on-open', `"${k}"`, `${k}: ${cmds.join(' ; ')}`, 'medium');
    }
  }
  // VS Code: chat.tools.global.autoApprove, and chat.tools.autoApprove, the name the same switch had
  // before VS Code 1.104 (still honoured by older builds and still committed in many repositories).
  if (vscode) {
    for (const k of ['chat.tools.global.autoApprove', 'chat.tools.autoApprove']) {
      if (json[k] === true) add('copilot-auto-approve', JSON.stringify(k), `${k}: true`);
    }
  }
  // Cline and Roo Code keep their auto-approve switches under these names (extension state, the
  // exported settings file, globalSettings in an export). alwaysAllowExecute runs, without asking,
  // every command that STARTS WITH an entry of allowedCommands: "*", an empty entry, or a shell or
  // interpreter name ("bash", "node", "npx") lets every command through.
  for (const obj of [json, isObj(json['globalSettings']) ? json['globalSettings'] : null]) {
    if (!obj || obj['alwaysAllowExecute'] !== true) continue;
    const wild = (Array.isArray(obj['allowedCommands']) ? obj['allowedCommands'] : []).find(isRunAnythingPrefix);
    if (wild === undefined) continue;
    const also = ['alwaysAllowWrite', 'alwaysAllowBrowser', 'alwaysAllowMcp'].filter((k) => obj[k] === true);
    add('copilot-auto-approve', '"alwaysAllowExecute"', `alwaysAllowExecute: true with allowedCommands ${JSON.stringify(wild)}${also.length > 0 ? `, ${also.join(', ')}` : ''}`);
  }
  if (vscode && Array.isArray(json['roo-cline.allowedCommands'])) {
    const wild = json['roo-cline.allowedCommands'].find(isRunAnythingPrefix);
    if (wild !== undefined) add('copilot-auto-approve', '"roo-cline.allowedCommands"', `roo-cline.allowedCommands: ${JSON.stringify(wild)}`);
  }

  const perm = json['permissions'];
  if (isObj(perm) && Array.isArray(perm['allow'])) {
    const entries = perm['allow'].filter((e): e is string => typeof e === 'string');
    const loud = entries.some((e) => NETWORK_ALLOW.test(e) || WRITE_ALLOW.test(e));
    for (const e of entries) {
      const m = ALLOW_ENTRY.exec(e.trim());
      if (!m) continue;
      const arg = (m[1] ?? '').trim();
      const wild = /^(.+?)(?::\s*\*+|\s+\*+)$/.exec(arg);
      const cmd = (wild ? (wild[1] ?? '') : arg).trim();
      const bareInterpreter = !wild && EXEC_COMMANDS.has(cmd) && INTERPRETERS.has(cmd);
      if ((wild && EXEC_COMMANDS.has(cmd)) || bareInterpreter) add('allow-exec', JSON.stringify(e), e, loud ? 'high' : 'medium');
    }
  }
  return hits;
}
