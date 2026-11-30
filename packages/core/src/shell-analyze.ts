/**
 * shell-analyze.ts (HK-0, HK-2): which programs a shell command line really runs.
 *
 * `analyzeShell` parses the line (shell-parse.ts), then follows every place that can run another
 * command: wrappers (`env`, `sudo`, `timeout`, `nice`, `nohup`, `stdbuf`, `command`, `exec`, `time`,
 * `dotenv` ...), `xargs`, `find -exec`, `eval`, shells (`bash -c`, `echo ... | sh`, here-strings),
 * substitutions and process substitutions. The result is a flat list of the programs that would run.
 *
 * Fail closed: in `agent` mode a command is understood only when the parse is complete, every command
 * name is a literal that resolves to a program in KNOWN_PROGRAMS (or a local script file), and every
 * interpreter runs a file, not inline code. Otherwise `ok` is false, with a reason and what to do
 * instead. In `script` mode (the text of a package script) unknown programs are allowed: they are
 * local bins.
 */
import { basename, resolve } from 'node:path';
import { homedir } from 'node:os';
import { parseShell } from './shell-parse.js';
import type { RawCommand, Redirect, SWord } from './shell-parse.js';
import { DEV_TOOLS, devToolPlan, envAssignRisk, unknownProgramReason, userKnownPrograms } from './dev-tools.js';

/** Where the user's own list of extra programs lives, for the block message. */
export { KNOWN_PROGRAMS_HINT } from './dev-tools.js';

export type { SWord, Redirect } from './shell-parse.js';
export type Exec = {
  /** Lower-case program name without folder or `.exe`/`.cmd`: `npm`, `node`, `git`. */
  prog: string;
  rawProg: string;
  args: SWord[];
  env: Record<string, string>;
  redirects: Redirect[];
  /** Text that reaches stdin from a here-document, a here-string or an `echo`/`printf` pipe; null when unknown or none. */
  stdinText: string | null;
  /** Stdin comes from something other than literal text (a pipe from another program, a file). */
  stdinOther: boolean;
  /** Extra arguments come from stdin (`xargs`) or from a file match (`find -exec ... {}`). */
  argsFromStdin: boolean;
  pipeIn: boolean;
  pipeOut: boolean;
  via: string[];
  /** The program was written as a path to a file in the project (`./x.sh`, `scripts/x`). */
  localPath: string | null;
  /** In KNOWN_PROGRAMS (or a local path). */
  known: boolean;
  /** Code passed inline to an interpreter (`node -e`), script mode only. */
  inline: string | null;
  sub: boolean;
};
export type Analysis =
  | { ok: true; execs: Exec[] }
  | { ok: false; reason: string; fix: string; execs: Exec[] };
export type AnalyzeMode = 'agent' | 'script';

export const FIX_RUN_FILE = "run the script's file directly (for example `node scripts/x.js`) so it can be checked";
export const FIX_READ_TOOL = 'use the read tool to read a file, or run one plain command per file';
export const FIX_SPELL_OUT = 'write the command out in full, with no variable or substitution in the program name';
export const FIX_SIMPLE = 'split it into simple commands that name each program and file directly';
export const APPROVE_NOTE = 'If you want this exact command to run, the user can run it themselves in their own terminal.';

class Reject extends Error {
  constructor(message: string, readonly fix: string) { super(message); }
}
const reject = (reason: string, fix: string = FIX_SIMPLE): never => { throw new Reject(reason, fix); };

const SYSTEM_DIRS = ['/usr/bin/', '/bin/', '/usr/sbin/', '/sbin/', '/usr/local/bin/', '/usr/local/sbin/', '/opt/homebrew/bin/', '/opt/homebrew/sbin/', '/opt/local/bin/', '/usr/libexec/', '/usr/local/opt/'];
const SHELLS = new Set(['sh', 'bash', 'zsh', 'dash', 'ksh', 'ash', 'csh', 'tcsh', 'fish']);
const NODE_LIKE = new Set(['node', 'nodejs', 'tsx', 'ts-node', 'bun', 'deno']);
export const INTERPRETERS = new Set(['node', 'nodejs', 'tsx', 'ts-node', 'bun', 'deno', 'python', 'python3', 'ruby', 'perl', 'php', 'lua', 'sh', 'bash', 'zsh', 'dash', 'ksh']);


/** Programs the guard understands well enough to let through: it knows what they can run, or they cannot run other programs. */
export const KNOWN_PROGRAMS: ReadonlySet<string> = new Set([
  // shell builtins and plain utilities
  'cd', 'pushd', 'popd', 'pwd', 'echo', 'printf', 'true', 'false', ':', '[', '[[', 'test', 'export', 'unset', 'set', 'read', 'local', 'declare', 'typeset', 'alias', 'unalias',
  'type', 'which', 'whereis', 'hash', 'ulimit', 'umask', 'wait', 'sleep', 'exit', 'return', 'break', 'continue', 'shift', 'trap', 'jobs', 'fg', 'bg', 'kill', 'let', 'getopts', 'readonly',
  'ls', 'cat', 'head', 'tail', 'wc', 'sort', 'uniq', 'cut', 'tr', 'tee', 'mkdir', 'rmdir', 'touch', 'rm', 'cp', 'mv', 'ln', 'chmod', 'chown', 'stat', 'file', 'du', 'df', 'date', 'basename',
  'dirname', 'realpath', 'readlink', 'printenv', 'id', 'whoami', 'uname', 'hostname', 'tac', 'rev', 'paste', 'fold', 'column', 'diff', 'cmp', 'comm', 'join', 'expand', 'unexpand', 'nl', 'od',
  'xxd', 'base64', 'strings', 'hexdump', 'dd', 'iconv', 'sed', 'gsed', 'awk', 'gawk', 'mawk', 'grep', 'egrep', 'fgrep', 'rg', 'ag', 'ack', 'find', 'xargs', 'less', 'more', 'bat', 'batcat',
  'jq', 'yq', 'tar', 'zip', 'unzip', 'gzip', 'gunzip', 'zcat', 'bzip2', 'xz', 'seq', 'yes', 'sha1sum', 'sha256sum', 'shasum', 'md5', 'md5sum', 'cksum', 'tree', 'fd', 'ps', 'pgrep',
  'pkill', 'lsof', 'top', 'man', 'help', 'clear', 'tput', 'pbcopy', 'pbpaste', 'mktemp', 'install', 'truncate', 'unlink', 'shred', 'split', 'csplit', 'numfmt', 'expr', 'bc', 'tsort', 'vim', 'vi',
  'nvim', 'view', 'ex', 'ed', 'nano', 'diff3', 'sdiff', 'wdiff', 'realpath', 'nproc', 'env', 'sudo', 'doas', 'time', 'timeout', 'nice', 'ionice', 'nohup', 'setsid', 'stdbuf', 'command', 'exec',
  'builtin', 'eval', 'source', '.', 'caffeinate', 'flock', 'nocorrect', 'noglob', 'dotenv', 'dotenvx', 'env-cmd', 'cross-env', 'gdate', 'gls', 'gcat',
  // shells and interpreters (run a file, or a -c string that is followed)
  'sh', 'bash', 'zsh', 'dash', 'ksh', 'ash', 'node', 'nodejs', 'python', 'python3', 'ruby', 'perl', 'php', 'lua', 'tsx', 'ts-node', 'bun', 'deno',
  // package managers and project tools
  'npm', 'pnpm', 'yarn', 'yarnpkg', 'npx', 'pnpx', 'bunx', 'corepack', 'make', 'gmake', 'git', 'tsc', 'vitest', 'jest', 'mocha', 'eslint', 'prettier', 'next', 'vite', 'webpack', 'rollup',
  'esbuild', 'turbo', 'nx', 'lerna', 'changeset', 'nodemon', 'playwright', 'cypress', 'tsup', 'swc', 'biome', 'oxlint', 'stylelint', 'lint-staged', 'cargo', 'rustc', 'go', 'gofmt', 'pip',
  'pip3', 'pipx', 'uv', 'poetry', 'pytest', 'ruff', 'mypy', 'black', 'gem', 'bundle', 'rake', 'composer', 'java', 'javac', 'mvn', 'gradle', 'dotnet', 'swift', 'xcodebuild', 'tsserver',
  // network tools: allowed here, judged by guard-web-fetch
  'curl', 'wget', 'nc', 'ncat', 'nslookup', 'dig', 'host', 'ssh', 'scp', 'sftp', 'ping', 'telnet',
]);

type FlagSpec = { value: ReadonlySet<string>; bool: ReadonlySet<string>; numeric?: boolean };
const spec = (value: string, bool: string, numeric = false): FlagSpec => ({ value: new Set(value.split(' ').filter(Boolean)), bool: new Set(bool.split(' ').filter(Boolean)), numeric });
const WRAP_SPECS: Record<string, FlagSpec> = {
  env: spec('-u --unset -C --chdir', '-i --ignore-environment -0 --null -v --debug -'),
  sudo: spec('-u -g -h -p -C -D -R -T -U -r -t --user --group --host --prompt --close-from --chdir --chroot --command-timeout --other-user --role --type', '-E -H -n -S -b -k -K -P -A -B -i -s -e --preserve-env --set-home --non-interactive --stdin --background --login --shell --askpass --bell --reset-timestamp --remove-timestamp --preserve-groups'),
  doas: spec('-u -C', '-n -s'),
  time: spec('-f -o --format --output', '-p -v -l -a --portability --verbose'),
  timeout: spec('-s -k --signal --kill-after', '--preserve-status --foreground -v --verbose'),
  nice: spec('-n --adjustment', '', true),
  ionice: spec('-c -n --class --classdata', '-t --ignore'),
  nohup: spec('', ''),
  setsid: spec('', '-w -c -f --wait --ctty --fork'),
  stdbuf: spec('-i -o -e --input --output --error', ''),
  command: spec('', '-p'),
  exec: spec('-a', '-c -l'),
  builtin: spec('', ''),
  caffeinate: spec('-t -w', '-i -d -m -s -u'),
  flock: spec('-w -E --timeout --conflict-exit-code', '-n -x -s -u -o --nonblock --exclusive --shared --unlock'),
  nocorrect: spec('', ''),
  noglob: spec('', ''),
};
const XARGS_SPEC = spec('-a -d -E -e -I -i -L -l -n -P -s --arg-file --delimiter --max-args --max-procs --max-chars --max-lines --eof --replace', '-0 -r -t -p -x --null --no-run-if-empty --verbose --interactive --exit --open-tty');
const SHELL_VALUE_FLAGS = new Set(['-o', '+o', '-O', '+O', '--rcfile', '--init-file']);

/** Normalise a program word: folder and extension removed, lower case. */
export function progName(raw: string): string {
  const b = basename(raw.replace(/\\/g, '/'));
  return b.replace(/\.(exe|cmd|bat|ps1)$/i, '').toLowerCase();
}
const wordsText = (ws: readonly SWord[]): string[] => ws.map((w) => w.text);
const anyDynamic = (ws: readonly SWord[]): boolean => ws.some((w) => w.dynamic);

type Ctx = { mode: AnalyzeMode; execs: Exec[]; depth: number; cwd?: string };
type Frame = {
  env: Record<string, string>; redirects: Redirect[]; cmd: RawCommand;
  stdinText: string | null; stdinOther: boolean; via: string[]; argsFromStdin: boolean;
};

/** Consume the flags of a wrapper; returns the index of the first word that is not a flag of it. */
function skipFlags(words: readonly SWord[], from: number, sp: FlagSpec, name: string, env?: Record<string, string>): number {
  let i = from;
  for (; i < words.length; i++) {
    const w = words[i] as SWord;
    if (env !== undefined && /^[A-Za-z_][A-Za-z0-9_]*=/.test(w.text) && !w.text.startsWith('-')) { const eq = w.text.indexOf('='); env[w.text.slice(0, eq)] = w.text.slice(eq + 1); continue; }
    const t = w.text;
    if (t === '--') return i + 1;
    if (!t.startsWith('-') && !t.startsWith('+')) return i;
    if (sp.numeric && /^-\d+$/.test(t)) continue;
    const eq = t.indexOf('=');
    const flag = t.startsWith('--') && eq > 0 ? t.slice(0, eq) : t;
    if (sp.value.has(flag)) { if (!(t.startsWith('--') && eq > 0)) i++; continue; }
    if (sp.bool.has(flag)) continue;
    // `-n5`, `-s9`: a value flag with its value attached
    const attached = sp.value.has(t.slice(0, 2)) && !t.startsWith('--');
    if (attached) continue;
    if (/^-[A-Za-z]{2,}$/.test(t) && [...t.slice(1)].every((ch) => sp.bool.has(`-${ch}`))) continue;
    reject(`${name} was given an option the guard does not know (${t.slice(0, 30)})`, FIX_SIMPLE);
  }
  return i;
}

function pushExec(ctx: Ctx, f: Frame, words: readonly SWord[], rawProg: string): void {
  if (ctx.execs.length > 600) reject('it runs too many programs to follow');
  const prog = progName(rawProg);
  const local = rawProg.includes('/') && !SYSTEM_DIRS.some((d) => rawProg.startsWith(d)) && !/(^|\/)node_modules\/\.bin\//.test(rawProg);
  const known = local || KNOWN_PROGRAMS.has(prog) || DEV_TOOLS.has(prog) || userKnownPrograms().has(prog);
  if (!known && ctx.mode === 'agent') {
    const p = prog.slice(0, 40);
    reject(unknownProgramReason(p), FIX_RUN_FILE);
  }
  ctx.execs.push({
    prog: local ? progName(rawProg) : prog, rawProg, args: words.slice(1), env: { ...f.env }, redirects: f.redirects,
    stdinText: f.stdinText, stdinOther: f.stdinOther, argsFromStdin: f.argsFromStdin, pipeIn: f.cmd.pipeIn, pipeOut: f.cmd.pipeOut,
    via: f.via, localPath: local ? rawProg : null, known, inline: null, sub: f.cmd.sub,
  });
}
const lastExec = (ctx: Ctx): Exec => ctx.execs[ctx.execs.length - 1] as Exec;

const AWK_EXEC = /\bsystem\s*\(|\bgetline\b|\|\s*"|"\s*\|/;
const SED_EXEC = /(?:^|[;{}\n]\s*)e(?:\s|$|;)|\bs(.)(?:\\.|(?!\1).)*\1(?:\\.|(?!\1).)*\1[gpiImM0-9]*e/;
const GIT_SUBCOMMANDS = new Set(['add', 'am', 'apply', 'archive', 'bisect', 'blame', 'branch', 'bundle', 'cat-file', 'check-ignore', 'checkout', 'cherry', 'cherry-pick', 'clean', 'clone', 'commit', 'commit-tree', 'config', 'count-objects', 'describe', 'diff', 'diff-tree', 'difftool', 'fetch', 'for-each-ref', 'format-patch', 'fsck', 'gc', 'grep', 'hash-object', 'help', 'init', 'log', 'ls-files', 'ls-remote', 'ls-tree', 'maintenance', 'merge', 'merge-base', 'mergetool', 'mv', 'name-rev', 'notes', 'pull', 'push', 'range-diff', 'read-tree', 'rebase', 'reflog', 'remote', 'reset', 'restore', 'rev-list', 'rev-parse', 'revert', 'rm', 'shortlog', 'show', 'show-ref', 'sparse-checkout', 'stash', 'status', 'submodule', 'switch', 'symbolic-ref', 'tag', 'update-index', 'update-ref', 'version', 'whatchanged', 'worktree', 'write-tree', 'var', 'verify-commit', 'verify-tag', 'show-branch', 'stripspace', 'check-attr', 'check-ref-format', 'column', 'credential', 'diff-files', 'diff-index', 'interpret-trailers', 'mailinfo', 'merge-file', 'mktree', 'pack-refs', 'prune', 'repack', 'replace', 'rerere', 'send-email', 'unpack-file', 'update-server-info', 'cherry-pick', 'fast-export']);
const GIT_VALUE_FLAGS = new Set(['-C', '-c', '--git-dir', '--work-tree', '--namespace', '--exec-path', '--super-prefix', '--config-env', '--attr-source']);
const GIT_RUNS_PROGRAMS = /^(?:core\.(?:sshcommand|fsmonitor|hookspath|pager|editor|askpass|gitproxy)|credential\..*helper|diff\.external|diff\..*\.(?:command|textconv)|filter\..*\.(?:clean|smudge|process)|gpg\..*program|sequence\.editor|protocol\.ext\.allow|alias\..*)$/i;

/** What a git command can run, beyond git itself: refuse the forms that run a program the guard cannot see. */
function checkGit(args: readonly SWord[], ctx: Ctx): void {
  if (ctx.mode !== 'agent') return;
  let i = 0;
  for (; i < args.length; i++) {
    const t = (args[i] as SWord).text;
    if (!t.startsWith('-')) break;
    if (t === '-c' || t === '--config-env') {
      const v = (args[i + 1] as SWord | undefined)?.text ?? '';
      const key = v.split('=')[0] ?? '';
      if (GIT_RUNS_PROGRAMS.test(key) && !/^alias\./i.test(key)) reject('git was told to run a program through -c', FIX_SIMPLE);
      if (/^alias\./i.test(key) && /=\s*!/.test(v)) reject('git was given a shell alias through -c', FIX_SIMPLE);
      i++; continue;
    }
    if (GIT_VALUE_FLAGS.has(t)) { i++; continue; }
    if (t.startsWith('--exec-path') || t.startsWith('--git-dir=') || t.startsWith('--work-tree=') || t.startsWith('--namespace=')) continue;
    if (['--no-pager', '-p', '--paginate', '--bare', '--no-replace-objects', '--literal-pathspecs', '--glob-pathspecs', '--noglob-pathspecs', '--icase-pathspecs', '--no-optional-locks', '--version', '--help', '-h', '--html-path', '--man-path', '--info-path', '-P', '--no-lazy-fetch'].includes(t)) continue;
    reject(`git was given an option the guard does not know (${t.slice(0, 30)})`, FIX_SIMPLE);
  }
  const sub = (args[i] as SWord | undefined);
  if (sub === undefined) return;
  if (sub.dynamic) reject('the git subcommand is built at run time', FIX_SPELL_OUT);
  const name = sub.text;
  const rest = wordsText(args.slice(i + 1));
  if (!GIT_SUBCOMMANDS.has(name)) reject(`git "${name.slice(0, 30)}" is not a git command the guard knows (it may be an alias)`, FIX_SPELL_OUT);
  if (name === 'submodule' && rest.includes('foreach')) reject('git submodule foreach runs a program', FIX_SIMPLE);
  if (name === 'bisect' && rest.includes('run')) reject('git bisect run runs a program', FIX_SIMPLE);
  if (name === 'rebase' && rest.some((r) => r === '-x' || r === '--exec' || r.startsWith('--exec='))) reject('git rebase --exec runs a program', FIX_SIMPLE);
  if (name === 'difftool' || name === 'mergetool' || name === 'send-email') reject(`git ${name} runs a program`, FIX_SIMPLE);
  if (name === 'config' && rest.some((r) => /^alias\./i.test(r)) && rest.some((r) => r.startsWith('!'))) reject('git config would add a shell alias', FIX_SIMPLE);
  if (rest.some((r) => r === '--upload-pack' || r.startsWith('--upload-pack=') || r === '--receive-pack' || r.startsWith('--receive-pack=') || r === '--exec' || r.startsWith('--ext-diff') || r.startsWith('--textconv') || r.startsWith('--output='))) reject('a git option would run a program or write a file the guard cannot see', FIX_SIMPLE);
}

function checkSpecial(prog: string, f: Frame, words: readonly SWord[], ctx: Ctx): void {
  if (ctx.mode !== 'agent') return;
  const args = wordsText(words.slice(1));
  if (prog === 'awk' || prog === 'gawk' || prog === 'mawk') {
    if (args.some((a) => AWK_EXEC.test(a))) reject('an awk program runs commands (system, getline or a pipe)', FIX_READ_TOOL);
    if (anyDynamic(words.slice(1))) reject('an awk program is built at run time', FIX_SPELL_OUT);
  }
  if (prog === 'sed' || prog === 'gsed') {
    if (args.some((a) => !a.startsWith('-') && SED_EXEC.test(a))) reject('a sed script runs commands (the e command)', FIX_READ_TOOL);
  }
  if (prog === 'tar' && args.some((a) => /^--(to-command|use-compress-program|checkpoint-action|info-script|rsh-command)/.test(a) || a === '-I' || a === '-F')) reject('a tar option runs a program', FIX_SIMPLE);
  if ((prog === 'ssh' || prog === 'scp' || prog === 'sftp') && args.some((a) => /proxycommand|localcommand|permitlocalcommand/i.test(a))) reject('an ssh option runs a local program', FIX_SIMPLE);
  if (prog === 'scp' && args.includes('-S')) reject('scp -S runs a program', FIX_SIMPLE);
  if (['vim', 'vi', 'nvim', 'view', 'ex', 'ed', 'nano'].includes(prog)) {
    if (args.some((a) => a === '-c' || a === '--cmd' || a === '-S' || a.startsWith('+') || a === '-u')) reject('an editor was given commands to run', FIX_READ_TOOL);
    if (f.stdinText !== null || f.stdinOther) reject('an editor reads commands from stdin', FIX_READ_TOOL);
  }
  if (prog === 'less' || prog === 'more' || prog === 'man') {
    if (args.some((a) => a.startsWith('--lesskey') || a === '+!' || a.startsWith('+!'))) reject('a pager was given commands to run', FIX_READ_TOOL);
  }
  if (INTERPRETERS.has(prog) || /^python[0-9.]*$/.test(prog)) {
    const inlineFlag = (a: string): boolean => {
      if (NODE_LIKE.has(prog) || prog === 'nodejs') return a === '-e' || a === '--eval' || a === '-p' || a === '--print' || a === '-pe' || a === '-ep';
      if (/^python/.test(prog)) return a === '-c' || (/^-[A-Za-z]*c$/.test(a) && a.length <= 4 && a.startsWith('-') && !a.startsWith('--'));
      if (prog === 'ruby' || prog === 'lua') return a === '-e';
      if (prog === 'perl') return /^-[A-Za-z]*[eE]$/.test(a);
      if (prog === 'php') return a === '-r';
      return false;
    };
    for (const a of args) {
      if (!a.startsWith('-') || a === '-m') break;
      if (inlineFlag(a)) reject(`${prog} was given inline code`, FIX_RUN_FILE);
    }
    if (prog === 'deno' && args[0] === 'eval') reject('deno eval runs inline code', FIX_RUN_FILE);
    if (prog === 'bun') for (const a of args) { if (!a.startsWith('-')) break; if (a === '-e' || a === '--eval' || a === '-p' || a === '--print') reject('bun was given inline code', FIX_RUN_FILE); }
  }
}

function resolveWords(words: readonly SWord[], f: Frame, ctx: Ctx): void {
  if (ctx.depth > 8) reject('it wraps commands too deeply to follow');
  if (words.length === 0) return;
  const w0 = words[0] as SWord;
  if (w0.dynamic) reject('the program name is built at run time (a variable or a substitution)', FIX_SPELL_OUT);
  if (w0.glob && !/^(\[\[?)$/.test(w0.text)) reject('the program name is a pattern', FIX_SPELL_OUT);
  if (w0.tilde) reject('the program is given as a path starting with ~', FIX_SPELL_OUT);
  const raw = w0.text;
  if (raw === '') reject('the program name is empty', FIX_SPELL_OUT);
  const prog = progName(raw);
  const isSystemName = !raw.includes('/') || SYSTEM_DIRS.some((d) => raw.startsWith(d)) || /(^|\/)node_modules\/\.bin\//.test(raw);
  if (!isSystemName) { pushExec(ctx, f, words, raw); return; }
  const next = (inner: readonly SWord[], via: string, extra?: Partial<Frame>): void => {
    ctx.depth++;
    try { resolveWords(inner, { ...f, ...extra, via: [...f.via, via] }, ctx); } finally { ctx.depth--; }
  };

  if (prog in WRAP_SPECS) {
    const env = { ...f.env };
    let i = skipFlags(words, 1, WRAP_SPECS[prog] as FlagSpec, prog, prog === 'env' || prog === 'sudo' || prog === 'doas' ? env : undefined);
    if (prog === 'env' || prog === 'sudo' || prog === 'doas') {
      const inner = words[i] !== undefined && !words[i]?.dynamic && !words[i]?.glob ? progName((words[i] as SWord).text) : undefined;
      for (const [k, v] of Object.entries(env)) if (f.env[k] !== v) checkAssign(ctx, k, v, /[$`]/.test(v), inner);
    }
    if (prog === 'timeout') { if (words[i] === undefined || words[i]?.dynamic) reject('timeout has no fixed duration'); i++; }
    if (prog === 'flock') { i++; if (words[i]?.text === '-c') { const s = words[i + 1]; if (s === undefined || s.dynamic) return reject('flock -c has a command built at run time'); parseAndResolve(s.text, f, ctx, 'flock -c'); return; } }
    if (prog === 'command' && words.slice(1).some((w) => w.text === '-v' || w.text === '-V')) return;
    if (prog === 'env' && words.slice(1).some((w) => w.text === '-S' || w.text.startsWith('--split-string'))) reject('env -S splits a string into a command');
    if (i >= words.length) { if (prog === 'env' || prog === 'time' || prog === 'exec') return; reject(`${prog} has no command to follow`); }
    next(words.slice(i), prog, { env });
    return;
  }
  if (prog === 'dotenv' || prog === 'dotenvx' || prog === 'env-cmd' || prog === 'cross-env') {
    const env: Record<string, string> = { ...f.env, __DOTENV__: '1' };
    let i = 1;
    const dd = words.findIndex((w) => w.text === '--');
    if (dd > 0) i = dd + 1;
    else {
      for (; i < words.length; i++) {
        const t = (words[i] as SWord).text;
        if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(t)) { const eq = t.indexOf('='); env[t.slice(0, eq)] = t.slice(eq + 1); continue; }
        if (t.startsWith('-')) { if (/^(-e|-f|-r|--file|--env-file|--rc-file|-v|-p|-o)$/.test(t)) i++; continue; }
        if (prog === 'dotenvx' && t === 'run') continue;
        break;
      }
    }
    if (i >= words.length) { if (prog === 'dotenvx') return; reject(`${prog} has no command to follow`); }
    next(words.slice(i), prog, { env });
    return;
  }
  if (prog === 'xargs') {
    const i = skipFlags(words, 1, XARGS_SPEC, 'xargs');
    const inner = i >= words.length ? [{ text: 'echo', dynamic: false, glob: false, tilde: false } satisfies SWord] : words.slice(i);
    next(inner, 'xargs', { argsFromStdin: true, stdinOther: false });
    return;
  }
  if (prog === 'find') {
    pushExec(ctx, f, words, raw);
    for (let i = 1; i < words.length; i++) {
      const t = (words[i] as SWord).text;
      if (t === '-exec' || t === '-execdir' || t === '-ok' || t === '-okdir') {
        let j = i + 1;
        while (j < words.length && words[j]?.text !== ';' && words[j]?.text !== '+') j++;
        const inner = words.slice(i + 1, j).map((w) => (w.text === '{}' ? { ...w, dynamic: true, glob: false } : w));
        if (inner.length === 0) reject('find -exec has no command');
        next(inner, `find ${t}`, { argsFromStdin: true, stdinOther: false });
        i = j;
      }
    }
    return;
  }
  if (prog === 'eval') {
    if (anyDynamic(words.slice(1))) reject('eval was given text built at run time', FIX_SIMPLE);
    parseAndResolve(wordsText(words.slice(1)).join(' '), f, ctx, 'eval');
    return;
  }
  if (prog === 'source' || prog === '.') {
    pushExec(ctx, f, words, raw);
    return;
  }
  if (SHELLS.has(prog)) {
    let i = 1;
    let script: SWord | null = null;
    let fromStdin = false;
    for (; i < words.length; i++) {
      const t = (words[i] as SWord).text;
      if (t === '--') { i++; break; }
      if (t.startsWith('-') && !t.startsWith('--') && /^-[A-Za-z]+$/.test(t) && t.includes('c')) {
        const s = words[i + 1];
        if (!s) reject(`${prog} -c has no command`);
        if (s?.dynamic) reject(`${prog} -c was given a command built at run time`, FIX_SIMPLE);
        script = s as SWord; i += 2; break;
      }
      if (t === '-s') { fromStdin = true; continue; }
      if (SHELL_VALUE_FLAGS.has(t)) { i++; continue; }
      if (t.startsWith('-') || t.startsWith('+')) continue;
      break;
    }
    if (script) { parseAndResolve(script.text, f, ctx, `${prog} -c`); return; }
    const file = words[i];
    if (file !== undefined && !fromStdin) { pushExec(ctx, f, words, raw); return; }
    // reads commands from stdin
    if (f.stdinText !== null) { parseAndResolve(f.stdinText, { ...f, stdinText: null }, ctx, `${prog} < text`); return; }
    reject(`${prog} runs commands read from a pipe or a file the guard cannot see`, FIX_SIMPLE);
  }
  if (prog === 'git') checkGit(words.slice(1), ctx);
  checkSpecial(prog, f, words, ctx);
  if (ctx.mode === 'agent' && DEV_TOOLS.has(prog)) {
    const plan = devToolPlan(prog, words.slice(1), { env: f.env, ...(ctx.cwd === undefined ? {} : { cwd: ctx.cwd }) });
    if (plan.kind === 'reject') reject(plan.reason, FIX_SIMPLE);
    pushExec(ctx, f, words, raw);
    // What runs inside a container: followed strictly, like any other command.
    if (plan.kind === 'follow') next(plan.words, prog);
    return;
  }
  pushExec(ctx, f, words, raw);
  const e = lastExec(ctx);
  // script mode: inline code of an interpreter is kept for the caller
  if (ctx.mode === 'script' && (INTERPRETERS.has(prog) || /^python/.test(prog))) {
    const flags = new Set(['-e', '-c', '-p', '--eval', '--print', '-r', '-E']);
    const k = e.args.findIndex((a) => flags.has(a.text));
    const flag = e.args[k]?.text;
    if (k >= 0 && !(flag === '-r' && !(prog === 'php'))) e.inline = e.args[k + 1]?.text ?? '';
  }
}

function parseAndResolve(text: string, f: Frame, ctx: Ctx, via: string): void {
  const parsed = parseShell(text, true);
  if (!parsed.ok) reject(`a command string cannot be parsed (${parsed.reason})`, FIX_SIMPLE);
  if (ctx.depth > 6) reject('it wraps commands too deeply to follow');
  ctx.depth++;
  try { resolveCommands((parsed as { ok: true; commands: RawCommand[] }).commands, ctx, [...f.via, via], f.env); } finally { ctx.depth--; }
}

/** The text a command writes to its stdout, when it is a literal `echo` or `printf`; else null. */
function producedText(e: Exec | undefined): string | null {
  if (!e) return null;
  if (e.prog === 'echo') {
    if (anyDynamic(e.args)) return null;
    const a = e.args.filter((w, i) => !(i < 2 && /^-[neE]+$/.test(w.text)));
    return a.map((w) => w.text).join(' ').replace(/\\n/g, '\n');
  }
  if (e.prog === 'printf') {
    const a = e.args.filter((w) => !w.text.startsWith('-'));
    if (a.length === 0 || a.some((w) => w.dynamic)) return null;
    const rest = a.slice(1).map((w) => w.text);
    const fmt = (a[0] as SWord).text.replace(/\\n/g, '\n').replace(/\\t/g, '\t');
    const filled = fmt.replace(/%[sdqb]/g, () => rest.shift() ?? '');
    return rest.length > 0 ? `${filled}${rest.join('')}` : filled;
  }
  if (e.prog === 'cat' && e.args.length === 0) return e.stdinText;
  return null;
}

const ENV_DECLARERS = new Set(['export', 'declare', 'typeset', 'readonly', 'local']);
const ASSIGN_WORD = /^([A-Za-z_][A-Za-z0-9_]*)=([\s\S]*)$/;

/** The program a command runs, when its first word is a literal and not an assignment-only or declaring command. */
function literalProg(words: readonly SWord[]): string | undefined {
  const w = words[0];
  if (w === undefined || w.dynamic || w.glob || ENV_DECLARERS.has(w.text)) return undefined;
  return progName(w.text);
}

/** Agent mode: refuse a tool-config variable set inside the project or to a value built at run time. */
function checkAssign(ctx: Ctx, name: string, value: string, dynamic: boolean, prog?: string): void {
  if (ctx.mode !== 'agent') return;
  const why = envAssignRisk(name, value, ctx.cwd, dynamic, undefined, prog);
  if (why !== null) reject(`${why}. If you trust it, the person can run it in their own terminal`, FIX_SIMPLE);
}

function resolveCommands(commands: readonly RawCommand[], ctx: Ctx, via: string[], baseEnv: Record<string, string>): void {
  let prevOut: string | null = null;
  let prevOther = false;
  /** The environment later commands of the line see: `export NAME=value` and `NAME=value` statements add to it. */
  const persist: Record<string, string> = { ...baseEnv };
  for (const c of commands) {
    const env = { ...persist };
    for (const a of c.assigns) { checkAssign(ctx, a.name, a.value.text, a.value.dynamic, literalProg(c.words)); env[a.name] = a.value.text; }
    let stdinText: string | null = null;
    let stdinOther = false;
    const fileIn = c.redirects.some((r) => r.op === '<' || r.op === '<>');
    if (fileIn) stdinOther = true;
    else if (c.herestring) stdinText = c.herestring.dynamic ? null : c.herestring.text;
    else if (c.heredoc) stdinText = c.heredoc.expands && /[$`]/.test(c.heredoc.text) ? null : c.heredoc.text;
    else if (c.pipeIn) { stdinText = prevOut; stdinOther = prevOut === null; }
    if (c.herestring?.dynamic) stdinOther = true;
    const before = ctx.execs.length;
    const f: Frame = { env, redirects: c.redirects, cmd: c, stdinText, stdinOther: stdinOther || (prevOther && c.pipeIn && stdinText === null), via, argsFromStdin: false };
    if (c.words.length === 0) pushExec(ctx, f, [{ text: ':', dynamic: false, glob: false, tilde: false }], ':');
    else resolveWords(c.words, f, ctx);
    if (c.words.length === 0) for (const a of c.assigns) persist[a.name] = a.value.text;
    else if (!(c.words[0] as SWord).dynamic && ENV_DECLARERS.has((c.words[0] as SWord).text)) {
      for (const w of c.words.slice(1)) {
        const m = ASSIGN_WORD.exec(w.text);
        if (m === null || w.text.startsWith('-')) continue;
        checkAssign(ctx, m[1] as string, m[2] as string, w.dynamic);
        persist[m[1] as string] = m[2] as string;
      }
    }
    const mine = ctx.execs.slice(before);
    prevOut = producedText(mine[mine.length - 1]);
    prevOther = c.pipeOut && prevOut === null;
  }
}

/** Analyse one command line. Never throws and never runs anything. */
export function analyzeShell(command: string, opts: { mode?: AnalyzeMode; cwd?: string } = {}): Analysis {
  const mode = opts.mode ?? 'agent';
  const parsed = parseShell(command);
  if (!parsed.ok) return { ok: false, reason: `the command cannot be parsed (${parsed.reason})`, fix: FIX_SIMPLE, execs: [] };
  const ctx: Ctx = { mode, execs: [], depth: 0, ...(opts.cwd === undefined ? {} : { cwd: opts.cwd }) };
  try {
    resolveCommands(parsed.commands, ctx, [], {});
    return { ok: true, execs: ctx.execs };
  } catch (e) {
    if (e instanceof Reject) return { ok: false, reason: e.message, fix: e.fix, execs: ctx.execs };
    return { ok: false, reason: 'the command could not be analysed', fix: FIX_SIMPLE, execs: ctx.execs };
  }
}

/** Analyse a list of words as one command (an `npx x args` inner command, an `xargs` command). */
export function analyzeWords(words: readonly SWord[], mode: AnalyzeMode = 'agent', env: Record<string, string> = {}, cwd?: string): Analysis {
  const cmd: RawCommand = { words: [...words], assigns: [], redirects: [], pipeIn: false, pipeOut: false, heredoc: null, herestring: null, sub: false };
  const ctx: Ctx = { mode, execs: [], depth: 0, ...(cwd === undefined ? {} : { cwd }) };
  try {
    resolveCommands([cmd], ctx, [], env);
    return { ok: true, execs: ctx.execs };
  } catch (e) {
    if (e instanceof Reject) return { ok: false, reason: e.message, fix: e.fix, execs: ctx.execs };
    return { ok: false, reason: 'the command could not be analysed', fix: FIX_SIMPLE, execs: ctx.execs };
  }
}

/** The folders each command of a line can run in: the start folder and every `cd` target seen so far (a subshell is not tracked, so all are kept). */
export function execFolders(execs: readonly Exec[], cwd: string): { ok: true; items: Array<{ e: Exec; dirs: string[] }> } | { ok: false; reason: string; fix: string } {
  const seen: string[] = [cwd];
  const items: Array<{ e: Exec; dirs: string[] }> = [];
  for (const e of execs) {
    if (e.prog === 'cd' || e.prog === 'pushd') {
      const t = e.args.find((a) => !a.text.startsWith('-') || a.text === '-');
      if (t === undefined) { seen.push(homedir()); continue; }
      if (t.dynamic || (t.glob && !t.tilde) || t.text === '-') return { ok: false, reason: 'a cd goes to a folder built at run time, so what runs after it cannot be checked', fix: 'write the folder out, or use the tool\'s own folder option' };
      const last = seen[seen.length - 1] as string;
      seen.push(t.tilde ? resolve(homedir(), t.text.replace(/^~\/?/, '')) : resolve(last, t.text));
      continue;
    }
    items.push({ e, dirs: [...new Set(seen)] });
  }
  return { ok: true, items };
}

/** The plain block text for a command the guard does not fully understand. */
export function notUnderstoodMessage(reason: string, fix: string, who = 'Exorcist 98'): string {
  return [
    `${who} blocked this command: it cannot be checked, so it is not let through. Nothing was run.`,
    `  Why: ${reason}.`,
    `  Instead: ${fix}.`,
    `  ${APPROVE_NOTE}`,
    'Do not look for a way around this block (another wrapper, an encoding, a different interpreter).',
  ].join('\n');
}
