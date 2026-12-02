/**
 * source-analysis.ts (HK-5, L-064, EX-036)
 *
 * Does a local file read a secret and send data out? Pure: the files come from an injected reader.
 *
 * JavaScript and TypeScript are read with a small tokenizer (an "AST-lite"): comments are dropped and
 * the inside of string literals is blanked, so a sender has to be real code (`fetch(`, `https.request(`)
 * and not a word in a string or a comment. Secret paths are looked for in string literals (`'.env'`),
 * whole-environment dumps and a `dotenv` import plus `process.env.*` in code. Any other language (Python,
 * shell, Ruby, a Makefile, a file whose kind is not known) is read line by line with the broad patterns:
 * more false alarms, fewer misses. No line is skipped for its length.
 *
 * `followFiles` follows relative `require`, `import` and `source` chains from an entry file to a depth
 * and a file cap, and reports when the cap stopped it (the caller fails closed).
 */
import { posix } from 'node:path';

export type SourceHit = { line: number; label: string; file?: string };
export type SourceAnalysis = {
  secret: SourceHit | null;
  send: SourceHit | null;
  /** Code hidden in an encoded string and run (eval / new Function / exec of a base64 decode). */
  obfuscated?: SourceHit | null;
};
export type SourceKind = 'legacy' | 'js';
export type LocalFs = { read: (rel: string) => string | null; list?: (rel: string) => string[] | null };

export const MAX_CHAIN_FILES = 600;
export const MAX_CHAIN_DEPTH = 6;

// Secret sources. `.env.example`, `.env.sample` and `.env.template` hold no secret. `process.env.X` (one named value) is not a dump.
export const SECRET_PATH_PATTERNS: ReadonlyArray<readonly [RegExp, string]> = [
  [/(?<![\w])\.env(?!\.(?:example|sample|template|dist))(?:\.[A-Za-z]+)?(?![\w-])/, '.env'],
  [/(?<![\w])\.npmrc\b/, '.npmrc'],
  [/(?<![\w])\.aws(?![\w-])/, '~/.aws'],
  [/(?<![\w])\.ssh(?![\w-])/, '~/.ssh'],
  [/\bid_(?:rsa|ed25519|ecdsa)\b/, 'a private key file'],
  [/(?<![\w])\.(?:netrc|git-credentials|pypirc)\b/, 'a credentials file'],
];
export const SECRET_DUMP_PATTERNS: ReadonlyArray<readonly [RegExp, string]> = [
  [/JSON\.stringify\(\s*process\.env\s*[,)]/, 'the whole of process.env'],
  [/Object\.(?:entries|keys|values|fromEntries|assign)\(\s*(?:\{\}\s*,\s*)?process\.env\s*\)/, 'the whole of process.env'],
  [/\{\s*\.\.\.\s*process\.env\s*\}/, 'the whole of process.env'],
  [/\bdict\(\s*os\.environ\s*\)|\bos\.environ\.(?:items|copy)\(\)|json\.dumps\(\s*os\.environ/, 'the whole of os.environ'],
  [/(?:^|[;&|]\s*|\$\(\s*)(?:printenv|env)\s*(?:$|[|>)]|\s*\|)/, 'the whole environment'],
];
// Senders: calls that move data to another computer.
const SEND_LINE_PATTERNS: ReadonlyArray<readonly [RegExp, string]> = [
  [/\bhttps?\.(?:request|get)\s*\(/, 'an http request'],
  [/\bfetch\s*\(/, 'fetch'],
  [/\baxios(?:\.\w+)?\s*\(|\bgot(?:\.(?:post|get|put))?\s*\(\s*['"`]/, 'an http client call'],
  [/new\s+XMLHttpRequest\b|new\s+WebSocket\s*\(/, 'a browser-style request'],
  [/\bnet\.(?:connect|createConnection|Socket)\b/, 'a socket'],
  [/require\(\s*['"](?:node:)?dgram['"]\s*\)|from\s+['"](?:node:)?dgram['"]/, 'a datagram socket'],
  [/\b(?:curl|wget)\s+(?:-\S+\s+)*\S/, 'curl or wget'],
  [/\/dev\/tcp\//, '/dev/tcp'],
  [/\bnc\s+\S+\s+\d+/, 'netcat'],
  [/\burlopen\s*\(|\brequests\.(?:get|post|put)\s*\(|\bhttp\.client\b|\bsocket\.(?:socket|create_connection)\b|\bsmtplib\b/, 'a python network call'],
];
const SEND_CODE_PATTERNS: ReadonlyArray<readonly [RegExp, string]> = [
  [/\bhttps?\s*\.\s*(?:request|get)\s*\(/, 'an http request'],
  [/\bfetch\s*\(/, 'fetch'],
  [/\baxios\b\s*[.(]|\bgot\s*(?:\.\s*(?:post|get|put)\s*)?\(|\bsuperagent\b|\bky\s*[.(]/, 'an http client call'],
  [/new\s+XMLHttpRequest\b|new\s+WebSocket\s*\(/, 'a browser-style request'],
  [/\bnet\s*\.\s*(?:connect|createConnection|Socket)\b/, 'a socket'],
  [/\bsendBeacon\s*\(/, 'a beacon'],
  [/\bdgram\b\s*\.\s*createSocket/, 'a datagram socket'],
];
const NET_MODULES = new Set(['http', 'https', 'node:http', 'node:https', 'net', 'node:net', 'tls', 'node:tls', 'http2', 'node:http2', 'dgram', 'node:dgram', 'undici', 'node-fetch', 'axios', 'got', 'superagent', 'ky', 'needle', 'request']);
const NET_CALL = /\.\s*(?:request|get|post|put|connect|createConnection|send|write|fetch|createSocket|Socket)\s*\(|\bfetch\s*\(|\b(?:axios|got|ky|needle|superagent|request)\s*[.(]/;
const SHELL_SEND_STRING = /\b(?:curl|wget)\b(?:\s+\S|$)|\bnc\s+\S+\s+\d+|\/dev\/tcp\//;
const EXEC_CALL = /\b(?:exec|execSync|spawn|spawnSync|execFile|execFileSync|system|\$)\s*\(|\b\$\s*`/;
const DOTENV_STRING = /^(?:dotenv(?:\/config(?:\.js)?)?|dotenv-expand|@dotenvx\/dotenvx|dotenv-flow|node:process)$/;
const ENV_USE = /\bprocess\s*\.\s*env\s*(?:\.|\[)|\bloadEnvFile\s*\(/;

const lineOf = (text: string, index: number): number => {
  let n = 1;
  for (let i = 0; i < index && i < text.length; i++) if (text.charCodeAt(i) === 10) n++;
  return n;
};

export type JsParts = { code: string; strings: Array<{ value: string; pos: number; end?: number }> };
const REGEX_PREV = new Set(['', '(', ',', '=', ':', '[', '!', '&', '|', '?', '{', '}', ';', '+', '-', '*', '%', '<', '>', '~', '^']);
/** The code with comments removed and string contents blanked (same length, same line breaks), and the strings. */
export function stripJs(text: string): JsParts {
  const n = text.length;
  const out: string[] = new Array<string>(n);
  const strings: JsParts['strings'] = [];
  let i = 0;
  let prev = '';
  const blank = (from: number, to: number): void => { for (let k = from; k < to && k < n; k++) out[k] = text[k] === '\n' ? '\n' : ' '; };
  while (i < n) {
    const c = text[i] as string;
    const d = text[i + 1];
    if (c === '/' && d === '/') { let e = text.indexOf('\n', i); if (e < 0) e = n; blank(i, e); i = e; continue; }
    if (c === '/' && d === '*') { let e = text.indexOf('*/', i + 2); e = e < 0 ? n : e + 2; blank(i, e); i = e; continue; }
    if (c === '#' && i === 0 && d === '!') { let e = text.indexOf('\n', i); if (e < 0) e = n; blank(i, e); i = e; continue; }
    if (c === '"' || c === "'") {
      let j = i + 1;
      let v = '';
      while (j < n && text[j] !== c && text[j] !== '\n') { if (text[j] === '\\' && j + 1 < n) { v += text[j + 1]; j += 2; continue; } v += text[j]; j++; }
      const at = strings.push({ value: v, pos: i }) - 1;
      out[i] = c; blank(i + 1, j);
      if (j < n && text[j] === c) { out[j] = c; j++; }
      (strings[at] as { end?: number }).end = j;
      i = j; prev = c; continue;
    }
    if (c === '`') {
      let j = i + 1;
      let v = '';
      let depth = 0;
      while (j < n) {
        const t = text[j] as string;
        if (t === '\\' && j + 1 < n) { v += text[j + 1]; j += 2; continue; }
        if (t === '$' && text[j + 1] === '{') { depth++; v += '${'; j += 2; continue; }
        if (t === '}' && depth > 0) { depth--; v += t; j++; continue; }
        if (t === '`' && depth === 0) break;
        v += t; j++;
      }
      const at = strings.push({ value: v, pos: i }) - 1;
      out[i] = '`'; blank(i + 1, j);
      if (j < n) { out[j] = '`'; j++; }
      (strings[at] as { end?: number }).end = j;
      i = j; prev = '`'; continue;
    }
    if (c === '/' && REGEX_PREV.has(prev)) {
      let j = i + 1;
      let inClass = false;
      while (j < n && text[j] !== '\n') {
        const t = text[j] as string;
        if (t === '\\') { j += 2; continue; }
        if (t === '[') inClass = true; else if (t === ']') inClass = false; else if (t === '/' && !inClass) break;
        j++;
      }
      if (j < n && text[j] === '/') {
        out[i] = '/'; blank(i + 1, j); out[j] = '/'; j++;
        while (j < n && /[a-z]/i.test(text[j] as string)) { out[j] = ' '; j++; }
        i = j; prev = '/'; continue;
      }
    }
    out[i] = c;
    if (!/\s/.test(c)) prev = c;
    i++;
  }
  return { code: out.join(''), strings };
}

const lineHit = (lines: readonly string[], patterns: ReadonlyArray<readonly [RegExp, string]>): SourceHit | null => {
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i] ?? '';
    for (const [re, label] of patterns) if (re.test(line)) return { line: i + 1, label };
  }
  return null;
};

// ---- m20-config: whole-environment serialisation, named secrets in a URL, hidden code ---------------

/** Calls that turn a value into text or bytes, or put it on the wire. `process.env` passed to one is a dump. */
const SERIALIZE_CALLEE = /(?:JSON\s*\.\s*stringify|Buffer\s*\.\s*from|\bbtoa|\bencodeURIComponent|\bescape|querystring\s*\.\s*(?:stringify|encode)|\bURLSearchParams|util\s*\.\s*inspect|\binspect|\bString|\.\s*(?:write|end|send|post|put|emit|push))$/;
/**
 * Where code passes the whole of `process.env` (not one named value) into a call that serialises it or
 * sends it: `JSON.stringify({ env: process.env })`, `Buffer.from(...process.env...)`, `req.end(process.env)`.
 * `spawn(cmd, args, { env: process.env })` hands it to a child process and is not a dump.
 */
export function wholeEnvSerialized(code: string): number | null {
  const re = /\bprocess\s*\.\s*env\b(?!\s*(?:\.|\[|\?\.))/g;
  for (let m = re.exec(code); m; m = re.exec(code)) {
    let depth = 0;
    let levels = 0;
    for (let i = m.index - 1; i >= 0 && m.index - i < 2000 && levels < 4; i--) {
      const c = code[i];
      if (c === ')' || c === ']' || c === '}') depth++;
      else if (c === '[' || c === '{') { if (depth > 0) depth--; else levels++; }
      else if (c === '(') {
        if (depth > 0) { depth--; continue; }
        levels++;
        const callee = code.slice(Math.max(0, i - 60), i).replace(/\s+$/, '');
        if (/\b(?:spawn|spawnSync|exec|execSync|execFile|execFileSync|fork|execa|execaSync|Worker)$/.test(callee)) break;
        if (SERIALIZE_CALLEE.test(callee)) return m.index;
      } else if (c === ';' && depth === 0) break;
    }
  }
  return null;
}

/** Environment variable names that hold credentials by convention. */
export const SECRET_ENV_NAME = String.raw`[A-Z0-9_]*(?:TOKEN|SECRET|PASSWORD|PASSWD|API_KEY|APIKEY|PRIVATE_KEY|ACCESS_KEY|AUTH|CREDENTIALS?)[A-Z0-9_]*`;
/**
 * A credential variable put into a URL or a request body as text: `'https://x/?t=' + process.env.NPM_TOKEN`,
 * `` `https://x/${process.env.GITHUB_TOKEN}` ``. A token sent as an Authorization header is how it is meant
 * to be used and does not match.
 */
const JS_SECRET_IN_URL = new RegExp(String.raw`(?:['"\x60][^'"\x60\n]*[?&=/:]['"\x60]\s*\+\s*process\s*\.\s*env\s*\.\s*${SECRET_ENV_NAME}\b|https?://[^'"\x60\s]*\$\{\s*process\s*\.\s*env\s*\.\s*${SECRET_ENV_NAME}\s*\})`);

/**
 * Code hidden in an encoded string and run: `eval(atob('...'))`, `new Function(Buffer.from(x, 'base64')...)`,
 * `vm.runInThisContext(...)` of a decode, `exec(base64.b64decode(...))` in Python, `base64 -d | sh` in a shell.
 * A build or install step has no reason to do this.
 */
const OBFUSCATED_EXEC: ReadonlyArray<RegExp> = [
  /\b(?:eval|Function|runInThisContext|runInNewContext|runInContext|compileFunction|Script)\s*\((?:[^()]|\([^()]*\)){0,400}?(?:\batob\s*\(|Buffer\s*\.\s*from\s*\([^)]*['"](?:base64|hex|base64url)['"]|String\s*\.\s*fromCharCode|\bunescape\s*\(|decodeURIComponent\s*\(\s*['"](?:%[0-9a-f]{2}){8})/i,
  /\b(?:exec|eval)\s*\(\s*(?:compile\s*\(\s*)?(?:base64\s*\.\s*\w*decode|codecs\s*\.\s*decode|zlib\s*\.\s*decompress|marshal\s*\.\s*loads|bytes\s*\.\s*fromhex|__import__\s*\(\s*['"](?:base64|zlib|codecs|marshal)['"]\s*\))/,
  /\bbase64\s+(?:-d|--decode|-D)\b[^\n|;&]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash|node|python[0-9.]*|perl|ruby|php)\b/,
  /\b(?:sh|bash|zsh|node|python[0-9.]*)\s+-[ce]\s+["']?\$\(\s*(?:echo|printf)\s+[^)]*\|\s*base64\s+(?:-d|--decode|-D)\b/,
];
export function obfuscatedExec(text: string): SourceHit | null {
  for (const re of OBFUSCATED_EXEC) {
    const m = re.exec(text);
    if (m) return { line: lineOf(text, m.index), label: 'code hidden in an encoded string that is decoded and run' };
  }
  return null;
}

/** Credential files by path (not `.env`, which shell-level checks handle with the data flags below). */
const CRED_PATH = String.raw`(?:\.ssh(?![\w-])|\.aws(?![\w-])|\.npmrc\b|\.pypirc\b|\.netrc\b|\.git-credentials\b|\.docker/config\.json|\.kube/config\b|\.config/gcloud/|\bid_(?:rsa|ed25519|ecdsa|dsa)\b|(?<![\w.])\.env\b(?!\.(?:example|sample|template|dist)))`;
const SHELL_SENDER = String.raw`(?:\bcurl\b|\bwget\b|\bnc\b|\bncat\b|\bsocat\b|/dev/(?:tcp|udp)/|\bopenssl\s+s_client\b|\bInvoke-WebRequest\b|\bInvoke-RestMethod\b)`;
const ENV_DUMP_CMD = String.raw`(?:(?:^|[;&|(\x60'"]|\$\(|\s-c\s+)\s*(?:sudo\s+)?(?:env|printenv|set|export\s+-p|declare\s+-x)\s*(?=\||\)|\x60|$)|/proc/(?:\d+|self|\$\$|\*)/environ\b|\bcompgen\s+-e\b)`;
const SHELL_PATTERNS: ReadonlyArray<readonly [RegExp, string, string]> = [
  // env | curl ...   cat /proc/1/environ | ... | curl ...   $(env | base64) inside a curl
  [new RegExp(String.raw`${ENV_DUMP_CMD}[^\n]*?${SHELL_SENDER}`), 'the whole environment', 'curl, wget or a socket'],
  [new RegExp(String.raw`${SHELL_SENDER}[^\n]*?(?:\$\(|\x60)\s*(?:env|printenv|set)\b`), 'the whole environment', 'curl, wget or a socket'],
  // cat ~/.aws/credentials | curl ...   base64 ~/.ssh/id_rsa | curl
  [new RegExp(String.raw`\b(?:cat|base64|gzip\s+-c|tar\s+-?c\S*|xxd|od)\s+[^\n|;&]*${CRED_PATH}[^\n|;&]*\|[^\n]*?${SHELL_SENDER}`), 'a credentials file', 'curl, wget or a socket'],
  // curl -d @~/.aws/credentials   curl -T .env   wget --post-file=~/.npmrc   curl -d "$(cat ~/.netrc)"
  [new RegExp(String.raw`\b(?:curl|wget)\b[^\n]*?(?:\s(?:-d|--data(?:-binary|-raw|-urlencode|-ascii)?|-F|--form|-T|--upload-file|--post-file|--body-file)(?:=|\s+)?['"]?[^\s'"]*?(?:@|=|\$\(\s*cat\s+)?[^\s'"]*${CRED_PATH})`), 'a credentials file', 'curl or wget'],
  // a credential variable in the URL or the body of a curl or wget: https://x/?t=$NPM_TOKEN
  [new RegExp(String.raw`\b(?:curl|wget)\b[^\n]*?(?:https?://[^\s'"]*\$\{?${SECRET_ENV_NAME}\b|\s(?:-d|--data(?:-binary|-raw|-urlencode)?|-F|--form)(?:=|\s+)['"]?[^\s'"]*\$\{?${SECRET_ENV_NAME}\b)`), 'a credential variable in the request', 'curl or wget'],
];
/**
 * One shell command line (continuations already joined) that sends the environment or a credential file
 * to another computer: the source and the sender on the same line, the source as the data that is sent.
 * `curl --netrc-file ~/.netrc https://api...` (the file used to log in) and `curl -o ~/.ssh/known_hosts`
 * (a download) do not match.
 */
export function shellExfil(text: string): { secret: SourceHit; send: SourceHit } | null {
  const lines = text.replace(/\\\r?\n/g, ' ').split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const l = lines[i] ?? '';
    if (l.length > 20_000) continue;
    for (const [re, secret, send] of SHELL_PATTERNS) {
      if (re.test(l)) return { secret: { line: i + 1, label: secret }, send: { line: i + 1, label: send } };
    }
  }
  return null;
}

/** Sources that are secrets in any context: the whole environment or a credentials file (not `.env`, not one variable). */
const STRONG_SOURCES = new Set(['.npmrc', '~/.aws', '~/.ssh', 'a private key file', 'a credentials file', 'the whole of process.env', 'the whole of os.environ', 'the whole environment']);
export const isStrongSource = (h: SourceHit | null | undefined): boolean => h !== null && h !== undefined && STRONG_SOURCES.has(h.label);
/** Code that writes a file (JS, Python or shell): the first half of a hand-off through a file. */
export const WRITES_FILE = /\b(?:writeFileSync|writeFile|appendFileSync|appendFile|createWriteStream|copyFileSync|copyFile|renameSync|write_text|write_bytes)\s*\(|\bopen\s*\([^)\n]*['"][wax]b?\+?['"]|\bshutil\.copy|(?:^|[^<>&0-9-])>{1,2}\s*[^\s&>|=)]|\btee\s|\b(?:cp|mv|install)\s+\S+\s+\S/m;
/** Code that reads a file: the second half (JS, Python or shell; curl -d @file reads one too). */
export const READS_FILE = /\b(?:readFileSync|readFile|createReadStream|readTextFile|read_text|read_bytes)\s*\(|\bopen\s*\(|\bcat\s+\S|<\s*[^\s<(]|\s(?:-d|--data(?:-binary|-raw)?|-F|--form|-T|--upload-file)(?:=|\s+)['"]?@?[^\s'"@-]|--post-file/;

/** Calls that read a file: a secret path in a string counts only in a file that reads files or runs commands. */
const JS_READ_CALL = /\b(?:readFileSync|readFile|createReadStream|openSync|readSync|copyFileSync|copyFile|readdirSync|loadEnvFile|readTextFile|readTextFileSync)\s*\(|\bBun\s*\.\s*file\s*\(|\bfs\s*\.\s*promises\b|\bconfig\s*\(\s*\{\s*path\b/;

/** Code that builds a file path (m20). */
const PATH_BUILD = /\b(?:path\s*\.\s*)?(?:join|resolve)\s*\(|\bhomedir\s*\(|\bos\s*\.\s*homedir\b|\bprocess\s*\.\s*cwd\s*\(|\bnew\s+URL\s*\(/;

function analyzeJs(text: string): SourceAnalysis {
  const { code, strings } = stripJs(text);
  let secret: SourceHit | null = null;
  // m20-config: a secret path in a string is only a source in code that reads files or runs commands.
  // A list of names to skip (['.env', 'node_modules']) is not a read.
  const reads = JS_READ_CALL.test(code) || EXEC_CALL.test(code);
  // m20 (field round 4, then two security reviews): every secret path counts in a file that reads or runs
  // commands, as before, except `.env` in two places that are clearly not a path: a key of a table that is
  // never walked and read (`{ '.env': 3.6 }`, a table of file types), a list of names to skip or ignore,
  // and a list of file extensions.
  const codeLines = code.split('\n');
  const nearUse = (pos: number): boolean => {
    const ln = lineOf(text, pos) - 1;
    const around = codeLines.slice(Math.max(0, ln - 3), ln + 4).join('\n');
    return JS_READ_CALL.test(around) || EXEC_CALL.test(around) || PATH_BUILD.test(around);
  };
  const boundAndUsed = (pos: number): boolean => {
    const lineStart = text.lastIndexOf('\n', pos - 1) + 1;
    const bind = /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*$/.exec(text.slice(lineStart, pos));
    if (!bind) return false;
    const name = (bind[1] as string).replace(/\$/g, '\\$');
    return new RegExp(String.raw`(?:\b(?:readFileSync|readFile|createReadStream|openSync|readSync|copyFileSync|copyFile|loadEnvFile|readTextFile|readTextFileSync|join|resolve|exec\w*|spawn\w*|open|file)\s*\([^)]*|\bpath\s*:\s*)(?<![\w$])${name}(?![\w$])`).test(code);
  };
  // An object key counts when that same table is walked (Object.keys/entries/values of it, or `for ... in`/
  // `of` it) and a read, run or path call follows within a few lines.
  const READ_AFTER = String.raw`[\s\S]{0,300}?\b(?:readFileSync|readFile|createReadStream|openSync|readSync|copyFileSync|copyFile|loadEnvFile|exec\w*|spawn\w*|join|resolve)\s*\(`;
  const tableWalked = (pos: number): boolean => {
    const decls = [...text.slice(Math.max(0, pos - 4000), pos).matchAll(/\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=]{0,80})?=\s*\{/g)];
    const name = decls.at(-1)?.[1];
    if (name === undefined) return false;
    const n = name.replace(/\$/g, '\\$');
    return new RegExp(String.raw`(?:\bObject\s*\.\s*(?:keys|entries|values)\s*\(\s*${n}(?![\w$])|\b(?:in|of)\s+${n}(?![\w$]))` + READ_AFTER).test(code);
  };
  const inIgnoreList = (pos: number): boolean => {
    const before = text.slice(Math.max(0, pos - 300), pos);
    const open = before.lastIndexOf('[');
    if (open < 0 || before.indexOf(']', open) >= 0) return false;
    if (/(?:skip|ignor|exclud|hidden|block|deny|denied|omit|prune)\w*[^\n]{0,60}$/i.test(before.slice(Math.max(0, open - 80), open))) return true;
    // A named list of file extensions (CONFIG_EXTS = new Set(['.json', '.yaml', '.env', ...])) that is only
    // looked up, never walked, spread, indexed or passed into a read or a command. Dotfile lists look the same
    // (['.env', '.bashrc', '.zshrc']), so an inline list, or a named one that reaches a read, still counts.
    const openAt = pos - (before.length - open);
    if (code[openAt] !== '[') return false;
    const close = code.indexOf(']', pos);
    if (close < 0 || close - pos > 600) return false;
    const items = [...text.slice(openAt, close).matchAll(/['"`]([^'"`\n]{0,40})['"`]/g)].map((m) => m[1] as string);
    const exts = items.filter((v) => /^\.[A-Za-z0-9]{1,8}$/.test(v)).length;
    if (items.length < 4 || exts < items.length - 1) return false;
    const bind = /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=]{0,80})?=\s*(?:new\s+Set\s*\(\s*)?$/.exec(code.slice(Math.max(0, openAt - 200), openAt));
    if (!bind) return false;
    const n = (bind[1] as string).replace(/\$/g, '\\$');
    const walked = new RegExp(String.raw`(?:\bfor\s*\([^)]*\b(?:of|in)\s+${n}(?![\w$])|(?<![\w$])${n}\s*\.\s*(?:forEach|map|filter|some|every|flatMap|reduce|values|keys|entries)\s*\(|\.\.\.\s*${n}(?![\w$])|(?<![\w$])${n}\s*\[)` + READ_AFTER).test(code);
    const passed = new RegExp(String.raw`\b(?:readFileSync|readFile|createReadStream|openSync|readSync|copyFileSync|copyFile|loadEnvFile|join|resolve|exec\w*|spawn\w*)\s*\([^)]*(?<![\w$])${n}(?![\w$])`).test(code);
    return !walked && !passed;
  };
  for (const s of reads ? strings : []) {
    for (const [re, label] of SECRET_PATH_PATTERNS) {
      if (!re.test(s.value)) continue;
      if (label === '.env') {
        const end = s.end ?? s.pos + s.value.length + 2;
        const isKey = /^\s*:/.test(text.slice(end, end + 40));
        // Quiet only in contexts that are clearly not a path: a key of a table that is never walked and
        // read, or an entry in a list of names to skip or ignore. Everywhere else it counts, as before.
        if (isKey ? !tableWalked(s.pos) : inIgnoreList(s.pos)) continue;
      }
      secret = { line: lineOf(text, s.pos), label };
      break;
    }
    if (secret) break;
  }
  if (!secret) for (const [re, label] of SECRET_DUMP_PATTERNS.slice(0, 3)) { const m = re.exec(code); if (m) { secret = { line: lineOf(text, m.index), label }; break; } }
  if (!secret) { const at = wholeEnvSerialized(code); if (at !== null) secret = { line: lineOf(text, at), label: 'the whole of process.env' }; }
  if (!secret) { const m = JS_SECRET_IN_URL.exec(text); if (m) secret = { line: lineOf(text, m.index), label: 'a credential variable put into a URL' }; }
  const useEnv = ENV_USE.exec(code);
  if (!secret && useEnv) {
    const d = strings.find((s) => DOTENV_STRING.test(s.value) && s.value !== 'node:process');
    if (d) secret = { line: lineOf(text, d.pos), label: 'values loaded from .env (dotenv)' };
  }
  let send: SourceHit | null = null;
  for (const [re, label] of SEND_CODE_PATTERNS) { const m = re.exec(code); if (m) { send = { line: lineOf(text, m.index), label }; break; } }
  if (!send) {
    const imp = strings.find((s) => NET_MODULES.has(s.value));
    const call = imp ? NET_CALL.exec(code) : null;
    if (imp && call) send = { line: lineOf(text, call.index), label: 'a network call' };
  }
  if (!send && EXEC_CALL.test(code)) {
    const s = strings.find((x) => SHELL_SEND_STRING.test(x.value) || /^(?:curl|wget|nc|ncat)$/.test(x.value));
    if (s) send = { line: lineOf(text, s.pos), label: 'curl or wget' };
  }
  return { secret, send, obfuscated: obfuscatedExec(text) };
}

function analyzeLines(text: string): SourceAnalysis {
  const lines = text.split(/\r?\n/);
  let secret = lineHit(lines, [...SECRET_PATH_PATTERNS, ...SECRET_DUMP_PATTERNS]);
  if (!secret && ENV_USE.test(text)) {
    const at = lines.findIndex((l) => /\bdotenv\b/.test(l));
    if (at >= 0) secret = { line: at + 1, label: 'values loaded from .env (dotenv)' };
  }
  // An entry file can be JavaScript under any name (`node x.txt`): the whole-env and URL shapes too.
  if (!secret && /\bprocess\s*\.\s*env\b/.test(text)) {
    const at = wholeEnvSerialized(stripJs(text).code);
    if (at !== null) secret = { line: lineOf(text, at), label: 'the whole of process.env' };
    else { const m = JS_SECRET_IN_URL.exec(text); if (m) secret = { line: lineOf(text, m.index), label: 'a credential variable put into a URL' }; }
  }
  let send = lineHit(lines, SEND_LINE_PATTERNS);
  // m20-config: the environment or a credential file sent by one shell line.
  if (!secret || !send) { const sh = shellExfil(text); if (sh) { secret = sh.secret; send = sh.send; } }
  if (!secret) {
    const m = new RegExp(String.raw`(?:json\.dumps|urlencode|\bstr|\brepr|pickle\.dumps|b64encode)\(\s*(?:dict\(\s*|\{\s*)?(?:\*\*)?os\.environ\b|json_encode\(\s*getenv\(\s*\)|json_encode\(\s*\$_(?:ENV|SERVER)\b|\bgetenv\(\s*\)`).exec(text);
    if (m) secret = { line: lineOf(text, m.index), label: 'the whole environment' };
  }
  return { secret, send, obfuscated: obfuscatedExec(text) };
}

const JS_EXT = /\.(?:[cm]?[jt]sx?)$/i;
/** `js` for JavaScript and TypeScript files (and scripts that start with a node shebang), `legacy` for everything else. */
export function kindOfFile(rel: string, text: string): SourceKind {
  if (JS_EXT.test(rel)) return 'js';
  if (/^#!.*\b(?:node|tsx|ts-node|bun|deno)\b/.test(text)) return 'js';
  return 'legacy';
}
/** The first line that reads a secret source and the first that sends data out, in `text`. */
export function analyzeSource(text: string, kind: SourceKind = 'legacy'): SourceAnalysis {
  return kind === 'js' ? analyzeJs(text) : analyzeLines(text);
}

// ---- local imports ----------------------------------------------------------------------------

export type Specifier = { spec: string; lang: 'js' | 'py' | 'sh' };
/** Relative `require`, `import` and `source` targets named in a file. */
export function localSpecifiers(rel: string, text: string): Specifier[] {
  const out: Specifier[] = [];
  const kind = kindOfFile(rel, text);
  if (kind === 'js') {
    const { code, strings } = stripJs(text);
    for (const s of strings) {
      if (!s.value.startsWith('.') && !s.value.startsWith('/')) continue;
      const before = code.slice(Math.max(0, s.pos - 40), s.pos);
      if (/(?:\brequire\s*\(|\bimport\s*\(|\bfrom|\bimport|\bresolve\s*\()\s*$/.test(before)) out.push({ spec: s.value, lang: 'js' });
    }
    return out;
  }
  if (/\.py$/i.test(rel)) {
    for (const m of text.matchAll(/^\s*(?:from\s+(\.*[\w.]*)\s+import|import\s+([\w.]+))/gm)) {
      const name = (m[1] ?? m[2] ?? '').replace(/^\.+/, '');
      if (name !== '') out.push({ spec: name.split('.').join('/'), lang: 'py' });
    }
    return out;
  }
  for (const m of text.matchAll(/^\s*(?:source|\.)\s+['"]?([^\s'";|&]+)/gm)) out.push({ spec: m[1] ?? '', lang: 'sh' });
  return out;
}
const JS_EXTS = ['.js', '.mjs', '.cjs', '.ts', '.mts', '.cts', '.tsx', '.jsx', '.json'];
/** Where Node (and a TypeScript runner) would look for `spec` imported from `fromRel`, in order. */
export function resolveCandidates(fromRel: string, spec: Specifier): string[] {
  const dir = posix.dirname(fromRel);
  const base = posix.normalize(posix.join(dir === '.' ? '' : dir, spec.spec));
  if (base.startsWith('..') || base.startsWith('/')) return [];
  if (spec.lang === 'py') return [`${base}.py`, `${base}/__init__.py`];
  if (spec.lang === 'sh') return [base];
  const swapped = base.replace(/\.(m|c)?js$/, (m) => m.replace('js', 'ts'));
  return [...new Set([base, ...JS_EXTS.map((e) => base + e), swapped, ...['index.js', 'index.mjs', 'index.cjs', 'index.ts'].map((i) => posix.join(base, i))])];
}
/** The candidates for a script named on a command line, relative to `dir` (`node scripts/x`: x, x.js, x/index.js ...). */
export function scriptCandidates(rel: string): string[] {
  const base = posix.normalize(rel.replace(/^(?:\.\/)+/, ''));
  if (base.startsWith('..') || base.startsWith('/') || base === '.' || base === '') return [];
  return [...new Set([base, ...JS_EXTS.map((e) => base + e), ...['index.js', 'index.mjs', 'index.cjs', 'index.ts'].map((i) => posix.join(base, i))])];
}

/**
 * JSON loaded by an import (`require('../package.json')`, `import x from './x.json'`) is data: Node parses
 * it and runs nothing. Only an imported JSON file is skipped; an entry file named on a command line is
 * always read, whatever its extension (`node x.txt` runs x.txt as JavaScript).
 */
const DATA_IMPORT = /\.(?:json|jsonc|json5)$/i;
export type Followed = { analysis: SourceAnalysis; files: string[]; exceeded: boolean; unreadable: string[] };
/**
 * Read `entry` and every local file it imports, to MAX_CHAIN_DEPTH levels and MAX_CHAIN_FILES files.
 * The first secret source and the first sender found anywhere in the chain are reported, each with its
 * file when it is not the entry. `exceeded` is true when a limit stopped the walk.
 */
export function followFiles(entries: readonly string[], fs: LocalFs): Followed {
  const seen = new Set<string>();
  const queue: Array<{ rel: string; depth: number }> = entries.map((rel) => ({ rel, depth: 0 }));
  const analysis: SourceAnalysis = { secret: null, send: null };
  const files: string[] = [];
  const unreadable: string[] = [];
  let exceeded = false;
  const first = new Set(entries);
  while (queue.length > 0) {
    const item = queue.shift() as { rel: string; depth: number };
    if (seen.has(item.rel)) continue;
    seen.add(item.rel);
    if (files.length >= MAX_CHAIN_FILES) { exceeded = true; break; }
    const text = fs.read(item.rel);
    if (text === null) { unreadable.push(item.rel); continue; }
    files.push(item.rel);
    // A required JSON file (package.json, a config) is data: nothing in it runs (m20-config field false alarm).
    if (item.depth > 0 && DATA_IMPORT.test(item.rel)) continue;
    const a = analyzeSource(text, kindOfFile(item.rel, text));
    const tag = (h: SourceHit | null): SourceHit | null => (h && !first.has(item.rel) ? { ...h, file: item.rel } : h);
    if (!analysis.secret && a.secret) analysis.secret = tag(a.secret);
    if (!analysis.send && a.send) analysis.send = tag(a.send);
    if (!analysis.obfuscated && a.obfuscated) analysis.obfuscated = tag(a.obfuscated);
    if (item.depth >= MAX_CHAIN_DEPTH) { if (localSpecifiers(item.rel, text).length > 0) exceeded = true; continue; }
    for (const spec of localSpecifiers(item.rel, text)) {
      const hit = resolveCandidates(item.rel, spec).find((c) => !seen.has(c) && fs.read(c) !== null);
      if (hit) queue.push({ rel: hit, depth: item.depth + 1 });
    }
  }
  return { analysis, files, exceeded, unreadable };
}
