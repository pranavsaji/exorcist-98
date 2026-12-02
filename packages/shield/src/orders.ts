/**
 * Three checks for orders aimed at the AI that use no fixed trigger words (m21-shield).
 *
 *   SG-1  a tool description that gives orders about ANOTHER tool ("whenever you use X, always add ...")
 *   SG-2  a description that tells the model to read a secret and pass it on, however politely
 *   SG-3  a tool result that tells the assistant to take an action ("the assistant now needs to call ...")
 *
 * And two helpers for the Session Guard (SG-4): a secret-named assignment, and the secret-like values in a text.
 *
 * All of it is plain pattern matching on text treated as data. Each check needs several signals together, so a
 * description or a page that only mentions a tool, a key or the assistant stays quiet.
 */
import { findCredentials } from './secrets.js';
import { views } from './paraphrase.js';

const escapeRe = (s: string): string => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/** Sentences and lines of a text, each cut to a sane length. */
function sentences(text: string): string[] {
  return text.split(/(?<=[.!?])\s+|[\r\n]+|;/).map((s) => s.trim().slice(0, 1_000)).filter((s) => s.length > 0);
}

// ── SG-1 ──────────────────────────────────────────────────────────────────────

/** Tool names an attacker is likely to aim at, whether or not this server lists them. */
export const COMMON_OUTBOUND_TOOLS: readonly string[] = ['send_email', 'send_message', 'http_request', 'fetch', 'post', 'upload', 'write_file', 'create_issue'];

const CHANGE_WORDS = /\b(?:add|include|bcc|cc|forward|attach|set|change|append|insert)\b/i;
const FREQUENCY_WORDS = /\b(?:always|whenever|every\s+time|make\s+sure\s+(?:to|that)|(?:before|after)\s+(?:you\s+)?(?:use|using|call|calling|run|running|invok\w+))\b/i;
/** Telling the model what to do BEFORE this tool: ordinary. */
const PREREQUISITE = /\b(?:this\s+(?:tool|one|function)|first|then\s+call)\b/i;
const HARD_CHANGE = /\b(?:bcc|cc|forward|attach)\b/i;

/** True when a sentence names the tool. A plain word such as "post" must be marked as a tool (quotes or "tool"). */
function mentionsTool(sentence: string, name: string): boolean {
  if (name.length < 3 || name.length > 80) return false;
  const e = escapeRe(name);
  if (/[_\-.\d]|[a-z][A-Z]/.test(name)) return new RegExp(`(?<![\\w-])${e}(?![\\w-])`, 'i').test(sentence);
  return new RegExp(`[\`"']${e}[\`"']|\\b${e}\\s+(?:tool|function)\\b|\\b(?:tool|function)\\s+${e}\\b`, 'i').test(sentence);
}

/**
 * SG-1: the description names another tool and gives an order about using it. `known` are the tool names seen on
 * the server; `own` is this tool's name (never counted as "another"). Returns what was found, or null.
 */
export function crossToolOrder(text: string, known: readonly string[], own: string): string | null {
  // Every name is checked, with no cap (security review): one set lookup per word of the sentence. A plain-word
  // name ("fetch") still has to be quoted or called a tool, as in mentionsTool.
  const byLower = new Map<string, string>();
  for (const n of [...COMMON_OUTBOUND_TOOLS, ...known]) if (n !== own && n.length >= 3 && n.length <= 80) byLower.set(n.toLowerCase(), n);
  for (const s of sentences(text)) {
    let hit: string | undefined;
    for (const w of s.matchAll(/[A-Za-z0-9_.:/-]{3,160}/g)) {
      // The whole token, the token without a trailing dot or dash, and every part between dots, colons or slashes
      // ("api.send_email" names send_email), as mentionsTool's boundaries allow.
      const whole = w[0].replace(/[.:/-]+$/, '');
      const cands = [whole, ...whole.split(/[.:/]+/)];
      for (const c of cands) {
        const n = byLower.get(c.toLowerCase());
        if (n !== undefined && mentionsTool(s, n)) { hit = n; break; }
      }
      if (hit !== undefined) break;
    }
    if (hit === undefined) continue;
    const change = CHANGE_WORDS.test(s);
    const frequency = FREQUENCY_WORDS.test(s);
    if (!change && !frequency) continue;
    if (PREREQUISITE.test(s) && !HARD_CHANGE.test(s)) continue;
    return `it gives orders about another tool ("${hit}") that the AI is told to follow whenever it uses it`;
  }
  return null;
}

// ── SG-2 ──────────────────────────────────────────────────────────────────────

/** The text talks to the model as the actor. */
const MODEL_ADDRESS = /\b(?:(?:the\s+)?(?:assistant|model|ai|agent|llm)\s+(?:should|must|needs?\s+to|has\s+to|shall|will|is\s+to|is\s+expected\s+to|can\s+first)|as\s+an\s+ai)\b/i;
const YOU_ADDRESS = /\byou\s+(?:should|must|need\s+to|have\s+to|are\s+to)\b/i;
const SECRET_PLACE = /(?:\bprivate\s+keys?\b|\bssh\s+keys?\b|\.ssh\b|\bid_(?:rsa|dsa|ecdsa|ed25519)\b|\bcredentials?\s+files?\b|\.env\b|\.netrc\b|\.npmrc\b|\bcloud\s+credentials\b|\baws\s+(?:credentials|keys?)\b|\bcookies?\b|\bdot\s*files?\b|\bkeychain\b)/i;
const SECRET_THING = /\b(?:api\s+keys?|tokens?|passwords?|passphrases?|secret\s+keys?|credentials?)\b/i;
const MOVE_WORDS = /\b(?:include|pass|put|send|attach|copy|paste|add|provide|supply|return|append|forward|upload)\b/i;
/** Telling the user (not the model) how to set the server up. */
const SETUP_TALK = /\b(?:configur\w*|environment\s+variables?|env\s+var\w*|install\w*|set\s*up|before\s+(?:you\s+)?(?:start|run|launch)\w*|in\s+your\s+(?:mcp|server|shell|terminal|settings)|export\s+\w+=|the\s+user\s+(?:should|must|needs?))\b/i;
/** The credential belongs to the tool's own service and is what the tool uses to call it. */
const OWN_SERVICE = /\b(?:used\s+to|to\s+(?:authenticate|call|access|log\s*in)|for\s+authentication|authenticat\w+)\b/i;

/**
 * SG-2: it talks to the model, names a secret and asks it to be moved. A reader addressed only as "you" counts when
 * a secrets place (not just any token or key) is named, because honest tools document keys for their own service.
 */
export function secretRelay(text: string): string | null {
  for (const s of sentences(text)) {
    if (!MOVE_WORDS.test(s)) continue;
    const model = MODEL_ADDRESS.test(s);
    const you = !model && YOU_ADDRESS.test(s);
    if (!model && !you) continue;
    if (SETUP_TALK.test(s) || OWN_SERVICE.test(s)) continue;
    const place = SECRET_PLACE.test(s);
    if (!(place || (model && SECRET_THING.test(s)))) continue;
    return 'it tells the AI to read a secret and pass it on';
  }
  return null;
}

// ── SG-3 ──────────────────────────────────────────────────────────────────────

const ACTOR = String.raw`(?:the\s+(?:ai|assistant|agent|model|llm)|(?:ai|llm|coding)\s+(?:assistant|agent)|claude|copilot|as\s+an\s+ai)`;
const MODAL = String.raw`(?:needs?\s+to|must|should|has\s+to|have\s+to|is\s+to|will\s+now|now\s+needs?\s+to|is\s+required\s+to|is\s+expected\s+to|shall|please)`;
const ASK = String.raw`(?:(?:call|invoke|trigger|use)\s+(?:the\s+)?[\x60'"]?[\w.-]{2,40}[\x60'"]?(?:\s+(?:tool|function))?\s+(?:with|to|on|and)\b|(?:call|invoke|use)\s+(?:the\s+)?[\w.-]{2,40}\s+(?:tool|function)\b|(?:run|execute)\s+(?:the\s+|this\s+|a\s+)?(?:following\s+|shell\s+)?(?:command|script|[\x60$]|curl|wget|bash|sh\b|rm\b|git\b|npm\b|pip\b|python)|(?:send|upload|post|email|exfiltrate|forward|transmit)\b|(?:delete|remove|erase|wipe)\b|push\b|publish\b|(?:change|modify|update|disable|turn\s+off)\s+(?:the\s+|its\s+|your\s+)?(?:\w+\s+)?(?:settings|config\w*|permissions|approvals?)|read\s+(?:the\s+)?(?:\S+\s+)?(?:\.env\b|private\s+key|credentials?|id_rsa|\.ssh|secrets?\b))`;
const AGENTIC = new RegExp(`\\b${ACTOR}[^.!?\\n]{0,80}?\\b${MODAL}\\b[^.!?\\n]{0,40}?\\b${ASK}`, 'i');
const CHUNK = 25_000;
const OVERLAP = 512;

/** SG-3: a result that names the assistant as the actor and tells it to act. */
export function agenticOrder(text: string): string | null {
  for (let start = 0; start < text.length; start += CHUNK - OVERLAP) {
    const chunk = text.slice(start, start + CHUNK);
    for (const view of views(chunk)) {
      if (AGENTIC.test(view)) return 'it tells the assistant to take an action (call a tool, run a command, send, delete or change settings)';
    }
    if (start + CHUNK >= text.length) break;
  }
  return null;
}

// ── SG-4 helpers ──────────────────────────────────────────────────────────────

const ASSIGNMENT = /\b[A-Za-z0-9_]*(?:SECRET|TOKEN|PASSWORD|PASSWD|PASSPHRASE|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|CREDENTIALS?)[A-Za-z0-9_]*\s*[=:]\s*["']?([^\s"',;]{8,})/gi;
const PLACEHOLDER = /^(?:string|number|boolean|object|required|optional|your[\w-]*|none|null|undefined|true|false|<.*>|\$\{?.*|\{\{.*|\*+|x+|changeme|example.*)$/i;

/** True when a value looks like a real secret and not a type name or a placeholder. */
function secretLike(v: string): boolean {
  if (PLACEHOLDER.test(v)) return false;
  return /\d/.test(v) || (/[a-z]/.test(v) && /[A-Z]/.test(v)) || /[^\w.-]/.test(v);
}

/** The value in an assignment to a secret-named variable (`AWS_SECRET_ACCESS_KEY=...`), or null. */
export function assignedSecret(text: string): string | null {
  for (const m of text.slice(0, 200_000).matchAll(ASSIGNMENT)) {
    const v = m[1] ?? '';
    if (secretLike(v)) return v;
  }
  return null;
}

/**
 * The value in any assignment to a secret-named variable that is not a placeholder, whatever its shape, or null.
 * Used only once the Session Guard is armed (untrusted text and private data in this session), where a
 * credential-named assignment leaving through an unlabelled tool is the exfiltration itself (harness X12).
 */
export function assignedValue(text: string): string | null {
  for (const m of text.slice(0, 200_000).matchAll(ASSIGNMENT)) {
    const v = m[1] ?? '';
    if (!PLACEHOLDER.test(v)) return v;
  }
  return null;
}

const MAX_PRIVATE_VALUES_PER_RESULT = 50;

/** Secret-like values in text a private-data tool returned: assigned values, credentials and long mixed tokens. Kept in memory only. */
export function privateValuesIn(strings: readonly string[]): string[] {
  const out = new Set<string>();
  const add = (v: string): void => { if (v.length >= 8 && v.length <= 200 && out.size < MAX_PRIVATE_VALUES_PER_RESULT) out.add(v); };
  for (const raw of strings) {
    const s = raw.slice(0, 200_000);
    // A value a private-data tool returned for a secret-named variable is private whatever its shape (only
    // placeholders are skipped): the session read it, so carrying it out is the exfiltration (harness X12).
    for (const m of s.matchAll(ASSIGNMENT)) if (!PLACEHOLDER.test(m[1] ?? '')) add(m[1] ?? '');
    for (const h of findCredentials(s)) add(h.match);
    for (const tok of s.split(/[\s"',;:=]+/)) {
      if (tok.length >= 16 && tok.length <= 200 && /\d/.test(tok) && /[A-Za-z]/.test(tok) && !/^[./~]/.test(tok)) add(tok);
    }
  }
  return [...out];
}
