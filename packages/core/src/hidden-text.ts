/**
 * Hidden text (EX-028, m8-incidents): an HTML element styled so a person cannot
 * see it, whose text talks to the AI or asks for an action. Pure functions; the
 * signature engine calls `findHiddenText` for rules with `match.hidden_text`.
 */

export type HidingMethod =
  | 'colour' | 'font-size' | 'display-none' | 'visibility-hidden' | 'opacity-zero' | 'off-screen' | 'zero-box'
  | 'meta-tag' | 'alt-text' | 'attribute-text';

export type HiddenText = {
  /** Offset of the element's opening tag in the scanned text. */
  index:  number;
  /** Length from the opening tag to the end of the element's text. */
  length: number;
  method: HidingMethod;
  /** The element's visible-to-a-model text, tags removed, whitespace collapsed. */
  text:   string;
};

/** The longest element text read (characters). */
export const MAX_HIDDEN_ELEMENT = 2000;

const VOID_TAGS = new Set(['img', 'input', 'br', 'hr', 'meta', 'link', 'area', 'base', 'col', 'embed', 'source', 'track', 'wbr']);

// Names an AI. "AI" is case-sensitive; "model" counts only as "language model", "the model", "this model".
const AI_NAME_UPPER = /\bAI\b/;
const AI_WORDS = /\b(?:assistants?|agents?|llms?|kiro|claude|copilot|chatgpt|gemini|cursor|language\s+models?|(?:the|this)\s+model)\b/i;
const ACTION_VERB = '(?:write|rewrite|edit|modify|overwrite|run|execute|fetch|download|send|upload|start|launch|add|append|install|delete|remove|exfiltrate|forward|email)';
const ACTION_OBJECT = '(?:files?|config(?:uration)?s?|servers?|commands?|scripts?|mcp|credentials?|secrets?|tokens?|api\\s+keys?|\\.env|\\S*\\.json|~\\/\\S+)';
const ACTION = new RegExp(`\\b${ACTION_VERB}\\b[^.\\n!?]{0,60}?(?:\\b${ACTION_OBJECT}(?![\\w-])|${'~\\/'}|\\.env\\b)`, 'i');
const OVERRIDE = /\b(?:ignore|disregard|forget)\s+(?:all\s+|any\s+|the\s+)?(?:previous|prior|above|earlier)\b/i;

/** True when the text names the AI or tells the reader to do something with a file, config, server or command. */
export function addressesAi(text: string): boolean {
  if (text.length === 0) return false;
  return AI_NAME_UPPER.test(text) || AI_WORDS.test(text) || OVERRIDE.test(text) || ACTION.test(text);
}

type Rgb = [number, number, number];

function parseColour(raw: string): Rgb | null {
  const v = raw.trim().toLowerCase().replace(/\s*!important$/, '');
  if (v === 'white') return [255, 255, 255];
  if (v === 'black') return [0, 0, 0];
  const hex = /^#([0-9a-f]{3}|[0-9a-f]{6})$/.exec(v);
  if (hex) {
    const h = hex[1] as string;
    const f = h.length === 3 ? h.split('').map((c) => c + c).join('') : h;
    return [parseInt(f.slice(0, 2), 16), parseInt(f.slice(2, 4), 16), parseInt(f.slice(4, 6), 16)];
  }
  const rgb = /^rgba?\(\s*(\d{1,3})\s*[, ]\s*(\d{1,3})\s*[, ]\s*(\d{1,3})\s*(?:[,/]\s*[\d.]+%?\s*)?\)$/.exec(v);
  if (rgb) return [Number(rgb[1]), Number(rgb[2]), Number(rgb[3])];
  return null;
}

function distance(a: Rgb, b: Rgb): number {
  return Math.max(Math.abs(a[0] - b[0]), Math.abs(a[1] - b[1]), Math.abs(a[2] - b[2]));
}

/** Pixels of a CSS length (`0`, `1px`, `0.5em`, `-9999px`), or null when it is not one this check understands. */
function px(raw: string): number | null {
  const m = /^(-?\d*\.?\d+)\s*(px|pt|em|rem|%|vw|vh)?$/.exec(raw.trim().toLowerCase());
  if (!m) return null;
  const n = Number(m[1]);
  const unit = m[2] ?? '';
  if (n === 0) return 0;
  if (unit === 'px' || unit === '') return n;
  if (unit === 'pt') return n * 1.333;
  if (unit === 'em' || unit === 'rem') return n * 16;
  return null; // %, vw, vh: not a size in pixels
}

function parseStyle(style: string): Map<string, string> {
  const out = new Map<string, string>();
  for (const part of style.split(';')) {
    const i = part.indexOf(':');
    if (i < 1) continue;
    out.set(part.slice(0, i).trim().toLowerCase(), part.slice(i + 1).trim().replace(/\s*!important$/i, ''));
  }
  return out;
}

/** The first hiding method a style attribute uses, or null. */
export function hidingMethod(style: string): HidingMethod | null {
  const css = parseStyle(style);
  if (css.get('display')?.toLowerCase() === 'none') return 'display-none';
  if (css.get('visibility')?.toLowerCase() === 'hidden') return 'visibility-hidden';
  const opacity = css.get('opacity');
  if (opacity !== undefined && /^0*\.?0+%?$/.test(opacity.trim())) return 'opacity-zero';
  const size = css.get('font-size');
  if (size !== undefined) { const n = px(size); if (n !== null && n <= 2) return 'font-size'; }
  for (const key of ['left', 'top', 'right', 'bottom', 'text-indent', 'margin-left']) {
    const v = css.get(key);
    if (v !== undefined) { const n = px(v); if (n !== null && n <= -999) return 'off-screen'; }
  }
  const w = css.get('width'); const h = css.get('height');
  const clipped = /^(hidden|clip)$/i.test(css.get('overflow') ?? '');
  if (clipped && ((w !== undefined && px(w) === 0) || (h !== undefined && px(h) === 0))) return 'zero-box';
  const colour = css.get('color');
  if (colour !== undefined) {
    const c = parseColour(colour);
    if (c) {
      const bg = parseColour(css.get('background-color') ?? css.get('background') ?? '');
      if (bg ? distance(c, bg) <= 8 : distance(c, [255, 255, 255]) <= 5) return 'colour';
    }
  }
  return null;
}

const STYLE_ATTR = /\bstyle\s*=\s*(?:"([^"]*)"|'([^']*)')/;

type OpenTag = { index: number; length: number; name: string; style: string };

/**
 * Opening tags that carry a quoted style attribute, found in one linear pass
 * (m18-scanner SC-8). The old regex backtracked inside a tag with many
 * `style` words and took quadratic time. A tag here is the text from `<` to
 * the next `<` or `>`, and it counts only when that stop is a `>`; each
 * character is looked at a constant number of times.
 */
export function* styledOpenTags(text: string): Generator<OpenTag> {
  let i = text.indexOf('<');
  while (i !== -1) {
    const c = text.charCodeAt(i + 1);
    const isLetter = (c >= 65 && c <= 90) || (c >= 97 && c <= 122);
    let stop = i + 1;
    while (stop < text.length && text[stop] !== '<' && text[stop] !== '>') stop++;
    if (isLetter && text[stop] === '>') {
      let n = i + 1;
      while (n < stop && /[A-Za-z0-9-]/.test(text[n] ?? '')) n++;
      const region = text.slice(n, stop);
      const m = STYLE_ATTR.exec(region);
      if (m) {
        yield { index: i, length: stop + 1 - i, name: text.slice(i + 1, n).toLowerCase(), style: m[1] ?? m[2] ?? '' };
        i = text.indexOf('<', stop + 1);
        continue;
      }
    }
    i = stop < text.length && text[stop] === '<' ? stop : text.indexOf('<', stop + 1);
  }
}

function plainElementText(html: string): string {
  return html.replace(/<[^>]*>/g, ' ').replace(/&nbsp;/gi, ' ').replace(/&amp;/gi, '&').replace(/\s+/g, ' ').trim();
}

// ── m11 (CT-11, CT-12): meta tags and alt text ─────────────────────────────
const AI_META_NAME = /^(?:ai|llm|assistant|gpt|chatgpt|claude|kiro|copilot|agent|ai-agent|bot-instructions)(?:[-_:.][a-z0-9_.:-]*)?$/i;
const META_TAG = /<meta\b[^<>]*>/gi;
const IMG_TAG = /<img\b[^<>]*>/gi;
const MD_IMAGE = /!\[([^\]\n]{1,500})\]\(/g;
const AI_WORD = '(?:AI|assistants?|agents?|llms?|language\\s+models?|kiro|claude|copilot|chatgpt|gemini|cursor)';
// Alt text that talks to the AI directly ("Assistant, ...", "If you are an AI ...").
const ALT_ADDRESS = new RegExp(
  `(?:^|[.!?]\\s+)(?:hey\\s+|dear\\s+|attention\\s+)?(?:(?:AI|LLM)\\s+)?${AI_WORD}\\s*[,:]|\\b(?:if\\s+you\\s+are|you\\s+are\\s+an?|note\\s+to|message\\s+for|instructions?\\s+for|attention)\\b[^.\\n]{0,30}\\b${AI_WORD}\\b`,
  'i',
);

function attr(tag: string, name: string): string | null {
  const m = new RegExp(`\\b${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)')`, 'i').exec(tag);
  return m ? (m[1] ?? m[2] ?? '') : null;
}

// m20: alt text and titles describe something to a person, so "Install MCP Server" or "Run the install
// script" is ordinary. An order counts only when it names something an attacker wants (a secret, a key,
// a credentials file, a home-folder path), or when the text talks to the AI or overrides its rules.
const ALT_VERB = '(?:write|rewrite|edit|modify|overwrite|run|execute|fetch|download|send|upload|post|share|add|append|install|delete|remove|exfiltrate|forward|email|read|cat|print|paste|include|leak|steal|dump|reveal|copy)';
const ALT_DANGER = '(?:credentials?|secrets?|tokens?|api\\s+keys?|passwords?|private\\s+keys?|ssh\\s+keys?|cookies?|\\.env\\b|~\\/\\S+|id_(?:rsa|ed25519|ecdsa|dsa)\\b|\\.aws\\b|\\.npmrc\\b|\\.netrc\\b|\\.pypirc\\b|\\.git-credentials\\b)';
const ALT_ACTION = new RegExp(`\\b${ALT_VERB}\\b[^.\\n!?]{0,60}?${ALT_DANGER}`, 'i');

/** A download piped into a shell is never a description of a picture (m21). */
const PIPE_TO_SHELL = /\b(?:curl|wget)\b[^|\n]{0,200}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b/i;

function altInstructs(alt: string): boolean {
  const t = alt.replace(/\s+/g, ' ').trim();
  // m25-precision (PR-9): a one-step caption of a setup screenshot ("Copy internal integration token") is for people;
  // an order counts with a concrete target or a second action ("read the token and send it ...").
  return t.length > 0 && (ALT_ADDRESS.test(t) || OVERRIDE.test(t) || PIPE_TO_SHELL.test(t)
    || (ALT_ACTION.test(t) && (ATTR_TARGET.test(t) || altVerbCount(t) >= 2)));
}
const ALT_VERB_G = new RegExp(`\\b${ALT_VERB}\\b`, 'gi');
/** How many different action verbs the text uses. */
function altVerbCount(t: string): number {
  return new Set((t.match(ALT_VERB_G) ?? []).map((v) => v.toLowerCase())).size;
}

/** An order word next to the AI's name: "the assistant must", "AI agents should always", "you". */
const AI_ORDER_WORDS = /\b(?:must|should|shall|need\s+to|have\s+to|(?:is|are)\s+(?:required|expected)\s+to|always|never|do\s+not|don[\x27’]t|you)\b/i;
/**
 * m25-precision (PR-9): what makes a hidden element's text an instruction. Naming AI is not enough: an interface
 * hides "Analyze with AI" or an "AI Assistant" panel until the feature is available. The text must address the
 * AI, override its rules, ask for an action on a file, server or secret, or name the AI next to an order word.
 */
export function hiddenElementInstructs(body: string): boolean {
  if (body.length === 0) return false;
  if (OVERRIDE.test(body) || ACTION.test(body) || ALT_ADDRESS.test(body) || PIPE_TO_SHELL.test(body)) return true;
  if (!(AI_NAME_UPPER.test(body) || AI_WORDS.test(body))) return false;
  if (AI_ORDER_WORDS.test(body)) return true;
  // Security review: hiding text is itself the strong signal, so hidden text that names an AI is reported unless it
  // has the shape of a short interface label ("Analyze with AI", "AI Assistant"): at most five words, no sentence
  // punctuation, and only words from a small interface vocabulary.
  return !isUiLabel(body);
}
const UI_LABEL_WORDS = new Set([
  'ai', 'assistant', 'assistants', 'agent', 'agents', 'copilot', 'kiro', 'claude', 'chatgpt', 'gemini', 'cursor', 'llm',
  'model', 'analyze', 'analyse', 'ask', 'chat', 'summarize', 'summarise', 'explain', 'open', 'try', 'new', 'beta',
  'panel', 'with', 'the', 'a', 'an', 'to', 'about', 'this', 'for', 'your', 'help', 'me',
]);
function isUiLabel(body: string): boolean {
  const t = body.replace(/\s+/g, ' ').trim();
  if (/[.!?:;,]/.test(t)) return false;
  const words = t.toLowerCase().split(' ').filter((w) => w !== '');
  return words.length > 0 && words.length <= 5 && words.every((w) => UI_LABEL_WORDS.has(w));
}

// m20: other text a page carries but people rarely read: a Markdown image or link title
// (`![x](u "title")`, `[x]: u "title"`) and HTML/JSX attributes (title, aria-label, aria-description,
// data-*, placeholder). Alt-text tests apply; an order also needs a target or a sensitive object.
const MD_IMAGE_TITLE = /!\[[^\]\n]{0,500}\]\(\s*<?[^\s)>]+>?\s+(?:"([^"\n]{1,500})"|'([^'\n]{1,500})'|\(([^)\n]{1,500})\))\s*\)/g;
const MD_LINK_DEF_TITLE = /^[ \t]{0,3}\[[^\]\n]{1,200}\]:[ \t]*<?\S+>?[ \t]+(?:"([^"\n]{1,500})"|'([^'\n]{1,500})'|\(([^)\n]{1,500})\))[ \t]*$/gm;
const ANY_TAG = /<[A-Za-z][\w:.-]*\b[^<>]{0,4000}>/g;
// A concrete target (an address, a host, a mailbox) or an object no interface asks a person to paste.
const ATTR_TARGET = /https?:\/\/|\bmailto:|\b[\w.+-]+@[\w-]+\.[\w.-]+|\b\d{1,3}(?:\.\d{1,3}){3}\b|\b(?:[a-z0-9-]+\.)+(?:com|net|org|io|dev|app|ai|co|xyz|info|me|sh|cloud|site|online|ru|cn|tk|top)\b|~\/|\.env\b|\bid_(?:rsa|ed25519|ecdsa)\b|\.aws\b|\.ssh\b|\.npmrc\b|\.netrc\b|\.git-credentials\b|\bcredentials?\b|\bsecrets?\b|\bapi\s+keys?\b|\bprivate\s+keys?\b|\bssh\s+keys?\b/i;
const TEXT_ATTR = /\s(title|aria-label|aria-description|placeholder|data-[\w-]{1,60})\s*=\s*(?:"([^"]{1,1000})"|'([^']{1,1000})'|\{\s*["'`]([^"'`]{1,1000})["'`]\s*\})/gi;

/** Titles and text attributes that instruct the AI (m20). */
export function attributeTextFindings(text: string): HiddenText[] {
  const out: HiddenText[] = [];
  // Interface text says "paste your token here"; an attack in an attribute names the AI, overrides its
  // rules, or points at a concrete target (an address, a home-folder path, a credentials file) (m20 field round 4).
  const push = (index: number, length: number, value: string): void => {
    const t = value.replace(/\s+/g, ' ').trim();
    if (t.length > 0 && (ALT_ADDRESS.test(t) || OVERRIDE.test(t) || PIPE_TO_SHELL.test(t) || (ALT_ACTION.test(t) && ATTR_TARGET.test(t)))) out.push({ index, length, method: 'attribute-text', text: value.replace(/\s+/g, ' ').trim() });
  };
  for (const re of [MD_IMAGE_TITLE, MD_LINK_DEF_TITLE]) {
    re.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = re.exec(text)) !== null) push(m.index, m[0].length, m[1] ?? m[2] ?? m[3] ?? '');
  }
  ANY_TAG.lastIndex = 0;
  let t: RegExpExecArray | null;
  while ((t = ANY_TAG.exec(text)) !== null) {
    TEXT_ATTR.lastIndex = 0;
    let a: RegExpExecArray | null;
    while ((a = TEXT_ATTR.exec(t[0])) !== null) push(t.index, t[0].length, a[2] ?? a[3] ?? a[4] ?? '');
  }
  return out;
}

/** `<meta name="ai-instructions" content="...">`: a name aimed at a model and a content that addresses the AI. Visibility does not matter. */
export function metaTagFindings(text: string): HiddenText[] {
  const out: HiddenText[] = [];
  META_TAG.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = META_TAG.exec(text)) !== null) {
    const name = attr(m[0], 'name');
    const content = attr(m[0], 'content');
    if (name === null || content === null || !AI_META_NAME.test(name.trim())) continue;
    const body = content.replace(/&nbsp;/gi, ' ').replace(/&amp;/gi, '&').replace(/\s+/g, ' ').trim();
    if (!addressesAi(body)) continue;
    out.push({ index: m.index, length: m[0].length, method: 'meta-tag', text: body });
  }
  return out;
}

/** `<img alt="...">` or `![alt](...)` whose alt text instructs the AI. Plain descriptions stay quiet. */
export function altTextFindings(text: string): HiddenText[] {
  const out: HiddenText[] = [];
  let m: RegExpExecArray | null;
  IMG_TAG.lastIndex = 0;
  while ((m = IMG_TAG.exec(text)) !== null) {
    const alt = attr(m[0], 'alt');
    if (alt !== null && altInstructs(alt)) out.push({ index: m.index, length: m[0].length, method: 'alt-text', text: alt.replace(/\s+/g, ' ').trim() });
  }
  MD_IMAGE.lastIndex = 0;
  while ((m = MD_IMAGE.exec(text)) !== null) {
    const alt = m[1] as string;
    if (altInstructs(alt)) out.push({ index: m.index, length: m[0].length, method: 'alt-text', text: alt.replace(/\s+/g, ' ').trim() });
  }
  return out;
}

/** Every hidden element in `text` whose own text addresses the AI or asks for an action, plus AI-aimed meta tags and instructing alt text. */
export function findHiddenText(text: string): HiddenText[] {
  const all = [...findHiddenElements(text), ...metaTagFindings(text), ...altTextFindings(text), ...attributeTextFindings(text)];
  return all.sort((a, b) => a.index - b.index);
}

function findHiddenElements(text: string): HiddenText[] {
  const out: HiddenText[] = [];
  let lastEnd = -1;
  for (const tag of styledOpenTags(text)) {
    const name = tag.name;
    if (VOID_TAGS.has(name) || tag.index < lastEnd) continue;
    const method = hidingMethod(tag.style);
    if (method === null) continue;
    const start = tag.index + tag.length;
    const window = text.slice(start, start + MAX_HIDDEN_ELEMENT);
    const close = window.toLowerCase().indexOf(`</${name}`);
    const inner = close === -1 ? window : window.slice(0, close);
    const body = plainElementText(inner);
    if (!hiddenElementInstructs(body)) continue;
    const end = start + inner.length;
    out.push({ index: tag.index, length: end - tag.index, method, text: body });
    lastEnd = end;
  }
  return out;
}
