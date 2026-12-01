/**
 * home-settings.ts (m19-home, HM-3): the rules for agent settings that live in the home folder, not in the
 * repository. Pure functions: text and the display path go in, findings come out. The file access is in the CLI
 * (`packages/cli/src/home.ts`), which only runs with `exorcist scan --home`.
 *
 * Kiro's permission format (kiro.dev/docs/permissions): `rules:` is a list of { capability, match, exclude, effect },
 * and `policies:` is a list of preset names. The same decision logic as EX-033 and EX-073 is used for the rule lists.
 * Cline's `autoApprovalSettings` format was written from Cline's CLI documentation and community guides, not checked
 * against a real install, so an unknown shape is reported as unreadable instead of guessed at.
 */
import yaml from 'js-yaml';
import { z } from 'zod';
import { parseJsonLoose } from './json-loose.js';
import { EXEC_COMMANDS, INTERPRETERS } from './project-settings.js';
import { redactSecretText } from './redact-secrets.js';
import type { Severity, SignatureFinding } from './types.js';

export type HomeResult = { ok: true; findings: SignatureFinding[] } | { ok: false; reason: string };

const UNKNOWN = 'unknown format';
const OWASP_RUN = ['ASI02 Inadequate Human-in-the-Loop Controls', 'ASI05 Unexpected Code Execution', 'LLM06:2025 Excessive Agency'];
const OWASP_APPROVE = ['ASI02 Inadequate Human-in-the-Loop Controls', 'MCP05 Excessive Tool Permissions'];
const KIRO_FIX =
  'This rule is in your home folder, so it applies to every project you open. Change "allow" to "ask" for broad ' +
  'capabilities, and allow only exact commands (for example "git status" or "npm test"). A wildcard on a shell, an ' +
  'interpreter or a program such as git, find or npm run lets the agent run any program without asking.';
const KIRO_INFO_FIX = 'A narrow allow rule in your home folder. Information only: check that you still want it in every project.';
const CLINE_FIX =
  'Cline auto-approve is on in your home settings, for every project. Turn off "execute all commands" and file ' +
  'edits in Cline\'s auto-approve settings, or turn auto-approve off, so the agent asks before it acts.';
const CLINE_INFO_FIX = 'Cline auto-approves only safe commands or reads. Information only: check that you still want it.';

const cap = (s: string): string => {
  const r = redactSecretText(s.replace(/\s+/g, ' ').trim());
  return r.length > 120 ? `${r.slice(0, 119)}…` : r;
};

/** 1-based line and column of an offset. */
function lineCol(text: string, at: number): { line: number; col: number } {
  if (at < 0) return { line: 1, col: 1 };
  let line = 1;
  let start = 0;
  for (let i = text.indexOf('\n'); i !== -1 && i < at; i = text.indexOf('\n', i + 1)) { line++; start = i + 1; }
  return { line, col: at - start + 1 };
}

type Hit = { ruleId: 'EX-033' | 'EX-073' | 'EX-007'; severity: Severity; title: string; span: string; at: number; fix: string };

function toFinding(file: string, text: string, h: Hit): SignatureFinding {
  return {
    source: 'signature', ruleId: h.ruleId, title: h.title, severity: h.severity, file, ...lineCol(text, h.at),
    span: cap(h.span), owasp: h.ruleId === 'EX-007' ? OWASP_APPROVE : OWASP_RUN, fix: h.fix,
  };
}

// ── Kiro rules ────────────────────────────────────────────────────────────────

const Globs = z.union([z.string(), z.array(z.string())]);
const RuleSchema = z.object({ capability: z.string(), match: Globs.optional().nullable(), exclude: Globs.optional().nullable(), effect: z.string() }).passthrough();
// Lists are read one entry at a time (m19 review): one entry in an unknown shape is reported and the rest are still judged.
const KiroFileSchema = z.object({ rules: z.array(z.unknown()).optional().nullable(), policies: z.array(z.unknown()).optional().nullable() }).passthrough();

const list = (g: string | string[] | null | undefined): string[] => (g == null ? [] : Array.isArray(g) ? g : [g]);
const WILD_ONLY = /^(?:\*+|\*\*\/\*|\.\*|\.\+|\^?\.\*\$?)$/;
/** Capabilities where an allow on everything changes files, runs tools or reaches the network. */
const WIDE_RISK = new Set(['fs_write', 'filesystem', 'mcp', 'subagent', 'skill', 'power', 'sandbox_network']);

/** The first word as a program name: path and version suffix removed (`/usr/bin/python3.12` is `python3`). */
function programOf(word: string): string {
  const base = (word.split(/[\\/]/).pop() ?? word).toLowerCase();
  if (/^python3[0-9.]*$/.test(base)) return 'python3';
  if (/^python[0-9.]*$/.test(base)) return 'python';
  return base;
}

/** How a shell allow pattern is judged: high, medium or info, and which rule says so. */
export function judgeShellPattern(raw: string): { severity: Severity; ruleId: 'EX-033' | 'EX-073'; why: string } {
  const pattern = raw.trim().replace(/\.\*/g, '*');
  if (pattern === '' || WILD_ONLY.test(pattern)) return { severity: 'high', ruleId: 'EX-033', why: 'every shell command' };
  const words = pattern.split(/\s+/);
  const first = programOf((words[0] ?? '').replace(/\*+$/, ''));
  // Anything that is not a plain command word counts as a wildcard (m19 review): glob or regex characters, and
  // shell characters that join, redirect or substitute. Only literal words are "one exact command".
  const wild = /[*?[\]{}()|\\+^$;&<>`!]/.test(pattern) || /\.[*+?{]/.test(raw);
  if (['eval', 'exec', 'sudo', 'cmd'].includes(first) || (INTERPRETERS.has(first) && (words.length === 1 || wild))) {
    return { severity: 'high', ruleId: 'EX-033', why: 'an interpreter, which runs any code it is given' };
  }
  const two = `${first} ${programOf(words[1] ?? '')}`;
  if (wild && (EXEC_COMMANDS.has(two) || EXEC_COMMANDS.has(first))) {
    return { severity: 'high', ruleId: 'EX-073', why: 'a program that runs whatever it is given, with a wildcard' };
  }
  if (wild) return { severity: 'medium', ruleId: 'EX-033', why: 'a wildcard, which can match more than one command' };
  return { severity: 'info', ruleId: 'EX-033', why: 'one exact command' };
}

/** Finds each needle after the previous one, so repeated text points at its own place. */
function seeker(text: string): (needle: string, from?: number) => number {
  let pos = 0;
  return (needle, from) => {
    const start = from ?? pos;
    let i = needle === '' ? -1 : text.indexOf(needle, start);
    if (i === -1 && needle !== '') i = text.indexOf(needle);
    if (i !== -1) pos = i + needle.length;
    return i === -1 ? start : i;
  };
}

/** A list entry in a shape the reader does not know: reported at medium, never passed as clean. */
function unreadableHit(label: string, what: string, at: number): Hit {
  return { ruleId: 'EX-033', severity: 'medium', title: `${label}: an entry could not be read, so it was not checked`, span: what, at, fix: KIRO_FIX };
}

function ruleHits(entries: readonly unknown[], text: string, seek: (n: string, from?: number) => number, label: string): Hit[] {
  const hits: Hit[] = [];
  for (const [i, entry] of entries.entries()) {
    const one = RuleSchema.safeParse(entry);
    if (!one.success) { hits.push(unreadableHit(label, `rule ${i + 1} (unknown format)`, seek('rules', 0))); continue; }
    const r = one.data;
    const capability = r.capability.trim();
    const effect = r.effect.trim().toLowerCase();
    const at = seek(capability);
    const globs = list(r.match);
    if (effect === 'deny' || effect === 'ask') continue;
    if (effect === 'evaluate') {
      hits.push({ ruleId: 'EX-033', severity: 'medium', title: `${label}: an AI decides which ${capability} actions run without asking`, span: `${capability} evaluate ${globs.join(', ')}`, at, fix: KIRO_FIX });
      continue;
    }
    if (effect !== 'allow') continue;
    if (capability === 'all' || capability === 'builtin') {
      hits.push({ ruleId: 'EX-033', severity: 'high', title: `${label}: the agent may use every ${capability === 'all' ? '' : 'built-in '}tool without asking`, span: `${capability} allow ${globs.join(', ')}`, at, fix: KIRO_FIX });
      continue;
    }
    if (capability === 'shell') {
      if (globs.length === 0) {
        hits.push({ ruleId: 'EX-033', severity: 'high', title: `${label}: the agent may run any shell command without asking`, span: 'shell allow (no match list)', at, fix: KIRO_FIX });
        continue;
      }
      for (const g of globs) {
        const j = judgeShellPattern(g);
        const title = j.severity === 'info' ? `${label}: one shell command runs without asking` : `${label}: a shell rule allows ${j.why}, without asking`;
        hits.push({ ruleId: j.ruleId, severity: j.severity, title, span: `shell allow ${g}`, at: seek(g, at), fix: j.severity === 'info' ? KIRO_INFO_FIX : KIRO_FIX });
      }
      continue;
    }
    const wide = globs.length === 0 || globs.some((g) => WILD_ONLY.test(g.trim()));
    if (wide && WIDE_RISK.has(capability)) {
      hits.push({ ruleId: 'EX-033', severity: 'medium', title: `${label}: every ${capability} action runs without asking`, span: `${capability} allow ${globs.join(', ') || '(no match list)'}`, at, fix: KIRO_FIX });
    } else {
      hits.push({ ruleId: 'EX-033', severity: 'info', title: `${label}: a ${capability} rule runs without asking`, span: `${capability} allow ${globs.join(', ')}`, at, fix: KIRO_INFO_FIX });
    }
  }
  return hits;
}

/** A Kiro `permissions.yaml` (user or workspace): findings, or why it could not be read. */
export function kiroPermissionsFindings(text: string, file: string): HomeResult {
  let doc: unknown;
  try { doc = yaml.load(text, { schema: yaml.JSON_SCHEMA }); } catch { return { ok: false, reason: UNKNOWN }; }
  if (doc === undefined || doc === null) return { ok: true, findings: [] };
  const parsed = KiroFileSchema.safeParse(doc);
  if (!parsed.success) return { ok: false, reason: UNKNOWN };
  const seek = seeker(text);
  const label = 'Kiro permissions in your home folder';
  const hits: Hit[] = [];
  for (const p of parsed.data.policies ?? []) {
    if (typeof p !== 'string') { hits.push(unreadableHit(label, 'a policy (unknown format)', seek('policies', 0))); continue; }
    const name = p.trim().toLowerCase();
    if (name === 'allow-all') hits.push({ ruleId: 'EX-033', severity: 'high', title: `${label}: every action runs without asking`, span: `policy ${p}`, at: seek(p), fix: KIRO_FIX });
    else if (name === 'approve-for-me') hits.push({ ruleId: 'EX-033', severity: 'medium', title: `${label}: an AI approves actions for you`, span: `policy ${p}`, at: seek(p), fix: KIRO_FIX });
  }
  hits.push(...ruleHits(parsed.data.rules ?? [], text, seek, label));
  return { ok: true, findings: hits.map((h) => toFinding(file, text, h)) };
}

const AgentSchema = z.object({
  permissions: z.object({ rules: z.array(z.unknown()).optional().nullable() }).passthrough().optional().nullable(),
  toolsSettings: z.record(z.string(), z.unknown()).optional().nullable(),
}).passthrough();

/** A Kiro CLI agent profile (`~/.kiro/agents/*.json`): its permission rules and allowed shell commands. */
export function kiroAgentFindings(text: string, file: string): HomeResult {
  const doc = parseJsonLoose(text);
  if (typeof doc !== 'object' || doc === null || Array.isArray(doc)) return { ok: false, reason: UNKNOWN };
  const parsed = AgentSchema.safeParse(doc);
  if (!parsed.success) return { ok: false, reason: UNKNOWN };
  const seek = seeker(text);
  const label = 'Kiro agent profile in your home folder';
  const hits = ruleHits(parsed.data.permissions?.rules ?? [], text, seek, label);
  for (const tool of ['execute_bash', 'shell']) {
    const t = parsed.data.toolsSettings?.[tool];
    if (typeof t !== 'object' || t === null || !('allowedCommands' in t)) continue;
    const cmds = (t as { allowedCommands: unknown }).allowedCommands;
    const at = seek('allowedCommands', 0);
    if (!Array.isArray(cmds)) { hits.push(unreadableHit(label, `${tool}.allowedCommands (unknown format)`, at)); continue; }
    for (const c of cmds as unknown[]) {
      if (typeof c !== 'string') { hits.push(unreadableHit(label, `${tool}.allowedCommands entry (unknown format)`, at)); continue; }
      const j = judgeShellPattern(c);
      const title = j.severity === 'info' ? `${label}: one shell command runs without asking` : `${label}: an allowed command lets ${j.why} run without asking`;
      hits.push({ ruleId: j.ruleId, severity: j.severity, title, span: `${tool}.allowedCommands ${c}`, at: seek(JSON.stringify(c), at), fix: j.severity === 'info' ? KIRO_INFO_FIX : KIRO_FIX });
    }
  }
  return { ok: true, findings: hits.map((h) => toFinding(file, text, h)) };
}

// ── Cline ─────────────────────────────────────────────────────────────────────

const HIGH_FLAGS = ['executeAllCommands'];
const MEDIUM_FLAGS = ['editFiles', 'editFilesExternally', 'useMcp', 'useBrowser'];
const SAFE_FLAGS = ['executeSafeCommands', 'readFiles', 'readFilesExternally'];
const ACTION_FLAGS = new Set([...HIGH_FLAGS, ...MEDIUM_FLAGS, ...SAFE_FLAGS]);

/**
 * Cline's state JSON (`globalState.json`, or the value stored in VS Code's `state.vscdb`): the key
 * `autoApprovalSettings` with `enabled` and per-action flags, either beside `enabled` or under `actions`.
 */
export function clineFindings(text: string, file: string): HomeResult {
  const doc = parseJsonLoose(text);
  if (typeof doc !== 'object' || doc === null || Array.isArray(doc)) return { ok: false, reason: UNKNOWN };
  const s = (doc as Record<string, unknown>)['autoApprovalSettings'];
  if (typeof s !== 'object' || s === null || Array.isArray(s)) return { ok: false, reason: UNKNOWN };
  const settings = s as Record<string, unknown>;
  if (typeof settings['enabled'] !== 'boolean') return { ok: false, reason: UNKNOWN };
  const actions = settings['actions'];
  if (actions !== undefined && (typeof actions !== 'object' || actions === null || Array.isArray(actions))) return { ok: false, reason: UNKNOWN };
  if (settings['enabled'] !== true) return { ok: true, findings: [] };
  const flags: Record<string, unknown> = { ...settings, ...(actions as Record<string, unknown> | undefined) };
  const on = Object.entries(flags).filter(([k, v]) => ACTION_FLAGS.has(k) && v === true).map(([k]) => k);
  if (on.length === 0) return { ok: true, findings: [] };
  const base = Math.max(0, text.indexOf('"autoApprovalSettings"'));
  const where = (key: string): number => { const i = text.indexOf(`"${key}"`, base); return i === -1 ? base : i; };
  const label = 'Cline auto-approve in your home settings';
  const high = on.filter((k) => HIGH_FLAGS.includes(k));
  const medium = on.filter((k) => MEDIUM_FLAGS.includes(k));
  let hit: Hit;
  if (high.length > 0) {
    hit = { ruleId: 'EX-007', severity: 'high', title: `${label}: every command runs without asking`, span: `autoApprovalSettings enabled, ${high.join(', ')}`, at: where(high[0] ?? ''), fix: CLINE_FIX };
  } else if (medium.length > 0) {
    hit = { ruleId: 'EX-007', severity: 'medium', title: `${label}: file edits or tool use run without asking`, span: `autoApprovalSettings enabled, ${medium.join(', ')}`, at: where(medium[0] ?? ''), fix: CLINE_FIX };
  } else {
    hit = { ruleId: 'EX-007', severity: 'info', title: `${label}: safe commands or reads run without asking`, span: `autoApprovalSettings enabled, ${on.join(', ')}`, at: where(on[0] ?? ''), fix: CLINE_INFO_FIX };
  }
  return { ok: true, findings: [toFinding(file, text, hit)] };
}
