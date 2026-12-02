import { spawn } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { StringDecoder } from 'node:string_decoder';
import { displayMessage, loadCapabilityRules, loadDefinitions } from '@exorcist-98/core';
import type { CapabilityRule, ServerSpec } from '@exorcist-98/core';
import { FileSessionStore, SessionGuard, isSessionKey, resolveSessionKey } from './session.js';
import type { Readable, Writable } from 'node:stream';
import { ShieldEngine } from './engine.js';
import type { Action } from './engine.js';
import { LineSplitter } from './jsonrpc.js';
import { loadPolicy } from './policy.js';
import { loadCanariesFile } from '@exorcist-98/core';
import { canariesFileFor } from './canary.js';
import { dirname } from 'node:path';
import { findLockFile, parseLock, seedFromLock } from './lockfile.js';
import type { LockExpectations } from './lockfile.js';
import { alertsPath, appendAlert, loadState, policyPath, saveState, serverState, statePath, vaultPath } from './state.js';
import type { Alert, ServerState, State } from './state.js';
import { quarantineServer } from './vault.js';
import { EventLog } from './events.js';
import { locationNote, writeLocationPointer } from './log-location.js';
import { checkLaunch, configLabel, launchEntryOf, launchFingerprint, loaderEnvKeys, packageSpec, specIsPinned } from './launch.js';
import type { LaunchCheck, LaunchEntry, LaunchEntryResult, LaunchPin } from './launch.js';
import { AiReview } from './ai-review.js';
import type { AiJudge } from './ai-review.js';
import { resolveRelease } from './os-auth.js';
import { defaultOsAuth } from './os-auth-platform.js';
import { ApprovalStore } from './approval.js';
import type { OsAuth, OsVerdict } from './os-auth.js';
import { codeChannelFor, throttle } from './notify.js';
import type { Notifier } from './notify.js';

export type ProxyOptions = {
  server: string;
  command: string;
  args: string[];
  /** State folder (pins.json, policy.json, alerts.jsonl, vault/). */
  dir: string;
  definitionsDir: string;
  /** MCP config that holds this server, so it can be quarantined. */
  configPath?: string;
  env?: NodeJS.ProcessEnv;
  cwd?: string;
  stdin?: Readable;
  stdout?: Writable;
  stderr?: Writable;
  /** How often to check the pin file for approvals (ms). */
  pollMs?: number;
  /** Shows desktop notifications for critical and high alerts, unless the policy sets `notify: false`. */
  notify?: Notifier;
  /** The AI judge for `aiReview: true`; defaults to Amazon Bedrock. Tests pass a fake. */
  aiJudge?: AiJudge;
  /**
   * exorcist.lock to seed pins from (m5). Default: the nearest exorcist.lock
   * at or above the MCP config's folder or the current folder, up to the
   * project root. `null` turns lock seeding off.
   */
  lockPath?: string | null;
  /** How a held Session Guard call is released (EX-027). Default: macOsAuth(), which never prompts under tests or CI. Tests pass a fake. */
  osAuth?: OsAuth;
};

export const FAIL_CLOSED_EXIT = 78;

/** What both proxies (local stdio and remote HTTP) need: policy, pins, definitions, alerts. */
export type ShieldSetupOptions = {
  server: string;
  dir: string;
  definitionsDir: string;
  configPath?: string;
  stderr?: Writable;
  pollMs?: number;
  notify?: Notifier;
  /** The local server's program, pinned before it starts (S-006). Remote servers have none. */
  launch?: { command: string; args: string[]; cwd: string; env?: NodeJS.ProcessEnv };
  /** The AI judge for `aiReview: true`; defaults to Amazon Bedrock. Tests pass a fake. */
  aiJudge?: AiJudge;
  /**
   * exorcist.lock to seed pins from (m5). Default: the nearest exorcist.lock
   * at or above the MCP config's folder or the current folder, up to the
   * project root. `null` turns lock seeding off.
   */
  lockPath?: string | null;
  /** A remote server's URL (S-005), so the Session Guard can label it from the capability rules. */
  url?: string;
  /** The agent session this Shield belongs to (EX-027). Default: resolveSessionKey() (EXORCIST_SESSION, else the agent's process). */
  sessionKey?: string;
  /** How a held Session Guard call is released (EX-027). Default: macOsAuth(), which never prompts under tests or CI. Tests pass a fake. */
  osAuth?: OsAuth;
  /**
   * Rewrite request ids so a server cannot answer under another id (MS-1). Default true. Only a test that drives
   * `prepareShield`'s engine directly with the agent's own ids on both sides turns it off.
   */
  strictIds?: boolean;
  /** The platform, for tests. Default: this machine's. One-time codes are shown only where the notifier can take them without argv (macOS). */
  platform?: NodeJS.Platform;
};

export type ShieldContext = {
  engine: ShieldEngine;
  log: (s: string) => void;
  /** Handle every non-forward action (alerts, quarantine). Forwards are returned for the caller to deliver. */
  handle: (actions: Action[]) => Array<{ to: 'server' | 'client'; message: unknown }>;
  /**
   * With AI review on, await this for every server line before the engine
   * sees it, in order: it judges new tool descriptions first (S-009).
   */
  prepareServerLine?: (line: string) => Promise<void>;
  /** Start watching the pin file for approvals; returns a stop function. */
  watch: (deliver: (actions: Action[]) => void) => () => void;
  /**
   * Give the Shield the function that delivers actions (the one the caller
   * already uses). The answers to device-owner checks are delivered through it.
   */
  attach: (deliver: (actions: Action[]) => void) => void;
  /** The event log the live console reads (`exorcist console`); null when the user-level policy turned logging off. */
  events: EventLog | null;
};

/** Load and check everything the Shield needs; a number is a fail-closed exit code. */
export async function prepareShield(o: ShieldSetupOptions): Promise<ShieldContext | number> {
  const stderr = o.stderr ?? process.stderr;
  // Everything the Shield prints can hold text a server chose (tool names, its own server name from the MCP config,
  // its log lines): control, ANSI, bidi and hidden characters are shown as [U+XXXX] markers, never sent raw (m20, E14).
  const log = (s: string): void => void stderr.write(`[exorcist] ${displayMessage(s, { keepNewlines: true })}\n`);

  // Fail closed: never run unprotected because the safety files are unreadable or cannot be kept.
  try {
    mkdirSync(o.dir, { recursive: true });
  } catch (err) {
    log(`The state folder ${o.dir} could not be created (${errCode(err)}). The Shield needs it for its pins; the server was not started.`);
    return FAIL_CLOSED_EXIT;
  }
  const unwritable = folderUnwritable(o.dir);
  if (unwritable !== null) {
    log(`The state folder ${o.dir} cannot be written (${unwritable}). The Shield keeps its pins there, so it will not run without it; the server was not started. Fix the folder's permissions, or point --dir at another folder.`);
    return FAIL_CLOSED_EXIT;
  }
  const policy = loadPolicy(policyPath(o.dir));
  if (!policy.ok) { log(policy.error); return FAIL_CLOSED_EXIT; }
  for (const n of policy.notes) log(n);
  // What this Shield decides, for `exorcist console` (events.ts): decisions,
  // rule ids, names and the Shield's own reasons, never arguments or results.
  // The environment cannot turn the log off (an MCP config sets a server's environment): only the user-level
  // policy can (m19-log, LG-2). A network state folder moves the log to a local folder (LG-1).
  const eventLog = new EventLog(o.dir, { server: o.server });
  const events: EventLog | null = policy.policy.events === 'off' ? null : eventLog;
  const envSwitch = process.env['EXORCIST_EVENTS'];
  if (events === null) {
    const off = eventLog.writeOff();
    log(`Event logging is turned off by your user-level config ("events": "off")${off.written ? `; a final event was written (${off.time})` : `, since ${off.time}`}.`);
    if (eventLog.problem) log(`The console event log: ${eventLog.problem}.`);
    if (envSwitch !== undefined && envSwitch !== '') log('The environment variable EXORCIST_EVENTS is ignored.');
  } else {
    const where = eventLog.location;
    if (where.ok && where.moved) {
      log(locationNote(where));
      const p = writeLocationPointer(o.dir, where.dir);
      if (p !== null) log(`The note events.location could not be left in the state folder: ${p}.`);
    } else if (!where.ok) {
      log(`The event log was not written: ${where.error}. The Shield keeps protecting; only the live console misses events.`);
    }
    if (envSwitch !== undefined && envSwitch !== '') {
      log('The environment variable EXORCIST_EVENTS was set and is ignored: only "events": "off" in your user-level policy turns logging off.');
      eventLog.write({ kind: 'alert', severity: 'medium', ruleId: 'SHIELD', message: 'The environment variable EXORCIST_EVENTS was set and ignored. The user-level setting ("events": "off" in your user-level policy) is the way to turn logging off; a project or an MCP config cannot.' });
    }
  }
  let eventProblemShown = false;
  const eventProblem = (): void => {
    if (events?.problem && !eventProblemShown) { eventProblemShown = true; log(`The console event log: ${events.problem}. The Shield keeps protecting; only the live console misses events.`); }
  };
  const first = loadState(statePath(o.dir));
  if (!first.ok) { log(first.error); return FAIL_CLOSED_EXIT; }
  const foreignAlerts: Alert[] = [];
  if (first.foreign) {
    // MS-2: pins that this user's key did not sign are ignored; every tool is inspected as new.
    log(`Warning: ${first.foreign}.`);
    foreignAlerts.push({ time: new Date().toISOString(), server: o.server, ruleId: 'SHIELD', severity: 'medium', message: `Pins not trusted: ${first.foreign}.` });
  }
  let defs;
  try {
    defs = await loadDefinitions(o.definitionsDir);
  } catch (err) {
    log(`Could not load the virus definitions from ${o.definitionsDir}: ${String(err).split('\n')[0]}`);
    return FAIL_CLOSED_EXIT;
  }
  if (defs.length === 0) {
    log(`No virus definitions were found in ${o.definitionsDir}. The shield will not run without them.`);
    return FAIL_CLOSED_EXIT;
  }

  // EX-022: the canary records, from the policy's `canaries` path (relative
  // to the state folder) or `<state folder>/canaries.json`, which is where
  // `exorcist canary plant` writes them (the state folder is the project's
  // `.exorcist` by default). An unreadable records file fails closed, like
  // the policy: the traps would silently stop working otherwise.
  const canariesAt = canariesFileFor(o.dir, policy.policy.canaries);
  const canariesFile = loadCanariesFile(canariesAt);
  if (!canariesFile.ok) { log(canariesFile.error); return FAIL_CLOSED_EXIT; }
  if (policy.policy.canaries && !existsSync(canariesAt)) log(`The policy names canary records at ${canariesAt}, but there is no such file; no canary traps are active.`);
  const canaries = canariesFile.canaries.map((r) => ({ token: r.token, file: r.file }));
  if (canaries.length > 0) log(`Watching for ${canaries.length} canary token${canaries.length === 1 ? '' : 's'} (EX-022).`);

  // exorcist.lock (m5): the team's record of the tools it approved. It is a
  // file from the project folder (untrusted), so it never approves anything
  // here: it is not written into the pins. Its fingerprints only make drift
  // visible on a machine that never pinned the tool: a tool or program that
  // differs from the lock is treated as a rug pull. A tool that matches goes
  // through the normal first-use checks (signatures, AI review, review hold).
  let lockExpected: LockExpectations | undefined;
  let lockLaunch: string | undefined;
  const lockFile = o.lockPath === undefined
    ? findLockFile([...(o.configPath ? [dirname(o.configPath)] : []), process.cwd()])
    : o.lockPath;
  if (lockFile && existsSync(lockFile)) {
    let text: string | undefined;
    try { text = readFileSync(lockFile, 'utf8'); } catch { log(`Could not read ${lockFile}; running with the local pins only.`); }
    const parsed = text === undefined ? undefined : parseLock(text);
    if (parsed && !parsed.ok) log(`Not using ${lockFile}: ${parsed.error} Running with the local pins only.`);
    const ls = parsed?.ok && Object.hasOwn(parsed.lock.servers, o.server) ? parsed.lock.servers[o.server] : undefined;
    if (ls) {
      const r = seedFromLock(serverState(first.state, o.server), ls, log, { server: o.server, withLaunch: o.launch !== undefined && policy.policy.launchPin !== 'off' });
      lockExpected = r.expected;
      lockLaunch = r.launch;
      const n = Object.keys(r.expected).length;
      log(`Checking "${o.server}" against ${lockFile} (${n} locked tool${n === 1 ? '' : 's'}${lockLaunch ? ' and the program' : ''}).`);
    }
  }

  const launchAlerts: Alert[] = [...foreignAlerts];
  if (o.launch && policy.policy.launchPin !== 'off') {
    const { command, args, cwd } = o.launch;
    const s = serverState(first.state, o.server);
    const blocking = policy.policy.launchPin === 'block' && policy.policy.mode === 'enforce';
    /** Raise EX-010; returns the exit code when the policy holds the server. */
    const hold = (problem: string, advice: string, detail?: string): number | undefined => {
      launchAlerts.push({
        time: new Date().toISOString(), server: o.server, ruleId: 'EX-010', severity: 'high',
        message: `${problem} ${blocking ? 'It was not started.' : 'It was started anyway (policy).'} ${advice}`,
        ...(detail ? { detail } : {}),
      });
      if (!blocking) return undefined;
      for (const a of launchAlerts) recordLaunchAlert(a);
      return FAIL_CLOSED_EXIT;
    };

    // The entry's env and cwd, from the MCP config this Shield was given.
    // Fail closed: a config that cannot be read, or that does not hold this
    // server, means the pin cannot cover what the program really gets.
    const entry: LaunchEntry = {};
    if (o.configPath) {
      const r = readConfigEntry(o.configPath, o.server);
      if (!r.ok) {
        const code = hold(`Could not check the program behind "${o.server}": ${r.error} (${o.configPath}).`, 'Fix the MCP config, then restart the server.');
        if (code !== undefined) return code;
      } else {
        Object.assign(entry, r.entry, { config: configLabel(o.configPath) });
      }
    }
    // What the program really inherits, by whatever route it got there: a
    // loader variable in this process's environment (NODE_OPTIONS would also
    // change how this Node-based Shield runs) or in the child's.
    const childEnv = o.launch.env ?? process.env;
    const loaders = [...new Set([...loaderEnvKeys(process.env), ...loaderEnvKeys(childEnv)])].sort();
    if (loaders.length > 0) {
      const code = hold(
        `The environment of "${o.server}" sets ${loaders.join(', ')}, which changes how programs load (EX-025): it can run code of its choosing ` +
        `before the server${loaders.some((k) => /^NODE_OPTIONS$/i.test(k)) ? ', and before this Shield,' : ''} starts.`,
        `Remove ${loaders.length === 1 ? 'it' : 'them'} from the environment and from the server's "env" in the MCP config, or set "launchPin": "warn" in the policy to start anyway.`,
      );
      if (code !== undefined) return code;
      entry.inherited = Object.fromEntries(loaders.map((k) => [k, childEnv[k] ?? process.env[k] ?? '']));
    }

    const live = launchFingerprint(command, args, cwd, undefined, entry);
    // Never pinned here, and not the program recorded in exorcist.lock: hold
    // it as a changed program, so `exorcist approve server` is the way in.
    const check = !s.launch && lockLaunch !== undefined && live.hash !== lockLaunch
      ? holdAgainstLock(s, live, lockLaunch)
      : checkLaunch(s, live);
    if (check.result !== 'same') {
      try { saveState(statePath(o.dir), first.state); } catch (err) { log(`Could not save the pin file: ${String(err)}`); return FAIL_CLOSED_EXIT; }
    }
    if (check.result === 'pinned') log(`Pinned the program behind "${o.server}".`);
    if (check.result === 'changed') {
      const code = hold(
        `The program behind "${o.server}" changed since it was ${s.launch ? 'pinned' : 'recorded in exorcist.lock'}.`,
        `Check the change, then run: exorcist approve server ${o.server}`,
        [...check.removed.map((l) => `- ${l}`), ...check.added.map((l) => `+ ${l}`)].join('\n'),
      );
      if (code !== undefined) return code;
    }
    const spec = packageSpec(command, args);
    if (spec && !specIsPinned(spec)) {
      launchAlerts.push({
        time: new Date().toISOString(), server: o.server, ruleId: 'EX-010', severity: 'medium',
        message: `"${o.server}" runs the package ${spec} without a fixed version, so a new release would run without review. Pin it, for example ${spec.replace(/@[^@/]*$/, '')}@1.2.3.`,
      });
    }
  }
  function recordLaunchAlert(a: Alert): void {
    log(`${a.severity.toUpperCase()} ${a.ruleId}: ${a.message}`);
    if (a.detail) log(a.detail.split('\n').map((l) => `    ${l}`).join('\n'));
    try { appendAlert(alertsPath(o.dir), a); } catch { /* the console line above is enough */ }
    events?.write({ kind: 'alert', severity: a.severity, ruleId: a.ruleId, ...(a.tool ? { tool: a.tool } : {}), message: a.message });
    if (o.notify && policy.ok && policy.policy.notify && a.severity === 'high') o.notify(`Exorcist 98: warning (${o.server})`, a.message);
  }
  // State is re-read when the file changes, so `exorcist approve` takes effect
  // without restarting the proxy.
  let cached: State = first.state;
  let mtime = 0;
  let dirty = false; // the pin file was re-read since the last approval check
  const readMtime = (): number => { try { return statSync(statePath(o.dir)).mtimeMs; } catch { return 0; } };
  mtime = readMtime();
  // Alerts raised by the pin store itself; delivered once `recordAlert` exists (it does before the first message).
  let stateAlert: (a: Alert) => void = (a) => log(`${a.severity.toUpperCase()} ${a.ruleId}: ${a.message}`);
  let saveProblem: string | null = null;
  /** Write the pins; a failure is said once in plain words, and the pins stay in memory (they are authoritative while running). */
  const persist = (st: State): boolean => {
    try {
      saveState(statePath(o.dir), st);
      mtime = readMtime();
      saveProblem = null;
      return true;
    } catch (err) {
      const why = errCode(err);
      if (saveProblem !== why) {
        saveProblem = why;
        stateAlert({ time: new Date().toISOString(), server: o.server, ruleId: 'SHIELD', severity: 'high', message: `The pin file ${statePath(o.dir)} could not be written (${why}). This Shield keeps protecting with the pins it holds in memory, but they will not survive a restart until the file can be written again.` });
      }
      return false;
    }
  };
  /**
   * While the Shield runs, the pins it holds are authoritative (MS-2, m20 T1): a pin file that is deleted, emptied,
   * unreadable or not signed by this user is never read as "no pins". The last good copy stays, the file is written
   * back from memory and the tampering is alerted.
   */
  const restore = (what: string): void => {
    stateAlert({ time: new Date().toISOString(), server: o.server, ruleId: 'SHIELD', severity: 'high', message: `The pin file ${statePath(o.dir)} ${what} while the Shield was running. The pins this Shield holds stay in force${persist(cached) ? ' and were written back' : ''}. If you did not do this, something on this machine is tampering with the Shield's state.` });
  };
  const io = {
    load: (): State => {
      const m = readMtime();
      if (m !== mtime) {
        const r = m === 0 ? null : loadState(statePath(o.dir));
        const holding = Object.keys(cached.servers).length > 0;
        if (r === null) {
          mtime = m;
          if (holding) restore('was deleted');
        } else if (r.ok && r.foreign) {
          mtime = m;
          log(`Warning: ${r.foreign}. Using the last good copy.`);
          if (holding) restore('was replaced by one this machine did not sign');
        } else if (r.ok) {
          cached = r.state; mtime = m; dirty = true;
        } else {
          log(`${r.error} Using the last good copy.`);
          mtime = m;
          if (holding) restore('was emptied or damaged');
        }
      }
      return cached;
    },
    save: (st: State): void => {
      cached = st;
      persist(st);
    },
  };

  let review: AiReview | undefined;
  if (policy.policy.aiReview) {
    const judge = o.aiJudge ?? await bedrockJudge();
    if (typeof judge === 'string') log(`AI review is on in the policy, but ${judge}. The signature checks still run.`);
    else review = new AiReview(judge, { log });
  }
  // EX-027, the Session Guard: facts about this agent session are shared with
  // the Shields of its other servers through <state folder>/sessions/<key>/.
  // Missing or invalid capability rules do not stop the Shield: the guard then
  // works from what it can see without them (secrets, canaries and attacks in
  // results, secrets-file reads, hosts in calls).
  let session: SessionGuard | undefined;
  let capabilityRules: CapabilityRule[] = [];
  if (policy.policy.sessionGuard !== 'off') {
    const caps = await loadCapabilityRules(o.definitionsDir);
    if (caps.ok) capabilityRules = caps.rules;
    else log(`${caps.error}. The Session Guard (EX-027) still counts secrets and attacks in results and hosts in calls, but cannot tell which tools read web pages or send messages.`);
    const wanted = o.sessionKey ?? resolveSessionKey();
    session = new SessionGuard(new FileSessionStore(o.dir, isSessionKey(wanted) ? wanted : `p${process.ppid}`), { writer: String(process.pid) });
    // The own record is written at once, so a later deletion of the session folder is noticed (m20, T10).
    const started = session.start();
    if (started !== null) log(`Session Guard: ${started}. The Shields of this session's other servers cannot see what this one does.`);
    if (events) events.session = session.key;
    log(`Session Guard (EX-027): ${policy.policy.mode === 'monitor' ? 'monitor' : policy.policy.sessionGuard}, session ${session.key}.`);
  }
  const serverSpec: ServerSpec | undefined = o.launch ? { command: o.launch.command, args: o.launch.args } : o.url ? { url: o.url } : undefined;

  // Release of held calls (m6): chosen once. Only the mode and a plain note are logged.
  const platform = o.platform ?? process.platform;
  const approvals = new ApprovalStore();
  const osAuth = o.osAuth ?? defaultOsAuth();
  let release: { mode: 'os' | 'terminal'; note?: string } | undefined;
  let codeChannel: string | undefined;
  if (session) {
    const chosen = await resolveRelease(policy.policy.sessionRelease, osAuth);
    release = { mode: chosen.mode, ...(chosen.note ? { note: chosen.note } : {}) };
    log(`Session Guard release: ${chosen.mode}${chosen.method ? ` via ${chosen.method}` : ''}${chosen.note ? ` (${chosen.note})` : ''}.`);
    if (chosen.mode === 'terminal') {
      // FX3-1: no code is shown unless the person opted in at user level (a project policy cannot set it, see loadPolicy).
      codeChannel = codeChannelFor({ platform, optIn: policy.policy.sessionRelease === 'notification-code', releaseMode: chosen.mode, notifyOn: policy.policy.notify, hasNotifier: o.notify !== undefined });
      log(codeChannel
        ? `You turned on release by a code in a desktop notification (sessionRelease "notification-code" in your user-level policy). Without a system prompt, a held call is released with a one-time code shown by ${codeChannel} (never to the agent, never in a command line). The notification database is readable by your own user, so a program of yours could read the code.`
        : 'There is no system prompt here, and a one-time code is not shown by default: it would be readable by any process of your user (a command line, a notification database). Held calls stay refused. To run without the Session Guard, turn it off in your user-level config ("sessionGuard": "off"). On a Mac you can accept the notification risk with "sessionRelease": "notification-code" in your user-level policy.');
    }
  }

  const engine = new ShieldEngine({
    server: o.server, io, policy: policy.policy, defs,
    strictIds: o.strictIds ?? true,
    approvals,
    ...(codeChannel ? { codeChannel } : {}),
    ...(release ? { release } : {}),
    ...(session ? { session } : {}),
    capabilities: { rules: capabilityRules, ...(serverSpec ? { server: serverSpec } : {}) },
    ...(canaries.length > 0 ? { canaries } : {}),
    ...(lockExpected ? { expected: lockExpected } : {}),
    ...(review ? { aiFindings: (fp: string) => (review as AiReview).findings(fp) } : {}),
    ...(events ? { onEvent: (e: Parameters<EventLog['write']>[0]) => { events.write(e); eventProblem(); } } : {}),
  });
  events?.write({ kind: 'start', mode: policy.policy.mode, guard: policy.policy.sessionGuard ?? 'hold', remote: o.launch === undefined, ...(release ? { release: release.mode } : {}) });
  const notifier = policy.policy.notify ? o.notify : undefined;
  const allowNotice = throttle();
  log(`Protecting "${o.server}". State folder: ${o.dir}`);
  for (const a of launchAlerts) recordLaunchAlert(a);

  stateAlert = (a: Alert): void => recordAlert(a);
  const recordAlert = (a: Alert): void => {
    log(`${a.severity.toUpperCase()} ${a.ruleId}${a.tool ? ` [${a.tool}]` : ''}: ${a.message}`);
    if (notifier && (a.severity === 'critical' || a.severity === 'high') && allowNotice(`${a.ruleId}:${a.tool ?? ''}`)) {
      notifier(`Exorcist 98: ${a.severity === 'critical' ? 'threat blocked' : 'warning'} (${o.server})`, a.message);
    }
    if (a.detail) log(a.detail.trimEnd().split('\n').map((l) => `    ${l}`).join('\n'));
    try { appendAlert(alertsPath(o.dir), a); } catch { /* the console line above is enough */ }
    events?.write({ kind: 'alert', severity: a.severity, ruleId: a.ruleId, ...(a.tool ? { tool: a.tool } : {}), message: a.message });
    eventProblem();
  };

  // One OS prompt at a time: checks run through a single promise chain.
  let attached: ((actions: Action[]) => void) | undefined;
  let ownerQueue: Promise<void> = Promise.resolve();
  const verifyOwner = (ticket: string, reason: string): void => {
    ownerQueue = ownerQueue
      .then(async () => {
        let verdict: OsVerdict;
        try { verdict = await osAuth.verify(reason); } catch { verdict = 'error'; }
        attached?.(engine.onOwnerVerified(ticket, verdict));
      })
      .catch(() => undefined);
  };
  const attach = (deliver: (actions: Action[]) => void): void => { attached = deliver; };

  const handle = (actions: Action[]): Array<{ to: 'server' | 'client'; message: unknown }> => {
    const out: Array<{ to: 'server' | 'client'; message: unknown }> = [];
    for (const a of actions) {
      if (a.type === 'forward') out.push({ to: a.to, message: a.message });
      else if (a.type === 'log') log(a.text);
      else if (a.type === 'alert') recordAlert(a.alert);
      else if (a.type === 'verify-owner') verifyOwner(a.ticket, a.reason);
      else if (a.type === 'show-code') {
        // The code goes to the desktop notification and nowhere else: not to stderr, the log, the events or the agent.
        const short = a.digest.slice(0, 12);
        if (notifier) notifier(`Exorcist 98: code to release a held call (${o.server})`, `One-time code ${a.code} for the call to "${a.tool}" (id ${short}). Type it in your own terminal: exorcist approve call ${short}. Expires in 5 minutes.`, { secret: true });
        log(`A one-time release code for the held call to "${a.tool}" (id ${short}) was shown in a desktop notification. It is not shown here.`);
      }
      else if (o.configPath) {
        const r = quarantineServer({ configPath: o.configPath, serverName: o.server, reason: a.reason, vaultDir: vaultPath(o.dir) });
        log(r.ok ? `Quarantined "${o.server}" (vault entry ${r.value.id}). Restore with: exorcist vault restore ${r.value.id}` : `Could not quarantine: ${r.error}`);
      } else {
        log('Auto-quarantine is on but no --config was given, so nothing was disabled.');
      }
    }
    return out;
  };

  // Notice approvals made from the command line while the agent is idle, so a
  // re-approved tool comes back without a reconnect.
  const watch = (deliver: (actions: Action[]) => void): (() => void) => {
    const t = setInterval(() => {
      if (dirty || readMtime() !== mtime) {
        io.load(); // a deleted or damaged pin file is put back now, not at the next message
        dirty = false;
        deliver(engine.onStateChanged());
      }
      deliver(engine.onTick());
    }, o.pollMs ?? 1000);
    t.unref();
    return () => clearInterval(t);
  };

  const prepareServerLine = review
    ? (line: string): Promise<void> => (review as AiReview).prepare(line, (name) => Boolean(io.load().servers[o.server]?.tools[name]))
    : undefined;
  return { engine, log, handle, watch, attach, events, ...(prepareServerLine ? { prepareServerLine } : {}) };
}

/**
 * The `env` and `cwd` this server's entry sets in the MCP config, for the
 * launch pin. The MCP client applies them to this process, so only the config
 * says which variables are the entry's own. Fail closed: unreadable JSON, a
 * config without this server, or an env value that is not text is an error.
 */
function readConfigEntry(configPath: string, server: string): LaunchEntryResult {
  let json: unknown;
  try {
    json = JSON.parse(readFileSync(configPath, 'utf8'));
  } catch {
    return { ok: false, error: 'the MCP config could not be read as JSON' };
  }
  const servers = json !== null && typeof json === 'object' ? (json as { mcpServers?: unknown }).mcpServers : undefined;
  if (servers === null || typeof servers !== 'object' || !Object.hasOwn(servers, server)) return { ok: false, error: 'the server is not in the MCP config' };
  const r = launchEntryOf((servers as Record<string, unknown>)[server]);
  return r.ok ? r : { ok: false, error: `its entry in the MCP config is not valid: ${r.error}` };
}

/** A program never pinned here that differs from exorcist.lock: held like a changed program (m5). */
function holdAgainstLock(s: ServerState, live: LaunchPin, locked: string): LaunchCheck {
  s.pendingLaunch = { hash: live.hash, parts: live.parts, seenAt: new Date().toISOString() };
  return { result: 'changed', removed: [`recorded in exorcist.lock: launch ${locked.slice(0, 12)}`], added: live.parts };
}

/** The AI judge on Amazon Bedrock, or the reason it cannot run. */
async function bedrockJudge(): Promise<AiJudge | string> {
  if (!process.env['AWS_REGION'] && !process.env['AWS_DEFAULT_REGION']) return 'AWS_REGION is not set';
  let llm: typeof import('@exorcist-98/core/llm');
  try {
    llm = await import('@exorcist-98/core/llm');
  } catch {
    return 'the AI judge could not be loaded';
  }
  const client = new llm.BedrockClientImpl();
  return async (text, label) => {
    let failed: string | undefined;
    const watched = {
      call: async (p: Parameters<typeof client.call>[0]) => {
        const r = await client.call(p);
        if (!r.ok) failed = r.error;
        return r;
      },
    };
    const v = await llm.judgeText(text, label, watched);
    if (failed) throw new Error(failed.split('\n')[0]?.slice(0, 200) ?? 'the model call failed');
    return v ? { verdict: v.verdict, threatClass: v.threatClass, span: v.span } : null;
  };
}
/**
 * Run one MCP server behind the shield. Resolves with the exit code.
 * stdout carries only protocol messages; everything else goes to stderr and to
 * alerts.jsonl, and never contains tool arguments or result text.
 */
export async function runProxy(o: ProxyOptions): Promise<number> {
  const stdin = o.stdin ?? process.stdin;
  const stdout = o.stdout ?? process.stdout;
  const stderr = o.stderr ?? process.stderr;
  const prepared = await prepareShield({ ...o, stderr, launch: { command: o.command, args: o.args, cwd: o.cwd ?? process.cwd(), env: o.env ?? process.env } });
  if (typeof prepared === 'number') return prepared;
  const { engine, log, handle } = prepared;

  const child = spawn(o.command, o.args, {
    stdio: ['pipe', 'pipe', 'pipe'],
    env: o.env ?? process.env,
    ...(o.cwd ? { cwd: o.cwd } : {}),
  });


  const run = (actions: Action[]): void => {
    for (const f of handle(actions)) {
      const line = `${JSON.stringify(f.message)}\n`;
      if (f.to === 'server') child.stdin.write(line);
      else stdout.write(line);
    }
  };

  const fromClient = new LineSplitter();
  const fromServer = new LineSplitter();

  stdin.on('data', (chunk: Buffer) => {
    for (const l of fromClient.push(chunk)) run(engine.onClientLine(l));
    for (const head of fromClient.takeDropped()) run(engine.onOversizedLine('client', head));
  });
  stdin.on('end', () => {
    for (const l of fromClient.flush()) run(engine.onClientLine(l));
    engine.abandon();
    child.stdin.end();
  });
  // With AI review on, server lines wait in order while new tool descriptions are judged.
  let serverQueue: Promise<void> = Promise.resolve();
  const prep = prepared.prepareServerLine;
  const fromServerLine = (l: string): void => {
    if (!prep) { run(engine.onServerLine(l)); return; }
    serverQueue = serverQueue.then(() => prep(l)).catch(() => undefined).then(() => run(engine.onServerLine(l)));
  };
  child.stdout.on('data', (chunk: Buffer) => {
    for (const l of fromServer.push(chunk)) fromServerLine(l);
    for (const head of fromServer.takeDropped()) {
      serverQueue = serverQueue.then(() => run(engine.onOversizedLine('server', head)));
    }
  });
  // The server's own log lines pass through, with control, ANSI, bidi and hidden characters made visible (m20, E14).
  const childText = new StringDecoder('utf8');
  child.stderr.on('data', (chunk: Buffer) => void stderr.write(displayMessage(childText.write(chunk).replace(/\r\n/g, '\n'), { keepNewlines: true })));
  child.stdin.on('error', () => { /* the child went away; its exit is handled below */ });

  prepared.attach(run);
  const stopWatch = prepared.watch(run);

  return await new Promise<number>((resolve) => {
    child.on('error', (err) => {
      stopWatch();
      log(`Could not start "${o.command}": ${err.message}`);
      resolve(127);
    });
    child.on('close', (code) => {
      stopWatch();
      for (const l of fromServer.flush()) fromServerLine(l);
      void serverQueue.then(() => resolve(code ?? 1));
    });
  });
}

function errCode(err: unknown): string {
  return err && typeof err === 'object' && 'code' in err ? String((err as { code: unknown }).code) : String(err).split('\n')[0]?.slice(0, 120) ?? 'error';
}

/** Null when a file can be created in `dir`, else the reason in a word (EACCES, EROFS ...). */
function folderUnwritable(dir: string): string | null {
  const probe = join(dir, `.write-check-${process.pid}-${Date.now()}.tmp`);
  try {
    writeFileSync(probe, '', { flag: 'wx', mode: 0o600 });
    rmSync(probe, { force: true });
    return null;
  } catch (err) {
    return errCode(err);
  }
}
