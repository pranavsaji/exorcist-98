/**
 * The logic of the "Tamper with the Log" window: a short Shield session log, a
 * rewrite of its blocked call into an allowed one, and the check. It hashes and
 * verifies with the Shield's own `eventHash` and `verifyChain`
 * (packages/shield/src/chain-core.ts, the code behind `exorcist verify-log`);
 * nothing here hashes or verifies on its own. Pure and browser-safe: no network.
 */
import { eventHash } from '@exorcist-98/shield/chain-core';
import type { ChainStatus, ChainedShieldEvent, HeadRecord } from '@exorcist-98/shield/chain-core';
import { CHAIN_DEMO } from './chain-demo-data';
import { verifyDemo } from './chain-demo-core';

export const TAMPER_LOG: { events: readonly ChainedShieldEvent[]; head: HeadRecord } = CHAIN_DEMO.session;

export type TamperState = {
  events: ChainedShieldEvent[];
  /** Index of the event that was rewritten, or null while the log is untouched. */
  rewritten: number | null;
  /** The last check; null until "Verify chain" is pressed (and after any change). */
  result: ChainStatus | null;
};

export const initialTamperState = (): TamperState => ({ events: TAMPER_LOG.events.map((e) => ({ ...e })), rewritten: null, result: null });

/**
 * Rewrite the last blocked call as allowed, the way an attacker or a
 * compromised agent would hide that the Shield stopped it: the decision becomes
 * "allowed" and the rule and reason go, so the line reads like any allowed call.
 * `seq`, `prev` and `hash` stay as they were (the forger cannot make a new hash
 * that the next event and the head record agree with). Does nothing twice.
 */
export function rewriteBlocked(s: TamperState): TamperState {
  if (s.rewritten !== null) return s;
  let index = -1;
  s.events.forEach((e, i) => { if (e.kind === 'call' && e.decision === 'blocked') index = i; });
  const target = s.events[index];
  if (target === undefined || target.kind !== 'call') return s;
  const { ruleId: _rule, why: _why, ...rest } = target;
  const events = s.events.map((e) => ({ ...e }));
  events[index] = { ...rest, decision: 'allowed' } as ChainedShieldEvent;
  return { events, rewritten: index, result: null };
}

/** Run the Shield's `verifyChain` over the log as it is now, against the head record written with it. */
export const verifyTamper = (s: TamperState): TamperState => ({ ...s, result: verifyDemo(s.events, TAMPER_LOG.head) });

/** What the check says about one row: matched, the first break, not reached (the check stops at the first break), or not checked yet. */
export type RowStatus = 'ok' | 'broken' | 'unchecked' | 'pending';

export function rowStatus(s: TamperState, index: number): RowStatus {
  const r = s.result;
  if (r === null || r.status === 'not-chained') return 'pending';
  if (r.status === 'intact') return 'ok';
  const seq = (s.events[index] as ChainedShieldEvent).seq;
  if (seq < r.atSeq) return 'ok';
  return seq === r.atSeq ? 'broken' : 'unchecked';
}

/** SHA-256 of the event as its text reads now (what the check compares with the stored hash). */
export const hashNow = (e: ChainedShieldEvent): string => eventHash(e);

/** One plain line per event, for the log table. */
export function describeEvent(e: ChainedShieldEvent): string {
  switch (e.kind) {
    case 'start': return `Shield started (${e.mode} mode)`;
    case 'alert': return e.message;
    case 'result': return `Reply from ${e.tool} ${e.decision}`;
    case 'call':
      return `Tool call ${e.tool}: ${e.decision}${e.ruleId ? ` (${e.ruleId})` : ''}${e.why ? `. ${e.why}` : ''}`;
  }
}

/** The headline of the last check, for the status line. */
export function verdict(r: ChainStatus): { label: string; detail: string } {
  if (r.status === 'intact') return { label: 'CHAIN OK', detail: `All ${r.head.seq} events match their hashes, and the last one matches the head record.` };
  if (r.status === 'not-chained') return { label: 'NOT CHAINED', detail: 'The log has no hashes to check.' };
  const why = r.reason === 'changed' ? `hash mismatch at event ${r.atSeq}` : `${r.reason} at event ${r.atSeq}`;
  return { label: `BROKEN AT EVENT ${r.atSeq}`, detail: `${why}: ${r.detail}.` };
}
