import { describe, expect, it } from 'vitest';
import { renderToStaticMarkup } from 'react-dom/server';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { eventHash, verifyChain } from '@exorcist-98/shield/chain-core';
import { verifyChain as cliVerifyChain } from '../../../../packages/shield/src/chain';
import {
  TAMPER_LOG, describeEvent, initialTamperState, rewriteBlocked, rowStatus, verdict, verifyTamper,
} from '@/lib/tamper-demo';
import type { TamperState } from '@/lib/tamper-demo';
import { TamperDemoView } from '@/components/TamperDemo';
import { JUDGE_EVIDENCE, JUDGE_STEPS, JudgePath } from '@/components/JudgePath';
import { parseDeepLink } from '@/lib/deeplink';

/** The view has no hooks: keep the state here and "press" a button by calling its handler. */
function harness() {
  let state: TamperState = initialTamperState();
  const html = () => renderToStaticMarkup(TamperDemoView({
    state,
    onVerify: () => { state = verifyTamper(state); },
    onRewrite: () => { state = rewriteBlocked(state); },
    onReset: () => { state = initialTamperState(); },
  }));
  return {
    verify: () => { state = verifyTamper(state); },
    rewrite: () => { state = rewriteBlocked(state); },
    reset: () => { state = initialTamperState(); },
    html,
    get state() { return state; },
  };
}

const blockedIndex = TAMPER_LOG.events.findIndex((e) => e.kind === 'call' && e.decision === 'blocked');

describe('the tamper demo log', () => {
  it('is a realistic session: an allowed call, a withheld poisoned tool, a held secret-carrying call and a blocked call', () => {
    const kinds = TAMPER_LOG.events.map((e) => (e.kind === 'call' ? `call:${e.decision}` : e.kind));
    expect(kinds).toEqual(['start', 'call:allowed', 'alert', 'call:held', 'call:blocked']);
    expect(describeEvent(TAMPER_LOG.events[2]!)).toMatch(/withheld/);
    expect(describeEvent(TAMPER_LOG.events[3]!)).toMatch(/held \(EX-027\)\. Its arguments carry a secret/);
  });

  it('uses the real chain code: every stored hash is the Shield eventHash, and the CLI verifyChain agrees', () => {
    for (const e of TAMPER_LOG.events) expect(eventHash(e)).toBe(e.hash);
    TAMPER_LOG.events.forEach((e, i) => expect(e.prev).toBe(i === 0 ? TAMPER_LOG.head.genesis : TAMPER_LOG.events[i - 1]!.hash));
    expect(cliVerifyChain).toBe(verifyChain);
    // The demo imports the browser-safe module, not a copy of it.
    const src = readFileSync(fileURLToPath(new URL('../lib/tamper-demo.ts', import.meta.url)), 'utf8');
    expect(src).toContain("from '@exorcist-98/shield/chain-core'");
    expect(src).not.toMatch(/sha256|createHash|crypto\.subtle/);
  });
});

describe('Verify chain / Rewrite an event / Reset', () => {
  it('Verify chain passes on the untouched log, with every row OK', () => {
    const h = harness();
    h.verify();
    expect(h.state.result).toEqual({ status: 'intact', head: TAMPER_LOG.head });
    expect(h.state.events.map((_, i) => rowStatus(h.state, i))).toEqual(Array(TAMPER_LOG.events.length).fill('ok'));
    const html = h.html();
    expect(html).toContain('CHAIN OK');
    expect(html).toContain('data-mark="check"');
    expect(html).not.toContain('HASH MISMATCH');
  });

  it('Rewrite an event turns the blocked call into an allowed one and keeps its stored hashes', () => {
    const h = harness();
    h.rewrite();
    const before = TAMPER_LOG.events[blockedIndex]!;
    const after = h.state.events[blockedIndex]!;
    expect(h.state.rewritten).toBe(blockedIndex);
    expect(after).toMatchObject({ kind: 'call', decision: 'allowed', seq: before.seq, prev: before.prev, hash: before.hash });
    expect(after).not.toHaveProperty('ruleId');
    expect(after).not.toHaveProperty('why');
    // Every other event is untouched, and the original log is not mutated.
    h.state.events.forEach((e, i) => { if (i !== blockedIndex) expect(e).toEqual(TAMPER_LOG.events[i]); });
    expect(TAMPER_LOG.events[blockedIndex]).toMatchObject({ decision: 'blocked' });
    // A second press changes nothing.
    const once = h.state;
    h.rewrite();
    expect(h.state).toBe(once);
  });

  it('Verify chain after the rewrite fails at exactly the rewritten event, as a hash mismatch', () => {
    const h = harness();
    h.verify();
    h.rewrite();
    expect(h.state.result).toBeNull(); // the old "OK" never stays on screen after a change
    h.verify();
    const n = blockedIndex + 1;
    expect(h.state.result).toMatchObject({ status: 'broken', atSeq: n, reason: 'changed' });
    expect(h.state.events.map((_, i) => rowStatus(h.state, i))).toEqual(
      h.state.events.map((_, i) => (i < blockedIndex ? 'ok' : i === blockedIndex ? 'broken' : 'unchecked')),
    );
    const v = verdict(h.state.result!);
    expect(v.label).toBe(`BROKEN AT EVENT ${n}`);
    expect(v.detail).toContain(`hash mismatch at event ${n}`);
    const html = h.html();
    expect(html).toContain(`BROKEN AT EVENT ${n}`);
    expect(html).toContain('HASH MISMATCH');
    expect(html).toContain('data-mark="cross"');
    expect(html).toContain('REWRITTEN');
    expect(html).toContain('hash of the text now');
  });

  it('Reset restores the log, and Verify chain passes again', () => {
    const h = harness();
    h.rewrite();
    h.verify();
    h.reset();
    expect(h.state.rewritten).toBeNull();
    expect(h.state.result).toBeNull();
    h.verify();
    expect(h.state.result?.status).toBe('intact');
  });

  it('a rewrite that also recomputes the hash is still caught (the next link and the head record disagree)', () => {
    const s = rewriteBlocked(initialTamperState());
    const forged = s.events.map((e, i) => (i === blockedIndex ? { ...e, hash: eventHash(e) } : e));
    expect(verifyChain(forged, TAMPER_LOG.head, TAMPER_LOG.head.genesis).status).toBe('broken');
  });

  it('controls are native buttons, the result is in a polite live region, and every status has a shape and words', () => {
    const h = harness();
    const html = h.html();
    for (const label of ['Verify chain', 'Rewrite an event', 'Reset']) expect(html).toMatch(new RegExp(`<button type="button"[^>]*>(<svg[\\s\\S]*?</svg>)?\\s*${label}</button>`));
    expect(html).toMatch(/<p[^>]*role="status"[^>]*aria-live="polite"/);
    expect(html).toContain('exorcist verify-log');
  });
});

describe('the judge path', () => {
  const html = renderToStaticMarkup(JudgePath({}));

  it('is labelled, lists the three in-app steps in order, then the evidence on GitHub', () => {
    expect(html).toContain('Judging? Start here (60 seconds)');
    expect(html).toMatch(/<section[^>]*aria-labelledby="judge-title"/);
    let at = 0;
    for (const s of JUDGE_STEPS) {
      const i = html.indexOf(`href="${s.href}"`);
      expect(i).toBeGreaterThan(at);
      at = i;
    }
    for (const d of JUDGE_EVIDENCE) expect(html).toContain(`href="${d.href}"`);
    expect(JUDGE_EVIDENCE.map((d) => d.href.split('/').pop())).toEqual(['BLIND_EVAL.md', 'KIRO_UNDER_ATTACK.md', 'KIRO_LOG.md']);
  });

  it('every in-app step is a deep link the desktop understands', () => {
    for (const s of JUDGE_STEPS) expect(parseDeepLink(s.href.slice(1))).not.toBeNull();
    expect(parseDeepLink('?open=tamper')).toEqual({ kind: 'open', target: 'tamper' });
  });

  it('the evidence files it links to exist in the repository', () => {
    for (const d of JUDGE_EVIDENCE) {
      const name = d.href.split('/docs/')[1]!;
      expect(() => readFileSync(fileURLToPath(new URL(`../../../../docs/${name}`, import.meta.url)))).not.toThrow();
    }
  });
});
