'use client';
import { useState } from 'react';
import type { ChainedShieldEvent } from '@exorcist-98/shield/chain-core';
import {
  TAMPER_LOG, describeEvent, hashNow, initialTamperState, rewriteBlocked, rowStatus, verdict, verifyTamper,
} from '@/lib/tamper-demo';
import type { RowStatus, TamperState } from '@/lib/tamper-demo';
import { MarkIcon } from './Icons';

const short = (h: string): string => `${h.slice(0, 12)}...`;

const ROW: Record<RowStatus, { mark: 'check' | 'cross' | 'dash'; text: string; cls: string } | null> = {
  ok:        { mark: 'check', text: 'OK', cls: 'lab-tag-ok' },
  broken:    { mark: 'cross', text: 'HASH MISMATCH', cls: 'lab-tag-block' },
  unchecked: { mark: 'dash', text: 'NOT REACHED', cls: 'lab-tag-info' },
  pending:   null,
};

type ViewProps = {
  state: TamperState;
  onVerify: () => void;
  onRewrite: () => void;
  onReset: () => void;
};

/** The stateless view: native buttons only (Tab to reach, Enter or Space to press). */
export function TamperDemoView({ state, onVerify, onRewrite, onReset }: ViewProps) {
  const { events, rewritten, result } = state;
  // Fixed ids: there is one tamper window, and the view stays hook-free so a test can call it directly.
  const ids = { rewrite: 'tamper-rewrite-help', log: 'tamper-log-title' };
  const original = TAMPER_LOG.events;
  const v = result === null ? null : verdict(result);
  const ok = result?.status === 'intact';
  return (
    <div className="tamper flex flex-col gap-2 text-sm" data-testid="tamper-demo">
      <p className="m-0">
        The Shield&apos;s log of one short agent session. Each event stores a hash of its own text and of the event before
        it. Verify the chain, rewrite the blocked call as allowed (what an attacker or a compromised agent would do to
        hide it), then verify again.
      </p>

      <div className="flex flex-wrap gap-2" role="group" aria-label="Tamper test controls">
        <button type="button" className="btn" onClick={onVerify}>
          <MarkIcon mark="check" /> Verify chain
        </button>
        <button type="button" className="btn" onClick={onRewrite} disabled={rewritten !== null} aria-describedby={ids.rewrite}>
          Rewrite an event
        </button>
        <button type="button" className="btn" onClick={onReset}>
          Reset
        </button>
      </div>
      <p id={ids.rewrite} className="m-0 text-xs">
        Rewrite an event turns the blocked call into an allowed one and leaves its stored hashes as they were.
      </p>

      <p className="tamper-status m-0 font-semibold" role="status" aria-live="polite" data-testid="tamper-status" data-result={result?.status ?? 'none'}>
        {v !== null && (
          <>
            <span className={`lab-tag ${ok ? 'lab-tag-ok' : 'lab-tag-block'} inline-flex items-center gap-1`}>
              <MarkIcon mark={ok ? 'check' : 'cross'} /> {v.label}
            </span>{' '}
            {v.detail}
          </>
        )}
      </p>

      <h3 id={ids.log} className="m-0 text-sm font-bold">Shield event log ({events.length} events)</h3>
      <ol className="tamper-log m-0 flex list-none flex-col gap-1 p-0" aria-labelledby={ids.log}>
        {events.map((e, i) => {
          const st = rowStatus(state, i);
          const tag = ROW[st];
          const was = original[i] as ChainedShieldEvent;
          const now = st === 'broken' ? hashNow(e) : null;
          return (
            <li key={e.seq} className="tamper-row bevel-in" data-status={st} data-rewritten={rewritten === i ? 'true' : undefined}>
              <p className="m-0">
                <span className="font-bold">Event {e.seq}</span>{' '}
                {tag !== null && (
                  <span className={`lab-tag ${tag.cls} inline-flex items-center gap-1`}>
                    <MarkIcon mark={tag.mark} /> {tag.text}
                  </span>
                )}{' '}
                {rewritten === i && <span className="lab-tag lab-tag-warn">REWRITTEN</span>}{' '}
                {describeEvent(e)}
              </p>
              {rewritten === i && (
                <p className="m-0 text-xs">
                  Before the rewrite: <span className="font-semibold">{describeEvent(was)}</span>
                </p>
              )}
              <dl className="tamper-hashes m-0">
                <div>
                  <dt>{st === 'broken' ? 'stored hash' : 'hash'}</dt> <dd><code title={e.hash}>{short(e.hash)}</code></dd>
                </div>
                <div>
                  <dt>previous</dt>{' '}
                  <dd><code title={e.prev}>{short(e.prev)}</code>{e.seq === 1 ? ' (start of the log)' : ''}</dd>
                </div>
                {now !== null && (
                  <div>
                    <dt>hash of the text now</dt> <dd><code title={now}>{short(now)}</code> (does not match)</dd>
                  </div>
                )}
              </dl>
            </li>
          );
        })}
      </ol>

      <section className="bevel-in p-2" aria-label="What exorcist verify-log does">
        <p className="m-0">
          <span className="font-semibold">On your machine:</span> <code>exorcist verify-log</code> runs this same check
          (the same code, not a copy) over the Shield&apos;s real log and its head record, the saved hash of the last
          event. It names the first event that was changed, removed, inserted or reordered, so a rewritten log cannot pass
          for the real one.
        </p>
        <p className="m-0 mt-1 text-xs">
          Everything here runs in your browser; nothing is sent anywhere. The chain shows that the log was edited; it
          cannot stop someone who can rewrite every file in the Shield&apos;s state folder, which takes a program running with your own rights (issue S-031).
        </p>
      </section>
    </div>
  );
}

/** The "Tamper with the Log" window. */
export function TamperDemo() {
  const [state, setState] = useState<TamperState>(initialTamperState);
  return (
    <TamperDemoView
      state={state}
      onVerify={() => setState(verifyTamper)}
      onRewrite={() => setState(rewriteBlocked)}
      onReset={() => setState(initialTamperState())}
    />
  );
}
