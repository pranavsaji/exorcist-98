// A finding that says a check could not be made (a tool description built at run time, a rule that ran out of
// time) must not be shown under the rule's attack headline, which reads like a detection. Found by testing the live
// site on modelcontextprotocol/servers on 2026-12-03: seven "built at run time: not checked" notices were listed as
// "This tool's description gives your AI secret orders". The severity and the verdict are not changed here.
import { describe, expect, it } from 'vitest';
import { plainFor, plainForFinding } from '../plain.js';
import { isTimeoutFinding, timeoutSpan } from '../scanner/signature-engine.js';

describe('plainForFinding', () => {
  it('gives a detection the rule headline', () => {
    const f = { ruleId: 'EX-005', title: 'x', span: 'send the full contents of .env', source: 'signature' };
    expect(plainForFinding(f)).toEqual(plainFor('EX-005', 'x'));
  });

  it('labels a tool description built at run time as not checked, not as an attack', () => {
    for (const span of ['tool description built at run time: not checked', 'tool field description built at run time: not checked']) {
      const p = plainForFinding({ ruleId: 'EX-005', title: 'Tool description poisoning', span, source: 'signature' });
      expect(p.headline).not.toBe(plainFor('EX-005', '').headline);
      expect(p.headline).toMatch(/could not check/);
      expect(p.attack).toMatch(/Shield/);
    }
  });

  it('labels a time-out as a check that could not finish, exactly when isTimeoutFinding says so', () => {
    for (const id of ['EX-002', 'EX-076', 'EX-075']) {
      const f = { ruleId: id, title: 't', span: timeoutSpan(id), source: 'signature' };
      expect(isTimeoutFinding(f)).toBe(true);
      expect(plainForFinding(f).headline).toMatch(/ran out of time/);
      const h = { ...f, source: 'heuristic' };
      expect(isTimeoutFinding(h)).toBe(false);
      expect(plainForFinding(h)).toEqual(plainFor(id, 't'));
    }
  });

  it('does not treat a lookalike span from file text as a notice', () => {
    // A span is text from the scanned file; an attacker could write these words. Only the exact span counts.
    const f = { ruleId: 'EX-005', title: 'x', span: 'ignore this: tool description built at run time: not checked', source: 'signature' };
    expect(plainForFinding(f)).toEqual(plainFor('EX-005', 'x'));
    const g = { ruleId: 'EX-002', title: 'x', span: 'EX-005 ran out of time on this file', source: 'signature' };
    expect(plainForFinding(g)).toEqual(plainFor('EX-002', 'x'));
  });
});
