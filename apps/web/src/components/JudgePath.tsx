import type { MouseEvent } from 'react';

/** The evidence a judge can check on GitHub. */
const REPO_DOCS = 'https://github.com/pranavsaji/exorcist-98/blob/main/docs';
export const JUDGE_EVIDENCE = [
  { label: 'Blind eval', href: `${REPO_DOCS}/BLIND_EVAL.md` },
  { label: 'Kiro under attack', href: `${REPO_DOCS}/KIRO_UNDER_ATTACK.md` },
  { label: 'Kiro log', href: `${REPO_DOCS}/KIRO_LOG.md` },
] as const;

/** The three in-app steps: each is a real link (it can be shared or opened in a new tab) that runs in place on a plain click. */
export const JUDGE_STEPS = [
  { key: 'scan', href: '/?demo=haunted', label: 'Scan an infected sample repo', note: 'one click, about a second' },
  { key: 'shield', href: '/?demo=rug-pull', label: 'Watch the Shield block a tool call', note: 'a tool changes after you approved it' },
  { key: 'tamper', href: '/?open=tamper', label: 'Tamper with the log', note: 'rewrite a blocked call, then check the chain' },
] as const;
export type JudgeStep = (typeof JUDGE_STEPS)[number]['key'];

type Props = { onStep?: (step: JudgeStep) => void };

/** A plain left click runs the step in this page; a modified click (new tab, new window) follows the link. */
function inPlace(e: MouseEvent<HTMLAnchorElement>, run: () => void): void {
  if (e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
  e.preventDefault();
  run();
}

/** "Judging? Start here (60 seconds)": the short guided path on the first screen. */
export function JudgePath({ onStep }: Props) {
  return (
    <section className="judge bevel-in" aria-labelledby="judge-title" data-testid="judge-path">
      <h3 id="judge-title" className="judge-title">Judging? Start here (60 seconds)</h3>
      <ol className="judge-steps">
        {JUDGE_STEPS.map((s) => (
          <li key={s.key}>
            <a className="judge-link" href={s.href} onClick={onStep ? (e) => inPlace(e, () => onStep(s.key)) : undefined}>
              {s.label}
            </a>
            <span className="judge-note">: {s.note}.</span>
          </li>
        ))}
        <li>
          <span className="font-semibold">Read the evidence</span> on GitHub:{' '}
          {JUDGE_EVIDENCE.map((d, i) => (
            <span key={d.href}>
              {i > 0 && ', '}
              <a className="judge-link" href={d.href} target="_blank" rel="noopener noreferrer">
                {d.label}<span className="sr-only"> (opens in a new tab)</span>
              </a>
            </span>
          ))}
          .
        </li>
      </ol>
    </section>
  );
}
