'use client';

import { useEffect, useId, useRef, useState } from 'react';
import type { FormEvent, ReactNode } from 'react';
import { ProgressBar } from './ProgressBar';
import { SeverityBadge } from './SeverityBadge';
import { SkullIcon } from './Icons';
import { parseGithubUrl } from '@/lib/github';
import { overallLevel } from '@/lib/severity';
import type { ScanState } from '@/lib/scan-state';
import type { Severity } from '@/lib/protocol';
import { MAX_LOG_LINES } from '@/lib/scan-state';

type Props = {
  state:         ScanState;
  onScanUrl:     (repoUrl: string, label: string) => void;
  /** Upload a ZIP of a project (L-032). */
  onScanZip?:    (file: File) => void;
  onScanHaunted: () => void;
  onCancel:      () => void;
  onShowResults: () => void;
  /** The first screen: one big line, one obvious action. Off once a scan starts. */
  hero?:         boolean;
  /** Back to the first screen (shown after a scan). */
  onHome?:       () => void;
  /** Secondary entry points, shown under the hero. */
  extras?:       ReactNode;
  /** The short judge path, shown right under the hero's two actions. */
  judge?:        ReactNode;
  /** A link to fill the field with (from a shared ?repo= link). */
  prefill?:      string;
};

const STATUS_TEXT: Record<ScanState['status'], string> = {
  idle:      'Ready.',
  running:   'Scanning...',
  done:      'Scan complete.',
  failed:    'The scan stopped because of a problem.',
  cancelled: 'Scan cancelled.',
};

/** What a screen reader hears about the scan: a fixed line while it runs, the result when it ends. */
export function scanAnnouncement(status: ScanState['status'], files: number, threats: number, level: Severity | 'clean'): string {
  if (status === 'running') return 'Scanning...';
  if (status === 'done') {
    const lvl = level === 'clean' ? 'CLEAN' : level.toUpperCase();
    return `Scan complete. ${files} ${files === 1 ? 'file' : 'files'}, ${threats} ${threats === 1 ? 'threat' : 'threats'}. Infection level: ${lvl}.`;
  }
  return status === 'idle' ? '' : STATUS_TEXT[status];
}

export function ScanWindow({ state, onScanUrl, onScanZip, onScanHaunted, onCancel, onShowResults, hero = false, onHome, extras, judge, prefill }: Props) {
  const [url, setUrl] = useState('');
  const [urlError, setUrlError] = useState<string | null>(null);
  const logRef = useRef<HTMLDivElement>(null);
  const inputId = useId();
  const errorId = useId();
  const zipId = useId();
  const zipHelpId = useId();
  const fileRef = useRef<HTMLInputElement>(null);
  const running = state.status === 'running';

  useEffect(() => {
    if (prefill) setUrl(prefill);
  }, [prefill]);

  // A scan can start from the desktop icon or Start menu too, so clear any
  // old URL error whenever a scan begins.
  useEffect(() => {
    if (state.status === 'running') setUrlError(null);
  }, [state.status]);

  // Keep the newest log line in view.
  useEffect(() => {
    const el = logRef.current;
    if (el) el.scrollTop = el.scrollHeight;
  }, [state.log.length]);

  function submit(e: FormEvent) {
    e.preventDefault();
    const repo = parseGithubUrl(url);
    if (!repo) {
      setUrlError('Enter a public link like https://github.com/owner/repo');
      return;
    }
    setUrlError(null);
    // Send the link as typed (it may name a branch, tag or commit); the server parses it again.
    onScanUrl(url.trim(), `${repo.owner}/${repo.repo}${repo.ref ? `@${repo.ref}` : ''}`);
  }

  const level = overallLevel(state.findings.map((f) => f.finding));

  const hauntedButton = (
    <button
      type="button"
      className={hero ? 'btn btn-primary btn-hero' : 'btn'}
      data-guide={hero ? 'haunted' : undefined}
      onClick={() => {
        setUrlError(null);
        onScanHaunted();
      }}
      disabled={running}
    >
      {hero && <SkullIcon size={24} />}
      Scan the Haunted Repo
    </button>
  );

  return (
    <div className={hero ? 'flex flex-col gap-4 p-2 sm:p-3' : 'flex flex-col gap-3'}>
      {hero && (
        <div className="hero">
          <p className="hero-line">
            Your AI agent obeys what it reads.{' '}
            <span className="hero-line2">Exorcist 98 checks it first.</span>
          </p>
          <p className="hero-sub">
            It finds hidden instructions, poisoned MCP tools and risky agent settings before Kiro, Cursor or Claude Code
            read them.
          </p>
          <div className="flex flex-wrap items-start gap-x-4 gap-y-2">
            <div className="flex flex-col items-start gap-1">
              {hauntedButton}
              <p className="m-0 text-xs">A safe demo repo full of defanged attacks. Takes about a second.</p>
            </div>
            <div className="flex flex-col items-start gap-1">
              <a className="btn btn-hero" href="/?demo=trifecta" data-testid="trifecta-demo">
                Watch the Lethal Trifecta
              </a>
              <p className="m-0 text-xs">Three harmless steps, one stolen secret, stopped live.</p>
            </div>
          </div>
        </div>
      )}

      {hero && judge}

      <form onSubmit={submit} className="flex flex-col gap-1.5" noValidate data-guide={hero ? 'own' : undefined}>
        <label htmlFor={inputId} className="text-sm font-semibold">
          GitHub repository to scan
        </label>
        <div className="flex flex-wrap gap-2">
          <input
            id={inputId}
            className={hero ? 'field field-lg min-w-0 flex-1' : 'field min-w-0 flex-1'}
            type="url"
            inputMode="url"
            autoComplete="off"
            spellCheck={false}
            placeholder="https://github.com/owner/repo"
            value={url}
            aria-invalid={urlError ? true : undefined}
            aria-describedby={urlError ? errorId : undefined}
            onChange={(e) => {
              setUrl(e.target.value);
              setUrlError(null);
            }}
          />
          <button type="submit" className="btn" disabled={running}>
            Scan
          </button>
        </div>
        {urlError && (
          <p id={errorId} role="alert" className="m-0 text-sm font-semibold text-[#8a0020]">
            {urlError}
          </p>
        )}
        {onScanZip && (
          <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
            <input
              ref={fileRef}
              id={zipId}
              type="file"
              accept=".zip,application/zip"
              className="zip-input sr-only"
              aria-describedby={zipHelpId}
              disabled={running}
              onChange={(e) => {
                const f = e.target.files?.[0];
                if (!f) return;
                if (!/\.zip$/i.test(f.name)) setUrlError('Choose a .zip file.');
                else if (f.size > 4 * 1024 * 1024) setUrlError('The ZIP file is larger than 4 MB. Leave out node_modules, build output and assets.');
                else { setUrlError(null); onScanZip(f); }
                if (fileRef.current) fileRef.current.value = '';
              }}
            />
            <label htmlFor={zipId} className="btn zip-label" data-disabled={running ? 'true' : 'false'}>
              Upload a .zip
            </label>
            <span id={zipHelpId} className="text-xs">Private project? Up to 4 MB, deleted right after the scan.</span>
          </div>
        )}
      </form>

      {hero && extras}

      {!hero && (
        <>
          <div className="flex flex-wrap gap-2">
            {hauntedButton}
            <button type="button" className="btn" onClick={onCancel} disabled={!running}>
              Cancel
            </button>
            <button type="button" className="btn" onClick={onShowResults}>
              View results ({state.findings.length})
            </button>
            {onHome && !running && (
              <button type="button" className="btn" onClick={onHome}>
                Start over
              </button>
            )}
          </div>

          <div
            ref={logRef}
            className="log h-48"
            role="log"
            aria-label="Scan log"
            // W-015: the log is read on demand (it takes focus), not spoken line by line.
            aria-live="off"
            tabIndex={0}
          >
            {state.log.length === 0 && <div className="info">&gt; waiting for a scan...</div>}
            {state.log.slice(-MAX_LOG_LINES).map((line) => (
              <div key={line.id} className={line.kind}>
                &gt; {line.text}
              </div>
            ))}
          </div>

          <ProgressBar status={state.status} threatSeq={state.threatSeq} filesSeen={state.filesSeen} totalFiles={state.totalFiles} />

          {/* W-015: one spoken line when a scan starts and one with the result, instead of every count change. */}
          <p className="sr-only" role="status" data-testid="scan-announce">
            {scanAnnouncement(state.status, state.filesSeen, state.findings.length, level)}
          </p>
          <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-sm">
            <span className="font-semibold">{STATUS_TEXT[state.status]}</span>
            <span>Files: {state.filesSeen}{state.status === 'running' && state.totalFiles !== null ? ` of ${state.totalFiles}` : ''}</span>
            <span>Threats: {state.findings.length}</span>
            {state.status !== 'idle' && (
              <span className="inline-flex items-center gap-1">
                Infection level: <SeverityBadge severity={level} />
              </span>
            )}
            {state.stats && <span>Time: {Math.round(state.stats.durationMs)} ms</span>}
          </div>
        </>
      )}
      {state.notice && (
        <p role="status" className="m-0 text-sm font-semibold">
          {state.notice}
        </p>
      )}
    </div>
  );
}
