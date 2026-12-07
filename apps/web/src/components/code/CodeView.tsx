import type { FindingFixStatusResponse } from '@webguard/core';
import { useEffect, useMemo, useState } from 'react';
import { CopyButton } from '../CopyButton';
import { BusyLabel, ElapsedTimer, Loading } from '../States';
import { BinaryFile, FileUnavailable, TruncatedNotice } from './FileStatus';
import { describeHunkSummary, SafeCodeLines, type CodePanelMode } from './SafeCodeLines';
import { useScanFile } from './scan-file';

export interface CodeViewFixProps {
  status: FindingFixStatusResponse;
  isFixing: boolean;
  busyAction: 'start' | 'apply' | 'cancel' | 'undo' | null;
  actionError: string | null;
  onApply: () => void;
  onCancel: () => void;
  onUndo: () => void;
}

function splitScanFileLines(content: string): string[] {
  if (content === '') return [];
  const normalized = content.replace(/\r\n/g, '\n');
  const lines = normalized.split('\n');
  if (normalized.endsWith('\n')) lines.pop();
  return lines;
}

function formatFailureBannerMessage(status: FindingFixStatusResponse): {
  heading: string;
  detail: string;
  isManual: boolean;
} | null {
  const rawReason = status.reason ?? status.message ?? '';
  if (status.status === 'failed' || status.state === 'failed') {
    const cleaned = rawReason.replace(/^Fix failed verification:\s*/i, '').trim();
    return {
      heading: `Fix failed verification${cleaned ? `: ${cleaned}` : ''}`,
      detail: '',
      isManual: false,
    };
  }
  if (status.status === 'llm_unavailable' || status.state === 'llm_unavailable') {
    const cleaned = rawReason.replace(/^LLM unavailable:\s*/i, '').trim();
    return {
      heading: `LLM unavailable${cleaned ? `: ${cleaned}` : ''}`,
      detail: '',
      isManual: false,
    };
  }
  if (status.status === 'manual' || status.state === 'manual_fix_needed') {
    return {
      heading: 'Needs manual fix',
      detail: rawReason,
      isManual: true,
    };
  }
  return null;
}

/**
 * Finding detail left-hand code panel: renders `Original`, `Fixed`, and `Diff` modes safely as
 * text, overlays `"Fixing…"` while a fix runs, shows `"Apply fix"` / `"Cancel"` in a sticky bottom
 * bar on preview, switches to `"Fixed"` + `"Fixed and verified"` + `"Undo"` on Apply, and surfaces
 * side effects underneath.
 */
export function CodeView({
  scanId,
  path,
  lineStart,
  lineEnd,
  fallbackSnippet,
  fix,
}: {
  scanId: string;
  path: string;
  lineStart: number;
  lineEnd: number;
  fallbackSnippet: string;
  fix?: CodeViewFixProps;
}) {
  const fixStatus = fix?.status;
  const effectiveStatus = fixStatus?.status ?? 'idle';
  const hasVerifiedFixResult =
    (effectiveStatus === 'preview' || effectiveStatus === 'applied') &&
    (fixStatus?.fixedLines?.length ?? 0) > 0;

  const hasDirectOriginalLines = (fixStatus?.originalLines?.length ?? 0) > 0;
  const file = useScanFile(scanId, path, !hasDirectOriginalLines);

  const [mode, setMode] = useState<CodePanelMode>(() =>
    effectiveStatus === 'preview' ? 'diff' : effectiveStatus === 'applied' ? 'fixed' : 'original',
  );

  // Sync default mode when fix lifecycle transitions (`preview` -> Diff, `applied` -> Fixed, otherwise -> Original)
  useEffect(() => {
    if (effectiveStatus === 'preview' && hasVerifiedFixResult) {
      setMode('diff');
    } else if (effectiveStatus === 'applied' && hasVerifiedFixResult) {
      setMode('fixed');
    } else {
      setMode('original');
    }
  }, [effectiveStatus, hasVerifiedFixResult, fixStatus?.sessionId]);

  const activeMode: CodePanelMode = hasVerifiedFixResult ? mode : 'original';

  const originalLines = useMemo(() => {
    if (fixStatus?.originalLines && fixStatus.originalLines.length > 0) {
      return fixStatus.originalLines;
    }
    if (file.data && !file.data.binary) {
      return splitScanFileLines(file.data.content);
    }
    return [];
  }, [fixStatus?.originalLines, file.data]);

  const fixedLines = useMemo(
    () => (hasVerifiedFixResult ? (fixStatus?.fixedLines ?? []) : []),
    [hasVerifiedFixResult, fixStatus?.fixedLines],
  );

  const hunks = useMemo(
    () => (hasVerifiedFixResult ? (fixStatus?.hunks ?? []) : []),
    [hasVerifiedFixResult, fixStatus?.hunks],
  );

  const summaryLine = useMemo(
    () => (hasVerifiedFixResult ? describeHunkSummary(path, hunks) : null),
    [hasVerifiedFixResult, path, hunks],
  );

  const failureBanner = fixStatus ? formatFailureBannerMessage(fixStatus) : null;
  const isFixing = Boolean(fix?.isFixing);
  const sideEffects = hasVerifiedFixResult ? (fixStatus?.sideEffects ?? []) : [];

  const autoScrollTrigger = hasVerifiedFixResult
    ? `${effectiveStatus}:${fixStatus?.sessionId ?? 'verified'}`
    : `orig:${path}:${lineStart}`;

  const snippet = (
    <pre className="snippet">
      <code>{fallbackSnippet}</code>
    </pre>
  );

  return (
    <div className="code-view-column">
      <div className="code-view" data-testid="code-view">
        <div className="code-view-head">
          <div className="code-view-file mono">
            <span>{path}</span>
            {activeMode === 'fixed' && hasVerifiedFixResult && (
              <span className="badge badge-status status-completed" data-testid="code-fixed-badge">
                Fixed
              </span>
            )}
            {activeMode === 'original' && (
              <span className="muted">
                · lines {lineStart}–{lineEnd}
              </span>
            )}
          </div>

          {hasVerifiedFixResult && (
            <div className="code-view-controls">
              {activeMode === 'fixed' && (
                <CopyButton text={fixedLines.join('\n')} label="Copy fixed code" />
              )}
              <div
                className="code-segmented"
                role="group"
                aria-label="Code view mode"
                data-testid="code-mode-toggle"
              >
                {(
                  [
                    ['original', 'Original'],
                    ['fixed', 'Fixed'],
                    ['diff', 'Diff'],
                  ] as const
                ).map(([id, label]) => (
                  <button
                    key={id}
                    type="button"
                    className={`code-seg-btn ${activeMode === id ? 'active' : ''}`}
                    aria-pressed={activeMode === id}
                    onClick={() => setMode(id)}
                  >
                    {label}
                  </button>
                ))}
              </div>
            </div>
          )}
        </div>

        {summaryLine && (
          <div className="code-change-summary small" data-testid="code-change-summary">
            {summaryLine}
          </div>
        )}

        {fix?.actionError && (
          <div className="code-panel-banner code-panel-banner-error" role="alert">
            <strong>Fix action could not proceed:</strong> {fix.actionError}
          </div>
        )}

        {failureBanner && !isFixing && (
          <div
            className={`code-panel-banner ${failureBanner.isManual ? 'code-panel-banner-manual' : 'code-panel-banner-error'}`}
            role={failureBanner.isManual ? 'note' : 'alert'}
            data-testid="code-fix-message"
          >
            <strong>{failureBanner.heading}</strong>
            {failureBanner.detail && (
              <pre className="code-panel-manual-detail">{failureBanner.detail}</pre>
            )}
          </div>
        )}

        {!hasDirectOriginalLines && file.isPending ? (
          <Loading label="Loading source…" />
        ) : !hasDirectOriginalLines && file.isError ? (
          <>
            <FileUnavailable error={file.error} path={path} />
            <p className="muted small code-view-fallback">Stored snippet:</p>
            {snippet}
          </>
        ) : !hasDirectOriginalLines && file.data?.binary ? (
          <BinaryFile file={file.data} />
        ) : (
          <>
            {!hasDirectOriginalLines && file.data && (
              <TruncatedNotice file={file.data} range={{ lineStart, lineEnd }} />
            )}
            <div className="code-view-stage">
              <SafeCodeLines
                path={path}
                mode={activeMode}
                originalLines={originalLines}
                fixedLines={fixedLines}
                hunks={hunks}
                vulnStart={lineStart}
                vulnEnd={lineEnd}
                highlightVulnerable={true}
                autoScrollTrigger={autoScrollTrigger}
              />

              {isFixing && (
                <div
                  className="code-fixing-overlay"
                  role="status"
                  aria-live="polite"
                  data-testid="code-fixing-overlay"
                >
                  <span className="spinner" aria-hidden="true" />
                  <span>Fixing…</span>
                  <ElapsedTimer />
                </div>
              )}
            </div>
          </>
        )}

        {effectiveStatus === 'preview' && hasVerifiedFixResult && fix && (
          <div className="code-sticky-bar" data-testid="code-fix-sticky-bar">
            <span className="muted small">
              Verified (syntax check &amp; SAFER re-scan passed). Nothing is written until you
              apply.
            </span>
            <div className="code-sticky-actions">
              <button
                type="button"
                className="btn btn-secondary"
                disabled={fix.busyAction !== null}
                onClick={fix.onCancel}
              >
                {fix.busyAction === 'cancel' ? <BusyLabel>Cancelling…</BusyLabel> : 'Cancel'}
              </button>
              <button
                type="button"
                className="btn btn-primary"
                disabled={fix.busyAction !== null}
                onClick={fix.onApply}
              >
                {fix.busyAction === 'apply' ? <BusyLabel>Applying…</BusyLabel> : 'Apply fix'}
              </button>
            </div>
          </div>
        )}

        {effectiveStatus === 'applied' && fix && (
          <div className="code-sticky-bar" data-testid="code-fix-applied-bar">
            <span className="badge badge-status status-completed" data-testid="fixed-verified-chip">
              ✓ Fixed and verified
            </span>
            {fixStatus?.canUndo && (
              <div className="code-sticky-actions">
                <button
                  type="button"
                  className="btn btn-secondary"
                  disabled={fix.busyAction !== null}
                  onClick={fix.onUndo}
                >
                  {fix.busyAction === 'undo' ? <BusyLabel>Restoring backup…</BusyLabel> : 'Undo'}
                </button>
              </div>
            )}
          </div>
        )}
      </div>

      {sideEffects.length > 0 && (
        <div className="code-side-effects" role="note" data-testid="code-side-effects">
          <strong>Required environment &amp; file side effects</strong>
          <ul>
            {sideEffects.map((se, i) => (
              <li key={`${se.file}-${i}`}>
                <code>{se.file}</code>: {se.description}
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}
