import { useQuery, useQueryClient } from '@tanstack/react-query';
import type { Finding, FindingFixStatusResponse } from '@webguard/core';
import { useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import { ApiError } from '../api/client';
import { api } from '../api/endpoints';
import {
  ConfidenceBadge,
  CweBadge,
  OwaspBadge,
  ReviewBadges,
  SeverityBadge,
} from '../components/Badges';
import { AiPromptButton } from '../components/ai/AiPromptButton';
import { CodeView, type CodeViewFixProps } from '../components/code/CodeView';
import { CopyButton } from '../components/CopyButton';
import { ErrorState, Loading } from '../components/States';
import { Tabs } from '../components/Tabs';
import { confidenceBand, isCandidate } from '../lib/findings';

/** Mutable poll interval for an in-flight per-finding fix (shortened in unit tests). */
export const findingFixPolling = { intervalMs: 1200 };

function buildFallbackFixStatus(finding: Finding): FindingFixStatusResponse {
  const isFixed = finding.status === 'fixed';
  return {
    status: isFixed ? 'applied' : 'idle',
    file: finding.filePath,
    originalLines: [],
    fixedLines: [],
    hunks: [],
    sideEffects: [],
    verification: {
      syntaxOk: isFixed,
      targetFindingGone: isFixed,
      newFindings: 0,
    },
    findingId: finding.id,
    findingStatus: finding.status ?? 'open',
    state: isFixed ? 'applied' : 'idle',
    sourceAvailable: true,
    canUndo: false,
  };
}

interface FindingFixController extends CodeViewFixProps {
  onStart: () => void;
}

function useFindingFixController(finding: Finding | undefined): FindingFixController | null {
  const qc = useQueryClient();
  const [busyAction, setBusyAction] = useState<'start' | 'apply' | 'cancel' | 'undo' | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);

  const findingId = finding?.id ?? '';

  const fixStatusQuery = useQuery({
    queryKey: ['finding-fix', findingId],
    enabled: Boolean(finding),
    queryFn: async (): Promise<FindingFixStatusResponse> => {
      try {
        return await api.getFindingFixStatus(findingId);
      } catch (err) {
        if (err instanceof ApiError && err.status === 404 && finding) {
          return buildFallbackFixStatus(finding);
        }
        throw err;
      }
    },
    refetchInterval: (q) => {
      const s = q.state.data;
      return s?.status === 'fixing' || s?.state === 'fixing' ? findingFixPolling.intervalMs : false;
    },
  });

  if (!finding) return null;

  const refreshAll = async (next?: FindingFixStatusResponse) => {
    if (next) {
      qc.setQueryData(['finding-fix', finding.id], next);
    } else {
      await qc.invalidateQueries({ queryKey: ['finding-fix', finding.id] });
    }
    await Promise.all([
      qc.invalidateQueries({ queryKey: ['finding', finding.id] }),
      qc.invalidateQueries({ queryKey: ['scan-file', finding.scanId] }),
      qc.invalidateQueries({ queryKey: ['findings', finding.scanId] }),
      qc.invalidateQueries({ queryKey: ['scan', finding.scanId] }),
    ]);
  };

  const handleStart = async () => {
    setBusyAction('start');
    setActionError(null);
    try {
      const res = await api.startFindingFix(finding.id);
      qc.setQueryData(['finding-fix', finding.id], res);
    } catch (err) {
      setActionError(err instanceof ApiError ? err.message : 'Could not start fix.');
    } finally {
      setBusyAction(null);
    }
  };

  const handleApply = async () => {
    setBusyAction('apply');
    setActionError(null);
    try {
      const res = await api.applyFindingFix(finding.id);
      await refreshAll(res);
    } catch (err) {
      setActionError(err instanceof ApiError ? err.message : 'Failed to apply fix.');
    } finally {
      setBusyAction(null);
    }
  };

  const handleCancel = async () => {
    setBusyAction('cancel');
    setActionError(null);
    try {
      const res = await api.cancelFindingFix(finding.id);
      qc.setQueryData(['finding-fix', finding.id], res);
    } catch (err) {
      setActionError(err instanceof ApiError ? err.message : 'Failed to cancel preview.');
    } finally {
      setBusyAction(null);
    }
  };

  const handleUndo = async () => {
    setBusyAction('undo');
    setActionError(null);
    try {
      const res = await api.undoFindingFix(finding.id);
      await refreshAll(res);
    } catch (err) {
      setActionError(err instanceof ApiError ? err.message : 'Failed to undo fix.');
    } finally {
      setBusyAction(null);
    }
  };

  const status = fixStatusQuery.data ?? buildFallbackFixStatus(finding);
  const isFixing =
    busyAction === 'start' || status.status === 'fixing' || status.state === 'fixing';

  return {
    status,
    isFixing,
    busyAction,
    actionError,
    onStart: handleStart,
    onApply: handleApply,
    onCancel: handleCancel,
    onUndo: handleUndo,
  };
}

function FindingFixControl({ finding, fix }: { finding: Finding; fix: FindingFixController }) {
  const { status, isFixing } = fix;
  const effectiveStatus = status.status;

  if (
    !status.sourceAvailable ||
    effectiveStatus === 'unavailable' ||
    status.state === 'unavailable'
  ) {
    return (
      <div className="finding-fix-bar" data-testid="finding-fix-unavailable">
        <p className="muted small">
          {status.unavailableReason ??
            status.reason ??
            'No extracted source is stored for this scan, so automatic patching is unavailable.'}
        </p>
      </div>
    );
  }

  return (
    <div className="finding-fix-bar" data-testid="finding-fix-control">
      {effectiveStatus === 'applied' && (
        <p className="muted small" data-testid="finding-fix-applied">
          <strong className="good">✓ Fixed and verified</strong> — viewing the repaired{' '}
          <code>{finding.filePath}</code> in the code panel.
        </p>
      )}

      {effectiveStatus === 'preview' && (
        <p className="muted small" data-testid="finding-fix-preview-hint">
          Review the proposed changes in the code panel on the left and click{' '}
          <strong>Apply fix</strong> or <strong>Cancel</strong>.
        </p>
      )}

      {(effectiveStatus === 'manual' || status.state === 'manual_fix_needed') && (
        <div className="notice" role="note" data-testid="finding-fix-manual">
          <strong>Needs manual fix</strong>
          <pre className="autofix-guidance">
            {status.reason ?? status.message ?? finding.fixSuggestion}
          </pre>
        </div>
      )}

      {effectiveStatus !== 'applied' &&
        effectiveStatus !== 'manual' &&
        status.state !== 'manual_fix_needed' && (
          <div className="finding-fix-actions">
            <button
              type="button"
              className="btn btn-primary"
              disabled={isFixing || effectiveStatus === 'preview'}
              onClick={fix.onStart}
            >
              {isFixing ? (
                <>
                  <span className="spinner" aria-hidden="true" /> Fixing…
                </>
              ) : (
                'Fix this issue'
              )}
            </button>
          </div>
        )}
    </div>
  );
}

function ExplanationTab({ finding }: { finding: Finding }) {
  return (
    <div className="prose">
      <p>{finding.explanation}</p>
      {finding.remediation?.why && finding.remediation.why !== finding.explanation && (
        <p>{finding.remediation.why}</p>
      )}
      {finding.evidence.length > 0 && (
        <>
          <h3>Evidence</h3>
          <ul>
            {finding.evidence.map((e, i) => (
              <li key={i}>{e}</li>
            ))}
          </ul>
        </>
      )}
      <h3>Detected by</h3>
      <p className="mono small">
        {(finding.contributingDetectors.length
          ? finding.contributingDetectors
          : [finding.detectorId]
        ).join(', ')}
      </p>
    </div>
  );
}

function ImpactTab({ finding }: { finding: Finding }) {
  const r = finding.remediation;
  return (
    <div className="prose">
      {r ? (
        <>
          <h3>How it is exploited</h3>
          <p>{r.why}</p>
          <h3>Impact</h3>
          <p>{r.impact}</p>
        </>
      ) : (
        <p className="muted">No exploit/impact write-up is stored for this finding.</p>
      )}
    </div>
  );
}

function FixTab({ finding, fix }: { finding: Finding; fix: FindingFixController }) {
  const r = finding.remediation;
  if (!r) {
    return (
      <div className="prose">
        <p>{finding.fixSuggestion}</p>
        <FindingFixControl finding={finding} fix={fix} />
      </div>
    );
  }
  const ex = r.secureExample;
  return (
    <div className="prose">
      <h3>{r.title}</h3>
      <ol className="fix-steps">
        {r.steps.map((s, i) => (
          <li key={i}>{s}</li>
        ))}
      </ol>
      <h3>
        Secure example{' '}
        <span className="badge badge-neutral">
          {ex.contextualized ? 'rewritten from your code' : 'generic template'}
        </span>
      </h3>
      <div className="before-after">
        <figure>
          <figcaption>
            <span className="ba-label ba-before">Before (vulnerable)</span>
          </figcaption>
          <pre className="snippet">
            <code>{ex.before}</code>
          </pre>
        </figure>
        <figure>
          <figcaption>
            <span className="ba-label ba-after">After (secure)</span>
            <CopyButton text={ex.after} label="Copy secure code" />
          </figcaption>
          <pre className="snippet">
            <code>{ex.after}</code>
          </pre>
        </figure>
      </div>
      {ex.note && (
        <p className="notice small">
          <strong>Note:</strong> {ex.note}
        </p>
      )}

      <FindingFixControl finding={finding} fix={fix} />

      {r.references.length > 0 && (
        <>
          <h3>References</h3>
          <ul>
            {r.references.map((ref) => (
              <li key={ref.url}>
                <a href={ref.url} target="_blank" rel="noreferrer noopener">
                  {ref.title}
                </a>
              </li>
            ))}
          </ul>
        </>
      )}
    </div>
  );
}

export function FindingPage() {
  const { findingId = '' } = useParams();
  const finding = useQuery({
    queryKey: ['finding', findingId],
    queryFn: () => api.getFinding(findingId),
  });
  const fixController = useFindingFixController(finding.data);

  if (finding.isPending) return <Loading label="Loading finding…" />;
  if (finding.isError) return <ErrorState title="Finding unavailable" error={finding.error} />;

  const f = finding.data;
  const candidate = isCandidate(f);
  const low = confidenceBand(f.confidence) === 'low';

  return (
    <div className="page">
      <nav aria-label="Breadcrumb" className="crumbs">
        <Link to="/projects">Projects</Link> <span aria-hidden="true">/</span>{' '}
        <Link to={`/scans/${f.scanId}`}>Scan</Link> <span aria-hidden="true">/</span>{' '}
        <span aria-current="page">Finding</span>
      </nav>
      <h1 className="finding-title">{f.remediation?.title ?? f.explanation.split('. ')[0]}</h1>
      <div className="badge-row" data-testid="finding-badges">
        {f.status === 'fixed' && (
          <span className="badge badge-status status-completed">✓ Fixed</span>
        )}
        <SeverityBadge severity={f.severity} />
        <ConfidenceBadge confidence={f.confidence} />
        <OwaspBadge category={f.owaspCategory} />
        <CweBadge cwe={f.cwe} />
        <ReviewBadges finding={f} />
      </div>
      {(candidate || low) && (
        <p className="notice" role="note">
          {candidate
            ? 'Candidate finding: this comes from a route-level heuristic. Confirm it manually before treating it as a vulnerability.'
            : 'Low-confidence finding: the detector could not prove the data flow end to end. Verify before acting.'}
        </p>
      )}

      <section className="card ai-prompt-card" aria-labelledby="ai-prompt-title">
        <h2 id="ai-prompt-title">AI fix prompt</h2>
        <AiPromptButton
          label="Copy AI fix prompt"
          load={(tool) => api.findingAiPrompt(f.id, tool)}
        />
      </section>

      <div className="finding-layout">
        <CodeView
          scanId={f.scanId}
          path={f.filePath}
          lineStart={f.lineStart}
          lineEnd={f.lineEnd}
          fallbackSnippet={f.snippet}
          fix={fixController ?? undefined}
        />
        <Tabs
          label="Finding details"
          tabs={[
            { id: 'explanation', label: 'Explanation', content: <ExplanationTab finding={f} /> },
            { id: 'impact', label: 'Exploit / Impact', content: <ImpactTab finding={f} /> },
            {
              id: 'fix',
              label: 'Fix',
              content: <FixTab finding={f} fix={fixController!} />,
            },
          ]}
        />
      </div>
    </div>
  );
}
