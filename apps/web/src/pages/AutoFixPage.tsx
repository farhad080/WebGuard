import { useQuery, useQueryClient } from '@tanstack/react-query';
import type { AutoFixItemResult, AutoFixJob, AutoFixStatus } from '@webguard/core';
import { useEffect, useRef, useState } from 'react';
import { Link, useNavigate, useParams, useSearchParams } from 'react-router-dom';
import { ApiError } from '../api/client';
import { api } from '../api/endpoints';
import { saveBlob } from '../lib/save-blob';
import { uploadAutoFixZip, type UploadHandle } from '../api/upload';
import { CweBadge, SeverityBadge } from '../components/Badges';
import { Dropzone } from '../components/Dropzone';
import { BusyLabel, ElapsedTimer, EmptyState, ErrorState, Loading } from '../components/States';
import { formatDateTime, formatDuration } from '../lib/findings';

/** Mutable poll cadence for tests. */
export const autoFixPolling = { intervalMs: 1500 };

const isInFlight = (status?: AutoFixStatus) =>
  status === 'queued' || status === 'scanning' || status === 'fixing' || status === 'verifying';

const isFinishedWithOutput = (status?: AutoFixStatus) =>
  status === 'completed' || status === 'llm_unavailable';

function AutoFixStatusBadge({ job }: { job: AutoFixJob }) {
  const map: Record<AutoFixStatus, { label: string; cls: string }> = {
    queued: { label: 'Queued', cls: 'status-queued' },
    scanning: { label: 'Scanning', cls: 'status-running' },
    fixing: {
      label: `Fixing ${job.progressFixed}/${job.progressTotal}`,
      cls: 'status-running',
    },
    verifying: { label: 'Verifying', cls: 'status-running' },
    completed: { label: 'Done', cls: 'status-completed' },
    llm_unavailable: { label: 'LLM unavailable', cls: 'badge-review' },
    failed: { label: 'Failed', cls: 'status-failed' },
  };
  const info = map[job.status];
  return <span className={`badge badge-status ${info.cls}`}>{info.label}</span>;
}

function AutoFixStepper({ job }: { job: AutoFixJob }) {
  const llmDown = job.status === 'llm_unavailable';
  const failed = job.status === 'failed';

  const steps: { id: string; label: string; warn?: boolean }[] = [
    { id: 'queued', label: 'Queued' },
    { id: 'scanning', label: 'Scanning' },
    {
      id: 'fixing',
      label: llmDown
        ? 'LLM unavailable (templates only)'
        : job.progressTotal > 0
          ? `Fixing ${job.progressFixed}/${job.progressTotal}`
          : 'Fixing',
      warn: llmDown,
    },
    { id: 'verifying', label: 'Verifying' },
    {
      id: 'completed',
      label: failed ? 'Failed' : llmDown ? 'Done (LLM unavailable)' : 'Done',
      warn: llmDown,
    },
  ];

  const order: AutoFixStatus[] = ['queued', 'scanning', 'fixing', 'verifying', 'completed'];
  const currentIdx =
    job.status === 'completed' || llmDown
      ? steps.length
      : failed
        ? steps.length - 1
        : order.indexOf(job.status);

  return (
    <ol className="stepper" aria-label="Auto-Fix progress">
      {steps.map((step, i) => {
        const state = step.warn
          ? 'failed'
          : i < currentIdx
            ? 'done'
            : i === currentIdx
              ? failed
                ? 'failed'
                : 'current'
              : 'todo';
        const dot = step.warn ? '!' : state === 'done' ? '✓' : state === 'failed' ? '✕' : i + 1;
        return (
          <li
            key={step.id}
            className={`step step-${state}`}
            aria-current={state === 'current' ? 'step' : undefined}
          >
            <span className="step-dot" aria-hidden="true">
              {dot}
            </span>
            {step.label}
          </li>
        );
      })}
    </ol>
  );
}

function UnifiedDiffBlock({ diff }: { diff: string }) {
  const lines = diff.split('\n');
  return (
    <pre className="autofix-diff" aria-label="Unified code diff">
      <code>
        {lines.map((line, idx) => {
          let cls = 'diff-ctx';
          if (line.startsWith('+++') || line.startsWith('---') || line.startsWith('@@')) {
            cls = 'diff-meta';
          } else if (line.startsWith('+')) {
            cls = 'diff-add';
          } else if (line.startsWith('-')) {
            cls = 'diff-del';
          }
          return (
            <span key={idx} className={`diff-line ${cls}`}>
              {line}
              {'\n'}
            </span>
          );
        })}
      </code>
    </pre>
  );
}

function FixedItemCard({ item, model }: { item: AutoFixItemResult; model: string }) {
  const f = item.finding;
  const methodLabel =
    item.method === 'deterministic-template' ? 'Deterministic template' : `LLM (${model})`;
  return (
    <article className="card autofix-item">
      <div className="autofix-item-head">
        <div className="autofix-item-title">
          <code className="mono">
            {f.file}:{f.line}
          </code>
          <strong>{f.vuln_type}</strong>
          <CweBadge cwe={f.cwe} />
        </div>
        <div className="autofix-item-badges">
          <SeverityBadge severity={f.severity} />
          <span className="badge">{methodLabel}</span>
        </div>
      </div>
      <p className="small muted">{f.explanation}</p>
      {item.diff && <UnifiedDiffBlock diff={item.diff} />}
    </article>
  );
}

function UnfixedItemCard({
  item,
  badgeLabel = 'Needs manual fix',
  showFailures,
}: {
  item: AutoFixItemResult;
  badgeLabel?: string;
  showFailures?: boolean;
}) {
  const f = item.finding;
  return (
    <article className="card autofix-item">
      <div className="autofix-item-head">
        <div className="autofix-item-title">
          <code className="mono">
            {f.file}:{f.line}
          </code>
          <strong>{f.vuln_type}</strong>
          <CweBadge cwe={f.cwe} />
        </div>
        <div className="autofix-item-badges">
          <SeverityBadge severity={f.severity} />
          <span className="badge badge-review">{badgeLabel}</span>
        </div>
      </div>
      <p>{f.explanation}</p>
      {showFailures && item.failureReasons && item.failureReasons.length > 0 && (
        <div className="autofix-failures">
          <strong>Verification failure reasons (original file restored):</strong>
          <ul>
            {item.failureReasons.map((r, i) => (
              <li key={i}>{r}</li>
            ))}
          </ul>
        </div>
      )}
      <div className="autofix-remediation">
        <strong>Suggested remediation:</strong>
        <pre className="autofix-guidance">{item.suggestedRemediation ?? f.fixSuggestion}</pre>
      </div>
    </article>
  );
}

export function AutoFixUploadPage() {
  const navigate = useNavigate();
  const qc = useQueryClient();
  const [searchParams] = useSearchParams();
  const projectId = searchParams.get('projectId');

  const [progress, setProgress] = useState<number | null>(null);
  const [uploadError, setUploadError] = useState<string | null>(null);
  const handle = useRef<UploadHandle<AutoFixJob> | null>(null);

  useEffect(() => () => handle.current?.abort(), []);

  const limits = useQuery({
    queryKey: ['limits'],
    queryFn: () => api.limits(),
    staleTime: Infinity,
    retry: false,
  });

  const jobs = useQuery({
    queryKey: ['autofix-jobs', projectId ?? 'all'],
    queryFn: () => api.listAutoFixJobs(projectId ?? undefined),
    refetchInterval: (q) =>
      q.state.data?.some((j) => isInFlight(j.status)) ? autoFixPolling.intervalMs : false,
  });

  const upload = (file: File) => {
    setUploadError(null);
    setProgress(0);
    handle.current = uploadAutoFixZip(file, setProgress, projectId);
    handle.current.promise
      .then((job) => {
        handle.current = null;
        void qc.invalidateQueries({ queryKey: ['autofix-jobs'] });
        navigate(`/autofix/${job.id}`);
      })
      .catch((err: unknown) => {
        handle.current = null;
        setProgress(null);
        setUploadError(err instanceof ApiError ? err.message : 'Upload failed.');
      });
  };

  return (
    <div className="page">
      <nav aria-label="Breadcrumb" className="crumbs">
        <Link to="/projects">Projects</Link>
        {projectId && (
          <>
            {' '}
            <span aria-hidden="true">/</span> <Link to={`/projects/${projectId}`}>Project</Link>
          </>
        )}{' '}
        <span aria-hidden="true">/</span> <span aria-current="page">Auto-Fix</span>
      </nav>

      <div className="page-head">
        <h1>Auto-Fix</h1>
      </div>
      <p className="muted">
        Upload a project <code>.zip</code> to scan with SAFER, repair fixable findings with
        deterministic templates and local <code>Qwen2.5-Coder-7B-Instruct</code>, verify syntax and
        re-scan every patched file, and download the repaired archive with{' '}
        <code>WEBGUARD_FIX_REPORT.md</code>.
      </p>

      <section className="card" aria-labelledby="autofix-upload-title">
        <h2 id="autofix-upload-title">Upload archive for Auto-Fix</h2>
        <Dropzone
          onFile={upload}
          disabled={progress !== null}
          progress={progress}
          error={uploadError}
          maxUploadMb={limits.data?.autoFixMaxUploadMb ?? limits.data?.maxUploadMb}
        />
        {progress !== null && progress < 1 && (
          <button
            type="button"
            className="btn btn-small btn-ghost"
            onClick={() => handle.current?.abort()}
          >
            Cancel upload
          </button>
        )}
      </section>

      <section aria-labelledby="autofix-history-title">
        <h2 id="autofix-history-title">Recent Auto-Fix jobs</h2>
        {jobs.isPending ? (
          <Loading label="Loading Auto-Fix jobs…" />
        ) : jobs.isError ? (
          <ErrorState error={jobs.error} onRetry={() => jobs.refetch()} />
        ) : jobs.data.length === 0 ? (
          <EmptyState title="No Auto-Fix jobs yet">
            Drop a project ZIP above to scan, repair, verify, and package a fixed archive.
          </EmptyState>
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th scope="col">Archive</th>
                  <th scope="col">Started</th>
                  <th scope="col">Status</th>
                  <th scope="col" className="num">
                    Fixed
                  </th>
                  <th scope="col" className="num">
                    Remaining
                  </th>
                  <th scope="col">Duration</th>
                  <th scope="col">
                    <span className="visually-hidden">Open</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {jobs.data.map((j) => {
                  const s = j.summary;
                  const remainingTotal = s
                    ? s.failedVerificationCount + (s.notAttemptedLlmCount ?? 0) + s.needsManualCount
                    : null;
                  return (
                    <tr key={j.id}>
                      <td className="mono small">{j.originalFilename}</td>
                      <td>{formatDateTime(j.createdAt)}</td>
                      <td>
                        <AutoFixStatusBadge job={j} />
                      </td>
                      <td className="num">{s ? `${s.fixedCount}/${s.totalFindings}` : '—'}</td>
                      <td className="num">{remainingTotal !== null ? remainingTotal : '—'}</td>
                      <td>{formatDuration(j.startedAt, j.finishedAt) ?? '—'}</td>
                      <td>
                        <Link to={`/autofix/${j.id}`}>
                          {isFinishedWithOutput(j.status) ? 'View & download' : 'View progress'}
                        </Link>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}

export function AutoFixDetailPage() {
  const { jobId = '' } = useParams();
  const qc = useQueryClient();
  const [downloading, setDownloading] = useState(false);
  const [downloadError, setDownloadError] = useState<string | null>(null);

  const jobQuery = useQuery({
    queryKey: ['autofix-job', jobId],
    queryFn: () => api.getAutoFixJob(jobId),
    refetchInterval: (q) => (isInFlight(q.state.data?.status) ? autoFixPolling.intervalMs : false),
  });

  const finished =
    isFinishedWithOutput(jobQuery.data?.status) || jobQuery.data?.status === 'failed'
      ? jobQuery.data.status
      : null;

  const jobScanId = jobQuery.data?.scanId ?? null;
  useEffect(() => {
    if (!finished) return;
    void qc.invalidateQueries({ queryKey: ['autofix-jobs'] });
    // A run on a scan's fixed project changed that scan's findings and files.
    if (jobScanId) {
      for (const key of ['fixed-project', 'findings', 'scan', 'scan-file']) {
        void qc.invalidateQueries({ queryKey: [key, jobScanId] });
      }
    }
  }, [finished, jobScanId, qc]);

  if (jobQuery.isPending) return <Loading label="Loading Auto-Fix job…" />;
  if (jobQuery.isError) {
    return (
      <ErrorState
        title="Auto-Fix job unavailable"
        error={jobQuery.error}
        onRetry={() => jobQuery.refetch()}
      />
    );
  }

  const job = jobQuery.data;
  const summary = job.summary;
  const fixedItems = summary?.items.filter((i) => i.outcome === 'fixed') ?? [];
  const failedItems = summary?.items.filter((i) => i.outcome === 'failed_verification') ?? [];
  const llmSkippedItems = summary?.items.filter((i) => i.outcome === 'llm_unavailable') ?? [];
  const manualItems = summary?.items.filter((i) => i.outcome === 'needs_manual_fix') ?? [];
  const envVars = summary?.requiredEnvVars ?? [];
  const installCommands = summary?.installCommands ?? [];
  const addedDependencies = summary?.addedDependencies ?? [];

  const handleDownloadZip = async () => {
    setDownloading(true);
    setDownloadError(null);
    try {
      const blob = await api.downloadAutoFixZip(job.id);
      const base = job.originalFilename.replace(/\.zip$/i, '') || 'project';
      saveBlob(blob, `${base}-fixed.zip`);
    } catch (err) {
      setDownloadError(err instanceof ApiError ? err.message : 'Download failed.');
      void jobQuery.refetch();
    } finally {
      setDownloading(false);
    }
  };

  const handleDownloadMarkdown = () => {
    if (!job.reportMarkdown) return;
    const blob = new Blob([job.reportMarkdown], { type: 'text/markdown;charset=utf-8' });
    saveBlob(blob, 'WEBGUARD_FIX_REPORT.md');
  };

  const liveLabel =
    job.status === 'queued'
      ? 'Queued — waiting for worker…'
      : job.status === 'scanning'
        ? 'Scanning archive & checking LLM availability…'
        : job.status === 'fixing'
          ? `Fixing finding ${Math.min(job.progressFixed + 1, Math.max(1, job.progressTotal))} of ${job.progressTotal}${job.currentFile ? ` in ${job.currentFile}` : ''}…`
          : 'Verifying patched files and packaging ZIP…';

  return (
    <div className="page">
      <nav aria-label="Breadcrumb" className="crumbs">
        <Link to="/projects">Projects</Link> <span aria-hidden="true">/</span>{' '}
        <Link to="/autofix">Auto-Fix</Link> <span aria-hidden="true">/</span>{' '}
        <span aria-current="page">{job.originalFilename}</span>
      </nav>

      <div className="page-head">
        <h1>
          Auto-Fix <span className="muted small mono">{job.id.slice(0, 8)}</span>
        </h1>
        <AutoFixStatusBadge job={job} />
      </div>
      <p className="muted small">
        {job.scanId ? (
          <>
            Fixed project of{' '}
            <Link to={`/scans/${job.scanId}`} data-testid="autofix-scan-link">
              scan {job.scanId.slice(0, 8)}
            </Link>{' '}
            (keeps every fix already applied) · Started {formatDateTime(job.createdAt)}
          </>
        ) : (
          <>
            Archive <code>{job.originalFilename}</code> · Uploaded {formatDateTime(job.createdAt)}
          </>
        )}
        {formatDuration(job.startedAt, job.finishedAt) &&
          ` · took ${formatDuration(job.startedAt, job.finishedAt)}`}
      </p>

      <AutoFixStepper job={job} />

      {isInFlight(job.status) && (
        <div className="card live" role="status" aria-live="polite" data-testid="autofix-live">
          <span className="spinner" aria-hidden="true" />
          <div>
            <strong>
              {liveLabel}
              <ElapsedTimer since={job.startedAt ?? job.createdAt} />
            </strong>
            <p className="muted small">
              Every patch is syntax-checked and re-scanned with SAFER before being kept.
            </p>
          </div>
        </div>
      )}

      {job.status === 'failed' && (
        <div className="state state-error" role="alert">
          <strong>Auto-Fix failed</strong>
          <span>{job.error ?? 'Unknown error while processing archive.'}</span>
          <Link to="/autofix">Upload another archive</Link>
        </div>
      )}

      {isFinishedWithOutput(job.status) && summary && (
        <>
          {(job.status === 'llm_unavailable' || summary.llmAvailable === false) && (
            <div className="state state-error" role="alert" data-testid="autofix-llm-unavailable">
              <strong>LLM Unavailable (deterministic templates still applied)</strong>
              <span>
                {summary.llmUnavailableReason ??
                  job.error ??
                  'Configured LLM endpoint was unreachable.'}
              </span>
            </div>
          )}

          <div className="autofix-disclaimer" role="note" data-testid="autofix-disclaimer">
            <strong>Scope &amp; Verification Notice:</strong> {summary.disclaimer}
          </div>

          {(installCommands.length > 0 || envVars.length > 0) && (
            <section
              className="card"
              aria-labelledby="autofix-setup-title"
              data-testid="autofix-post-setup"
            >
              <h2 id="autofix-setup-title">Post-Fix Setup Required</h2>
              {installCommands.length > 0 && (
                <p>
                  <strong>Added dependencies:</strong>{' '}
                  {addedDependencies
                    .map((d) => `${d.name}@${d.version} (${d.manifest})`)
                    .join(', ')}
                  . Run <code>{installCommands.join(' && ')}</code> before starting your app.
                </p>
              )}
              {envVars.length > 0 && (
                <p>
                  <strong>
                    Environment variables (added to <code>.env.example</code>):
                  </strong>{' '}
                  {envVars.map((v) => (
                    <code key={v} style={{ marginRight: 6 }}>
                      {v}
                    </code>
                  ))}
                </p>
              )}
            </section>
          )}

          <section className="card autofix-actions" aria-labelledby="autofix-download-title">
            <div>
              <h2 id="autofix-download-title">Download Repaired Project</h2>
              <p className="muted small">
                Includes repaired files, untouched files, and <code>WEBGUARD_FIX_REPORT.md</code>.
                {job.expiresAt && ` Download expires ${formatDateTime(job.expiresAt)}.`}
              </p>
            </div>
            <div className="report-buttons">
              <button
                type="button"
                className="btn btn-primary"
                disabled={!job.downloadAvailable || downloading}
                onClick={handleDownloadZip}
              >
                {downloading ? (
                  <BusyLabel>Downloading…</BusyLabel>
                ) : job.downloadAvailable ? (
                  'Download fixed ZIP'
                ) : (
                  'ZIP download expired'
                )}
              </button>
              {job.reportMarkdown && (
                <button
                  type="button"
                  className="btn btn-secondary"
                  onClick={handleDownloadMarkdown}
                >
                  Download WEBGUARD_FIX_REPORT.md
                </button>
              )}
            </div>
            {downloadError && (
              <p className="field-error" role="alert">
                {downloadError}
              </p>
            )}
          </section>

          <div className="autofix-kpis">
            <div className="card autofix-kpi">
              <span className="muted small">Total Findings</span>
              <strong>{summary.totalFindings}</strong>
            </div>
            <div className="card autofix-kpi">
              <span className="muted small">Fixed &amp; Verified</span>
              <strong className="good">{summary.fixedCount}</strong>
            </div>
            <div className="card autofix-kpi">
              <span className="muted small">Failed Verification (Rolled Back)</span>
              <strong>{summary.failedVerificationCount}</strong>
            </div>
            {(summary.notAttemptedLlmCount ?? 0) > 0 && (
              <div className="card autofix-kpi">
                <span className="muted small">Not Attempted (LLM Down)</span>
                <strong>{summary.notAttemptedLlmCount}</strong>
              </div>
            )}
            <div className="card autofix-kpi">
              <span className="muted small">Needs Manual Fix</span>
              <strong>{summary.needsManualCount}</strong>
            </div>
          </div>

          <section aria-labelledby="sec-fixed">
            <h2 id="sec-fixed">1. Fixed and Verified ({fixedItems.length})</h2>
            {fixedItems.length === 0 ? (
              <p className="muted">No findings were automatically patched in this archive.</p>
            ) : (
              fixedItems.map((item) => (
                <FixedItemCard key={item.finding.id} item={item} model={summary.model} />
              ))
            )}
          </section>

          <section aria-labelledby="sec-failed">
            <h2 id="sec-failed">2. Fix Failed Verification ({failedItems.length})</h2>
            {failedItems.length === 0 ? (
              <p className="muted">No automated patches failed verification.</p>
            ) : (
              failedItems.map((item) => (
                <UnfixedItemCard key={item.finding.id} item={item} showFailures />
              ))
            )}
          </section>

          {(job.status === 'llm_unavailable' || llmSkippedItems.length > 0) && (
            <section aria-labelledby="sec-llm-unavailable">
              <h2 id="sec-llm-unavailable">
                Not attempted: LLM unavailable ({llmSkippedItems.length})
              </h2>
              {llmSkippedItems.length === 0 ? (
                <p className="muted">
                  All detected findings were handled by deterministic templates or manual rules.
                </p>
              ) : (
                llmSkippedItems.map((item) => (
                  <UnfixedItemCard
                    key={item.finding.id}
                    item={item}
                    badgeLabel="Not attempted: LLM unavailable"
                  />
                ))
              )}
            </section>
          )}

          <section aria-labelledby="sec-manual">
            <h2 id="sec-manual">3. Needs Manual Fix ({manualItems.length})</h2>
            {manualItems.length === 0 ? (
              <p className="muted">
                No additional authorization, business-logic, or dependency items flagged.
              </p>
            ) : (
              manualItems.map((item) => <UnfixedItemCard key={item.finding.id} item={item} />)
            )}
          </section>

          {job.reportMarkdown && (
            <details className="card">
              <summary>
                <strong>Raw WEBGUARD_FIX_REPORT.md</strong>
              </summary>
              <pre className="autofix-raw-report">{job.reportMarkdown}</pre>
            </details>
          )}
        </>
      )}
    </div>
  );
}
