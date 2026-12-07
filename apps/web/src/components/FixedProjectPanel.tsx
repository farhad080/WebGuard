import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useEffect, useRef, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { ApiError } from '../api/client';
import { api } from '../api/endpoints';
import { saveBlob } from '../lib/save-blob';
import { BusyLabel, ElapsedTimer } from './States';

/** Poll cadence while an Auto-Fix run is working on the project (mutable for tests). */
export const fixedProjectPolling = { intervalMs: 3000 };

const plural = (n: number, word: string) => `${n} ${word}${n === 1 ? '' : 's'}`;

/**
 * The scan's cumulative fixed project: every fix applied with "Fix this issue" or Auto-Fix is
 * merged into one copy of the project, downloadable as a ZIP with the "Fixed Project" button.
 */
export function FixedProjectPanel({ scanId }: { scanId: string }) {
  const qc = useQueryClient();
  const navigate = useNavigate();
  const [busy, setBusy] = useState<'download' | 'autofix' | null>(null);
  const [message, setMessage] = useState<string | null>(null);

  const status = useQuery({
    queryKey: ['fixed-project', scanId],
    queryFn: () => api.getFixedProjectStatus(scanId),
    refetchInterval: (q) =>
      q.state.data?.activeAutoFixJobId ? fixedProjectPolling.intervalMs : false,
  });

  // When an Auto-Fix run finishes, findings, rollup and file contents have changed.
  const activeJobId = status.data?.activeAutoFixJobId ?? null;
  const wasActive = useRef(activeJobId);
  useEffect(() => {
    if (wasActive.current && !activeJobId) {
      void qc.invalidateQueries({ queryKey: ['findings', scanId] });
      void qc.invalidateQueries({ queryKey: ['scan', scanId] });
      void qc.invalidateQueries({ queryKey: ['scan-file', scanId] });
    }
    wasActive.current = activeJobId;
  }, [activeJobId, qc, scanId]);

  const download = async () => {
    setBusy('download');
    setMessage('Preparing the fixed project…');
    try {
      const { blob, fileName } = await api.downloadFixedProject(scanId);
      saveBlob(blob, fileName);
      setMessage(null);
    } catch (err) {
      setMessage(err instanceof ApiError ? err.message : 'Download failed.');
    } finally {
      setBusy(null);
      void status.refetch();
    }
  };

  const runAutoFix = async () => {
    setBusy('autofix');
    setMessage(null);
    try {
      const job = await api.startScanAutoFix(scanId);
      void qc.invalidateQueries({ queryKey: ['fixed-project', scanId] });
      navigate(`/autofix/${job.id}`);
    } catch (err) {
      setMessage(err instanceof ApiError ? err.message : 'Could not start Auto-Fix.');
      setBusy(null);
    }
  };

  const data = status.data;
  const available = data?.available ?? false;
  const files = data?.modifiedFiles ?? [];

  return (
    <section className="card" aria-labelledby="fixed-project-title" data-testid="fixed-project">
      <h2 id="fixed-project-title">Fixed project</h2>
      {available ? (
        <p className="muted small" data-testid="fixed-project-summary">
          {plural(data!.fixedFindings, 'issue')} fixed · {plural(files.length, 'file')} changed from
          your upload. The download is your whole project with every applied fix; your original
          upload is never changed.
        </p>
      ) : (
        <p className="muted small">
          Fix issues one at a time with <strong>Fix this issue</strong> on a finding, or run
          Auto-Fix. Every applied fix is merged into one fixed copy of your project, which you can
          download here.
        </p>
      )}

      {activeJobId && (
        <p className="muted small" role="status" data-testid="fixed-project-autofix-running">
          <span className="spinner" aria-hidden="true" /> Auto-Fix is working on this project.
          <ElapsedTimer /> <Link to={`/autofix/${activeJobId}`}>View progress</Link>
        </p>
      )}

      <div className="report-buttons">
        <button
          type="button"
          className="btn btn-primary"
          disabled={!available || busy !== null || activeJobId !== null}
          title={available ? 'Download the fixed project as a ZIP' : 'Apply a fix first'}
          onClick={() => void download()}
        >
          {busy === 'download' ? <BusyLabel>Preparing ZIP…</BusyLabel> : 'Fixed Project'}
        </button>
        <button
          type="button"
          className="btn btn-secondary"
          disabled={busy !== null || activeJobId !== null || status.isPending}
          onClick={() => void runAutoFix()}
        >
          {busy === 'autofix' ? <BusyLabel>Starting Auto-Fix…</BusyLabel> : 'Auto-Fix all issues'}
        </button>
        {message && (
          <span className="muted small" role="status">
            {message}
          </span>
        )}
      </div>

      {files.length > 0 && (
        <details className="fixed-project-files">
          <summary>Changed files ({files.length})</summary>
          <ul>
            {files.map((f) => (
              <li key={f} className="mono small">
                {f}
              </li>
            ))}
          </ul>
        </details>
      )}
    </section>
  );
}
