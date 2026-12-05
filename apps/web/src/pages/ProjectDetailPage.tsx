import { useQuery, useQueryClient } from '@tanstack/react-query';
import type { Scan } from '@webguard/core';
import { useEffect, useRef, useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import { ApiError } from '../api/client';
import { api } from '../api/endpoints';
import { uploadProjectZip, type UploadHandle } from '../api/upload';
import { GradeBadge, StatusBadge } from '../components/Badges';
import { Dropzone } from '../components/Dropzone';
import { EmptyState, ErrorState, Loading } from '../components/States';
import { formatDateTime, formatDuration } from '../lib/findings';
import {
  buildStreamingFolderZip,
  FOLDER_UPLOAD_CONFIG,
  FolderValidationError,
  formatFolderBytes,
  type PreparedFolderSelection,
} from '../lib/folder-upload';

const active = (s: Scan) => s.status === 'queued' || s.status === 'running';

export function ProjectDetailPage() {
  const { projectId = '' } = useParams();
  const navigate = useNavigate();
  const qc = useQueryClient();
  const [progress, setProgress] = useState<number | null>(null);
  const [uploadError, setUploadError] = useState<string | null>(null);
  const [selectedFolder, setSelectedFolder] = useState<PreparedFolderSelection | null>(null);
  const handle = useRef<UploadHandle | null>(null);
  const zipAbortRef = useRef<AbortController | null>(null);

  useEffect(
    () => () => {
      zipAbortRef.current?.abort();
      handle.current?.abort();
    },
    [],
  );

  const project = useQuery({
    queryKey: ['project', projectId],
    queryFn: () => api.getProject(projectId),
  });
  const scans = useQuery({
    queryKey: ['scans', projectId],
    queryFn: () => api.listScans(projectId),
    enabled: project.isSuccess,
    refetchInterval: (q) => (q.state.data?.some(active) ? 3000 : false),
  });

  // The server's real upload cap; if this fails the server still enforces it (413).
  const limits = useQuery({
    queryKey: ['limits'],
    queryFn: () => api.limits(),
    staleTime: Infinity,
    retry: false,
  });

  const cancelActiveUpload = () => {
    zipAbortRef.current?.abort();
    zipAbortRef.current = null;
    handle.current?.abort();
    handle.current = null;
  };

  const upload = (file: File) => {
    setSelectedFolder(null);
    setUploadError(null);
    setProgress(0);
    handle.current = uploadProjectZip(projectId, file, setProgress);
    handle.current.promise
      .then((scan) => {
        handle.current = null;
        void qc.invalidateQueries({ queryKey: ['scans', projectId] });
        void qc.invalidateQueries({ queryKey: ['projects'] });
        navigate(`/scans/${scan.id}`);
      })
      .catch((err: unknown) => {
        handle.current = null;
        setProgress(null);
        setUploadError(err instanceof ApiError ? err.message : 'Upload failed.');
      });
  };

  const startFolderScan = async () => {
    if (!selectedFolder) return;
    setUploadError(null);
    setProgress(0);

    const ac = new AbortController();
    zipAbortRef.current = ac;
    const maxUploadMb = limits.data?.maxUploadMb ?? FOLDER_UPLOAD_CONFIG.defaultMaxUploadMb;

    try {
      const zipFile = await buildStreamingFolderZip(selectedFolder, {
        maxUploadMb,
        signal: ac.signal,
        onProgress: (p) => setProgress(p * 0.2),
      });
      zipAbortRef.current = null;

      if (ac.signal.aborted) {
        setProgress(null);
        setUploadError('Upload cancelled.');
        return;
      }

      handle.current = uploadProjectZip(projectId, zipFile, (p) => setProgress(0.2 + p * 0.8));
      const scan = await handle.current.promise;
      handle.current = null;
      setSelectedFolder(null);
      void qc.invalidateQueries({ queryKey: ['scans', projectId] });
      void qc.invalidateQueries({ queryKey: ['projects'] });
      navigate(`/scans/${scan.id}`);
    } catch (err: unknown) {
      zipAbortRef.current = null;
      handle.current = null;
      setProgress(null);
      if (err instanceof DOMException && err.name === 'AbortError') {
        setUploadError('Upload cancelled.');
        return;
      }
      if (err instanceof FolderValidationError || err instanceof ApiError) {
        setUploadError(err.message);
        return;
      }
      setUploadError('Upload failed.');
    }
  };

  if (project.isPending) return <Loading label="Loading project…" />;
  if (project.isError) return <ErrorState title="Project unavailable" error={project.error} />;

  return (
    <div className="page">
      <nav aria-label="Breadcrumb" className="crumbs">
        <Link to="/projects">Projects</Link> <span aria-hidden="true">/</span>{' '}
        <span aria-current="page">{project.data.name}</span>
      </nav>
      <div className="page-head">
        <h1>{project.data.name}</h1>
        <div className="report-buttons">
          <Link
            className="btn btn-secondary"
            to={`/autofix?projectId=${encodeURIComponent(projectId)}`}
          >
            Auto-Fix a ZIP
          </Link>
          {scans.data?.some((s) => s.status === 'completed') && (
            <Link className="btn btn-secondary" to={`/projects/${projectId}/history`}>
              History &amp; compare
            </Link>
          )}
        </div>
      </div>

      <section className="card" aria-labelledby="upload-title">
        <h2 id="upload-title">New scan</h2>
        <Dropzone
          onFile={upload}
          disabled={progress !== null}
          progress={progress}
          error={uploadError}
          maxUploadMb={limits.data?.maxUploadMb}
          allowFolder
          folderOptions={{
            maxUploadMb: limits.data?.maxUploadMb,
            maxExtractedMb: limits.data?.maxExtractedMb,
            maxExtractedFiles: limits.data?.maxExtractedFiles,
          }}
          onFolderSelected={(selection) => {
            setUploadError(null);
            setSelectedFolder(selection);
          }}
        />

        {selectedFolder && progress === null && (
          <div
            className="folder-summary"
            role="region"
            aria-label="Selected folder summary"
            data-testid="folder-summary"
          >
            <dl className="folder-summary-stats">
              <div>
                <dt>Folder</dt>
                <dd className="mono" data-testid="folder-summary-name">
                  {selectedFolder.folderName}
                </dd>
              </div>
              <div>
                <dt>Files kept</dt>
                <dd data-testid="folder-summary-kept">
                  {selectedFolder.keptFiles.length.toLocaleString()}
                </dd>
              </div>
              <div>
                <dt>Total size</dt>
                <dd data-testid="folder-summary-size">
                  {formatFolderBytes(selectedFolder.totalBytes)}
                </dd>
              </div>
              <div>
                <dt>Ignored files</dt>
                <dd data-testid="folder-summary-ignored">
                  {selectedFolder.ignoredCount.toLocaleString()}
                </dd>
              </div>
            </dl>
            <div className="folder-summary-actions">
              <button
                type="button"
                className="btn btn-primary"
                onClick={() => void startFolderScan()}
              >
                Start scan
              </button>
              <button
                type="button"
                className="btn btn-secondary"
                onClick={() => {
                  setSelectedFolder(null);
                  setUploadError(null);
                }}
              >
                Clear
              </button>
            </div>
          </div>
        )}

        {progress !== null && progress < 1 && (
          <button
            type="button"
            className="btn btn-small btn-ghost"
            onClick={cancelActiveUpload}
          >
            Cancel upload
          </button>
        )}
      </section>

      <section aria-labelledby="history-title">
        <h2 id="history-title">Scan history</h2>
        {scans.isPending ? (
          <Loading label="Loading scans…" />
        ) : scans.isError ? (
          <ErrorState error={scans.error} onRetry={() => scans.refetch()} />
        ) : scans.data.length === 0 ? (
          <EmptyState title="No scans yet">Drop a ZIP above to run the first scan.</EmptyState>
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th scope="col">Started</th>
                  <th scope="col">Status</th>
                  <th scope="col">Grade</th>
                  <th scope="col" className="num">
                    Findings
                  </th>
                  <th scope="col">Duration</th>
                  <th scope="col">
                    <span className="visually-hidden">Open</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {scans.data.map((s) => {
                  const r = s.summary?.rollup;
                  return (
                    <tr key={s.id}>
                      <td>{formatDateTime(s.createdAt)}</td>
                      <td>
                        <StatusBadge status={s.status} />
                      </td>
                      <td>
                        {r ? <GradeBadge grade={r.grade} /> : <span className="muted">—</span>}
                      </td>
                      <td className="num">{r ? r.total : '—'}</td>
                      <td>{formatDuration(s.startedAt, s.finishedAt) ?? '—'}</td>
                      <td>
                        <Link to={`/scans/${s.id}`}>
                          {s.status === 'completed' ? 'View results' : 'View'}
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
