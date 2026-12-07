import { useState } from 'react';
import { BusyLabel } from './States';
import { Link } from 'react-router-dom';
import { ApiError } from '../api/client';
import { api } from '../api/endpoints';
import { saveBlob } from '../lib/save-blob';

/**
 * Report exports: HTML and PDF. The PDF download goes through fetch (so the Bearer token is
 * sent) and is saved from a Blob. The HTML report opens in an in-app sandboxed viewer, never as
 * a same-origin page.
 */
export function ReportButtons({ scanId }: { scanId: string }) {
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<string | null>(null);

  const downloadPdf = async () => {
    setBusy(true);
    setMessage('Preparing PDF…');
    try {
      const blob = await api.reportPdf(scanId);
      saveBlob(blob, `webguard-report-${scanId}.pdf`);
      setMessage(null);
    } catch (err) {
      setMessage(err instanceof ApiError ? err.message : 'Download failed.');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="report-buttons">
      <Link className="btn btn-secondary" to={`/scans/${scanId}/report`}>
        Open HTML report
      </Link>
      <button
        type="button"
        className="btn btn-secondary"
        disabled={busy}
        onClick={() => void downloadPdf()}
      >
        {busy ? <BusyLabel>Generating PDF…</BusyLabel> : 'Download PDF'}
      </button>
      {message && (
        <span className="muted small" role="status">
          {message}
        </span>
      )}
    </div>
  );
}
