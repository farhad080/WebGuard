import { useEffect, useState, type ReactNode } from 'react';
import { ApiError } from '../api/client';

/** 75 → "1:15", 3725 → "1:02:05". */
export function formatElapsed(totalSeconds: number): string {
  const s = Math.max(0, Math.floor(totalSeconds));
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  const sec = String(s % 60).padStart(2, '0');
  return h > 0 ? `${h}:${String(m).padStart(2, '0')}:${sec}` : `${m}:${sec}`;
}

/**
 * A live "m:ss" counter for anything in progress. It counts from `since` (an ISO time or epoch
 * ms, e.g. when a scan started, so a reload keeps the real elapsed time) or, without one, from
 * when it first appeared. Hidden from screen readers so a polite live region around it is not
 * re-announced every second.
 */
export function ElapsedTimer({
  since,
  className,
}: {
  since?: string | number | null;
  className?: string;
}) {
  const [mountedAt] = useState(() => Date.now());
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const id = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(id);
  }, []);
  const parsed = since == null ? NaN : typeof since === 'number' ? since : Date.parse(since);
  const start = Number.isFinite(parsed) ? Math.min(parsed, now) : mountedAt;
  return (
    <span className={`elapsed-timer${className ? ` ${className}` : ''}`} aria-hidden="true">
      <svg
        viewBox="0 0 24 24"
        width="12"
        height="12"
        fill="none"
        stroke="currentColor"
        strokeWidth="2.4"
        strokeLinecap="round"
      >
        <circle cx="12" cy="13" r="8" />
        <path d="M12 9v4l2.5 2M9.5 2h5" />
      </svg>
      {formatElapsed((now - start) / 1000)}
    </span>
  );
}

/** Busy text for a button or status line, followed by its running timer. */
export function BusyLabel({
  children,
  since,
  spinner = false,
}: {
  children: ReactNode;
  since?: string | number | null;
  spinner?: boolean;
}) {
  return (
    <>
      {spinner && <span className="spinner spinner-sm" aria-hidden="true" />}
      {children}
      <ElapsedTimer since={since} />
    </>
  );
}

export function Loading({
  label = 'Loading…',
  since,
}: {
  label?: string;
  since?: string | number | null;
}) {
  return (
    <div className="state" role="status" aria-live="polite">
      <span className="spinner" aria-hidden="true" />
      <span>{label}</span>
      <ElapsedTimer since={since} />
    </div>
  );
}

export function ErrorState({
  error,
  title = 'Something went wrong',
  onRetry,
}: {
  error: unknown;
  title?: string;
  onRetry?: () => void;
}) {
  const message =
    error instanceof ApiError
      ? error.status === 404
        ? 'Not found — it may have been deleted, or it belongs to another account.'
        : error.message
      : error instanceof Error
        ? error.message
        : 'Unexpected error.';
  return (
    <div className="state state-error" role="alert">
      <strong>{title}</strong>
      <span>{message}</span>
      {onRetry && (
        <button type="button" className="btn btn-secondary" onClick={onRetry}>
          Try again
        </button>
      )}
    </div>
  );
}

export function EmptyState({
  title,
  children,
  action,
}: {
  title: string;
  children?: ReactNode;
  action?: ReactNode;
}) {
  return (
    <div className="state state-empty">
      <strong>{title}</strong>
      {children && <span>{children}</span>}
      {action}
    </div>
  );
}
