import { useRef, useState, type DragEvent } from 'react';
import {
  collectFilesFromDirectoryInput,
  FolderValidationError,
  inspectDroppedDataTransfer,
  prepareFolderSelection,
  supportsFolderUpload,
  validatePreparedFolder,
  type FolderFilterOptions,
  type PreparedFolderSelection,
} from '../lib/folder-upload';

const ZIP_TYPES = [
  'application/zip',
  'application/x-zip-compressed',
  'application/x-zip',
  'application/octet-stream',
  '',
];

export function isZipFile(file: File): boolean {
  return file.name.toLowerCase().endsWith('.zip') && ZIP_TYPES.includes(file.type);
}

const MiB = 1024 * 1024;

/** 314572800 → "300 MB" (one decimal below 10 MB). */
export function formatMb(bytes: number): string {
  const mb = bytes / MiB;
  return `${mb < 10 ? Math.round(mb * 10) / 10 : Math.round(mb)} MB`;
}

/**
 * Drag-and-drop ZIP picker. The drop area is also a real <label>/<input type="file">, so it
 * works by keyboard and screen reader, not just by dragging.
 *
 * When `allowFolder` is true (enabled ONLY on the Project page's "New scan" card, never on the
 * Auto-Fix page), also renders a "Choose folder" picker and accepts a dragged project folder.
 */
export function Dropzone({
  onFile,
  disabled,
  progress,
  error,
  maxUploadMb,
  allowFolder = false,
  folderOptions,
  onFolderSelected,
}: {
  onFile: (file: File) => void;
  /** Server upload cap (GET /api/limits → MAX_UPLOAD_MB); no client-side size check if unknown. */
  maxUploadMb?: number;
  disabled?: boolean;
  /** 0–1 while uploading. */
  progress?: number | null;
  error?: string | null;
  /** Opt-in folder picker & folder drag-and-drop (default false so Auto-Fix stays ZIP-only). */
  allowFolder?: boolean;
  folderOptions?: FolderFilterOptions;
  onFolderSelected?: (selection: PreparedFolderSelection) => void;
}) {
  const inputRef = useRef<HTMLInputElement>(null);
  const folderInputRef = useRef<HTMLInputElement>(null);
  const [dragging, setDragging] = useState(false);
  const [readingFolder, setReadingFolder] = useState(false);
  const [localError, setLocalError] = useState<string | null>(null);

  const mergedFolderOptions: FolderFilterOptions = {
    maxUploadMb,
    ...folderOptions,
  };

  const accept = (file: File | undefined) => {
    if (!file) return;
    if (!isZipFile(file)) {
      setLocalError(`"${file.name}" is not a .zip file.`);
      return;
    }
    if (maxUploadMb !== undefined && file.size > maxUploadMb * MiB) {
      setLocalError(
        `"${file.name}" is ${formatMb(file.size)}; the upload limit is ${maxUploadMb} MB.`,
      );
      return;
    }
    setLocalError(null);
    onFile(file);
  };

  const handlePreparedFolder = (selection: PreparedFolderSelection) => {
    try {
      validatePreparedFolder(selection, mergedFolderOptions);
      setLocalError(null);
      onFolderSelected?.(selection);
    } catch (err) {
      setLocalError(
        err instanceof FolderValidationError ? err.message : 'Could not read the selected folder.',
      );
    }
  };

  const onDrop = (e: DragEvent) => {
    e.preventDefault();
    setDragging(false);
    if (disabled || readingFolder) return;

    if (!allowFolder) {
      accept(e.dataTransfer.files[0]);
      return;
    }

    setReadingFolder(true);
    void inspectDroppedDataTransfer(e.dataTransfer)
      .then((outcome) => {
        if (outcome.kind === 'empty') return;
        if (outcome.kind === 'mixed-error') {
          setLocalError(outcome.message);
          return;
        }
        if (outcome.kind === 'single-file') {
          accept(outcome.file);
          return;
        }
        const selection = prepareFolderSelection(
          outcome.folderName,
          outcome.entries,
          mergedFolderOptions,
        );
        handlePreparedFolder(selection);
      })
      .catch(() => {
        setLocalError('Could not read the dropped folder.');
      })
      .finally(() => {
        setReadingFolder(false);
      });
  };

  const shownError = localError ?? error;
  const uploading = progress !== null && progress !== undefined;
  const isBusy = Boolean(disabled || readingFolder);
  const folderSupported = allowFolder ? supportsFolderUpload() : false;

  return (
    <div>
      <div className={allowFolder ? 'dropzone-with-folder' : undefined}>
        <label
          className={`dropzone${dragging ? ' dragging' : ''}${isBusy ? ' disabled' : ''}`}
          onDragOver={(e) => {
            e.preventDefault();
            if (!isBusy) setDragging(true);
          }}
          onDragLeave={() => setDragging(false)}
          onDrop={onDrop}
          data-testid="dropzone"
        >
          <input
            ref={inputRef}
            type="file"
            accept=".zip,application/zip"
            className="visually-hidden"
            disabled={isBusy}
            aria-describedby="dropzone-help"
            onChange={(e) => {
              accept(e.target.files?.[0]);
              e.target.value = '';
            }}
          />
          <span className="dropzone-icon" aria-hidden="true">
            ⇪
          </span>
          <span className="dropzone-title">
            {uploading
              ? 'Uploading…'
              : readingFolder
                ? 'Reading folder…'
                : 'Drop a project ZIP here, or click to choose'}
          </span>
          <span id="dropzone-help" className="muted">
            Source only — WebGuard never runs your code.
            {maxUploadMb !== undefined && ` Max ${maxUploadMb} MB.`}
          </span>
        </label>

        {allowFolder && (
          <div className="folder-picker-aside">
            {folderSupported ? (
              <>
                <input
                  ref={folderInputRef}
                  type="file"
                  className="visually-hidden"
                  multiple
                  disabled={isBusy}
                  data-testid="folder-input"
                  {...({ webkitdirectory: '', directory: '' } as Record<string, string>)}
                  onChange={(e) => {
                    const files = e.target.files ? Array.from(e.target.files) : [];
                    e.target.value = '';
                    const selection = collectFilesFromDirectoryInput(files, mergedFolderOptions);
                    handlePreparedFolder(selection);
                  }}
                />
                <button
                  type="button"
                  className="btn btn-secondary"
                  disabled={isBusy}
                  onClick={() => {
                    setLocalError(null);
                    folderInputRef.current?.click();
                  }}
                >
                  Choose folder
                </button>
                <span className="muted small">or upload a project folder</span>
              </>
            ) : (
              <p className="muted small" data-testid="folder-unsupported-note">
                Folder upload is not supported in this browser — upload a .zip archive instead.
              </p>
            )}
          </div>
        )}
      </div>

      {uploading && (
        <div className="progress-row">
          <progress max={1} value={progress} aria-label="Upload progress" />
          <span>{Math.round(progress * 100)}%</span>
        </div>
      )}
      {shownError && (
        <p className="field-error" role="alert">
          {shownError}
        </p>
      )}
    </div>
  );
}
