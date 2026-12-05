import { Zip, ZipDeflate } from 'fflate';

const MiB = 1024 * 1024;
const STREAM_SLICE_BYTES = 256 * 1024;

/**
 * Single centralized configuration constant governing what browser folder uploads skip vs. keep
 * before building the streaming ZIP.
 *
 * Security note: The server NEVER trusts client-side filtering — the generated `.zip` still goes
 * through the existing `POST /api/projects/:id/scans` endpoint and `ExtractorService` (zip-slip,
 * symlink skipping, uncompressed size cap, file count cap, compression ratio cap, depth cap).
 */
export const FOLDER_UPLOAD_CONFIG = {
  /**
   * Dependency, VCS, build-output, cache, virtualenv, and IDE metadata directory names.
   * Matched ONLY on directory segments so root/subfolder manifests (`package.json`, `composer.json`,
   * lockfiles) are always kept while `vendor/...` and `node_modules/...` are skipped.
   */
  ignoredDirs: new Set<string>([
    'node_modules',
    'bower_components',
    '.git',
    '.svn',
    '.hg',
    'dist',
    'build',
    'out',
    '.next',
    '.nuxt',
    '.cache',
    'coverage',
    'target',
    '.gradle',
    'vendor',
    '__pycache__',
    '.venv',
    'venv',
    '.idea',
    '.vscode',
  ]),

  /** OS metadata filenames skipped anywhere in the folder tree (lowercase). */
  ignoredOsFiles: new Set<string>([
    '.ds_store',
    'thumbs.db',
    'desktop.ini',
    '.spotlight-v100',
    '.trashes',
    'icon\r',
  ]),

  /** Binary, media, font, archive, and compiled artifact extensions skipped in the browser. */
  ignoredBinaryExtensions: new Set<string>([
    // images
    '.png',
    '.jpg',
    '.jpeg',
    '.gif',
    '.webp',
    '.ico',
    '.bmp',
    '.tiff',
    '.tif',
    '.avif',
    '.heic',
    '.psd',
    // video & audio
    '.mp4',
    '.mov',
    '.avi',
    '.mkv',
    '.webm',
    '.flv',
    '.wmv',
    '.m4v',
    '.mp3',
    '.wav',
    '.ogg',
    '.flac',
    '.m4a',
    '.aac',
    // fonts
    '.woff',
    '.woff2',
    '.ttf',
    '.otf',
    '.eot',
    // archives & disk images
    '.zip',
    '.gz',
    '.tgz',
    '.bz2',
    '.xz',
    '.7z',
    '.rar',
    '.tar',
    '.jar',
    '.war',
    '.dmg',
    '.iso',
    // compiled / binary / db
    '.exe',
    '.dll',
    '.so',
    '.dylib',
    '.bin',
    '.class',
    '.o',
    '.a',
    '.wasm',
    '.node',
    '.pyc',
    '.pyo',
    '.pdf',
    '.sqlite',
    '.sqlite3',
    '.db',
    '.p12',
    '.pfx',
    '.der',
  ]),

  /** Configurable per-file size cap in bytes (default 10 MB; lockfiles up to 10 MB stay intact). */
  maxSingleFileBytes: 10 * MiB,

  /** Default server caps used when `GET /api/limits` has not resolved yet. */
  defaultMaxUploadMb: 512,
  defaultMaxExtractedMb: 2048,
  defaultMaxExtractedFiles: 100_000,
};

export interface RawFolderEntry {
  file: File;
  /** `/`‑separated path relative to the selected folder root (e.g. `"src/server.js"` or `".env"`). */
  relativePath: string;
}

export interface KeptFolderFile {
  file: File;
  relativePath: string;
  size: number;
}

export interface FolderIgnoreBreakdown {
  ignoredDir: number;
  osFile: number;
  binaryOrMedia: number;
  tooLarge: number;
  unsafePath: number;
}

export interface PreparedFolderSelection {
  folderName: string;
  keptFiles: KeptFolderFile[];
  totalBytes: number;
  totalRawFiles: number;
  ignoredCount: number;
  ignoredByReason: FolderIgnoreBreakdown;
}

export interface FolderFilterOptions {
  maxSingleFileBytes?: number;
  maxUploadMb?: number;
  maxExtractedMb?: number;
  maxExtractedFiles?: number;
}

export class FolderValidationError extends Error {
  override name = 'FolderValidationError';
}

/** Formats byte counts concisely for folder summaries (`1.4 KB`, `3.2 MB`, `850 B`). */
export function formatFolderBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < MiB) {
    const kb = bytes / 1024;
    return `${kb < 10 ? Math.round(kb * 10) / 10 : Math.round(kb)} KB`;
  }
  const mb = bytes / MiB;
  return `${mb < 10 ? Math.round(mb * 10) / 10 : Math.round(mb)} MB`;
}

/** Formats excess bytes above a limit in MB (never rounding a positive excess down to `0 MB`). */
export function formatExcessMb(excessBytes: number): string {
  const mb = excessBytes / MiB;
  if (mb < 0.1) return '0.1 MB';
  if (mb < 10) return `${Math.ceil(mb * 10) / 10} MB`;
  return `${Math.ceil(mb)} MB`;
}

/**
 * Checks whether the current browser supports directory selection (`<input webkitdirectory>`).
 */
export function supportsFolderUpload(): boolean {
  const doc = (
    globalThis as { document?: { createElement?: (tag: string) => Record<string, unknown> } }
  ).document;
  if (!doc || typeof doc.createElement !== 'function') return false;
  const input = doc.createElement('input');
  return 'webkitdirectory' in input || 'mozdirectory' in input || 'directory' in input;
}

/** True for `.env` and `.env.*` files (e.g. `.env.local`, `.env.production`), which must NEVER be skipped silently. */
export function isDotEnvFile(baseName: string): boolean {
  const lower = baseName.toLowerCase();
  return lower === '.env' || lower.startsWith('.env.');
}

function normalizeRelativePath(raw: string): string | null {
  const unified = raw.replace(/\\/g, '/').replace(/^\/+/, '');
  if (!unified || unified.length > 1024) return null;
  // eslint-disable-next-line no-control-regex
  if (/[\x00-\x1f]/.test(unified) || unified.includes(':')) return null;

  const parts = unified.split('/').filter((s) => s !== '' && s !== '.');
  if (parts.length === 0) return null;
  for (const seg of parts) {
    if (seg === '..' || /^[. ]+$/.test(seg)) return null;
  }
  return parts.join('/');
}

/**
 * Filters a list of raw folder files according to `FOLDER_UPLOAD_CONFIG` and returns kept files
 * plus exact counts of ignored files.
 */
export function prepareFolderSelection(
  folderName: string,
  rawEntries: readonly RawFolderEntry[],
  options: FolderFilterOptions = {},
): PreparedFolderSelection {
  const maxSingleFileBytes = options.maxSingleFileBytes ?? FOLDER_UPLOAD_CONFIG.maxSingleFileBytes;
  const keptFiles: KeptFolderFile[] = [];
  const ignoredByReason: FolderIgnoreBreakdown = {
    ignoredDir: 0,
    osFile: 0,
    binaryOrMedia: 0,
    tooLarge: 0,
    unsafePath: 0,
  };

  let totalBytes = 0;

  for (const entry of rawEntries) {
    const rel = normalizeRelativePath(entry.relativePath);
    if (!rel) {
      ignoredByReason.unsafePath++;
      continue;
    }

    const segments = rel.split('/');
    const baseName = segments[segments.length - 1]!;
    const lowerBase = baseName.toLowerCase();

    // 1. Check directory segments ONLY (so root/subfolder composer.json, package.json & lockfiles stay kept)
    let inIgnoredDir = false;
    for (let i = 0; i < segments.length - 1; i++) {
      if (FOLDER_UPLOAD_CONFIG.ignoredDirs.has(segments[i]!)) {
        inIgnoredDir = true;
        break;
      }
    }
    if (inIgnoredDir) {
      ignoredByReason.ignoredDir++;
      continue;
    }

    // 2. OS metadata files (`.DS_Store`, `Thumbs.db`, `._*`)
    if (FOLDER_UPLOAD_CONFIG.ignoredOsFiles.has(lowerBase) || baseName.startsWith('._')) {
      ignoredByReason.osFile++;
      continue;
    }

    // 3. `.env` and `.env.*` files are NEVER skipped by extension heuristics
    const dotEnv = isDotEnvFile(baseName);
    if (!dotEnv) {
      const dotIdx = lowerBase.lastIndexOf('.');
      const ext = dotIdx > 0 ? lowerBase.slice(dotIdx) : '';
      if (ext && FOLDER_UPLOAD_CONFIG.ignoredBinaryExtensions.has(ext)) {
        ignoredByReason.binaryOrMedia++;
        continue;
      }
    }

    // 4. Per-file size cap
    const size = entry.file.size;
    if (size > maxSingleFileBytes) {
      ignoredByReason.tooLarge++;
      continue;
    }

    keptFiles.push({ file: entry.file, relativePath: rel, size });
    totalBytes += size;
  }

  keptFiles.sort((a, b) => a.relativePath.localeCompare(b.relativePath));

  const ignoredCount =
    ignoredByReason.ignoredDir +
    ignoredByReason.osFile +
    ignoredByReason.binaryOrMedia +
    ignoredByReason.tooLarge +
    ignoredByReason.unsafePath;

  return {
    folderName: folderName || 'project',
    keptFiles,
    totalBytes,
    totalRawFiles: rawEntries.length,
    ignoredCount,
    ignoredByReason,
  };
}

/**
 * Validates a prepared folder selection against empty-folder, zero-scannable-files, file-count,
 * and uncompressed-size limits, throwing `FolderValidationError` with a clear user-safe message
 * stating exact files or MB over the limit.
 */
export function validatePreparedFolder(
  selection: PreparedFolderSelection,
  options: FolderFilterOptions = {},
): void {
  const { folderName, keptFiles, totalBytes, totalRawFiles, ignoredCount } = selection;

  if (totalRawFiles === 0) {
    throw new FolderValidationError(
      `The folder "${folderName}" is empty. Choose a folder that contains project source files.`,
    );
  }

  if (keptFiles.length === 0) {
    throw new FolderValidationError(
      `No scannable source files were found in "${folderName}" (${ignoredCount.toLocaleString()} ignored dependency, binary, or metadata ${ignoredCount === 1 ? 'file' : 'files'}).`,
    );
  }

  const maxFiles = options.maxExtractedFiles ?? FOLDER_UPLOAD_CONFIG.defaultMaxExtractedFiles;
  if (keptFiles.length > maxFiles) {
    const overFiles = keptFiles.length - maxFiles;
    throw new FolderValidationError(
      `Folder "${folderName}" has ${keptFiles.length.toLocaleString()} scannable files — ${overFiles.toLocaleString()} ${overFiles === 1 ? 'file' : 'files'} over the ${maxFiles.toLocaleString()}-file limit.`,
    );
  }

  const maxExtractedMb = options.maxExtractedMb ?? FOLDER_UPLOAD_CONFIG.defaultMaxExtractedMb;
  const maxExtractedBytes = maxExtractedMb * MiB;
  if (totalBytes > maxExtractedBytes) {
    const overBytes = totalBytes - maxExtractedBytes;
    throw new FolderValidationError(
      `Folder "${folderName}" is ${formatFolderBytes(totalBytes)} — ${formatExcessMb(overBytes)} over the ${maxExtractedMb} MB uncompressed size limit.`,
    );
  }
}

/**
 * Converts a `<input type="file" webkitdirectory multiple>` `FileList` into a `PreparedFolderSelection`.
 */
export function collectFilesFromDirectoryInput(
  fileList: ArrayLike<File>,
  options: FolderFilterOptions = {},
): PreparedFolderSelection {
  const files = Array.from(fileList);
  if (files.length === 0) {
    return prepareFolderSelection('project', [], options);
  }

  let detectedFolder = '';
  const rawEntries: RawFolderEntry[] = [];

  for (const file of files) {
    const webkitRel = (file as File & { webkitRelativePath?: string }).webkitRelativePath ?? '';
    const normalized = webkitRel.replace(/\\/g, '/').replace(/^\/+/, '');
    if (normalized.includes('/')) {
      const slash = normalized.indexOf('/');
      const top = normalized.slice(0, slash);
      const rest = normalized.slice(slash + 1);
      if (!detectedFolder && top) detectedFolder = top;
      rawEntries.push({
        file,
        relativePath: detectedFolder && top === detectedFolder ? rest : normalized,
      });
    } else {
      rawEntries.push({ file, relativePath: normalized || file.name });
    }
  }

  return prepareFolderSelection(detectedFolder || 'project', rawEntries, options);
}

// Minimal WebKit FileSystem Entry interfaces for drag-and-drop directory traversal
interface WebKitEntry {
  readonly isFile: boolean;
  readonly isDirectory: boolean;
  readonly name: string;
  readonly fullPath?: string;
}

interface WebKitFileEntry extends WebKitEntry {
  readonly isFile: true;
  file: (success: (file: File) => void, error?: (err: unknown) => void) => void;
}

interface WebKitDirectoryReader {
  readEntries: (
    success: (entries: WebKitEntry[]) => void,
    error?: (err: unknown) => void,
  ) => void;
}

interface WebKitDirectoryEntry extends WebKitEntry {
  readonly isDirectory: true;
  createReader: () => WebKitDirectoryReader;
}

/**
 * Calls `reader.readEntries()` repeatedly until it returns an empty array, because Chromium/WebKit
 * return directory entries in batches (typically 100 entries per call).
 */
async function readAllEntriesBatched(reader: WebKitDirectoryReader): Promise<WebKitEntry[]> {
  const all: WebKitEntry[] = [];
  while (true) {
    const batch = await new Promise<WebKitEntry[]>((resolve, reject) => {
      reader.readEntries(resolve, (err) => reject(err));
    });
    if (!batch || batch.length === 0) break;
    all.push(...batch);
  }
  return all;
}

async function readWebKitDirectoryRecursive(
  dir: WebKitDirectoryEntry,
  prefix: string,
  out: RawFolderEntry[],
): Promise<void> {
  const reader = dir.createReader();
  const children = await readAllEntriesBatched(reader);

  for (const child of children) {
    if (!child.name || child.name === '.' || child.name === '..') continue;
    const childRel = prefix ? `${prefix}/${child.name}` : child.name;

    // Short-circuit descending into ignored directories (`node_modules`, `.git`, `vendor`, …)
    // Wait: we STILL want to count ignored files in the summary so the user sees accurate ignored counts!
    // However, if a directory is ignored, reading entries inside it lets us count exact ignored files;
    // let's traverse and let `prepareFolderSelection` tally `ignoredCount` accurately.
    if (child.isDirectory) {
      await readWebKitDirectoryRecursive(child as WebKitDirectoryEntry, childRel, out);
    } else if (child.isFile) {
      try {
        const file = await new Promise<File>((resolve, reject) => {
          (child as WebKitFileEntry).file(resolve, (err) => reject(err));
        });
        out.push({ file, relativePath: childRel });
      } catch {
        // Unreadable or broken symlink entry: skip safely without aborting the scan
      }
    }
  }
}

export type DroppedTransferOutcome =
  | { kind: 'empty' }
  | { kind: 'single-file'; file: File }
  | { kind: 'folder'; folderName: string; entries: RawFolderEntry[] }
  | { kind: 'mixed-error'; message: string };

export interface FolderDataTransferItemLike {
  readonly kind: string;
  webkitGetAsEntry?: () => WebKitEntry | null;
  getAsEntry?: () => WebKitEntry | null;
}

export interface FolderDataTransferLike {
  readonly items?: ArrayLike<FolderDataTransferItemLike> | null;
  readonly files?: ArrayLike<File> | null;
}

const MIXED_DROP_MESSAGE =
  'Please drop one source at a time: either a single .zip archive or a single project folder.';

/**
 * Inspects a `DataTransfer` from a `drop` event:
 *  - Single `.zip` (or single regular file) -> `{ kind: 'single-file', file }` (existing ZIP path)
 *  - Single folder -> reads all nested subdirectories via batched `readEntries()` -> `{ kind: 'folder' }`
 *  - Both a `.zip` and a folder (or multiple items) -> `{ kind: 'mixed-error', message }`
 */
export async function inspectDroppedDataTransfer(
  dataTransfer: FolderDataTransferLike,
): Promise<DroppedTransferOutcome> {
  const itemList = dataTransfer.items ? Array.from(dataTransfer.items) : [];
  const fileItems = itemList.filter((item) => item.kind === 'file');

  if (fileItems.length > 0) {
    const webkitEntries: WebKitEntry[] = [];
    for (const item of fileItems) {
      const getEntry = item.webkitGetAsEntry ?? item.getAsEntry;
      if (typeof getEntry === 'function') {
        const entry = getEntry.call(item);
        if (entry) webkitEntries.push(entry);
      }
    }

    if (webkitEntries.length > 0) {
      if (webkitEntries.length > 1) {
        return { kind: 'mixed-error', message: MIXED_DROP_MESSAGE };
      }

      const single = webkitEntries[0]!;
      if (single.isDirectory) {
        const entries: RawFolderEntry[] = [];
        await readWebKitDirectoryRecursive(single as WebKitDirectoryEntry, '', entries);
        return {
          kind: 'folder',
          folderName: single.name || 'project',
          entries,
        };
      }

      if (single.isFile) {
        const fallbackFile = dataTransfer.files?.[0];
        const file = await new Promise<File>((resolve, reject) => {
          (single as WebKitFileEntry).file(resolve, (err) =>
            fallbackFile ? resolve(fallbackFile) : reject(err),
          );
        });
        return { kind: 'single-file', file };
      }
    }
  }

  // Fallback for environments/tests without `DataTransferItem.webkitGetAsEntry`
  const files = dataTransfer.files ? Array.from(dataTransfer.files) : [];
  if (files.length === 0) return { kind: 'empty' };
  if (files.length > 1) {
    return { kind: 'mixed-error', message: MIXED_DROP_MESSAGE };
  }
  return { kind: 'single-file', file: files[0]! };
}

function readFileViaFileReader(file: File): Promise<Uint8Array> {
  return new Promise((resolve, reject) => {
    const FileReaderCtor = (
      globalThis as {
        FileReader?: new () => {
          result: ArrayBuffer | string | null;
          error: unknown;
          onload: (() => void) | null;
          onerror: (() => void) | null;
          readAsArrayBuffer: (blob: Blob) => void;
        };
      }
    ).FileReader;
    if (!FileReaderCtor) {
      reject(new Error('Unable to read file bytes in this environment.'));
      return;
    }
    const reader = new FileReaderCtor();
    reader.onload = () => {
      resolve(
        reader.result instanceof ArrayBuffer ? new Uint8Array(reader.result) : new Uint8Array(0),
      );
    };
    reader.onerror = () => reject(reader.error ?? new Error('FileReader failed'));
    reader.readAsArrayBuffer(file);
  });
}

async function streamFileIntoDeflate(
  file: File,
  deflate: ZipDeflate,
  signal: AbortSignal | undefined,
  onBytesRead: (delta: number) => void,
): Promise<void> {
  if (signal?.aborted) {
    throw new DOMException('Upload cancelled.', 'AbortError');
  }

  if (typeof file.stream === 'function') {
    const reader = file.stream().getReader();
    try {
      while (true) {
        if (signal?.aborted) {
          await reader.cancel().catch(() => undefined);
          throw new DOMException('Upload cancelled.', 'AbortError');
        }
        const { done, value } = await reader.read();
        if (done) break;
        if (value && value.byteLength > 0) {
          // Slice into bounded chunks so deflate buffers stay small
          for (let offset = 0; offset < value.byteLength; offset += STREAM_SLICE_BYTES) {
            const slice = value.subarray(
              offset,
              Math.min(offset + STREAM_SLICE_BYTES, value.byteLength),
            );
            deflate.push(slice, false);
            onBytesRead(slice.byteLength);
          }
        }
      }
      deflate.push(new Uint8Array(0), true);
      return;
    } finally {
      reader.releaseLock();
    }
  }

  // Fallback for test environments (e.g. jsdom) whose File implementation lacks `.stream()` / `.arrayBuffer()`
  const buf =
    typeof file.arrayBuffer === 'function'
      ? new Uint8Array(await file.arrayBuffer())
      : await readFileViaFileReader(file);
  for (let offset = 0; offset < buf.byteLength; offset += STREAM_SLICE_BYTES) {
    if (signal?.aborted) {
      throw new DOMException('Upload cancelled.', 'AbortError');
    }
    const slice = buf.subarray(offset, Math.min(offset + STREAM_SLICE_BYTES, buf.byteLength));
    deflate.push(slice, false);
    onBytesRead(slice.byteLength);
  }
  deflate.push(new Uint8Array(0), true);
}

function sanitizeArchiveFileName(folderName: string): string {
  // Keep letters/digits/Unicode characters safe while replacing path/control chars for the outer .zip name
  // eslint-disable-next-line no-control-regex
  const cleaned = folderName.replace(/[/\\:*?"<>|\x00-\x1f]+/g, '_').trim();
  return `${cleaned || 'project'}.zip`;
}

export interface BuildFolderZipOptions {
  maxUploadMb?: number;
  signal?: AbortSignal;
  onProgress?: (fraction: number) => void;
}

/**
 * Streams all `keptFiles` through `fflate`'s `Zip` + `ZipDeflate` to produce a valid `.zip` `File`
 * preserving exact UTF-8 relative paths (including non-ASCII filenames and `.env` files).
 * Throws `FolderValidationError` stating exact MB over the limit if the resulting archive exceeds
 * `maxUploadMb` (default 512 MB).
 */
export async function buildStreamingFolderZip(
  selection: PreparedFolderSelection,
  options: BuildFolderZipOptions = {},
): Promise<File> {
  const { folderName, keptFiles, totalBytes } = selection;
  const maxUploadMb = options.maxUploadMb;
  const maxUploadBytes = maxUploadMb !== undefined ? Math.floor(maxUploadMb * MiB) : undefined;
  const { signal, onProgress } = options;

  if (keptFiles.length === 0) {
    throw new FolderValidationError(
      `No scannable source files were found in "${folderName}".`,
    );
  }

  const zipChunks: Uint8Array[] = [];
  let compressedBytes = 0;
  let zipError: Error | null = null;
  let finalized = false;

  let resolveFinal!: () => void;
  let rejectFinal!: (err: Error) => void;
  const donePromise = new Promise<void>((resolve, reject) => {
    resolveFinal = resolve;
    rejectFinal = reject;
  });

  const zip = new Zip((err, chunk, final) => {
    if (err) {
      zipError = err;
      rejectFinal(err);
      return;
    }
    if (chunk && chunk.byteLength > 0) {
      compressedBytes += chunk.byteLength;
      // Only buffer chunks while within the upload cap so an oversize folder never blows up RAM
      if (maxUploadBytes === undefined || compressedBytes <= maxUploadBytes) {
        zipChunks.push(chunk);
      }
    }
    if (final) {
      finalized = true;
      resolveFinal();
    }
  });

  let rawReadBytes = 0;
  const denom = Math.max(1, totalBytes);

  for (const item of keptFiles) {
    if (zipError) throw zipError;
    if (signal?.aborted) {
      throw new DOMException('Upload cancelled.', 'AbortError');
    }

    const entry = new ZipDeflate(item.relativePath, { level: 6 });
    zip.add(entry);
    await streamFileIntoDeflate(item.file, entry, signal, (delta) => {
      rawReadBytes += delta;
      onProgress?.(Math.min(1, rawReadBytes / denom));
    });
  }

  zip.end();
  if (!finalized) {
    await donePromise;
  }
  if (zipError) throw zipError;
  if (signal?.aborted) {
    throw new DOMException('Upload cancelled.', 'AbortError');
  }

  if (maxUploadMb !== undefined && maxUploadBytes !== undefined && compressedBytes > maxUploadBytes) {
    const overBytes = compressedBytes - maxUploadBytes;
    throw new FolderValidationError(
      `Zipped folder "${folderName}" is ${formatFolderBytes(compressedBytes)} — ${formatExcessMb(overBytes)} over the ${maxUploadMb} MB upload limit.`,
    );
  }

  onProgress?.(1);
  return new File(
    zipChunks.map((c) => new Uint8Array(c)),
    sanitizeArchiveFileName(folderName),
    { type: 'application/zip' },
  );
}
