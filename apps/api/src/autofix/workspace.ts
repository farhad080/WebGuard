import { createHash } from 'node:crypto';
import { mkdir, readFile } from 'node:fs/promises';
import path from 'node:path';
import { crc32 } from 'node:zlib';
import yauzl, { type Entry, type ZipFile } from 'yauzl';
import { storageKeys, type StorageService } from '../scans/storage.js';
import { archiveDirectoryToZip } from './zip-archive.js';

/**
 * Per-scan cumulative "fixed project" workspace.
 *
 * `scans/<id>/extracted` holds the original uploaded files and is never written after the scan.
 * The first applied fix copies it to `scans/<id>/workspace`; every per-finding fix and scan
 * Auto-Fix is then merged into that copy, so fixes accumulate instead of replacing each other.
 * `scans/<id>/workspace.json` records the applied fixes and the files that now differ from the
 * original; it is written only after the copy completed, so its presence means "ready".
 *
 * Callers serialize writes per project (see the fix locks in finding-fix.ts / scan Auto-Fix).
 */

export type WorkspaceFixKind = 'finding-fix' | 'autofix';

export interface WorkspaceFixRecord {
  kind: WorkspaceFixKind;
  /** FindingFixSession id or AutoFixJob id. */
  id: string;
  /** Findings this fix closed. */
  findingIds: string[];
  /** Project-relative files it wrote. */
  files: string[];
  appliedAt: string;
}

export interface WorkspaceManifest {
  version: 1;
  scanId: string;
  createdAt: string;
  updatedAt: string;
  /** Files that differ from the original upload (changed or added), sorted. */
  modifiedFiles: string[];
  fixes: WorkspaceFixRecord[];
}

export class WorkspaceArchiveError extends Error {
  override name = 'WorkspaceArchiveError';
}

export function sha256(buf: Buffer | string): string {
  return createHash('sha256').update(buf).digest('hex');
}

/** True for a safe, relative, `/`-separated project path (no `..`, no absolute, no backslash). */
export function isSafeRelativePath(rel: string): boolean {
  if (!rel || rel.includes('\\') || rel.includes('\0') || rel.startsWith('/')) return false;
  if (/^[a-zA-Z]:/.test(rel)) return false;
  return rel.split('/').every((s) => s !== '' && s !== '.' && s !== '..');
}

export async function readStorageBuffer(storage: StorageService, key: string): Promise<Buffer> {
  const chunks: Buffer[] = [];
  for await (const chunk of await storage.getStream(key)) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  }
  return Buffer.concat(chunks);
}

/** SHA-256 of a stored object, or null when it does not exist. */
export async function storageSha256(storage: StorageService, key: string): Promise<string | null> {
  if (!(await storage.exists(key))) return null;
  return sha256(await readStorageBuffer(storage, key));
}

export async function readWorkspaceManifest(
  storage: StorageService,
  scanId: string,
): Promise<WorkspaceManifest | null> {
  const key = storageKeys.workspaceManifest(scanId);
  if (!(await storage.exists(key))) return null;
  try {
    const parsed = JSON.parse((await readStorageBuffer(storage, key)).toString('utf8'));
    return parsed && parsed.version === 1 ? (parsed as WorkspaceManifest) : null;
  } catch {
    return null;
  }
}

async function writeWorkspaceManifest(
  storage: StorageService,
  manifest: WorkspaceManifest,
): Promise<void> {
  await storage.put(
    storageKeys.workspaceManifest(manifest.scanId),
    Buffer.from(JSON.stringify(manifest, null, 2), 'utf8'),
  );
}

/**
 * Storage prefix holding the scan's *current* source: the workspace once a fix was applied,
 * otherwise the original extracted tree. Everything that shows or fixes code reads from here.
 */
export async function currentSourcePrefix(
  storage: StorageService,
  scanId: string,
): Promise<string> {
  return (await readWorkspaceManifest(storage, scanId))
    ? storageKeys.workspace(scanId)
    : storageKeys.extracted(scanId);
}

/**
 * Creates the workspace from the original extracted tree if it does not exist yet. A partially
 * copied workspace (crash before the manifest was written) is discarded and copied again.
 */
export async function ensureWorkspace(
  storage: StorageService,
  scanId: string,
): Promise<WorkspaceManifest> {
  const existing = await readWorkspaceManifest(storage, scanId);
  if (existing) return existing;

  const source = storageKeys.extracted(scanId);
  const target = storageKeys.workspace(scanId);
  await storage.deletePrefix(target).catch(() => undefined);
  for (const key of await storage.list(source)) {
    const rel = key.slice(source.length + 1);
    if (!isSafeRelativePath(rel)) continue;
    await storage.put(`${target}/${rel}`, await storage.getStream(key));
  }

  const now = new Date().toISOString();
  const manifest: WorkspaceManifest = {
    version: 1,
    scanId,
    createdAt: now,
    updatedAt: now,
    modifiedFiles: [],
    fixes: [],
  };
  await writeWorkspaceManifest(storage, manifest);
  return manifest;
}

/** True when `rel` in the workspace differs from the original upload (changed, added or removed). */
async function differsFromOriginal(
  storage: StorageService,
  scanId: string,
  rel: string,
): Promise<boolean> {
  const [orig, cur] = await Promise.all([
    storageSha256(storage, `${storageKeys.extracted(scanId)}/${rel}`),
    storageSha256(storage, `${storageKeys.workspace(scanId)}/${rel}`),
  ]);
  return orig !== cur;
}

async function refreshModifiedFiles(
  storage: StorageService,
  manifest: WorkspaceManifest,
  touched: readonly string[],
): Promise<void> {
  const modified = new Set(manifest.modifiedFiles);
  for (const rel of new Set(touched)) {
    if (await differsFromOriginal(storage, manifest.scanId, rel)) modified.add(rel);
    else modified.delete(rel);
  }
  manifest.modifiedFiles = [...modified].sort();
}

/** Records an applied fix and refreshes the modified-files list for the files it wrote. */
export async function recordWorkspaceFix(
  storage: StorageService,
  scanId: string,
  record: Omit<WorkspaceFixRecord, 'appliedAt'>,
): Promise<WorkspaceManifest> {
  const manifest = await ensureWorkspace(storage, scanId);
  manifest.fixes = manifest.fixes.filter((f) => !(f.kind === record.kind && f.id === record.id));
  manifest.fixes.push({ ...record, appliedAt: new Date().toISOString() });
  await refreshModifiedFiles(storage, manifest, record.files);
  manifest.updatedAt = new Date().toISOString();
  await writeWorkspaceManifest(storage, manifest);
  return manifest;
}

/** Removes an undone fix from the manifest and refreshes the files it had written. */
export async function removeWorkspaceFix(
  storage: StorageService,
  scanId: string,
  kind: WorkspaceFixKind,
  id: string,
  touched: readonly string[],
): Promise<void> {
  const manifest = await readWorkspaceManifest(storage, scanId);
  if (!manifest) return;
  manifest.fixes = manifest.fixes.filter((f) => !(f.kind === kind && f.id === id));
  await refreshModifiedFiles(storage, manifest, touched);
  manifest.updatedAt = new Date().toISOString();
  await writeWorkspaceManifest(storage, manifest);
}

/**
 * Copies every object under `prefix` into `destDir` (path-traversal safe). Returns the SHA-256
 * of each copied file keyed by its project-relative path.
 */
export async function materializePrefix(
  storage: StorageService,
  prefix: string,
  destDir: string,
): Promise<Map<string, string>> {
  const hashes = new Map<string, string>();
  const root = path.resolve(destDir);
  await mkdir(root, { recursive: true });
  for (const key of await storage.list(prefix)) {
    const rel = key.slice(prefix.length + 1);
    if (!isSafeRelativePath(rel)) continue;
    const target = path.resolve(root, ...rel.split('/'));
    const check = path.relative(root, target);
    if (!check || check.startsWith('..') || path.isAbsolute(check)) continue;
    await mkdir(path.dirname(target), { recursive: true });
    await storage.downloadToFile(key, target);
    hashes.set(rel, sha256(await readFile(target)));
  }
  return hashes;
}

function openZip(zipPath: string): Promise<ZipFile> {
  return new Promise((resolve, reject) =>
    yauzl.open(zipPath, { lazyEntries: true, autoClose: true, strictFileNames: true }, (err, z) =>
      err || !z ? reject(err ?? new Error('Could not open archive')) : resolve(z),
    ),
  );
}

/**
 * Re-reads a freshly written ZIP end to end: every entry must have a safe relative name,
 * decompress cleanly, match its CRC-32 and size, and appear exactly once; the entry count must
 * match `expectedFiles`. Throws `WorkspaceArchiveError` otherwise, so a corrupt or incomplete
 * archive is never sent.
 */
export async function verifyZipArchive(zipPath: string, expectedFiles: number): Promise<void> {
  const zip = await openZip(zipPath);
  const seen = new Set<string>();
  await new Promise<void>((resolve, reject) => {
    const fail = (msg: string) => {
      zip.close();
      reject(new WorkspaceArchiveError(msg));
    };
    zip.on('error', (err: Error) => fail(`Archive is unreadable: ${err.message}`));
    zip.on('end', () => resolve());
    zip.on('entry', (entry: Entry) => {
      const name = entry.fileName;
      if (name.endsWith('/')) {
        zip.readEntry();
        return;
      }
      if (!isSafeRelativePath(name) || seen.has(name)) {
        fail(`Archive contains an unsafe or duplicate entry: ${name}`);
        return;
      }
      seen.add(name);
      zip.openReadStream(entry, (err, stream) => {
        if (err || !stream) {
          fail(`Could not read ${name}: ${err?.message ?? 'no stream'}`);
          return;
        }
        let crc = 0;
        let size = 0;
        stream.on('data', (chunk: Buffer) => {
          crc = crc32(chunk, crc);
          size += chunk.length;
        });
        stream.on('error', (e: Error) => fail(`Could not read ${name}: ${e.message}`));
        stream.on('end', () => {
          if (crc >>> 0 !== entry.crc32 >>> 0 || size !== entry.uncompressedSize) {
            fail(`Checksum mismatch for ${name}`);
            return;
          }
          zip.readEntry();
        });
      });
    });
    zip.readEntry();
  });
  if (seen.size !== expectedFiles) {
    throw new WorkspaceArchiveError(
      `Archive has ${seen.size} files, expected ${expectedFiles}; refusing to send an incomplete archive.`,
    );
  }
}

/**
 * Builds and verifies `<workDir>/fixed-project.zip` from the scan's workspace: all original files
 * plus every applied fix. Requires a ready workspace (at least one applied fix).
 */
export async function buildFixedProjectZip(
  storage: StorageService,
  scanId: string,
  workDir: string,
): Promise<{ zipPath: string; fileCount: number }> {
  if (!(await readWorkspaceManifest(storage, scanId))) {
    throw new WorkspaceArchiveError('No fixes have been applied to this scan yet.');
  }
  const projectDir = path.join(workDir, 'project');
  const files = await materializePrefix(storage, storageKeys.workspace(scanId), projectDir);
  if (files.size === 0) throw new WorkspaceArchiveError('The fixed project has no files.');
  const zipPath = path.join(workDir, 'fixed-project.zip');
  await archiveDirectoryToZip(projectDir, zipPath);
  await verifyZipArchive(zipPath, files.size);
  return { zipPath, fileCount: files.size };
}
