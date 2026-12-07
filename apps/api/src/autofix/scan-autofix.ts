import { lstat, readdir, readFile } from 'node:fs/promises';
import path from 'node:path';
import type { AutoFixJob, Finding } from '@prisma/client';
import type { DetectorRegistry, FindingDraft } from '@webguard/analysis';
import type { AutoFixItemResult, ScanSummary } from '@webguard/core';
import { prisma } from '../db.js';
import { normalizeCode } from '../domain/compare.js';
import { enqueueAutoFix } from '../scans/queue.js';
import { storageKeys, type StorageService } from '../scans/storage.js';
import { ProjectFixLockError, findActiveScanAutoFix, recomputeScanRollup } from './finding-fix.js';
import { scanFileWithWebGuard } from './single-file-scan.js';
import {
  ensureWorkspace,
  isSafeRelativePath,
  readStorageBuffer,
  recordWorkspaceFix,
  sha256,
  storageSha256,
} from './workspace.js';

const STALE_FIXING_SESSION_MS = 10 * 60_000;

/**
 * Creates and enqueues an Auto-Fix job that runs on a scan's fixed-project workspace (keeping
 * every fix already applied there) instead of on an uploaded archive. Serialized per project:
 * refused while another scan Auto-Fix or a per-finding fix is running.
 */
export async function createScanAutoFixJob(input: {
  userId: string;
  scanId: string;
  projectId: string;
  projectName: string;
}): Promise<AutoFixJob> {
  const job = await prisma.$transaction(async (tx) => {
    await tx.$queryRaw`SELECT "id" FROM "projects" WHERE "id" = ${input.projectId}::uuid FOR UPDATE`;
    if (await findActiveScanAutoFix(input.scanId)) {
      throw new ProjectFixLockError('Auto-Fix is already running on this scan.');
    }
    const fixing = await tx.findingFixSession.findFirst({
      where: {
        projectId: input.projectId,
        status: 'fixing',
        updatedAt: { gt: new Date(Date.now() - STALE_FIXING_SESSION_MS) },
      },
      select: { id: true },
    });
    if (fixing) throw new ProjectFixLockError();

    const base = input.projectName.replace(/[^\w.-]+/g, '_').slice(0, 100) || 'project';
    return tx.autoFixJob.create({
      data: {
        userId: input.userId,
        projectId: input.projectId,
        scanId: input.scanId,
        originalFilename: `${base}.zip`,
        status: 'queued',
      },
    });
  });

  try {
    await enqueueAutoFix(job.id);
    return job;
  } catch (err) {
    await prisma.autoFixJob.delete({ where: { id: job.id } }).catch(() => undefined);
    throw err;
  }
}

/** SHA-256 of every regular file under `root` (symlinks skipped), keyed by relative path. */
async function hashDirectory(root: string): Promise<Map<string, string>> {
  const base = path.resolve(root);
  const out = new Map<string, string>();
  const visit = async (dir: string): Promise<void> => {
    for (const entry of await readdir(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      const st = await lstat(full);
      if (st.isSymbolicLink()) continue;
      if (st.isDirectory()) await visit(full);
      else if (st.isFile()) {
        const rel = path.relative(base, full).split(path.sep).join('/');
        if (isSafeRelativePath(rel)) out.set(rel, sha256(await readFile(full)));
      }
    }
  };
  await visit(base);
  return out;
}

/**
 * Pairs the open DB findings of a file with the findings a re-scan still reports. A row that
 * Auto-Fix reported as fixed only pairs with an identical snippet (the fix did not take); any
 * other row also pairs with the nearest remaining finding of the same detector, so it is never
 * closed by accident.
 */
export function pairFindingsAfterRewrite(
  rows: readonly Finding[],
  scanned: readonly FindingDraft[],
  reportedFixed: ReadonlySet<string>,
): Array<{ row: Finding; matched: FindingDraft | null }> {
  const available = [...scanned];
  const take = (row: Finding, sameCodeOnly: boolean): FindingDraft | null => {
    const rowNorm = normalizeCode(row.snippet);
    let best = -1;
    let bestScore = Infinity;
    available.forEach((cand, i) => {
      if (cand.detectorId !== row.detectorId) return;
      const sameCode = rowNorm !== '' && normalizeCode(cand.snippet) === rowNorm;
      if (sameCodeOnly && !sameCode) return;
      const score = (sameCode ? 0 : 1_000_000) + Math.abs(cand.lineStart - row.lineStart);
      if (score < bestScore) {
        bestScore = score;
        best = i;
      }
    });
    return best >= 0 ? available.splice(best, 1)[0]! : null;
  };

  const result = new Map<string, FindingDraft | null>();
  // Pass 1: identical code (unaffected findings, or fixes that did not take).
  for (const row of rows) result.set(row.id, take(row, true));
  // Pass 2: rows not reported fixed keep the nearest remaining same-detector finding.
  for (const row of rows) {
    if (result.get(row.id) || reportedFixed.has(row.id)) continue;
    result.set(row.id, take(row, false));
  }
  return rows.map((row) => ({ row, matched: result.get(row.id) ?? null }));
}

/** Does this Auto-Fix result describe this DB finding (same file, detector, location/code)? */
function resultMatchesRow(item: AutoFixItemResult, row: Finding): boolean {
  const f = item.finding;
  if (f.file !== row.filePath || f.vuln_type !== row.detectorId) return false;
  if (f.line === row.lineStart) return true;
  const a = normalizeCode(f.snippet);
  return a !== '' && a === normalizeCode(row.snippet);
}

export interface WorkspaceCommitResult {
  writtenFiles: string[];
  /** Files changed in the workspace by someone else during the run: left untouched. */
  conflictedFiles: string[];
  closedFindingIds: string[];
}

/**
 * Merges the files a scan Auto-Fix changed into the scan's workspace and updates the DB:
 *  - a file is written only if the workspace still holds the exact content the run started from
 *    (otherwise it is reported as a conflict and left alone, so no other fix is overwritten);
 *  - a finding is marked Fixed only if Auto-Fix reported it fixed, its file was written, and a
 *    re-scan of the written file no longer reports it; remaining findings get their new lines;
 *  - stale per-finding previews of the scan are dropped (their base file may have changed).
 * Any failure while writing restores the files already written.
 */
export async function commitAutoFixToWorkspace(opts: {
  storage: StorageService;
  scanId: string;
  jobId: string;
  projectDir: string;
  baseline: ReadonlyMap<string, string>;
  results: readonly AutoFixItemResult[];
  detectors: DetectorRegistry;
}): Promise<WorkspaceCommitResult> {
  const { storage, scanId, jobId, projectDir, baseline, results, detectors } = opts;
  const finalHashes = await hashDirectory(projectDir);
  const changed = [...finalHashes.entries()]
    .filter(([rel, hash]) => baseline.get(rel) !== hash)
    .map(([rel]) => rel)
    .sort();
  if (changed.length === 0) return { writtenFiles: [], conflictedFiles: [], closedFindingIds: [] };

  await ensureWorkspace(storage, scanId);
  const prefix = storageKeys.workspace(scanId);

  const writtenFiles: string[] = [];
  const conflictedFiles: string[] = [];
  const previous = new Map<string, Buffer | null>();
  try {
    for (const rel of changed) {
      const key = `${prefix}/${rel}`;
      const currentHash = await storageSha256(storage, key);
      if (currentHash !== (baseline.get(rel) ?? null)) {
        conflictedFiles.push(rel);
        continue;
      }
      previous.set(rel, currentHash ? await readStorageBuffer(storage, key) : null);
      await storage.put(key, await readFile(path.join(projectDir, ...rel.split('/'))));
      writtenFiles.push(rel);
    }
  } catch (err) {
    for (const [rel, buf] of previous) {
      const key = `${prefix}/${rel}`;
      await (buf ? storage.put(key, buf) : storage.delete(key)).catch(() => undefined);
    }
    throw err;
  }

  const fixedResults = results.filter((r) => r.outcome === 'fixed');
  const closedFindingIds: string[] = [];
  const updates: Array<{
    id: string;
    data: Partial<Pick<Finding, 'lineStart' | 'lineEnd' | 'snippet' | 'status'>>;
  }> = [];

  const scan = await prisma.scan.findUniqueOrThrow({ where: { id: scanId } });
  const openRows = await prisma.finding.findMany({
    where: { scanId, status: 'open', filePath: { in: writtenFiles } },
    orderBy: [{ lineStart: 'asc' }, { id: 'asc' }],
  });
  for (const rel of writtenFiles) {
    const rows = openRows.filter((r) => r.filePath === rel);
    if (rows.length === 0) continue;
    const reportedFixed = new Set(
      rows.filter((row) => fixedResults.some((r) => resultMatchesRow(r, row))).map((r) => r.id),
    );
    const rescan = await scanFileWithWebGuard(projectDir, rel, detectors);
    for (const { row, matched } of pairFindingsAfterRewrite(
      rows,
      rescan.findingsOnFile,
      reportedFixed,
    )) {
      if (matched) {
        updates.push({
          id: row.id,
          data: {
            lineStart: matched.lineStart,
            lineEnd: matched.lineEnd,
            snippet: matched.snippet || row.snippet,
          },
        });
      } else if (reportedFixed.has(row.id) && !rescan.parseError) {
        updates.push({ id: row.id, data: { status: 'fixed' } });
        closedFindingIds.push(row.id);
      }
    }
  }

  await prisma.$transaction(async (tx) => {
    for (const u of updates) await tx.finding.update({ where: { id: u.id }, data: u.data });
    await recomputeScanRollup(tx, scanId, (scan.summaryJson as ScanSummary | null) ?? null);
    await tx.findingFixSession.deleteMany({ where: { scanId, status: 'preview' } });
  });

  await recordWorkspaceFix(storage, scanId, {
    kind: 'autofix',
    id: jobId,
    findingIds: closedFindingIds,
    files: writtenFiles,
  });

  return { writtenFiles, conflictedFiles, closedFindingIds };
}
