import { createReadStream } from 'node:fs';
import { mkdtemp, rm, stat } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { pipeline } from 'node:stream/promises';
import type { Prisma, Scan } from '@prisma/client';
import type {
  Finding,
  FixedProjectStatus,
  ProjectStats,
  ScanComparison,
  ScanRef,
  ScanStatsResponse,
  ScanSummary,
  Severity,
} from '@webguard/core';
import { Router } from 'express';
import { authMiddleware } from '../auth/middleware.js';
import {
  findActiveScanAutoFix,
  isProjectFixLocked,
  ProjectFixLockError,
  withProjectFixLock,
} from '../autofix/finding-fix.js';
import { createScanAutoFixJob } from '../autofix/scan-autofix.js';
import {
  buildFixedProjectZip,
  readWorkspaceManifest,
  WorkspaceArchiveError,
} from '../autofix/workspace.js';
import { config } from '../config.js';
import { prisma } from '../db.js';
import { asyncHandler } from '../middleware/async-handler.js';
import { getStorage, RM_RETRY, storageKeys } from '../scans/storage.js';
import { AiFixPromptService, parsePromptTool, PROMPT_TOOLS } from '../prompts/ai-fix-prompt.js';
import { diffFindings } from './compare.js';
import { findOwnedScan, parseId } from './ownership.js';
import { readScanFile } from './scan-file.js';
import { findingsQuerySchema } from './schemas.js';
import { toAutoFixJob, toFinding, toScan } from './serializers.js';

export const scansRouter = Router();
scansRouter.use(authMiddleware);

const notFound = { error: 'Not found' } as const;

scansRouter.get(
  '/:id',
  asyncHandler(async (req, res) => {
    const id = parseId(req.params.id);
    const scan = id && (await findOwnedScan(req.user!.id, id));
    if (!scan) {
      res.status(404).json(notFound);
      return;
    }
    res.json(toScan(scan));
  }),
);

scansRouter.get(
  '/:id/findings',
  asyncHandler(async (req, res) => {
    const id = parseId(req.params.id);
    const scan = id && (await findOwnedScan(req.user!.id, id));
    if (!scan) {
      res.status(404).json(notFound);
      return;
    }

    const parsed = findingsQuerySchema.safeParse(req.query);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid query', details: parsed.error.flatten().fieldErrors });
      return;
    }
    const { severity, owaspCategory, minConfidence } = parsed.data;

    const where: Prisma.FindingWhereInput = { scanId: scan.id, status: 'open' };
    if (req.query.includeFixed === 'true') delete where.status;
    if (severity) where.severity = { in: severity };
    if (owaspCategory) where.owaspCategory = owaspCategory;
    if (minConfidence !== undefined) where.confidence = { gte: minConfidence };

    const findings = await prisma.finding.findMany({
      where,
      orderBy: [{ filePath: 'asc' }, { lineStart: 'asc' }, { id: 'asc' }],
    });
    res.json(findings.map(toFinding));
  }),
);

/**
 * Project Overview statistics, exactly as the worker stored them when the scan finished (never
 * recomputed here). A failed scan returns the partial statistics of the stages it completed
 * (`stats.status: 'partial'`) plus its error; a queued/running scan, or one that predates
 * statistics, returns `stats: null`.
 */
scansRouter.get(
  '/:id/stats',
  asyncHandler(async (req, res) => {
    const id = parseId(req.params.id);
    const scan = id && (await findOwnedScan(req.user!.id, id));
    if (!scan) {
      res.status(404).json(notFound);
      return;
    }
    const body: ScanStatsResponse = {
      scanId: scan.id,
      status: scan.status,
      stats: (scan.statsJson as ProjectStats | null) ?? null,
      error:
        scan.status === 'failed'
          ? ((scan.summaryJson as ScanSummary | null)?.error ?? 'The scan failed')
          : null,
    };
    res.setHeader('Cache-Control', 'private, no-cache');
    res.json(body);
  }),
);

const SEVERITY_VALUES = new Set<Severity>(['critical', 'high', 'medium', 'low', 'info']);

/**
 * A combined, copy-ready AI fix prompt (no LLM): `?file=<path>` for every finding in one
 * file, `?severity=critical,high` for every finding of those severities (both together
 * intersect). Capped at MAX_PROMPT_FINDINGS, most severe first. `?tool=` picks the wording.
 */
scansRouter.get(
  '/:id/ai-prompt',
  asyncHandler(async (req, res) => {
    const id = parseId(req.params.id);
    const scan = id && (await findOwnedScan(req.user!.id, id));
    if (!scan) {
      res.status(404).json(notFound);
      return;
    }
    const tool = parsePromptTool(req.query.tool);
    if (!tool) {
      res.status(400).json({ error: `Unknown tool; use one of: ${PROMPT_TOOLS.join(', ')}` });
      return;
    }
    const file = typeof req.query.file === 'string' ? req.query.file : '';
    const severityRaw = typeof req.query.severity === 'string' ? req.query.severity : '';
    const severities = severityRaw
      .split(',')
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean);
    if (severities.some((s) => !SEVERITY_VALUES.has(s as Severity))) {
      res.status(400).json({ error: 'severity must be a comma-separated list of severities' });
      return;
    }
    if (!file && severities.length === 0) {
      res.status(400).json({ error: 'Pass file=<path> and/or severity=<list>' });
      return;
    }
    if (file.length > 1024) {
      res.status(400).json({ error: 'Path is too long' });
      return;
    }
    if (scan.status !== 'completed') {
      res
        .status(409)
        .json({ error: `Scan is ${scan.status}; prompts are available once it completes` });
      return;
    }

    const where: Prisma.FindingWhereInput = { scanId: scan.id };
    if (file) where.filePath = file;
    if (severities.length > 0) where.severity = { in: severities as Severity[] };
    const rows = await prisma.finding.findMany({ where });
    if (rows.length === 0) {
      res.status(404).json({ error: 'No findings match' });
      return;
    }

    const label = severities.map((s) => s[0]!.toUpperCase() + s.slice(1)).join(' & ');
    const heading = file
      ? `Fix ${severities.length ? `${label} ` : ''}security issues in ${file}`
      : `Fix all ${label} security issues`;
    const service = new AiFixPromptService(scan, config.maxPromptFindings);
    res.setHeader('Cache-Control', 'private, no-store');
    res.json(
      await service.combined(rows.map(toFinding), tool, file ? 'file' : 'severity', heading),
    );
  }),
);

const SEVERITY_RANK: Record<Severity, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
};
const bySeverity = (a: Finding, b: Finding) =>
  SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity] ||
  a.filePath.localeCompare(b.filePath) ||
  a.lineStart - b.lineStart;

const toScanRef = (scan: Scan): ScanRef => ({
  id: scan.id,
  createdAt: scan.createdAt.toISOString(),
  finishedAt: scan.finishedAt?.toISOString() ?? null,
  rollup: (scan.summaryJson as ScanSummary | null)?.rollup ?? null,
});

/**
 * Diff of two completed scans of the same project: findings fixed since `against`, new ones,
 * and the ones still open (matched by fingerprint, see compare.ts).
 */
scansRouter.get(
  '/:id/compare',
  asyncHandler(async (req, res) => {
    const id = parseId(req.params.id);
    const againstId = parseId(typeof req.query.against === 'string' ? req.query.against : '');
    const scan = id && (await findOwnedScan(req.user!.id, id));
    if (!scan) {
      res.status(404).json(notFound);
      return;
    }
    if (!againstId) {
      res.status(400).json({ error: 'Query parameter "against" must be a scan id' });
      return;
    }
    const against = await findOwnedScan(req.user!.id, againstId);
    if (!against) {
      res.status(404).json(notFound);
      return;
    }
    if (against.projectId !== scan.projectId) {
      res.status(400).json({ error: 'Both scans must belong to the same project' });
      return;
    }
    if (scan.status !== 'completed' || against.status !== 'completed') {
      res.status(409).json({ error: 'Both scans must be completed to compare them' });
      return;
    }

    const [current, baseline] = await Promise.all(
      [scan.id, against.id].map(async (scanId) =>
        (await prisma.finding.findMany({ where: { scanId, status: 'open' } })).map(toFinding),
      ),
    );
    const diff = diffFindings(baseline!, current!);
    const scanRef = toScanRef(scan);
    const againstRef = toScanRef(against);
    const body: ScanComparison = {
      scan: scanRef,
      against: againstRef,
      fixed: diff.fixed.sort(bySeverity),
      new: diff.new.sort(bySeverity),
      persisting: diff.persisting.sort((a, b) => bySeverity(a.finding, b.finding)),
      summary: {
        fixed: diff.fixed.length,
        new: diff.new.length,
        persisting: diff.persisting.length,
        totalDelta: current!.length - baseline!.length,
        riskScoreDelta:
          scanRef.rollup && againstRef.rollup
            ? scanRef.rollup.riskScore - againstRef.rollup.riskScore
            : null,
      },
    };
    res.json(body);
  }),
);

/**
 * One file of the scan's extracted copy (JSON: path, language, size, lineCount, content,
 * truncated, binary). Ownership-checked, path-confined to this scan's extracted directory,
 * size-capped (MAX_VIEW_FILE_KB) and secret-redacted: see scan-file.ts. The single source for
 * the findings file viewer and the finding detail code view.
 */
scansRouter.get(
  '/:id/file',
  asyncHandler(async (req, res) => {
    const id = parseId(req.params.id);
    const scan = id && (await findOwnedScan(req.user!.id, id));
    if (!scan) {
      res.status(404).json(notFound);
      return;
    }
    res.setHeader('Cache-Control', 'private, no-store');
    const result = await readScanFile(scan, req.query.path);
    if (!result.ok) {
      const { status, error } = result;
      res.status(status).json(
        status === 404
          ? {
              error,
              reason: result.reason,
              ...(result.ignoredDir ? { ignoredDir: result.ignoredDir } : {}),
            }
          : { error },
      );
      return;
    }
    res.json(result.file);
  }),
);

/**
 * Fixed-project status: whether the cumulative fixed project (original upload + every applied
 * fix) can be downloaded, how many findings are fixed and which files differ from the upload.
 */
scansRouter.get(
  '/:id/fixed-project/status',
  asyncHandler(async (req, res) => {
    const id = parseId(req.params.id);
    const scan = id && (await findOwnedScan(req.user!.id, id));
    if (!scan) {
      res.status(404).json(notFound);
      return;
    }
    const [manifest, fixedFindings, active] = await Promise.all([
      readWorkspaceManifest(getStorage(), scan.id),
      prisma.finding.count({ where: { scanId: scan.id, status: 'fixed' } }),
      findActiveScanAutoFix(scan.id),
    ]);
    const status: FixedProjectStatus = {
      available: manifest !== null,
      fixedFindings,
      appliedFixes: manifest?.fixes.length ?? 0,
      modifiedFiles: manifest?.modifiedFiles ?? [],
      updatedAt: manifest?.updatedAt ?? null,
      activeAutoFixJobId: active?.id ?? null,
    };
    res.setHeader('Cache-Control', 'private, no-store');
    res.json(status);
  }),
);

/**
 * Downloads the current fixed project as a ZIP: every original file plus all applied fixes,
 * exactly as the workspace holds them now. The archive is built under the project's fix lock
 * and re-read (CRC-checked) before a single byte is sent, so it is never partial or corrupt.
 */
scansRouter.get(
  '/:id/fixed-project',
  asyncHandler(async (req, res) => {
    const id = parseId(req.params.id);
    const scan = id && (await findOwnedScan(req.user!.id, id));
    if (!scan) {
      res.status(404).json(notFound);
      return;
    }
    const storage = getStorage();
    if (!(await readWorkspaceManifest(storage, scan.id))) {
      res.status(409).json({ error: 'No fixes have been applied to this scan yet.' });
      return;
    }
    if (await findActiveScanAutoFix(scan.id)) {
      res.status(409).json({
        error: 'Auto-Fix is still running on this project. Download it once Auto-Fix finishes.',
      });
      return;
    }

    const workDir = await mkdtemp(path.join(os.tmpdir(), `webguard-fixedzip-${scan.id}-`));
    try {
      let built: { zipPath: string; fileCount: number };
      try {
        built = await withProjectFixLock(scan.projectId, () =>
          buildFixedProjectZip(storage, scan.id, workDir),
        );
      } catch (err) {
        if (err instanceof ProjectFixLockError) {
          res.status(409).json({
            error: 'A fix is being applied to this project right now. Try again in a moment.',
          });
          return;
        }
        if (err instanceof WorkspaceArchiveError) {
          console.error(`[scans] fixed-project archive of ${scan.id} failed verification`, err);
          res.status(500).json({ error: 'Could not build a valid fixed-project archive.' });
          return;
        }
        throw err;
      }

      const project = await prisma.project.findUnique({
        where: { id: scan.projectId },
        select: { name: true },
      });
      const base = (project?.name ?? 'project').replace(/[^\w.-]+/g, '_').slice(0, 80) || 'project';
      const { size } = await stat(built.zipPath);
      res.setHeader('Cache-Control', 'private, no-store');
      res.setHeader('Content-Type', 'application/zip');
      res.setHeader('Content-Length', String(size));
      res.setHeader('Content-Disposition', `attachment; filename="${base}-fixed-project.zip"`);
      res.setHeader('X-WebGuard-Files', String(built.fileCount));
      await pipeline(createReadStream(built.zipPath), res);
    } finally {
      await rm(workDir, { recursive: true, force: true, ...RM_RETRY }).catch(() => undefined);
    }
  }),
);

/**
 * Runs Auto-Fix on this scan's fixed project: it starts from the current workspace (every fix
 * applied so far is kept), and merges what it fixes back into the same workspace.
 */
scansRouter.post(
  '/:id/autofix',
  asyncHandler(async (req, res) => {
    const id = parseId(req.params.id);
    const scan = id && (await findOwnedScan(req.user!.id, id));
    if (!scan) {
      res.status(404).json(notFound);
      return;
    }
    if (scan.status !== 'completed') {
      res.status(409).json({ error: 'Auto-Fix can run once the scan has completed.' });
      return;
    }
    if (!(await getStorage().exists(storageKeys.extracted(scan.id)))) {
      res.status(409).json({ error: 'The source files of this scan are no longer stored.' });
      return;
    }
    if (isProjectFixLocked(scan.projectId)) {
      res.status(409).json({ error: new ProjectFixLockError().message });
      return;
    }
    const project = await prisma.project.findUnique({
      where: { id: scan.projectId },
      select: { name: true },
    });
    try {
      const job = await createScanAutoFixJob({
        userId: req.user!.id,
        scanId: scan.id,
        projectId: scan.projectId,
        projectName: project?.name ?? 'project',
      });
      res.status(201).json(toAutoFixJob(job));
    } catch (err) {
      if (err instanceof ProjectFixLockError) {
        res.status(409).json({ error: err.message });
        return;
      }
      throw err;
    }
  }),
);
