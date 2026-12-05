import { unlink } from 'node:fs/promises';
import { pipeline } from 'node:stream/promises';
import { Router } from 'express';
import { authMiddleware } from '../auth/middleware.js';
import { config } from '../config.js';
import { prisma } from '../db.js';
import { findOwnedAutoFixJob, findOwnedProject, parseId } from '../domain/ownership.js';
import { toAutoFixJob } from '../domain/serializers.js';
import { asyncHandler } from '../middleware/async-handler.js';
import { getStorage } from '../scans/storage.js';
import { zipUpload } from '../scans/upload.js';
import { createQueuedAutoFixJob } from './create-autofix.js';

export const autoFixRouter = Router();
autoFixRouter.use(authMiddleware);

const notFound = { error: 'Not found' } as const;

/**
 * POST /api/autofix — uploads a `.zip` archive, creates a queued `AutoFixJob` owned by the
 * authenticated user (optionally linked to an owned `projectId`), and enqueues the worker job.
 */
autoFixRouter.post(
  '/',
  (req, res, next) => zipUpload({ maxUploadMb: config.autoFix.maxUploadMb })(req, res, next),
  asyncHandler(async (req, res) => {
    const file = req.file!;
    try {
      let projectId: string | null = null;
      const rawProjectId =
        typeof req.body?.projectId === 'string'
          ? req.body.projectId.trim()
          : typeof req.query.projectId === 'string'
            ? req.query.projectId.trim()
            : '';
      if (rawProjectId) {
        const parsedPid = parseId(rawProjectId);
        const project = parsedPid && (await findOwnedProject(req.user!.id, parsedPid));
        if (!project) {
          res.status(404).json(notFound);
          return;
        }
        projectId = project.id;
      }

      const job = await createQueuedAutoFixJob({
        userId: req.user!.id,
        projectId,
        originalFilename: file.originalname,
        zipFilePath: file.path,
      });
      res.status(201).json(toAutoFixJob(job));
    } finally {
      await unlink(file.path).catch(() => undefined);
    }
  }),
);

/**
 * GET /api/autofix — lists recent Auto-Fix jobs owned by the current user.
 */
autoFixRouter.get(
  '/',
  asyncHandler(async (req, res) => {
    const rawProjectId =
      typeof req.query.projectId === 'string' ? req.query.projectId.trim() : '';
    let projectFilter: string | undefined;
    if (rawProjectId) {
      const pid = parseId(rawProjectId);
      if (!pid || !(await findOwnedProject(req.user!.id, pid))) {
        res.status(404).json(notFound);
        return;
      }
      projectFilter = pid;
    }

    const jobs = await prisma.autoFixJob.findMany({
      where: {
        userId: req.user!.id,
        ...(projectFilter ? { projectId: projectFilter } : {}),
      },
      orderBy: [{ createdAt: 'desc' }, { id: 'desc' }],
      take: 50,
    });
    res.setHeader('Cache-Control', 'private, no-store');
    res.json(jobs.map((j) => toAutoFixJob(j)));
  }),
);

/**
 * GET /api/autofix/:id — status, progress (`queued`, `scanning`, `fixing` X/Y, `verifying`,
 * `completed`), structured results, and `WEBGUARD_FIX_REPORT.md` for an owned Auto-Fix job.
 */
autoFixRouter.get(
  '/:id',
  asyncHandler(async (req, res) => {
    const id = parseId(req.params.id);
    const job = id && (await findOwnedAutoFixJob(req.user!.id, id));
    if (!job) {
      res.status(404).json(notFound);
      return;
    }
    res.setHeader('Cache-Control', 'private, no-store');
    res.json(toAutoFixJob(job));
  }),
);

/**
 * GET /api/autofix/:id/report — returns `WEBGUARD_FIX_REPORT.md` as Markdown text.
 */
autoFixRouter.get(
  '/:id/report',
  asyncHandler(async (req, res) => {
    const id = parseId(req.params.id);
    const job = id && (await findOwnedAutoFixJob(req.user!.id, id));
    if (!job) {
      res.status(404).json(notFound);
      return;
    }
    if (
      (job.status !== 'completed' && job.status !== 'llm_unavailable') ||
      !job.reportMarkdown
    ) {
      res.status(409).json({ error: 'Auto-Fix report is not ready yet' });
      return;
    }
    res.setHeader('Cache-Control', 'private, no-store');
    res.setHeader('Content-Type', 'text/markdown; charset=utf-8');
    res.send(job.reportMarkdown);
  }),
);

/**
 * GET /api/autofix/:id/download — streams the repaired `.zip` ONLY to the user who uploaded it,
 * enforcing download expiration (`expiresAt`).
 */
autoFixRouter.get(
  '/:id/download',
  asyncHandler(async (req, res) => {
    const id = parseId(req.params.id);
    const job = id && (await findOwnedAutoFixJob(req.user!.id, id));
    if (!job) {
      res.status(404).json(notFound);
      return;
    }
    if (job.status !== 'completed' && job.status !== 'llm_unavailable') {
      res.status(409).json({ error: 'Auto-Fix archive is not ready yet' });
      return;
    }

    const storage = getStorage();
    const expired = job.expiresAt !== null && job.expiresAt.getTime() <= Date.now();
    if (!job.fixedZipKey || expired) {
      if (job.fixedZipKey) {
        await storage.delete(job.fixedZipKey).catch(() => undefined);
        await prisma.autoFixJob
          .updateMany({ where: { id: job.id }, data: { fixedZipKey: null } })
          .catch(() => undefined);
      }
      res.status(410).json({ error: 'This fixed archive download has expired' });
      return;
    }

    if (!(await storage.exists(job.fixedZipKey))) {
      res.status(410).json({ error: 'This fixed archive download is no longer available' });
      return;
    }

    const base = job.originalFilename.replace(/\.zip$/i, '') || 'project';
    const downloadName = `${base.replace(/[^\w.-]+/g, '_')}-fixed.zip`;
    res.setHeader('Cache-Control', 'private, no-store');
    res.setHeader('Content-Type', 'application/zip');
    res.setHeader('Content-Disposition', `attachment; filename="${downloadName}"`);

    const stream = await storage.getStream(job.fixedZipKey);
    await pipeline(stream, res);
  }),
);
