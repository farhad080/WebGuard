import { Router, type Response } from 'express';
import { authMiddleware } from '../auth/middleware.js';
import {
  applyFindingFix,
  cancelFindingFixPreview,
  FindingFixConflictError,
  FindingFixNotFoundError,
  getFindingFixStatus,
  ProjectFixLockError,
  startFindingFix,
  undoFindingFix,
} from '../autofix/finding-fix.js';
import { config } from '../config.js';
import { AiFixPromptService, parsePromptTool, PROMPT_TOOLS } from '../prompts/ai-fix-prompt.js';
import { prisma } from '../db.js';
import { asyncHandler } from '../middleware/async-handler.js';
import { parseId } from './ownership.js';
import { toFinding } from './serializers.js';

export const findingsRouter = Router();
findingsRouter.use(authMiddleware);

const notFound = { error: 'Not found' } as const;

function handleFixDomainError(err: unknown, res: Response): boolean {
  if (err instanceof FindingFixNotFoundError) {
    res.status(404).json(notFound);
    return true;
  }
  if (err instanceof ProjectFixLockError || err instanceof FindingFixConflictError) {
    res.status(409).json({ error: err.message });
    return true;
  }
  return false;
}

/** One finding with its full remediation. Owned through scan → project → user; others get 404. */
findingsRouter.get(
  '/:id',
  asyncHandler(async (req, res) => {
    const id = parseId(req.params.id);
    const finding = id
      ? await prisma.finding.findFirst({
          where: { id, scan: { project: { userId: req.user!.id } } },
        })
      : null;
    if (!finding) {
      res.status(404).json(notFound);
      return;
    }
    res.setHeader('Cache-Control', 'private, no-store');
    res.json(toFinding(finding));
  }),
);

/** GET /api/findings/:id/fix — current per-finding Fix state (for initial render and polling). */
findingsRouter.get(
  '/:id/fix',
  asyncHandler(async (req, res) => {
    const id = parseId(req.params.id);
    if (!id) {
      res.status(404).json(notFound);
      return;
    }
    try {
      res.setHeader('Cache-Control', 'private, no-store');
      res.json(await getFindingFixStatus(req.user!.id, id));
    } catch (err) {
      if (!handleFixDomainError(err, res)) throw err;
    }
  }),
);

/** POST /api/findings/:id/fix — generates a verified fix preview on a temp copy (or ?async=true for background polling). */
findingsRouter.post(
  '/:id/fix',
  asyncHandler(async (req, res) => {
    const id = parseId(req.params.id);
    if (!id) {
      res.status(404).json(notFound);
      return;
    }
    try {
      res.setHeader('Cache-Control', 'private, no-store');
      const enqueueOnly = req.query.async === 'true' || req.query.async === '1';
      const status = await startFindingFix(req.user!.id, id, { enqueueOnly });
      res.status(status.status === 'fixing' ? 202 : 200).json(status);
    } catch (err) {
      if (!handleFixDomainError(err, res)) throw err;
    }
  }),
);

/** POST /api/findings/:id/fix/apply — backs up the live file, writes the fix, re-scans & marks Fixed. */
findingsRouter.post(
  '/:id/fix/apply',
  asyncHandler(async (req, res) => {
    const id = parseId(req.params.id);
    if (!id) {
      res.status(404).json(notFound);
      return;
    }
    try {
      res.json(await applyFindingFix(req.user!.id, id));
    } catch (err) {
      if (!handleFixDomainError(err, res)) throw err;
    }
  }),
);

/** POST /api/findings/:id/fix/cancel — discards an unapplied preview without touching live files. */
findingsRouter.post(
  '/:id/fix/cancel',
  asyncHandler(async (req, res) => {
    const id = parseId(req.params.id);
    if (!id) {
      res.status(404).json(notFound);
      return;
    }
    try {
      res.json(await cancelFindingFixPreview(req.user!.id, id));
    } catch (err) {
      if (!handleFixDomainError(err, res)) throw err;
    }
  }),
);

/** POST /api/findings/:id/fix/undo — restores the byte-for-byte backup and re-opens the finding. */
findingsRouter.post(
  '/:id/fix/undo',
  asyncHandler(async (req, res) => {
    const id = parseId(req.params.id);
    if (!id) {
      res.status(404).json(notFound);
      return;
    }
    try {
      res.json(await undoFindingFix(req.user!.id, id));
    } catch (err) {
      if (!handleFixDomainError(err, res)) throw err;
    }
  }),
);

/**
 * A copy-ready AI fix prompt for one finding, assembled from stored data (no LLM). Same
 * ownership rule as above. `?tool=` picks the wording: generic (default), claude-code,
 * copilot, cursor, chatgpt.
 */
findingsRouter.get(
  '/:id/ai-prompt',
  asyncHandler(async (req, res) => {
    const id = parseId(req.params.id);
    const row = id
      ? await prisma.finding.findFirst({
          where: { id, scan: { project: { userId: req.user!.id } } },
          include: { scan: true },
        })
      : null;
    if (!row) {
      res.status(404).json({ error: 'Not found' });
      return;
    }
    const tool = parsePromptTool(req.query.tool);
    if (!tool) {
      res.status(400).json({ error: `Unknown tool; use one of: ${PROMPT_TOOLS.join(', ')}` });
      return;
    }
    const service = new AiFixPromptService(row.scan, config.maxPromptFindings);
    res.setHeader('Cache-Control', 'private, no-store');
    res.json(await service.forFinding(toFinding(row), tool));
  }),
);
