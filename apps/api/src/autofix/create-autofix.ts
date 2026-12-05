import type { AutoFixJob } from '@prisma/client';
import path from 'node:path';
import { prisma } from '../db.js';
import { enqueueAutoFix } from '../scans/queue.js';
import { getStorage, storageKeys, type StorageService } from '../scans/storage.js';

export interface CreateQueuedAutoFixInput {
  userId: string;
  projectId?: string | null;
  originalFilename: string;
  zipFilePath: string;
  storage?: StorageService;
}

function sanitizeArchiveName(originalFilename: string): string {
  const base = path.basename(originalFilename || 'project.zip');
  const cleaned = base.replace(/[^\w.-]+/g, '_').slice(0, 120);
  return cleaned.toLowerCase().endsWith('.zip') ? cleaned : `${cleaned || 'project'}.zip`;
}

/**
 * Persists a queued `AutoFixJob`, stores the uploaded `.zip` in `StorageService`, and enqueues
 * the background BullMQ `'autofix'` job. Rolls back the DB row and stored object on failure.
 */
export async function createQueuedAutoFixJob({
  userId,
  projectId = null,
  originalFilename,
  zipFilePath,
  storage = getStorage(),
}: CreateQueuedAutoFixInput): Promise<AutoFixJob> {
  const safeName = sanitizeArchiveName(originalFilename);
  const job = await prisma.autoFixJob.create({
    data: {
      userId,
      projectId,
      originalFilename: safeName,
      status: 'queued',
    },
  });

  const rawKey = storageKeys.autoFixRawZip(job.id);
  try {
    await storage.putFile(rawKey, zipFilePath);
    await enqueueAutoFix(job.id);
    return job;
  } catch (err) {
    await storage.delete(rawKey).catch(() => undefined);
    await prisma.autoFixJob.delete({ where: { id: job.id } }).catch(() => undefined);
    throw err;
  }
}
