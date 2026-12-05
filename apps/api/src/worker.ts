import { sweepExpiredAutoFixDownloads } from './autofix/process-autofix.js';
import { prisma } from './db.js';
import { createScanWorker } from './scans/queue.js';

const worker = createScanWorker();

// Periodically expire old Auto-Fix ZIP downloads even while the queue is idle.
const expirySweepTimer = setInterval(
  () => {
    void sweepExpiredAutoFixDownloads().catch((err) =>
      console.error('[worker] autofix expiry sweep error', err),
    );
  },
  15 * 60_000,
);
expirySweepTimer.unref();

worker.on('ready', () => console.log('[worker] waiting for scan jobs'));
worker.on('completed', (job) => console.log(`[worker] ${job.name} ${job.data.scanId} completed`));
worker.on('failed', (job, err) =>
  console.log(`[worker] ${job?.name ?? 'job'} ${job?.data.scanId ?? '?'} failed: ${err.message}`),
);
worker.on('error', (err) => console.error('[worker] error', err));

async function shutdown(signal: string): Promise<void> {
  console.log(`[worker] ${signal} received, finishing active jobs...`);
  await worker.close();
  await prisma.$disconnect();
  process.exit(0);
}

process.on('SIGINT', () => void shutdown('SIGINT'));
process.on('SIGTERM', () => void shutdown('SIGTERM'));
