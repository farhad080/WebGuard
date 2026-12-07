-- Auto-Fix runs on a scan's cumulative fixed-project workspace.
ALTER TABLE "auto_fix_jobs" ADD COLUMN "scan_id" UUID;

-- CreateIndex
CREATE INDEX "auto_fix_jobs_scan_id_idx" ON "auto_fix_jobs"("scan_id");

-- AddForeignKey
ALTER TABLE "auto_fix_jobs" ADD CONSTRAINT "auto_fix_jobs_scan_id_fkey" FOREIGN KEY ("scan_id") REFERENCES "scans"("id") ON DELETE CASCADE ON UPDATE CASCADE;
