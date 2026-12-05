-- CreateEnum
CREATE TYPE "auto_fix_status" AS ENUM ('queued', 'scanning', 'fixing', 'verifying', 'completed', 'failed');

-- CreateTable
CREATE TABLE "auto_fix_jobs" (
    "id" UUID NOT NULL DEFAULT gen_random_uuid(),
    "user_id" UUID NOT NULL,
    "project_id" UUID,
    "original_filename" TEXT NOT NULL,
    "status" "auto_fix_status" NOT NULL DEFAULT 'queued',
    "progress_fixed" INTEGER NOT NULL DEFAULT 0,
    "progress_total" INTEGER NOT NULL DEFAULT 0,
    "current_file" TEXT,
    "summary_json" JSONB,
    "report_markdown" TEXT,
    "fixed_zip_key" TEXT,
    "expires_at" TIMESTAMPTZ(6),
    "error" TEXT,
    "started_at" TIMESTAMPTZ(6),
    "finished_at" TIMESTAMPTZ(6),
    "created_at" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "auto_fix_jobs_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "auto_fix_jobs_user_id_created_at_idx" ON "auto_fix_jobs"("user_id", "created_at");

-- CreateIndex
CREATE INDEX "auto_fix_jobs_project_id_idx" ON "auto_fix_jobs"("project_id");

-- CreateIndex
CREATE INDEX "auto_fix_jobs_expires_at_idx" ON "auto_fix_jobs"("expires_at");

-- AddForeignKey
ALTER TABLE "auto_fix_jobs" ADD CONSTRAINT "auto_fix_jobs_user_id_fkey" FOREIGN KEY ("user_id") REFERENCES "users"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "auto_fix_jobs" ADD CONSTRAINT "auto_fix_jobs_project_id_fkey" FOREIGN KEY ("project_id") REFERENCES "projects"("id") ON DELETE CASCADE ON UPDATE CASCADE;
