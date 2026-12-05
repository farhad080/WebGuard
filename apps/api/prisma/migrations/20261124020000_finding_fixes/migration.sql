-- CreateEnum
CREATE TYPE "finding_status" AS ENUM ('open', 'fixed');

-- CreateEnum
CREATE TYPE "finding_fix_session_status" AS ENUM (
    'fixing',
    'preview',
    'applied',
    'undone',
    'failed',
    'manual_fix_needed',
    'llm_unavailable'
);

-- AlterTable
ALTER TABLE "findings" ADD COLUMN "status" "finding_status" NOT NULL DEFAULT 'open';

-- CreateTable
CREATE TABLE "finding_fix_sessions" (
    "id" UUID NOT NULL DEFAULT gen_random_uuid(),
    "finding_id" UUID NOT NULL,
    "scan_id" UUID NOT NULL,
    "project_id" UUID NOT NULL,
    "user_id" UUID NOT NULL,
    "status" "finding_fix_session_status" NOT NULL DEFAULT 'fixing',
    "method" TEXT,
    "diff" TEXT,
    "patched_content" TEXT,
    "original_content_hash" TEXT,
    "side_effects_json" JSONB,
    "backup_key" TEXT,
    "snapshot_json" JSONB,
    "error" TEXT,
    "created_at" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updated_at" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "finding_fix_sessions_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "finding_fix_sessions_finding_id_created_at_idx" ON "finding_fix_sessions"("finding_id", "created_at");

-- CreateIndex
CREATE INDEX "finding_fix_sessions_project_id_status_idx" ON "finding_fix_sessions"("project_id", "status");

-- AddForeignKey
ALTER TABLE "finding_fix_sessions" ADD CONSTRAINT "finding_fix_sessions_finding_id_fkey" FOREIGN KEY ("finding_id") REFERENCES "findings"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "finding_fix_sessions" ADD CONSTRAINT "finding_fix_sessions_scan_id_fkey" FOREIGN KEY ("scan_id") REFERENCES "scans"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "finding_fix_sessions" ADD CONSTRAINT "finding_fix_sessions_project_id_fkey" FOREIGN KEY ("project_id") REFERENCES "projects"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "finding_fix_sessions" ADD CONSTRAINT "finding_fix_sessions_user_id_fkey" FOREIGN KEY ("user_id") REFERENCES "users"("id") ON DELETE CASCADE ON UPDATE CASCADE;
