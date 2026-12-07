import { existsSync } from 'node:fs';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import type { Finding, FindingFixSession, Prisma, Scan } from '@prisma/client';
import { detectLanguage, type DetectorRegistry, type FindingDraft } from '@webguard/analysis';
import type {
  AutoFixAddedDependency,
  AutoFixMethod,
  FindingFixHunk,
  FindingFixResultStatus,
  FindingFixSideEffects,
  FindingFixStatusResponse,
  FindingFixVerification,
  FindingStatus,
  NormalizedAutoFixFinding,
  Remediation,
  ScanSummary,
} from '@webguard/core';
import { config } from '../config.js';
import { prisma } from '../db.js';
import { normalizeCode } from '../domain/compare.js';
import { computeRollup } from '../reports/rollup.js';
import { buildDetectorRegistry } from '../scans/analyze.js';
import { enqueueFindingFix } from '../scans/queue.js';
import { getStorage, RM_RETRY, storageKeys, type StorageService } from '../scans/storage.js';
import { applyBlockReplacement } from './code-block.js';
import { classifyManualOnly, tryDeterministicFix } from './deterministic-fixes.js';
import {
  buildSideEffectItems,
  buildStructuredDiffHunks,
  formatUnifiedDiffFromHunks,
  redactFileLinesForBrowser,
  type SecretFindingSpan,
} from './diff-hunks.js';
import {
  extractEnvVarsFromDiff,
  mergeEnvExampleContent,
  prepareDependencyManifestUpdate,
  writeOrUpdateEnvExample,
} from './manifest-deps.js';
import { verifyPatchPreservesStructure } from './patch-guard.js';
import {
  formatLlmUnavailableMessage,
  LlmRequestError,
  QwenHttpLlmClient,
  type AutoFixLlmClient,
} from './qwen-client.js';
import {
  computeFindingEnclosingSpan,
  verifyPatchScopeGuard,
  type LineSpan,
} from './scope-guard.js';
import { scanFileWithWebGuard, verifyFileFindingsAfterPatch } from './single-file-scan.js';
import { checkFileSyntax } from './syntax-check.js';
import {
  currentSourcePrefix,
  ensureWorkspace,
  materializePrefix,
  readWorkspaceManifest,
  readStorageBuffer,
  recordWorkspaceFix,
  removeWorkspaceFix,
  sha256,
  storageSha256,
} from './workspace.js';

const SECRETS_DETECTOR = 'A5-hardcoded-secrets';

export class FindingFixNotFoundError extends Error {
  override name = 'FindingFixNotFoundError';
}

export class ProjectFixLockError extends Error {
  override name = 'ProjectFixLockError';
  constructor(
    message = 'Another fix operation is already in progress for this project. Wait for it to finish and try again.',
  ) {
    super(message);
  }
}

export class FindingFixConflictError extends Error {
  override name = 'FindingFixConflictError';
}

export interface FindingFixOptions {
  storage?: StorageService;
  detectors?: DetectorRegistry;
  llmClient?: AutoFixLlmClient | null;
  maxRetries?: number;
  /**
   * When true, `POST /api/findings/:id/fix` only enqueues a BullMQ job and immediately returns
   * `202` (`status: 'fixing'`). By default (`false`), it runs the fix session and returns `200`
   * with the completed `{ status, file, originalLines, fixedLines, hunks, sideEffects, verification }`.
   */
  enqueueOnly?: boolean;
  /** Backwards-compatible alias for `!enqueueOnly`. */
  runInline?: boolean;
}

let testDefaultOptions: Partial<FindingFixOptions> = {};

/** Allows integration tests to inject a mock Qwen LLM client or retry count for HTTP route calls. */
export function setFindingFixTestOptions(opts: Partial<FindingFixOptions>): void {
  testDefaultOptions = { ...opts };
}

interface StoredSideEffects extends FindingFixSideEffects {
  envExampleExisted?: boolean;
  updatedEnvExampleContent?: string;
  manifestPath?: string;
  manifestExisted?: boolean;
  updatedManifestContent?: string;
  /** SHA-256 of the manifest the preview was built on (null: it did not exist). */
  manifestBaseHash?: string | null;
  originalLines?: string[];
  fixedLines?: string[];
  hunks?: FindingFixHunk[];
  verification?: FindingFixVerification;
}

interface FindingRowSnapshot {
  id: string;
  lineStart: number;
  lineEnd: number;
  snippet: string;
  status: FindingStatus;
}

interface ApplySnapshot {
  fileFindings: FindingRowSnapshot[];
  previousScanSummary: ScanSummary | null;
  envExampleExisted: boolean;
  manifestPath?: string;
  manifestExisted?: boolean;
  /** Hash of the target file right after Apply; Undo only restores a file that still matches. */
  appliedTargetHash?: string;
}

const STALE_LOCK_MS = 10 * 60_000;
/** A scan Auto-Fix job younger than this that has not finished holds the project's fix lock. */
const STALE_AUTOFIX_MS = 60 * 60_000;

const UNVERIFIED_STATUS: FindingFixVerification = {
  syntaxOk: false,
  targetFindingGone: false,
  newFindings: 0,
};

const VERIFIED_OK: FindingFixVerification = {
  syntaxOk: true,
  targetFindingGone: true,
  newFindings: 0,
};

/**
 * Synchronous in-process mutex per `projectId` (paired with PostgreSQL `SELECT ... FOR UPDATE`
 * across processes) so two simultaneous HTTP requests on the same project never race.
 */
const inProcessProjectLocks = new Set<string>();

/** True while a per-finding fix operation holds this project's in-process lock. */
export function isProjectFixLocked(projectId: string): boolean {
  return inProcessProjectLocks.has(projectId);
}

/**
 * Runs `fn` while holding the project's in-process fix lock, so no fix is applied or undone
 * meanwhile (e.g. while the fixed-project ZIP is being built). Throws `ProjectFixLockError`
 * when the lock is taken.
 */
export async function withProjectFixLock<T>(projectId: string, fn: () => Promise<T>): Promise<T> {
  if (inProcessProjectLocks.has(projectId)) throw new ProjectFixLockError();
  inProcessProjectLocks.add(projectId);
  try {
    return await fn();
  } finally {
    inProcessProjectLocks.delete(projectId);
  }
}

/** Statuses of an Auto-Fix job that is still working (and may still write the workspace). */
export const ACTIVE_AUTOFIX_STATUSES = ['queued', 'scanning', 'fixing', 'verifying'] as const;

/** The running scan-linked Auto-Fix job of this scan, if any (stale jobs are ignored). */
export function findActiveScanAutoFix(scanId: string): Promise<{ id: string } | null> {
  return prisma.autoFixJob.findFirst({
    where: {
      scanId,
      status: { in: [...ACTIVE_AUTOFIX_STATUSES] },
      createdAt: { gt: new Date(Date.now() - STALE_AUTOFIX_MS) },
    },
    select: { id: true },
  });
}

async function assertNoActiveScanAutoFix(scanId: string): Promise<void> {
  if (await findActiveScanAutoFix(scanId)) {
    throw new ProjectFixLockError(
      'Auto-Fix is currently running on this scan. Wait for it to finish and try again.',
    );
  }
}

/**
 * Recomputes the scan rollup over its remaining open findings (inside `tx`) and stores it in
 * the summary, keeping every other summary field.
 */
export async function recomputeScanRollup(
  tx: Prisma.TransactionClient,
  scanId: string,
  previousSummary: ScanSummary | null,
): Promise<void> {
  const remainingOpen = await tx.finding.findMany({
    where: { scanId, status: 'open' },
    select: { severity: true, owaspCategory: true, confidence: true },
  });
  const nextRollup = computeRollup(remainingOpen);
  const nextSummary: ScanSummary = {
    ...(previousSummary ?? {}),
    rollup: nextRollup,
    findingsTotal: nextRollup.total,
    findingsBySeverity: nextRollup.bySeverity,
    findingsByOwaspCategory: nextRollup.byOwaspCategory,
  };
  await tx.scan.update({
    where: { id: scanId },
    data: { summaryJson: nextSummary as unknown as Prisma.InputJsonObject },
  });
}

async function findOwnedFindingWithScan(
  userId: string,
  findingId: string,
): Promise<(Finding & { scan: Scan & { project: { id: string; userId: string } } }) | null> {
  return prisma.finding.findFirst({
    where: {
      id: findingId,
      scan: { project: { userId } },
    },
    include: {
      scan: {
        include: { project: { select: { id: true, userId: true } } },
      },
    },
  });
}

async function isSourceAvailableForFinding(
  storage: StorageService,
  scanId: string,
  filePath: string,
): Promise<boolean> {
  const key = `${await currentSourcePrefix(storage, scanId)}/${filePath}`;
  return storage.exists(key);
}

const readFullStorageBuffer = readStorageBuffer;

async function getSecretFindingSpansOnFile(
  scanId: string,
  filePath: string,
  onlyOpen = false,
): Promise<SecretFindingSpan[]> {
  const rows = await prisma.finding.findMany({
    where: {
      scanId,
      filePath,
      ...(onlyOpen ? { status: 'open' } : {}),
      OR: [{ detectorId: SECRETS_DETECTOR }, { contributingDetectors: { has: SECRETS_DETECTOR } }],
    },
    select: { lineStart: true, lineEnd: true, snippet: true },
  });
  return rows;
}

async function loadRedactedLiveFileLines(
  storage: StorageService,
  scanId: string,
  filePath: string,
): Promise<string[]> {
  const key = `${await currentSourcePrefix(storage, scanId)}/${filePath}`;
  if (!(await storage.exists(key))) return [];
  const raw = (await readFullStorageBuffer(storage, key)).toString('utf8');
  const secretSpans = await getSecretFindingSpansOnFile(scanId, filePath, false);
  return redactFileLinesForBrowser(raw, secretSpans);
}

/** Copies the scan's current source (workspace if fixes were applied, else the original). */
async function materializeCurrentSourceToTemp(
  storage: StorageService,
  scanId: string,
  destDir: string,
): Promise<void> {
  await materializePrefix(storage, await currentSourcePrefix(storage, scanId), destDir);
}

function toNormalizedFinding(finding: Finding): {
  normalized: NormalizedAutoFixFinding;
  remediationSteps: string[];
} {
  const rem = (finding.remediationJson as Remediation | null) ?? null;
  return {
    normalized: {
      id: finding.id,
      file: finding.filePath,
      line: finding.lineStart,
      lineEnd: finding.lineEnd,
      vuln_type: finding.detectorId,
      cwe: finding.cwe,
      owaspCategory: finding.owaspCategory as NormalizedAutoFixFinding['owaspCategory'],
      severity: finding.severity,
      explanation: finding.explanation,
      fixSuggestion: finding.fixSuggestion,
      snippet: finding.snippet,
      evidence: [...finding.evidence],
    },
    remediationSteps: rem?.steps ?? [],
  };
}

function mapStateToResultStatus(state: FindingFixStatusResponse['state']): FindingFixResultStatus {
  if (state === 'manual_fix_needed') return 'manual';
  return state;
}

function buildPreviewArtifacts(
  filePath: string,
  beforeFileContent: string,
  afterFileContent: string,
  preScanFindings: readonly FindingDraft[],
  postScanFindings: readonly FindingDraft[],
): {
  originalLines: string[];
  fixedLines: string[];
  hunks: FindingFixHunk[];
  diff: string;
} {
  const preSecretSpans: SecretFindingSpan[] = preScanFindings
    .filter(
      (f) =>
        f.detectorId === SECRETS_DETECTOR || f.contributingDetectors.includes(SECRETS_DETECTOR),
    )
    .map((f) => ({ lineStart: f.lineStart, lineEnd: f.lineEnd, snippet: f.snippet }));

  const postSecretSpans: SecretFindingSpan[] = postScanFindings
    .filter(
      (f) =>
        f.detectorId === SECRETS_DETECTOR || f.contributingDetectors.includes(SECRETS_DETECTOR),
    )
    .map((f) => ({ lineStart: f.lineStart, lineEnd: f.lineEnd, snippet: f.snippet }));

  const originalLines = redactFileLinesForBrowser(beforeFileContent, preSecretSpans);
  const fixedLines = redactFileLinesForBrowser(afterFileContent, postSecretSpans);
  const hunks = buildStructuredDiffHunks(filePath, originalLines, fixedLines, 3);
  const diff = formatUnifiedDiffFromHunks(filePath, hunks);

  return { originalLines, fixedLines, hunks, diff };
}

function toStatusResponse(
  finding: Finding,
  sourceAvailable: boolean,
  latestSession: FindingFixSession | null,
  hasUndoBackup: boolean,
  liveFileLines: string[],
): FindingFixStatusResponse {
  if (!sourceAvailable) {
    const unavailableReason =
      'Source files are not stored for this scan, so automatic patching is unavailable.';
    return {
      status: 'unavailable',
      reason: unavailableReason,
      file: finding.filePath,
      originalLines: [],
      fixedLines: [],
      hunks: [],
      sideEffects: [],
      verification: UNVERIFIED_STATUS,
      findingId: finding.id,
      findingStatus: finding.status,
      state: 'unavailable',
      sourceAvailable: false,
      unavailableReason,
      message: unavailableReason,
      canUndo: false,
    };
  }

  const stored = (latestSession?.sideEffectsJson as StoredSideEffects | null) ?? undefined;
  const sideEffectsDetail: FindingFixSideEffects | undefined =
    stored &&
    (stored.requiredEnvVars?.length ||
      stored.addedDependencies?.length ||
      stored.installCommands?.length)
      ? {
          requiredEnvVars: stored.requiredEnvVars,
          addedDependencies: stored.addedDependencies,
          installCommands: stored.installCommands,
        }
      : undefined;
  const sideEffects = buildSideEffectItems(sideEffectsDetail);

  if (finding.status === 'fixed') {
    const originalLines = stored?.originalLines ?? liveFileLines;
    const fixedLines = stored?.fixedLines ?? liveFileLines;
    const hunks =
      stored?.hunks ?? buildStructuredDiffHunks(finding.filePath, originalLines, fixedLines, 3);
    return {
      status: 'applied',
      file: finding.filePath,
      originalLines,
      fixedLines,
      hunks,
      sideEffects,
      verification: stored?.verification ?? VERIFIED_OK,
      findingId: finding.id,
      findingStatus: 'fixed',
      state: 'applied',
      sourceAvailable: true,
      sessionId: latestSession?.id,
      method: (latestSession?.method as AutoFixMethod | null) ?? undefined,
      ...(latestSession?.diff ? { diff: latestSession.diff } : {}),
      ...(sideEffectsDetail ? { sideEffectsDetail } : {}),
      canUndo: hasUndoBackup,
    };
  }

  if (!latestSession || latestSession.status === 'undone') {
    return {
      status: 'idle',
      file: finding.filePath,
      originalLines: liveFileLines,
      fixedLines: [],
      hunks: [],
      sideEffects: [],
      verification: UNVERIFIED_STATUS,
      findingId: finding.id,
      findingStatus: finding.status,
      state: 'idle',
      sourceAvailable: true,
      canUndo: false,
    };
  }

  const state: FindingFixStatusResponse['state'] =
    latestSession.status === 'applied' ? 'applied' : latestSession.status;
  const status = mapStateToResultStatus(state);
  const isVerifiedPreview = state === 'preview';

  const originalLines =
    isVerifiedPreview && stored?.originalLines ? stored.originalLines : liveFileLines;
  const fixedLines = isVerifiedPreview && stored?.fixedLines ? stored.fixedLines : [];
  const hunks = isVerifiedPreview && stored?.hunks ? stored.hunks : [];
  const verification = isVerifiedPreview
    ? (stored?.verification ?? VERIFIED_OK)
    : (stored?.verification ?? UNVERIFIED_STATUS);

  return {
    status,
    ...(latestSession.error ? { reason: latestSession.error, message: latestSession.error } : {}),
    file: finding.filePath,
    originalLines,
    fixedLines,
    hunks,
    sideEffects: isVerifiedPreview ? sideEffects : [],
    verification,
    findingId: finding.id,
    findingStatus: finding.status,
    state,
    sourceAvailable: true,
    sessionId: latestSession.id,
    method: (latestSession.method as AutoFixMethod | null) ?? undefined,
    ...(isVerifiedPreview && latestSession.diff ? { diff: latestSession.diff } : {}),
    ...(isVerifiedPreview && sideEffectsDetail ? { sideEffectsDetail } : {}),
    canUndo: hasUndoBackup,
  };
}

/**
 * Returns the current per-finding Fix status (`idle`, `fixing`, `preview`, `applied`, `failed`,
 * `manual`, `llm_unavailable`, or `unavailable`) with server-built diff hunks and redacted lines.
 * Throws `FindingFixNotFoundError` (404) for non-owners or missing findings.
 */
export async function getFindingFixStatus(
  userId: string,
  findingId: string,
  storage: StorageService = getStorage(),
): Promise<FindingFixStatusResponse> {
  const finding = await findOwnedFindingWithScan(userId, findingId);
  if (!finding) throw new FindingFixNotFoundError('Not found');

  const sourceAvailable = await isSourceAvailableForFinding(
    storage,
    finding.scanId,
    finding.filePath,
  );
  const latest = await prisma.findingFixSession.findFirst({
    where: { findingId: finding.id },
    orderBy: [{ createdAt: 'desc' }, { id: 'desc' }],
  });

  let hasUndoBackup = Boolean(
    finding.status === 'fixed' &&
    latest?.status === 'applied' &&
    latest.backupKey &&
    (await storage.exists(`${latest.backupKey}/target.bin`)),
  );
  // Undo is only offered while no later fix has changed the file (it would be discarded).
  const appliedHash = (latest?.snapshotJson as ApplySnapshot | null)?.appliedTargetHash;
  if (hasUndoBackup && appliedHash) {
    const liveKey = `${await currentSourcePrefix(storage, finding.scanId)}/${finding.filePath}`;
    hasUndoBackup = (await storageSha256(storage, liveKey)) === appliedHash;
  }

  const liveFileLines = sourceAvailable
    ? await loadRedactedLiveFileLines(storage, finding.scanId, finding.filePath)
    : [];

  return toStatusResponse(finding, sourceAvailable, latest, hasUndoBackup, liveFileLines);
}

/**
 * Starts fixing ONLY `findingId` (owner-only; acquires a strict per-project lock so simultaneous
 * requests on the same project return 409 Conflict). By default executes the fix session on an
 * isolated temp copy and returns the full `{ status, file, originalLines, fixedLines, hunks,
 * sideEffects, verification }` response; when `enqueueOnly` is true, enqueues a background BullMQ
 * job and returns `status: 'fixing'`.
 */
export async function startFindingFix(
  userId: string,
  findingId: string,
  options: FindingFixOptions = {},
): Promise<FindingFixStatusResponse> {
  const merged: FindingFixOptions = { ...testDefaultOptions, ...options };
  const storage = merged.storage ?? getStorage();
  const finding = await findOwnedFindingWithScan(userId, findingId);
  if (!finding) throw new FindingFixNotFoundError('Not found');

  const projectId = finding.scan.project.id;
  if (inProcessProjectLocks.has(projectId)) {
    throw new ProjectFixLockError();
  }

  const sourceAvailable = await isSourceAvailableForFinding(
    storage,
    finding.scanId,
    finding.filePath,
  );
  if (!sourceAvailable) {
    return toStatusResponse(finding, false, null, false, []);
  }
  if (finding.status === 'fixed') {
    throw new FindingFixConflictError('This finding is already marked as fixed.');
  }
  await assertNoActiveScanAutoFix(finding.scanId);

  inProcessProjectLocks.add(projectId);
  let session: FindingFixSession;
  try {
    session = await prisma.$transaction(async (tx) => {
      // Serialize concurrent requests on this project row across all API/worker processes.
      await tx.$queryRaw`SELECT "id" FROM "projects" WHERE "id" = ${projectId}::uuid FOR UPDATE`;

      const staleCutoff = new Date(Date.now() - STALE_LOCK_MS);
      const active = await tx.findingFixSession.findFirst({
        where: {
          projectId,
          status: 'fixing',
          updatedAt: { gt: staleCutoff },
        },
        select: { id: true },
      });
      if (active) {
        throw new ProjectFixLockError();
      }

      // Supersede any stale preview sessions on this finding.
      await tx.findingFixSession.deleteMany({
        where: { findingId: finding.id, status: 'preview' },
      });

      return tx.findingFixSession.create({
        data: {
          findingId: finding.id,
          scanId: finding.scanId,
          projectId,
          userId,
          status: 'fixing',
        },
      });
    });
  } finally {
    inProcessProjectLocks.delete(projectId);
  }

  const shouldEnqueueOnly = merged.enqueueOnly === true && merged.runInline !== true;
  if (shouldEnqueueOnly) {
    await enqueueFindingFix(session.id);
    const liveFileLines = await loadRedactedLiveFileLines(
      storage,
      finding.scanId,
      finding.filePath,
    );
    return toStatusResponse(finding, true, session, false, liveFileLines);
  }

  await processFindingFixSession(session.id, merged);
  return getFindingFixStatus(userId, findingId, storage);
}

function buildContextWindowFromSpan(
  fileContent: string,
  span: LineSpan,
  surroundingLines = 0,
): { startLine: number; endLine: number; code: string; eol: '\r\n' | '\n' } {
  const eol: '\r\n' | '\n' = fileContent.includes('\r\n') ? '\r\n' : '\n';
  const normalized = fileContent.replace(/\r\n/g, '\n');
  const lines = normalized.split('\n');
  if (normalized.endsWith('\n')) lines.pop();
  const total = Math.max(1, lines.length);
  const startLine = Math.max(1, span.startLine - surroundingLines);
  const endLine = Math.min(total, span.endLine + surroundingLines);
  return {
    startLine,
    endLine,
    code: lines.slice(startLine - 1, endLine).join(eol),
    eol,
  };
}

/**
 * Applies `candidateOutput` onto `beforeFileContent`: if the LLM echoed the entire file (starting
 * with line 1 when `windowBlock.startLine > 1`), treats `candidateOutput` as full-file text so the
 * Scope Guard can diff and verify every line; otherwise splices `candidateOutput` over `windowBlock`.
 */
function buildCandidateFileText(
  beforeFileContent: string,
  windowBlock: { startLine: number; endLine: number; code: string; eol: '\r\n' | '\n' },
  candidateOutput: string,
): string {
  const firstOrigLine = beforeFileContent.replace(/\r\n/g, '\n').split('\n')[0]?.trim() ?? '';
  const firstCandLine = candidateOutput.replace(/\r\n/g, '\n').split('\n')[0]?.trim() ?? '';
  if (windowBlock.startLine > 1 && firstOrigLine.length > 0 && firstCandLine === firstOrigLine) {
    const eol = windowBlock.eol;
    const trailing = beforeFileContent.endsWith('\n');
    const norm = candidateOutput.replace(/\r\n/g, '\n').replace(/\n$/, '');
    return norm.split('\n').join(eol) + (trailing ? eol : '');
  }
  return applyBlockReplacement(beforeFileContent, windowBlock, candidateOutput);
}

/**
 * Processor for a single-finding fix session: operates strictly on a temporary copy,
 * runs deterministic template first, checks LLM health before calling Qwen, enforces Scope Guard +
 * Anti-Deletion Guard + Syntax Check + Single-File WebGuard Re-Scan, and saves structured diff
 * hunks (`diff.structuredPatch`) + redacted lines in `preview` state without touching live files.
 */
export async function processFindingFixSession(
  sessionId: string,
  options: FindingFixOptions = {},
): Promise<void> {
  const merged: FindingFixOptions = { ...testDefaultOptions, ...options };
  const storage = merged.storage ?? getStorage();
  const session = await prisma.findingFixSession.findUnique({
    where: { id: sessionId },
    include: { finding: true, scan: true },
  });
  if (!session || session.status !== 'fixing') return;

  const { finding } = session;
  const { normalized, remediationSteps } = toNormalizedFinding(finding);
  const stepsText =
    remediationSteps.length > 0
      ? remediationSteps.map((s, i) => `${i + 1}. ${s}`).join('\n')
      : finding.fixSuggestion;

  // 1. Check manual-only classification (auth, CSRF, vulnerable deps, HTML DOM XSS needing DOMPurify, etc.)
  const manualCheck = classifyManualOnly(normalized, remediationSteps);
  if (manualCheck.isManualOnly) {
    await prisma.findingFixSession.update({
      where: { id: sessionId },
      data: {
        status: 'manual_fix_needed',
        error: manualCheck.suggestedRemediation ?? stepsText,
      },
    });
    return;
  }

  const autoCfg = config.autoFix;
  const detectors = merged.detectors ?? buildDetectorRegistry({ osv: config.osvAdvisories });
  const maxRetries = merged.maxRetries ?? autoCfg.llm.maxRetries;

  const tempDir = await mkdtemp(path.join(os.tmpdir(), `webguard-ffix-${sessionId}-`));
  try {
    // 2. Copy the scan's current source (the cumulative workspace once a fix was applied, so
    //    this fix builds on every earlier one) into an isolated temp directory.
    await materializeCurrentSourceToTemp(storage, finding.scanId, tempDir);

    const absFile = path.resolve(tempDir, ...finding.filePath.split('/'));
    if (!existsSync(absFile)) {
      await prisma.findingFixSession.update({
        where: { id: sessionId },
        data: {
          status: 'failed',
          error: `Target source file "${finding.filePath}" is missing from the extracted scan.`,
        },
      });
      return;
    }

    const originalBuffer = await readFile(absFile);
    const originalContentHash = sha256(originalBuffer);
    const beforeFileContent = originalBuffer.toString('utf8');

    const preScan = await scanFileWithWebGuard(tempDir, finding.filePath, detectors);
    const liveMatch = preScan.findingsOnFile
      .filter((f) => f.detectorId === finding.detectorId)
      .sort(
        (a, b) =>
          Math.abs(a.lineStart - finding.lineStart) - Math.abs(b.lineStart - finding.lineStart),
      )[0];

    const liveFinding: NormalizedAutoFixFinding = liveMatch
      ? {
          ...normalized,
          line: liveMatch.lineStart,
          lineEnd: liveMatch.lineEnd,
          snippet: liveMatch.snippet || normalized.snippet,
        }
      : normalized;

    const enclosingSpan = computeFindingEnclosingSpan(
      finding.filePath,
      beforeFileContent,
      liveFinding.line,
      liveFinding.lineEnd,
    );

    const envExamplePath = path.join(tempDir, '.env.example');
    const envExampleExistedBefore = existsSync(envExamplePath);

    // 3. Try deterministic rule-based template FIRST (weak hashes, hardcoded secrets, plain-text innerHTML).
    const det = tryDeterministicFix(finding.filePath, beforeFileContent, liveFinding);
    if (det) {
      const scope = verifyPatchScopeGuard({
        filePath: finding.filePath,
        vulnType: liveFinding.vuln_type,
        beforeFileContent,
        afterFileContent: det.patchedContent,
        enclosingSpan,
      });
      if (scope.ok) {
        await writeFile(absFile, det.patchedContent, 'utf8');
        const syn = await checkFileSyntax(absFile, finding.filePath);
        if (syn.ok) {
          const postScan = await scanFileWithWebGuard(tempDir, finding.filePath, detectors);
          const wg = verifyFileFindingsAfterPatch(
            preScan.findingsOnFile,
            postScan.findingsOnFile,
            liveFinding,
            postScan.parseError,
            det.lineDelta,
          );
          if (wg.ok) {
            const artifacts = buildPreviewArtifacts(
              finding.filePath,
              beforeFileContent,
              det.patchedContent,
              preScan.findingsOnFile,
              postScan.findingsOnFile,
            );

            const sideEffects: StoredSideEffects = {
              originalLines: artifacts.originalLines,
              fixedLines: artifacts.fixedLines,
              hunks: artifacts.hunks,
              verification: VERIFIED_OK,
            };

            if (det.introducedEnvVars && det.introducedEnvVars.length > 0) {
              const requiredEnvVars = await writeOrUpdateEnvExample(tempDir, det.introducedEnvVars);
              const updatedEnvExampleContent = await readFile(envExamplePath, 'utf8');
              sideEffects.requiredEnvVars = requiredEnvVars;
              sideEffects.envExampleExisted = envExampleExistedBefore;
              sideEffects.updatedEnvExampleContent = updatedEnvExampleContent;
            }

            await prisma.findingFixSession.update({
              where: { id: sessionId },
              data: {
                status: 'preview',
                method: 'deterministic-template',
                diff: artifacts.diff,
                patchedContent: det.patchedContent,
                originalContentHash,
                sideEffectsJson: sideEffects as unknown as Prisma.InputJsonObject,
                error: null,
              },
            });
            return;
          }
        }
        await writeFile(absFile, beforeFileContent, 'utf8');
      }
    }

    // 4. Run LLM health check FIRST before attempting any LLM repair.
    const llmClient: AutoFixLlmClient | null =
      merged.llmClient !== undefined
        ? merged.llmClient
        : autoCfg.llm.enabled
          ? new QwenHttpLlmClient({
              model: autoCfg.llm.model,
              endpointUrl: autoCfg.llm.endpointUrl,
              apiKey: autoCfg.llm.apiKey,
              temperature: autoCfg.llm.temperature,
              timeoutMs: autoCfg.llm.timeoutMs,
            })
          : null;

    const configuredModel = llmClient?.model ?? autoCfg.llm.model;
    const configuredEndpoint = llmClient?.endpointUrl ?? autoCfg.llm.endpointUrl;

    if (!llmClient) {
      await prisma.findingFixSession.update({
        where: { id: sessionId },
        data: {
          status: 'llm_unavailable',
          error: formatLlmUnavailableMessage(
            configuredEndpoint,
            configuredModel,
            'LLM auto-fixing is disabled',
          ),
        },
      });
      return;
    }

    if (llmClient.checkHealth) {
      const health = await llmClient.checkHealth();
      if (!health.available) {
        await prisma.findingFixSession.update({
          where: { id: sessionId },
          data: {
            status: 'llm_unavailable',
            error:
              health.message ??
              formatLlmUnavailableMessage(
                configuredEndpoint,
                configuredModel,
                'health check failed',
              ),
          },
        });
        return;
      }
    }

    // 5. LLM repair + Scope Guard + Structure Guard + Dependency Manifest + Syntax + WebGuard re-scan
    const windowBlock = buildContextWindowFromSpan(beforeFileContent, enclosingSpan, 0);
    const lang =
      detectLanguage(finding.filePath) ?? (path.extname(finding.filePath).slice(1) || 'text');
    const totalAttempts = 1 + Math.max(0, maxRetries);
    const failureReasons: string[] = [];
    let lastVerification: FindingFixVerification = UNVERIFIED_STATUS;

    for (let attempt = 1; attempt <= totalAttempts; attempt++) {
      let candidateOutput: string;
      try {
        candidateOutput = await llmClient.requestFix({
          file: finding.filePath,
          language: lang,
          vulnType: liveFinding.vuln_type,
          cwe: liveFinding.cwe,
          explanation: liveFinding.explanation,
          fixSuggestion: liveFinding.fixSuggestion,
          evidence: liveFinding.evidence,
          codeBlock: windowBlock.code,
          previousFailureReason: failureReasons.at(-1),
        });
      } catch (err) {
        if (err instanceof LlmRequestError && !err.options.retryable) {
          if (err.options.unavailable) {
            await prisma.findingFixSession.update({
              where: { id: sessionId },
              data: { status: 'llm_unavailable', error: err.message },
            });
            return;
          }
          failureReasons.push(err.message);
          break;
        }
        failureReasons.push(
          `Attempt ${attempt}: LLM request failed — ${err instanceof Error ? err.message : String(err)}`,
        );
        continue;
      }

      const candidateFileContent = buildCandidateFileText(
        beforeFileContent,
        windowBlock,
        candidateOutput,
      );

      // Step 2a: SCOPE GUARD — reject edits outside the finding's enclosing block!
      const scopeCheck = verifyPatchScopeGuard({
        filePath: finding.filePath,
        vulnType: liveFinding.vuln_type,
        beforeFileContent,
        afterFileContent: candidateFileContent,
        enclosingSpan,
      });
      if (!scopeCheck.ok) {
        lastVerification = { syntaxOk: false, targetFindingGone: false, newFindings: 0 };
        failureReasons.push(`Attempt ${attempt}: ${scopeCheck.reason}`);
        await writeFile(absFile, beforeFileContent, 'utf8');
        continue;
      }

      // Step 2b: Anti-deletion / drastic shrinkage guard
      const structureCheck = verifyPatchPreservesStructure({
        filePath: finding.filePath,
        vulnType: liveFinding.vuln_type,
        beforeBlock: windowBlock.code,
        afterBlock: candidateOutput,
        beforeFileContent,
        afterFileContent: candidateFileContent,
      });
      if (!structureCheck.ok) {
        lastVerification = { syntaxOk: false, targetFindingGone: false, newFindings: 0 };
        failureReasons.push(`Attempt ${attempt}: ${structureCheck.reason}`);
        await writeFile(absFile, beforeFileContent, 'utf8');
        continue;
      }

      // Step 2c: Allowed dependency manifest side effect (e.g. `helmet`)
      const manifestCheck = await prepareDependencyManifestUpdate(
        tempDir,
        finding.filePath,
        beforeFileContent,
        candidateFileContent,
      );
      if (!manifestCheck.ok) {
        await prisma.findingFixSession.update({
          where: { id: sessionId },
          data: {
            status: 'manual_fix_needed',
            error: `${manifestCheck.manualInstruction}\n\n${stepsText}`,
          },
        });
        return;
      }

      await writeFile(absFile, candidateFileContent, 'utf8');

      // Step 3a: Syntax check
      const syntax = await checkFileSyntax(absFile, finding.filePath);
      if (!syntax.ok) {
        lastVerification = { syntaxOk: false, targetFindingGone: false, newFindings: 0 };
        failureReasons.push(`Attempt ${attempt}: Syntax check failed — ${syntax.reason}`);
        await writeFile(absFile, beforeFileContent, 'utf8');
        continue;
      }

      // Step 3b: Single-file WebGuard re-scan (target finding gone + zero new findings)
      const beforeLineCount = beforeFileContent.replace(/\r\n/g, '\n').split('\n').length;
      const afterLineCount = candidateFileContent.replace(/\r\n/g, '\n').split('\n').length;
      const lineDelta = afterLineCount - beforeLineCount;

      const postScan = await scanFileWithWebGuard(tempDir, finding.filePath, detectors);
      const wgCheck = verifyFileFindingsAfterPatch(
        preScan.findingsOnFile,
        postScan.findingsOnFile,
        liveFinding,
        postScan.parseError,
        lineDelta,
      );
      if (!wgCheck.ok) {
        const introducedNew = wgCheck.reason.includes('introduced a new WebGuard finding');
        lastVerification = {
          syntaxOk: !postScan.parseError,
          targetFindingGone: introducedNew,
          newFindings: introducedNew ? 1 : 0,
        };
        failureReasons.push(`Attempt ${attempt}: WebGuard check failed — ${wgCheck.reason}`);
        await writeFile(absFile, beforeFileContent, 'utf8');
        continue;
      }

      // Verified! Build structured server-side diff hunks + redacted lines.
      const artifacts = buildPreviewArtifacts(
        finding.filePath,
        beforeFileContent,
        candidateFileContent,
        preScan.findingsOnFile,
        postScan.findingsOnFile,
      );

      const sideEffects: StoredSideEffects = {
        originalLines: artifacts.originalLines,
        fixedLines: artifacts.fixedLines,
        hunks: artifacts.hunks,
        verification: VERIFIED_OK,
      };

      if (manifestCheck.added.length > 0) {
        const manifestRel = manifestCheck.added[0]!.manifest;
        const manifestAbs = path.join(tempDir, ...manifestRel.split('/'));
        const manifestExisted = existsSync(manifestAbs);
        sideEffects.manifestBaseHash = manifestExisted ? sha256(await readFile(manifestAbs)) : null;
        await manifestCheck.commit();
        sideEffects.addedDependencies = manifestCheck.added as AutoFixAddedDependency[];
        sideEffects.installCommands = [
          ...new Set(manifestCheck.added.map((d) => d.installCommand)),
        ];
        sideEffects.manifestPath = manifestRel;
        sideEffects.manifestExisted = manifestExisted;
        sideEffects.updatedManifestContent = await readFile(manifestAbs, 'utf8');
      }

      if (liveFinding.vuln_type === SECRETS_DETECTOR) {
        const envVars = extractEnvVarsFromDiff(artifacts.diff);
        if (envVars.length > 0) {
          const requiredEnvVars = await writeOrUpdateEnvExample(tempDir, envVars);
          sideEffects.requiredEnvVars = requiredEnvVars;
          sideEffects.envExampleExisted = envExampleExistedBefore;
          sideEffects.updatedEnvExampleContent = await readFile(envExamplePath, 'utf8');
        }
      }

      await prisma.findingFixSession.update({
        where: { id: sessionId },
        data: {
          status: 'preview',
          method: 'llm',
          diff: artifacts.diff,
          patchedContent: candidateFileContent,
          originalContentHash,
          sideEffectsJson: sideEffects as unknown as Prisma.InputJsonObject,
          error: null,
        },
      });
      return;
    }

    await prisma.findingFixSession.update({
      where: { id: sessionId },
      data: {
        status: 'failed',
        sideEffectsJson: { verification: lastVerification } as unknown as Prisma.InputJsonObject,
        error: failureReasons.at(-1) ?? 'Patch failed verification after maximum retries.',
      },
    });
  } catch (err) {
    console.error(`[worker] finding-fix ${sessionId} failed:`, err);
    await prisma.findingFixSession
      .update({
        where: { id: sessionId },
        data: {
          status: 'failed',
          error: 'Internal error while generating a fix preview for this finding.',
        },
      })
      .catch(() => undefined);
  } finally {
    await rm(tempDir, { recursive: true, force: true, ...RM_RETRY }).catch(() => undefined);
  }
}

function pairRemainingFindings(
  openSiblings: readonly Finding[],
  scannedFindings: readonly FindingDraft[],
  editAfterLine: number,
  lineDelta: number,
): Array<{
  row: Finding;
  matched: FindingDraft | null;
}> {
  const available = [...scannedFindings];
  return openSiblings.map((row) => {
    const rowNorm = normalizeCode(row.snippet);
    const expectedLine =
      row.lineStart > editAfterLine ? Math.max(1, row.lineStart + lineDelta) : row.lineStart;

    let bestIdx = -1;
    let bestScore = Infinity;
    for (let i = 0; i < available.length; i++) {
      const cand = available[i]!;
      if (cand.detectorId !== row.detectorId) continue;
      const sameCode = rowNorm !== '' && normalizeCode(cand.snippet) === rowNorm;
      const dist = Math.abs(cand.lineStart - expectedLine);
      if (!sameCode && dist > 8) continue;
      const score = (sameCode ? 0 : 100) + dist;
      if (score < bestScore) {
        bestScore = score;
        bestIdx = i;
      }
    }

    if (bestIdx >= 0) {
      const [matched] = available.splice(bestIdx, 1);
      return { row, matched: matched! };
    }
    return { row, matched: null };
  });
}

/**
 * Cancels/dismisses an unapplied `preview` session without modifying any scan files.
 */
export async function cancelFindingFixPreview(
  userId: string,
  findingId: string,
  storage: StorageService = getStorage(),
): Promise<FindingFixStatusResponse> {
  const finding = await findOwnedFindingWithScan(userId, findingId);
  if (!finding) throw new FindingFixNotFoundError('Not found');

  await prisma.findingFixSession.deleteMany({
    where: { findingId: finding.id, status: 'preview' },
  });

  return getFindingFixStatus(userId, findingId, storage);
}

/**
 * Applies a verified `preview` session into the scan's cumulative fixed-project workspace:
 *  1. Acquires the per-project lock (and refuses while a scan Auto-Fix is running).
 *  2. Creates the workspace on the first fix: a copy of the original upload, which itself is
 *     never modified. Every later fix builds on (and is merged into) the same workspace.
 *  3. Refuses when the target file or the dependency manifest changed since the preview was
 *     generated (another fix touched it), and merges `.env.example` into its *current* content,
 *     so no earlier fix is ever overwritten.
 *  4. Backs up every file it writes, writes them, re-scans the file, updates sibling findings,
 *     marks this finding Fixed and recomputes the rollup. Any failure restores the backups, so a
 *     finding is never marked Fixed without its change in the workspace (and vice versa).
 */
export async function applyFindingFix(
  userId: string,
  findingId: string,
  options: FindingFixOptions = {},
): Promise<FindingFixStatusResponse> {
  const storage = options.storage ?? getStorage();
  const detectors = options.detectors ?? buildDetectorRegistry({ osv: config.osvAdvisories });
  const finding = await findOwnedFindingWithScan(userId, findingId);
  if (!finding) throw new FindingFixNotFoundError('Not found');

  const projectId = finding.scan.project.id;
  if (inProcessProjectLocks.has(projectId)) {
    throw new ProjectFixLockError();
  }

  inProcessProjectLocks.add(projectId);
  const tempDir = await mkdtemp(path.join(os.tmpdir(), `webguard-fapply-${finding.id}-`));

  try {
    // Check DB-level active fixing lock on this project.
    const staleCutoff = new Date(Date.now() - STALE_LOCK_MS);
    const activeFixing = await prisma.findingFixSession.findFirst({
      where: { projectId, status: 'fixing', updatedAt: { gt: staleCutoff } },
      select: { id: true },
    });
    if (activeFixing) throw new ProjectFixLockError();
    await assertNoActiveScanAutoFix(finding.scanId);

    const session = await prisma.findingFixSession.findFirst({
      where: { findingId: finding.id, status: 'preview' },
      orderBy: [{ createdAt: 'desc' }, { id: 'desc' }],
    });
    if (!session || session.patchedContent === null) {
      throw new FindingFixConflictError(
        'No verified fix preview is ready to apply for this finding.',
      );
    }

    await ensureWorkspace(storage, finding.scanId);
    const workspacePrefix = storageKeys.workspace(finding.scanId);
    const liveFileKey = `${workspacePrefix}/${finding.filePath}`;
    if (!(await storage.exists(liveFileKey))) {
      throw new FindingFixConflictError('Source file is no longer available for this scan.');
    }

    const currentRawBytes = await readFullStorageBuffer(storage, liveFileKey);
    if (session.originalContentHash && sha256(currentRawBytes) !== session.originalContentHash) {
      throw new FindingFixConflictError(
        'The file has changed since this preview was generated (another fix was applied to it). Run Fix again to build on the latest version.',
      );
    }

    const sideEffects = (session.sideEffectsJson as StoredSideEffects | null) ?? {};

    // `.env.example`: merge the required variables into the CURRENT file (other fixes may have
    // added theirs since the preview), never overwrite it with the preview-time copy.
    const envLiveKey = `${workspacePrefix}/.env.example`;
    const envBefore = (await storage.exists(envLiveKey))
      ? await readFullStorageBuffer(storage, envLiveKey)
      : null;
    let nextEnvContent: string | undefined;
    if (sideEffects.requiredEnvVars?.length) {
      const current = envBefore?.toString('utf8') ?? '';
      const merged = mergeEnvExampleContent(current, sideEffects.requiredEnvVars);
      if (envBefore === null || merged !== current) nextEnvContent = merged;
    } else if (sideEffects.updatedEnvExampleContent !== undefined) {
      nextEnvContent = sideEffects.updatedEnvExampleContent; // previews from older versions
    }

    // Dependency manifest: the preview rewrote the whole file, so it may only be applied onto
    // the exact manifest it was built from.
    let manifestKey: string | null = null;
    let manifestBefore: Buffer | null = null;
    if (sideEffects.manifestPath && sideEffects.updatedManifestContent !== undefined) {
      manifestKey = `${workspacePrefix}/${sideEffects.manifestPath}`;
      manifestBefore = (await storage.exists(manifestKey))
        ? await readFullStorageBuffer(storage, manifestKey)
        : null;
      if (sideEffects.manifestBaseHash !== undefined) {
        const currentHash = manifestBefore ? sha256(manifestBefore) : null;
        if (currentHash !== sideEffects.manifestBaseHash) {
          throw new FindingFixConflictError(
            `${sideEffects.manifestPath} has changed since this preview was generated (another fix updated it). Run Fix again to build on the latest version.`,
          );
        }
      }
    }

    const backupPrefix = storageKeys.findingFixBackupRoot(finding.scanId, session.id);
    // Byte-for-byte backup of the target for Undo (shared side-effect files are restored from
    // the original upload once no fix remains, see undoFindingFix).
    await storage.put(`${backupPrefix}/target.bin`, currentRawBytes);

    const fileFindingsBefore = await prisma.finding.findMany({
      where: { scanId: finding.scanId, filePath: finding.filePath },
      orderBy: [{ lineStart: 'asc' }, { id: 'asc' }],
    });

    const patchedBytes = Buffer.from(session.patchedContent, 'utf8');
    const applySnapshot: ApplySnapshot = {
      fileFindings: fileFindingsBefore.map((f) => ({
        id: f.id,
        lineStart: f.lineStart,
        lineEnd: f.lineEnd,
        snippet: f.snippet,
        status: f.status,
      })),
      previousScanSummary: (finding.scan.summaryJson as ScanSummary | null) ?? null,
      envExampleExisted: envBefore !== null,
      ...(manifestKey
        ? { manifestPath: sideEffects.manifestPath, manifestExisted: manifestBefore !== null }
        : {}),
      appliedTargetHash: sha256(patchedBytes),
    };

    const restoreFiles = async (): Promise<void> => {
      await storage.put(liveFileKey, currentRawBytes).catch(() => undefined);
      if (nextEnvContent !== undefined) {
        await (envBefore ? storage.put(envLiveKey, envBefore) : storage.delete(envLiveKey)).catch(
          () => undefined,
        );
      }
      if (manifestKey) {
        await (
          manifestBefore ? storage.put(manifestKey, manifestBefore) : storage.delete(manifestKey)
        ).catch(() => undefined);
      }
      await storage.deletePrefix(backupPrefix).catch(() => undefined);
    };

    let closedSiblingIds: string[] = [];
    try {
      // Write the patched file + allowed side-effect files into the workspace.
      await storage.put(liveFileKey, patchedBytes);
      if (nextEnvContent !== undefined) {
        await storage.put(envLiveKey, Buffer.from(nextEnvContent, 'utf8'));
      }
      if (manifestKey) {
        await storage.put(manifestKey, Buffer.from(sideEffects.updatedManifestContent!, 'utf8'));
      }

      // Re-scan the live file to compute updated line numbers & statuses of sibling findings.
      await materializePrefix(storage, workspacePrefix, tempDir);
      const postScan = await scanFileWithWebGuard(tempDir, finding.filePath, detectors);

      const beforeLineCount = currentRawBytes
        .toString('utf8')
        .replace(/\r\n/g, '\n')
        .split('\n').length;
      const afterLineCount = session.patchedContent.replace(/\r\n/g, '\n').split('\n').length;
      const lineDelta = afterLineCount - beforeLineCount;

      const openSiblings = fileFindingsBefore.filter(
        (f) => f.id !== finding.id && f.status === 'open',
      );
      const pairings = pairRemainingFindings(
        openSiblings,
        postScan.findingsOnFile,
        finding.lineEnd,
        lineDelta,
      );
      closedSiblingIds = pairings.filter((p) => !p.matched).map((p) => p.row.id);

      await prisma.$transaction(async (tx) => {
        await tx.finding.update({ where: { id: finding.id }, data: { status: 'fixed' } });

        // Update line numbers, snippets, and statuses of other findings in the same file
        for (const { row, matched } of pairings) {
          await tx.finding.update({
            where: { id: row.id },
            data: matched
              ? {
                  lineStart: matched.lineStart,
                  lineEnd: matched.lineEnd,
                  snippet: matched.snippet || row.snippet,
                }
              : { status: 'fixed' },
          });
        }

        await recomputeScanRollup(
          tx,
          finding.scanId,
          (finding.scan.summaryJson as ScanSummary | null) ?? null,
        );

        await tx.findingFixSession.update({
          where: { id: session.id },
          data: {
            status: 'applied',
            backupKey: backupPrefix,
            snapshotJson: applySnapshot as unknown as Prisma.InputJsonObject,
            patchedContent: null,
          },
        });
      });
    } catch (err) {
      await restoreFiles();
      throw err;
    }

    await recordWorkspaceFix(storage, finding.scanId, {
      kind: 'finding-fix',
      id: session.id,
      findingIds: [finding.id, ...closedSiblingIds],
      files: [
        finding.filePath,
        ...(nextEnvContent !== undefined ? ['.env.example'] : []),
        ...(manifestKey ? [sideEffects.manifestPath!] : []),
      ],
    }).catch((err) =>
      console.error(`[finding-fix] could not update workspace manifest of ${finding.scanId}`, err),
    );

    return getFindingFixStatus(userId, findingId, storage);
  } finally {
    inProcessProjectLocks.delete(projectId);
    await rm(tempDir, { recursive: true, force: true, ...RM_RETRY }).catch(() => undefined);
  }
}

/**
 * Restores the byte-for-byte backup of the file (plus any `.env.example` / manifest side effects)
 * in the workspace and restores all finding rows and scan rollup to their pre-Apply state.
 * Refused when a later fix (or Auto-Fix) changed the same file since, because restoring the
 * backup would silently discard that later fix. Side-effect files changed since are kept as-is.
 */
export async function undoFindingFix(
  userId: string,
  findingId: string,
  options: FindingFixOptions = {},
): Promise<FindingFixStatusResponse> {
  const storage = options.storage ?? getStorage();
  const finding = await findOwnedFindingWithScan(userId, findingId);
  if (!finding) throw new FindingFixNotFoundError('Not found');

  const projectId = finding.scan.project.id;
  if (inProcessProjectLocks.has(projectId)) {
    throw new ProjectFixLockError();
  }

  inProcessProjectLocks.add(projectId);
  try {
    const staleCutoff = new Date(Date.now() - STALE_LOCK_MS);
    const activeFixing = await prisma.findingFixSession.findFirst({
      where: { projectId, status: 'fixing', updatedAt: { gt: staleCutoff } },
      select: { id: true },
    });
    if (activeFixing) throw new ProjectFixLockError();
    await assertNoActiveScanAutoFix(finding.scanId);

    const session = await prisma.findingFixSession.findFirst({
      where: { findingId: finding.id, status: 'applied' },
      orderBy: [{ createdAt: 'desc' }, { id: 'desc' }],
    });
    if (!session || !session.backupKey || !session.snapshotJson) {
      throw new FindingFixConflictError('No applied fix backup is available to undo.');
    }

    const targetBackupKey = `${session.backupKey}/target.bin`;
    if (!(await storage.exists(targetBackupKey))) {
      throw new FindingFixConflictError('Backup file is no longer available on disk.');
    }

    // Fixes applied before workspaces existed were written to the extracted tree; the
    // workspace copies that state, so undoing them works the same way.
    await ensureWorkspace(storage, finding.scanId);
    const workspacePrefix = storageKeys.workspace(finding.scanId);
    const liveFileKey = `${workspacePrefix}/${finding.filePath}`;
    const snapshot = session.snapshotJson as unknown as ApplySnapshot;

    if (snapshot.appliedTargetHash) {
      const currentHash = await storageSha256(storage, liveFileKey);
      if (currentHash !== snapshot.appliedTargetHash) {
        throw new FindingFixConflictError(
          `${finding.filePath} was changed by a later fix after this one was applied. Undo the later fixes on this file first, so they are not lost.`,
        );
      }
    }

    const exactOriginalBytes = await readFullStorageBuffer(storage, targetBackupKey);
    await storage.put(liveFileKey, exactOriginalBytes);

    // Side-effect files (`.env.example`, dependency manifest) are shared between fixes: a later
    // fix may rely on a variable or dependency this one added without writing it again. While
    // other fixes remain in the workspace they are left as they are (an extra empty `KEY=` line
    // or dependency is harmless, a missing one is not); when this was the last remaining fix,
    // they are restored to the original upload exactly.
    const manifest = await readWorkspaceManifest(storage, finding.scanId);
    const otherFixesRemain = (manifest?.fixes ?? []).some(
      (f) => !(f.kind === 'finding-fix' && f.id === session.id),
    );
    const touched = [finding.filePath];
    if (!otherFixesRemain) {
      const sideFiles = ['.env.example', ...(snapshot.manifestPath ? [snapshot.manifestPath] : [])];
      for (const rel of sideFiles) {
        if (rel === finding.filePath) continue;
        const originalKey = `${storageKeys.extracted(finding.scanId)}/${rel}`;
        const liveKey = `${workspacePrefix}/${rel}`;
        if (await storage.exists(originalKey)) {
          await storage.put(liveKey, await readFullStorageBuffer(storage, originalKey));
        } else {
          await storage.delete(liveKey).catch(() => undefined);
        }
        touched.push(rel);
      }
    }

    await prisma.$transaction(async (tx) => {
      for (const snap of snapshot.fileFindings) {
        await tx.finding.updateMany({
          where: { id: snap.id },
          data: {
            lineStart: snap.lineStart,
            lineEnd: snap.lineEnd,
            snippet: snap.snippet,
            status: snap.status,
          },
        });
      }

      // Recompute rather than restore the old rollup: other files may have been fixed since.
      await recomputeScanRollup(tx, finding.scanId, snapshot.previousScanSummary);

      await tx.findingFixSession.update({
        where: { id: session.id },
        data: { status: 'undone', backupKey: null },
      });
    });

    await removeWorkspaceFix(storage, finding.scanId, 'finding-fix', session.id, touched).catch(
      (err) =>
        console.error(
          `[finding-fix] could not update workspace manifest of ${finding.scanId}`,
          err,
        ),
    );
    await storage.deletePrefix(session.backupKey).catch(() => undefined);
    return getFindingFixStatus(userId, findingId, storage);
  } finally {
    inProcessProjectLocks.delete(projectId);
  }
}
