import { randomUUID } from 'node:crypto';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import type { Prisma } from '@prisma/client';
import {
  detectLanguage,
  RemediationService,
  type DetectorRegistry,
  type EnrichedFinding,
  type FindingDraft,
} from '@webguard/analysis';
import type {
  AutoFixAddedDependency,
  AutoFixItemResult,
  AutoFixSummary,
  NormalizedAutoFixFinding,
} from '@webguard/core';
import { config } from '../config.js';
import { prisma } from '../db.js';
import { normalizeCode } from '../domain/compare.js';
import { analyzeProject, buildDetectorRegistry, ScanLimitError } from '../scans/analyze.js';
import { ExtractionError, ExtractorService, type ExtractionLimits } from '../scans/extractor.js';
import { getStorage, RM_RETRY, storageKeys, type StorageService } from '../scans/storage.js';
import {
  applyBlockReplacement,
  createUnifiedDiff,
  extractAffectedCodeBlock,
  redactSecretsInDiff,
} from './code-block.js';
import {
  applyDeterministicFixesForFile,
  classifyManualOnly,
  tryDeterministicFix,
} from './deterministic-fixes.js';
import {
  extractEnvVarsFromDiff,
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
import { AUTOFIX_DISCLAIMER, buildAutoFixReportMarkdown } from './report-markdown.js';
import {
  scanFileWithWebGuard,
  verifyFileFindingsAfterPatch,
  verifyShiftedFixesOnFile,
} from './single-file-scan.js';
import { checkFileSyntax } from './syntax-check.js';
import { commitAutoFixToWorkspace } from './scan-autofix.js';
import { currentSourcePrefix, materializePrefix } from './workspace.js';
import { archiveDirectoryToZip } from './zip-archive.js';

export interface ProcessAutoFixOptions {
  storage?: StorageService;
  limits?: Partial<ExtractionLimits>;
  detectors?: DetectorRegistry;
  llmClient?: AutoFixLlmClient | null;
  maxRetries?: number;
  contextLines?: number;
  downloadTtlMs?: number;
}

export function normalizeFindingsForAutoFix(
  findings: readonly EnrichedFinding[],
): Array<{ normalized: NormalizedAutoFixFinding; remediationSteps: string[] }> {
  return findings.map((f) => ({
    normalized: {
      id: randomUUID(),
      file: f.filePath,
      line: f.lineStart,
      lineEnd: f.lineEnd,
      vuln_type: f.detectorId,
      cwe: f.cwe ?? null,
      owaspCategory: f.owaspCategory,
      severity: f.severity,
      explanation: f.explanation,
      fixSuggestion: f.fixSuggestion,
      snippet: f.snippet,
      evidence: [...f.evidence],
    },
    remediationSteps: f.remediation?.steps ?? [],
  }));
}

export async function sweepExpiredAutoFixDownloads(
  storage: StorageService = getStorage(),
  now = new Date(),
): Promise<number> {
  const expired = await prisma.autoFixJob.findMany({
    where: {
      fixedZipKey: { not: null },
      expiresAt: { lte: now },
    },
    select: { id: true, fixedZipKey: true },
    take: 100,
  });

  for (const job of expired) {
    if (job.fixedZipKey) {
      await storage.delete(job.fixedZipKey).catch(() => undefined);
    }
    await prisma.autoFixJob
      .updateMany({
        where: { id: job.id },
        data: { fixedZipKey: null },
      })
      .catch(() => undefined);
  }
  return expired.length;
}

function locateCurrentFindingOnFile(
  currentFindings: readonly FindingDraft[],
  target: NormalizedAutoFixFinding,
): FindingDraft | undefined {
  const targetNorm = normalizeCode(target.snippet);
  const sameType = currentFindings.filter((f) => f.detectorId === target.vuln_type);
  if (sameType.length === 0) return undefined;

  const exactCode = targetNorm
    ? sameType.filter((f) => normalizeCode(f.snippet) === targetNorm)
    : [];
  const pool = exactCode.length > 0 ? exactCode : sameType;
  return [...pool].sort(
    (a, b) => Math.abs(a.lineStart - target.line) - Math.abs(b.lineStart - target.line),
  )[0];
}

function formatRemediationSteps(remediationSteps: readonly string[], fallback: string): string {
  return remediationSteps.length > 0
    ? remediationSteps.map((s, i) => `${i + 1}. ${s}`).join('\n')
    : fallback;
}

/**
 * Executes one Auto-Fix job end-to-end:
 *   queued → scanning → (LLM health check) → fixing (X/Y) → verifying → completed | llm_unavailable | failed
 */
export async function processAutoFixJob(
  jobId: string,
  options: ProcessAutoFixOptions = {},
): Promise<void> {
  const storage = options.storage ?? getStorage();
  const autoCfg = config.autoFix;
  const extractionLimits: ExtractionLimits = {
    ...autoCfg.extraction,
    ...options.limits,
  };
  const extractor = new ExtractorService(extractionLimits);

  const startedAt = new Date();
  const claimed = await prisma.autoFixJob.updateMany({
    where: { id: jobId, status: 'queued' },
    data: { status: 'scanning', startedAt },
  });
  if (claimed.count === 0) return;

  const jobRow = await prisma.autoFixJob.findUnique({ where: { id: jobId } });
  if (!jobRow) return;

  const configuredLlmClient: AutoFixLlmClient | null =
    options.llmClient !== undefined
      ? options.llmClient
      : autoCfg.llm.enabled
        ? new QwenHttpLlmClient({
            model: autoCfg.llm.model,
            endpointUrl: autoCfg.llm.endpointUrl,
            apiKey: autoCfg.llm.apiKey,
            temperature: autoCfg.llm.temperature,
            timeoutMs: autoCfg.llm.timeoutMs,
          })
        : null;

  const configuredModel = configuredLlmClient?.model ?? autoCfg.llm.model;
  const configuredEndpoint = configuredLlmClient?.endpointUrl ?? autoCfg.llm.endpointUrl;
  const maxRetries = options.maxRetries ?? autoCfg.llm.maxRetries;
  const contextLines = options.contextLines ?? autoCfg.llm.contextLines;
  const downloadTtlMs = options.downloadTtlMs ?? autoCfg.downloadTtlMs;
  const detectors = options.detectors ?? buildDetectorRegistry({ osv: config.osvAdvisories });

  const tempDir = await mkdtemp(path.join(os.tmpdir(), `webguard-autofix-${jobId}-`));
  const rawZipKey = storageKeys.autoFixRawZip(jobId);

  try {
    await sweepExpiredAutoFixDownloads(storage).catch(() => undefined);

    // A scan-linked job works on that scan's fixed-project workspace instead of an upload.
    const scanId = jobRow.scanId;
    if (scanId) {
      const scanRow = await prisma.scan.findUnique({ where: { id: scanId } });
      if (!scanRow || scanRow.status !== 'completed') {
        throw new ExtractionError('The scan of this Auto-Fix job is not available');
      }
      if (!(await storage.exists(storageKeys.extracted(scanId)))) {
        throw new ExtractionError('The source files of this scan are no longer stored');
      }
    } else if (!(await storage.exists(rawZipKey))) {
      throw new ExtractionError('No uploaded archive found for this Auto-Fix job');
    }

    // Problem 1: Pre-job LLM health check BEFORE attempting any LLM calls.
    let activeLlmClient: AutoFixLlmClient | null = configuredLlmClient;
    let llmAvailable = activeLlmClient !== null;
    let llmUnavailableReason: string | undefined;

    if (!activeLlmClient) {
      llmAvailable = false;
      llmUnavailableReason = formatLlmUnavailableMessage(
        configuredEndpoint,
        configuredModel,
        'LLM auto-fixing is disabled',
      );
    } else if (activeLlmClient.checkHealth) {
      const health = await activeLlmClient.checkHealth();
      if (!health.available) {
        llmAvailable = false;
        llmUnavailableReason =
          health.message ??
          formatLlmUnavailableMessage(configuredEndpoint, configuredModel, 'health check failed');
        activeLlmClient = null;
      }
    }

    const extractDir = path.join(tempDir, 'project');
    let filesExtracted: number;
    /** Scan mode: hash of every file the run started from, to merge back without overwriting. */
    let baseline: Map<string, string> | null = null;
    if (scanId) {
      // 1. Copy the scan's current state (all previously applied fixes included).
      baseline = await materializePrefix(
        storage,
        await currentSourcePrefix(storage, scanId),
        extractDir,
      );
      filesExtracted = baseline.size;
    } else {
      const localZipPath = path.join(tempDir, 'upload.zip');
      await storage.downloadToFile(rawZipKey, localZipPath);
      // 1. Safe unzip
      filesExtracted = (await extractor.extract(localZipPath, extractDir)).filesExtracted;
    }

    // 2. Run existing WebGuard scanner as-is
    const analysis = await analyzeProject(extractDir, {
      maxFileBytes: config.analysisMaxFileBytes,
      ignoredDirs: extractionLimits.ignoredDirs,
      detectors,
      remediation: new RemediationService({ llm: { enabled: false } }),
    });

    const normalizedList = normalizeFindingsForAutoFix(analysis.findings);
    const totalFindings = normalizedList.length;

    await prisma.autoFixJob.updateMany({
      where: { id: jobId },
      data: {
        status: 'fixing',
        progressFixed: 0,
        progressTotal: totalFindings,
        ...(llmUnavailableReason ? { error: llmUnavailableReason } : {}),
      },
    });

    // Group findings by file
    const byFile = new Map<
      string,
      Array<{ normalized: NormalizedAutoFixFinding; remediationSteps: string[] }>
    >();
    const stepsByFindingId = new Map<string, string[]>();
    for (const entry of normalizedList) {
      stepsByFindingId.set(entry.normalized.id, entry.remediationSteps);
      const group = byFile.get(entry.normalized.file) ?? [];
      group.push(entry);
      byFile.set(entry.normalized.file, group);
    }

    const results: AutoFixItemResult[] = [];
    const collectedEnvVars = new Set<string>();
    const addedDependencies: AutoFixAddedDependency[] = [];
    const installCommands = new Set<string>();
    let processedCount = 0;

    for (const [relFile, fileEntries] of byFile.entries()) {
      const absFile = path.resolve(extractDir, ...relFile.split('/'));
      const relCheck = path.relative(path.resolve(extractDir), absFile);
      if (!relCheck || relCheck.startsWith('..') || path.isAbsolute(relCheck)) {
        continue;
      }

      let workingContent: string | null = null;
      try {
        workingContent = await readFile(absFile, 'utf8');
      } catch {
        workingContent = null;
      }

      await prisma.autoFixJob.updateMany({
        where: { id: jobId },
        data: { currentFile: relFile },
      });

      const ordered = [...fileEntries].sort((a, b) => a.normalized.line - b.normalized.line);
      const fixableQueue: Array<{
        normalized: NormalizedAutoFixFinding;
        remediationSteps: string[];
      }> = [];

      // Phase A: Triage manual-only items first (auth, CSRF, deps, HTML DOM XSS needing DOMPurify, etc.).
      for (const item of ordered) {
        const manualCheck = classifyManualOnly(item.normalized, item.remediationSteps);
        if (manualCheck.isManualOnly || workingContent === null) {
          results.push({
            finding: item.normalized,
            outcome: 'needs_manual_fix',
            method: 'none',
            attempts: 0,
            needsManualFix: true,
            suggestedRemediation: manualCheck.suggestedRemediation ?? item.normalized.fixSuggestion,
          });
          processedCount++;
          await prisma.autoFixJob.updateMany({
            where: { id: jobId },
            data: { progressFixed: processedCount },
          });
        } else {
          fixableQueue.push(item);
        }
      }

      if (fixableQueue.length === 0 || workingContent === null) {
        continue;
      }

      // Phase B (Problem 2): Apply ALL deterministic templates for `relFile` in a single pass,
      // then run syntax + shifted-region WebGuard verification ONCE for the whole batch!
      const backupBeforeBatch = workingContent;
      const preBatchScan = await scanFileWithWebGuard(extractDir, relFile, detectors);
      const envSnapshot = new Set(collectedEnvVars);
      const batch = applyDeterministicFixesForFile(
        relFile,
        backupBeforeBatch,
        fixableQueue.map((q) => q.normalized),
        envSnapshot,
      );

      let postDeterministicQueue: Array<{
        normalized: NormalizedAutoFixFinding;
        remediationSteps: string[];
        templateFailureReason?: string;
      }> = [];

      if (batch.applied.length > 0) {
        await writeFile(absFile, batch.patchedContent, 'utf8');
        const batchSyntax = await checkFileSyntax(absFile, relFile);
        if (batchSyntax.ok) {
          const postBatchScan = await scanFileWithWebGuard(extractDir, relFile, detectors);
          const batchWg = verifyShiftedFixesOnFile(
            preBatchScan.findingsOnFile,
            postBatchScan.findingsOnFile,
            batch.applied,
            postBatchScan.parseError,
          );

          if (batchWg.ok) {
            workingContent = batch.patchedContent;
            for (const v of batch.introducedEnvVars) collectedEnvVars.add(v);
            for (const appFix of batch.applied) {
              results.push({
                finding: appFix.finding,
                outcome: 'fixed',
                method: 'deterministic-template',
                attempts: 1,
                needsManualFix: false,
                diff: appFix.diff,
              });
              processedCount++;
            }
            await prisma.autoFixJob.updateMany({
              where: { id: jobId },
              data: { progressFixed: processedCount },
            });
            const remainingIds = new Set(batch.remaining.map((r) => r.id));
            postDeterministicQueue = fixableQueue.filter((q) => remainingIds.has(q.normalized.id));
          } else {
            // Restore original before falling back to individual attempts or LLM.
            await writeFile(absFile, backupBeforeBatch, 'utf8');
            postDeterministicQueue = fixableQueue.map((q) => ({
              ...q,
              templateFailureReason: batch.applied.some((a) => a.finding.id === q.normalized.id)
                ? `Deterministic template batch failed WebGuard check: ${batchWg.reason}`
                : undefined,
            }));
          }
        } else {
          await writeFile(absFile, backupBeforeBatch, 'utf8');
          postDeterministicQueue = fixableQueue.map((q) => ({
            ...q,
            templateFailureReason: batch.applied.some((a) => a.finding.id === q.normalized.id)
              ? `Deterministic template batch failed syntax check: ${batchSyntax.reason}`
              : undefined,
          }));
        }

        // If a multi-finding deterministic batch failed only because one sibling rule misfired,
        // try each deterministic candidate individually before falling back to the LLM.
        if (workingContent === backupBeforeBatch && batch.applied.length > 1) {
          const stillRemaining: typeof postDeterministicQueue = [];
          for (const item of postDeterministicQueue) {
            const curScan = await scanFileWithWebGuard(extractDir, relFile, detectors);
            const live = locateCurrentFindingOnFile(curScan.findingsOnFile, item.normalized);
            if (!live) {
              stillRemaining.push(item);
              continue;
            }
            const liveNorm: NormalizedAutoFixFinding = {
              ...item.normalized,
              line: live.lineStart,
              lineEnd: live.lineEnd,
              snippet: live.snippet || item.normalized.snippet,
            };
            const localEnv = new Set(collectedEnvVars);
            const singleDet = tryDeterministicFix(relFile, workingContent, liveNorm, localEnv);
            if (!singleDet) {
              stillRemaining.push({ ...item, templateFailureReason: undefined });
              continue;
            }
            await writeFile(absFile, singleDet.patchedContent, 'utf8');
            const syn = await checkFileSyntax(absFile, relFile);
            const post = syn.ok ? await scanFileWithWebGuard(extractDir, relFile, detectors) : null;
            const wg =
              syn.ok && post
                ? verifyFileFindingsAfterPatch(
                    curScan.findingsOnFile,
                    post.findingsOnFile,
                    liveNorm,
                    post.parseError,
                    singleDet.lineDelta,
                  )
                : { ok: false as const, reason: !syn.ok ? syn.reason : 'scan failed' };
            if (wg.ok) {
              const rawDiff = createUnifiedDiff(relFile, workingContent, singleDet.patchedContent);
              const diff =
                liveNorm.vuln_type === 'A5-hardcoded-secrets'
                  ? redactSecretsInDiff(rawDiff)
                  : rawDiff;
              workingContent = singleDet.patchedContent;
              for (const v of singleDet.introducedEnvVars ?? []) collectedEnvVars.add(v);
              results.push({
                finding: item.normalized,
                outcome: 'fixed',
                method: 'deterministic-template',
                attempts: 1,
                needsManualFix: false,
                diff,
              });
              processedCount++;
              await prisma.autoFixJob.updateMany({
                where: { id: jobId },
                data: { progressFixed: processedCount },
              });
            } else {
              await writeFile(absFile, workingContent, 'utf8');
              stillRemaining.push({
                ...item,
                templateFailureReason: `Deterministic template failed verification: ${wg.reason}`,
              });
            }
          }
          postDeterministicQueue = stillRemaining;
        }
      } else {
        postDeterministicQueue = fixableQueue;
      }

      // Phase C: Remaining findings require Qwen2.5-Coder LLM
      for (const {
        normalized: finding,
        remediationSteps,
        templateFailureReason,
      } of postDeterministicQueue) {
        const stepsText = formatRemediationSteps(remediationSteps, finding.fixSuggestion);

        // Problem 1: When LLM is unavailable, NEVER report "failed_verification" — record under
        // "Not attempted: LLM unavailable" with 0 wasted retries!
        if (!activeLlmClient) {
          results.push({
            finding,
            outcome: templateFailureReason ? 'failed_verification' : 'llm_unavailable',
            method: 'none',
            attempts: templateFailureReason ? 1 : 0,
            needsManualFix: true,
            ...(templateFailureReason ? { failureReasons: [templateFailureReason] } : {}),
            suggestedRemediation: stepsText,
          });
          processedCount++;
          await prisma.autoFixJob.updateMany({
            where: { id: jobId },
            data: { progressFixed: processedCount },
          });
          continue;
        }

        const backupBeforeFinding: string = workingContent;
        const preScan = await scanFileWithWebGuard(extractDir, relFile, detectors);
        const liveMatch = locateCurrentFindingOnFile(preScan.findingsOnFile, finding);

        if (!liveMatch) {
          results.push({
            finding,
            outcome: 'fixed',
            method: 'llm',
            attempts: 1,
            needsManualFix: false,
          });
          processedCount++;
          await prisma.autoFixJob.updateMany({
            where: { id: jobId },
            data: { progressFixed: processedCount },
          });
          continue;
        }

        const liveFinding: NormalizedAutoFixFinding = {
          ...finding,
          line: liveMatch.lineStart,
          lineEnd: liveMatch.lineEnd,
          snippet: liveMatch.snippet || finding.snippet,
        };

        const block = extractAffectedCodeBlock(
          relFile,
          backupBeforeFinding,
          liveFinding.line,
          liveFinding.lineEnd,
          contextLines,
        );
        const lang = detectLanguage(relFile) ?? (path.extname(relFile).slice(1) || 'text');
        const totalLlmAttempts = 1 + Math.max(0, maxRetries);

        const failureReasons: string[] = templateFailureReason ? [templateFailureReason] : [];
        let verified = false;
        let abortedForLlmUnavailable = false;
        let manualManifestFallback: string | null = null;
        let attemptsUsed = templateFailureReason ? 1 : 0;

        for (let llmAttempt = 1; llmAttempt <= totalLlmAttempts; llmAttempt++) {
          attemptsUsed++;
          let candidateBlock: string;
          try {
            candidateBlock = await activeLlmClient.requestFix({
              file: relFile,
              language: lang,
              vulnType: liveFinding.vuln_type,
              cwe: liveFinding.cwe,
              explanation: liveFinding.explanation,
              fixSuggestion: liveFinding.fixSuggestion,
              evidence: liveFinding.evidence,
              codeBlock: block.code,
              previousFailureReason: failureReasons.at(-1),
            });
          } catch (llmErr) {
            await writeFile(absFile, backupBeforeFinding, 'utf8');
            if (llmErr instanceof LlmRequestError) {
              // Problem 1: Do NOT retry on 404 or connection refused; mark job llm_unavailable.
              if (!llmErr.options.retryable) {
                if (llmErr.options.unavailable) {
                  llmAvailable = false;
                  llmUnavailableReason = llmErr.message;
                  activeLlmClient = null;
                  abortedForLlmUnavailable = true;
                } else {
                  failureReasons.push(llmErr.message);
                }
                break;
              }
            }
            failureReasons.push(
              `LLM request failed (attempt ${llmAttempt}/${totalLlmAttempts}): ${llmErr instanceof Error ? llmErr.message : String(llmErr)}`,
            );
            continue;
          }

          const candidateFileContent = applyBlockReplacement(
            backupBeforeFinding,
            block,
            candidateBlock,
          );

          // Problem 3b: Reject patches that delete functions/routes or shrink blocks drastically.
          const structureCheck = verifyPatchPreservesStructure({
            filePath: relFile,
            vulnType: liveFinding.vuln_type,
            beforeBlock: block.code,
            afterBlock: candidateBlock,
            beforeFileContent: backupBeforeFinding,
            afterFileContent: candidateFileContent,
          });
          if (!structureCheck.ok) {
            failureReasons.push(`Attempt ${llmAttempt}: ${structureCheck.reason}`);
            await writeFile(absFile, backupBeforeFinding, 'utf8');
            continue;
          }

          // Problem 3a: Check if the patch introduces external dependencies (`helmet`, etc.).
          const manifestCheck = await prepareDependencyManifestUpdate(
            extractDir,
            relFile,
            backupBeforeFinding,
            candidateFileContent,
          );
          if (!manifestCheck.ok) {
            await writeFile(absFile, backupBeforeFinding, 'utf8');
            manualManifestFallback = manifestCheck.manualInstruction;
            break;
          }

          await writeFile(absFile, candidateFileContent, 'utf8');

          // Syntax check
          const syntax = await checkFileSyntax(absFile, relFile);
          if (!syntax.ok) {
            failureReasons.push(
              `Attempt ${llmAttempt}: Syntax verification failed — ${syntax.reason}`,
            );
            await writeFile(absFile, backupBeforeFinding, 'utf8');
            continue;
          }

          // Shifted-region WebGuard verification
          const oldBlockLines = block.endLine - block.startLine + 1;
          const newBlockLines = candidateBlock
            .replace(/\r\n/g, '\n')
            .replace(/\n$/, '')
            .split('\n').length;
          const lineDelta = newBlockLines - oldBlockLines;

          const postScan = await scanFileWithWebGuard(extractDir, relFile, detectors);
          const wgCheck = verifyFileFindingsAfterPatch(
            preScan.findingsOnFile,
            postScan.findingsOnFile,
            liveFinding,
            postScan.parseError,
            lineDelta,
          );
          if (!wgCheck.ok) {
            failureReasons.push(
              `Attempt ${llmAttempt}: WebGuard verification failed — ${wgCheck.reason}`,
            );
            await writeFile(absFile, backupBeforeFinding, 'utf8');
            continue;
          }

          // Commit manifest updates ONLY after all verifications pass!
          if (manifestCheck.added.length > 0) {
            await manifestCheck.commit();
            for (const dep of manifestCheck.added) {
              if (
                !addedDependencies.some((d) => d.name === dep.name && d.manifest === dep.manifest)
              ) {
                addedDependencies.push(dep);
              }
              installCommands.add(dep.installCommand);
            }
          }

          verified = true;
          workingContent = candidateFileContent;
          break;
        }

        if (verified && workingContent !== null) {
          const rawDiff = createUnifiedDiff(relFile, backupBeforeFinding, workingContent);
          const diff =
            finding.vuln_type === 'A5-hardcoded-secrets' ? redactSecretsInDiff(rawDiff) : rawDiff;
          if (finding.vuln_type === 'A5-hardcoded-secrets') {
            for (const v of extractEnvVarsFromDiff(diff)) collectedEnvVars.add(v);
          }
          results.push({
            finding,
            outcome: 'fixed',
            method: 'llm',
            attempts: attemptsUsed,
            needsManualFix: false,
            diff,
          });
        } else if (abortedForLlmUnavailable) {
          await writeFile(absFile, backupBeforeFinding, 'utf8');
          workingContent = backupBeforeFinding;
          results.push({
            finding,
            outcome: 'llm_unavailable',
            method: 'none',
            attempts: 0,
            needsManualFix: true,
            suggestedRemediation: stepsText,
          });
        } else if (manualManifestFallback) {
          await writeFile(absFile, backupBeforeFinding, 'utf8');
          workingContent = backupBeforeFinding;
          results.push({
            finding,
            outcome: 'needs_manual_fix',
            method: 'none',
            attempts: attemptsUsed,
            needsManualFix: true,
            suggestedRemediation: `${manualManifestFallback}\n\n${stepsText}`,
          });
        } else {
          await writeFile(absFile, backupBeforeFinding, 'utf8');
          workingContent = backupBeforeFinding;
          results.push({
            finding,
            outcome: 'failed_verification',
            method: 'llm',
            attempts: attemptsUsed,
            needsManualFix: true,
            failureReasons,
            suggestedRemediation: stepsText,
          });
        }

        processedCount++;
        await prisma.autoFixJob.updateMany({
          where: { id: jobId },
          data: { progressFixed: processedCount },
        });
      }
    }

    // 5. Finalize `.env.example`, `WEBGUARD_FIX_REPORT.md`, and `fixed.zip`
    await prisma.autoFixJob.updateMany({
      where: { id: jobId },
      data: { status: 'verifying', currentFile: null },
    });

    const requiredEnvVars = await writeOrUpdateEnvExample(extractDir, collectedEnvVars);

    // Scan mode: merge the verified changes into the scan's workspace and close the findings
    // they fixed (before the report is written, so the report never lands in the project).
    if (scanId && baseline) {
      const commit = await commitAutoFixToWorkspace({
        storage,
        scanId,
        jobId,
        projectDir: extractDir,
        baseline,
        results,
        detectors,
      });
      if (commit.conflictedFiles.length > 0) {
        console.warn(
          `[worker] autofix ${jobId}: left ${commit.conflictedFiles.length} file(s) changed meanwhile untouched`,
        );
      }
    }

    const fixedCount = results.filter((r) => r.outcome === 'fixed').length;
    const failedVerificationCount = results.filter(
      (r) => r.outcome === 'failed_verification',
    ).length;
    const notAttemptedLlmCount = results.filter((r) => r.outcome === 'llm_unavailable').length;
    const needsManualCount = results.filter((r) => r.outcome === 'needs_manual_fix').length;

    const summary: AutoFixSummary = {
      model: configuredModel,
      endpointUrl: configuredEndpoint,
      llmAvailable,
      ...(llmUnavailableReason ? { llmUnavailableReason } : {}),
      filesExtracted,
      totalFindings,
      fixedCount,
      failedVerificationCount,
      notAttemptedLlmCount,
      needsManualCount,
      ...(requiredEnvVars.length > 0 ? { requiredEnvVars } : {}),
      ...(addedDependencies.length > 0 ? { addedDependencies } : {}),
      ...(installCommands.size > 0 ? { installCommands: [...installCommands] } : {}),
      items: results,
      disclaimer: AUTOFIX_DISCLAIMER,
    };

    const finishedAt = new Date();
    const reportMarkdown = buildAutoFixReportMarkdown({
      originalFilename: jobRow.originalFilename,
      generatedAt: finishedAt.toISOString(),
      summary,
    });

    await writeFile(path.join(extractDir, 'WEBGUARD_FIX_REPORT.md'), reportMarkdown, 'utf8');

    const fixedZipLocal = path.join(tempDir, 'fixed.zip');
    await archiveDirectoryToZip(extractDir, fixedZipLocal);

    const fixedZipKey = storageKeys.autoFixFixedZip(jobId);
    await storage.putFile(fixedZipKey, fixedZipLocal);

    const expiresAt = new Date(finishedAt.getTime() + downloadTtlMs);
    const finalStatus = llmAvailable ? 'completed' : 'llm_unavailable';

    await prisma.autoFixJob.updateMany({
      where: { id: jobId },
      data: {
        status: finalStatus,
        currentFile: null,
        summaryJson: summary as unknown as Prisma.InputJsonObject,
        reportMarkdown,
        fixedZipKey,
        expiresAt,
        error: llmAvailable ? null : (llmUnavailableReason ?? null),
        finishedAt,
      },
    });
  } catch (err) {
    const expected = err instanceof ExtractionError || err instanceof ScanLimitError;
    const message = expected
      ? (err as Error).message
      : 'Internal error while running Auto-Fix on the archive';
    if (!expected) console.error(`[worker] autofix ${jobId} failed:`, err);

    await prisma.autoFixJob
      .updateMany({
        where: { id: jobId },
        data: {
          status: 'failed',
          currentFile: null,
          error: message,
          finishedAt: new Date(),
        },
      })
      .catch(() => undefined);
    throw err;
  } finally {
    await rm(tempDir, { recursive: true, force: true, ...RM_RETRY }).catch((err) =>
      console.error(`[worker] could not remove temp dir of autofix ${jobId}`, err),
    );
    await storage.delete(rawZipKey).catch(() => undefined);
  }
}
