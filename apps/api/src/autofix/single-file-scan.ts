import {
  createDetectionContext,
  dedupeFindings,
  DetectionEngine,
  parseSourceFiles,
  ProfilerService,
  type DetectorRegistry,
  type FindingDraft,
  type ParsedFile,
} from '@webguard/analysis';
import type { NormalizedAutoFixFinding } from '@webguard/core';
import { config } from '../config.js';
import { normalizeCode } from '../domain/compare.js';

export interface SingleFileScanResult {
  findingsOnFile: FindingDraft[];
  parseError?: string;
}

export interface ShiftedFixSpan {
  finding: NormalizedAutoFixFinding;
  /** Original 1-based line range before the patch. */
  origStart: number;
  origEnd: number;
  /** Expected 1-based line range after applying the patch (shifted by lines added/removed). */
  shiftedStart: number;
  shiftedEnd: number;
  /** Lines added minus lines removed by this edit (`newLines - oldLines`). */
  lineDelta: number;
}

const CROSS_FILE_CONTEXT_CAP = 200;
const REGION_MARGIN_LINES = 3;

/**
 * Re-runs WebGuard's existing scanner on `targetFile` inside `extractDir` without modifying
 * `@webguard/analysis`.
 */
export async function scanFileWithWebGuard(
  extractDir: string,
  targetFile: string,
  detectors: DetectorRegistry,
): Promise<SingleFileScanResult> {
  const profile = await new ProfilerService({
    maxFileBytes: config.analysisMaxFileBytes,
    ignoredDirs: config.ignoredDirs,
  }).profile(extractDir);

  const scopedProfile =
    profile.sourceFiles.length <= CROSS_FILE_CONTEXT_CAP
      ? profile
      : {
          ...profile,
          sourceFiles: profile.sourceFiles.filter((f) => f.path === targetFile),
        };

  const files: ParsedFile[] = [];
  let targetParseError: string | undefined;
  for await (const parsed of parseSourceFiles(extractDir, scopedProfile)) {
    files.push(parsed);
    if (parsed.path === targetFile && parsed.parseError) {
      const loc = parsed.parseError.line ? ` at line ${parsed.parseError.line}` : '';
      targetParseError = `${parsed.parseError.message}${loc}`;
    }
  }

  const ctx = createDetectionContext({
    rootDir: extractDir,
    profile: scopedProfile,
    files,
    ignoredDirs: config.ignoredDirs,
  });
  const engine = new DetectionEngine(detectors);
  const detection = await engine.run(ctx);
  const deduped = dedupeFindings(detection.findings);

  return {
    findingsOnFile: deduped.filter((f) => f.filePath === targetFile),
    parseError: targetParseError,
  };
}

function overlaps(aStart: number, aEnd: number, bStart: number, bEnd: number): boolean {
  return aStart <= bEnd && bStart <= aEnd;
}

function shiftLineByEdits(origLine: number, edits: readonly ShiftedFixSpan[]): number {
  let delta = 0;
  for (const e of edits) {
    if (e.origEnd < origLine) delta += e.lineDelta;
  }
  return Math.max(1, origLine + delta);
}

/**
 * Verifies one or more fixes applied to `targetFile` using:
 *  1. `vuln_type` + `file` + approximate shifted line region (`[shiftedStart - margin, shiftedEnd + margin]`),
 *     confirming that targeted findings in the patched region were eliminated even when line
 *     numbers shifted.
 *  2. Zero new findings introduced anywhere in `targetFile` (every remaining finding on the file
 *     must pair one-to-one with a pre-existing unpatched finding by shifted location or snippet).
 */
export function verifyShiftedFixesOnFile(
  beforeFindings: readonly FindingDraft[],
  afterFindings: readonly FindingDraft[],
  edits: readonly ShiftedFixSpan[],
  parseError?: string,
): { ok: true } | { ok: false; reason: string; failedFindingIds?: string[] } {
  if (parseError) {
    return { ok: false, reason: `Source parse error after patch: ${parseError}` };
  }
  if (edits.length === 0) return { ok: true };

  const targetFile = edits[0]!.finding.file;
  const failedIds: string[] = [];

  // Identify which pre-existing findings in `beforeFindings` correspond to the targeted edits.
  const targetedBeforeIndices = new Set<number>();
  for (const edit of edits) {
    const candidates = beforeFindings
      .map((bf, idx) => ({ bf, idx }))
      .filter(
        ({ bf, idx }) =>
          !targetedBeforeIndices.has(idx) &&
          bf.detectorId === edit.finding.vuln_type &&
          overlaps(
            bf.lineStart,
            bf.lineEnd,
            edit.origStart - REGION_MARGIN_LINES,
            edit.origEnd + REGION_MARGIN_LINES,
          ),
      )
      .sort(
        (a, b) =>
          Math.abs(a.bf.lineStart - edit.origStart) - Math.abs(b.bf.lineStart - edit.origStart),
      );
    if (candidates[0]) targetedBeforeIndices.add(candidates[0].idx);
  }

  // Check each edit's shifted region: count of `vuln_type` in that region must strictly decrease
  // by at least the number of targeted edits overlapping that region.
  for (const edit of edits) {
    const vulnType = edit.finding.vuln_type;
    const winBeforeStart = Math.max(1, edit.origStart - REGION_MARGIN_LINES);
    const winBeforeEnd = edit.origEnd + REGION_MARGIN_LINES;
    const winAfterStart = Math.max(1, edit.shiftedStart - REGION_MARGIN_LINES);
    const winAfterEnd = Math.max(winAfterStart, edit.shiftedEnd + REGION_MARGIN_LINES);

    const beforeInRegion = beforeFindings.filter(
      (f) =>
        f.detectorId === vulnType &&
        overlaps(f.lineStart, f.lineEnd, winBeforeStart, winBeforeEnd),
    ).length;

    const editsInRegion = edits.filter(
      (e) =>
        e.finding.vuln_type === vulnType &&
        overlaps(e.origStart, e.origEnd, winBeforeStart, winBeforeEnd),
    ).length;

    const afterInRegion = afterFindings.filter(
      (f) =>
        f.detectorId === vulnType &&
        overlaps(f.lineStart, f.lineEnd, winAfterStart, winAfterEnd),
    );

    const expectedMaxRemaining = Math.max(0, beforeInRegion - editsInRegion);
    if (afterInRegion.length > expectedMaxRemaining) {
      failedIds.push(edit.finding.id);
    }
  }

  if (failedIds.length > 0) {
    const firstEdit = edits.find((e) => failedIds.includes(e.finding.id)) ?? edits[0]!;
    const persisting = afterFindings.find(
      (f) =>
        f.detectorId === firstEdit.finding.vuln_type &&
        overlaps(
          f.lineStart,
          f.lineEnd,
          Math.max(1, firstEdit.shiftedStart - REGION_MARGIN_LINES),
          firstEdit.shiftedEnd + REGION_MARGIN_LINES,
        ),
    );
    return {
      ok: false,
      failedFindingIds: failedIds,
      reason:
        `WebGuard still detects ${firstEdit.finding.vuln_type} in ${targetFile}` +
        (persisting
          ? ` near line ${persisting.lineStart} (${persisting.evidence[0] ?? 'persisting'})`
          : ''),
    };
  }

  // Ensure NO new findings appeared anywhere in `targetFile`.
  // Remaining allowed pool = all `beforeFindings` that were NOT targeted by `edits`.
  const untargetedPool = beforeFindings
    .map((bf, idx) => ({
      bf,
      idx,
      expectedLine: shiftLineByEdits(bf.lineStart, edits),
      normSnippet: normalizeCode(bf.snippet),
    }))
    .filter(({ idx }) => !targetedBeforeIndices.has(idx));

  const usedPool = new Set<number>();
  for (const af of afterFindings) {
    const afNorm = normalizeCode(af.snippet);
    // Match by same detectorId + (identical normalized snippet OR shifted line within ±5).
    const match = untargetedPool
      .filter(
        (p) =>
          !usedPool.has(p.idx) &&
          p.bf.detectorId === af.detectorId &&
          ((afNorm !== '' && p.normSnippet === afNorm) ||
            Math.abs(p.expectedLine - af.lineStart) <= 5),
      )
      .sort(
        (a, b) =>
          Math.abs(a.expectedLine - af.lineStart) - Math.abs(b.expectedLine - af.lineStart),
      )[0];

    if (!match) {
      return {
        ok: false,
        reason: `Patch introduced a new WebGuard finding (${af.detectorId}) in ${targetFile} at line ${af.lineStart}: ${af.evidence[0] ?? af.explanation}`,
      };
    }
    usedPool.add(match.idx);
  }

  return { ok: true };
}

/** Convenience wrapper for verifying a single LLM patch on `targetFinding`. */
export function verifyFileFindingsAfterPatch(
  beforeFindings: readonly FindingDraft[],
  afterFindings: readonly FindingDraft[],
  targetFinding: NormalizedAutoFixFinding,
  parseError?: string,
  lineDelta = 0,
): { ok: true } | { ok: false; reason: string } {
  return verifyShiftedFixesOnFile(
    beforeFindings,
    afterFindings,
    [
      {
        finding: targetFinding,
        origStart: targetFinding.line,
        origEnd: targetFinding.lineEnd,
        shiftedStart: targetFinding.line,
        shiftedEnd: Math.max(targetFinding.line, targetFinding.lineEnd + lineDelta),
        lineDelta,
      },
    ],
    parseError,
  );
}
