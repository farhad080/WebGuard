import { createDefaultParserRegistry, detectLanguage, walk, type AstNode } from '@webguard/analysis';

export interface LineSpan {
  /** 1-based inclusive start line in the original file. */
  startLine: number;
  /** 1-based inclusive end line in the original file. */
  endLine: number;
}

export type ScopeGuardResult = { ok: true } | { ok: false; reason: string };

const MAX_ENCLOSING_FN_LINES = 120;

const ALLOWED_SECURITY_IMPORT_PACKAGES = new Set([
  'helmet',
  'escape-html',
  'dompurify',
  'isomorphic-dompurify',
  'sanitize-html',
  'xss',
  'argon2',
  'bcrypt',
  'bcryptjs',
  'sqlstring',
  'crypto',
  'node:crypto',
]);

function normalizeLines(text: string): string[] {
  const normalized = text.replace(/\r\n/g, '\n');
  const lines = normalized.split('\n');
  if (normalized.endsWith('\n')) lines.pop();
  return lines;
}

function findPhpOrBraceFunctionSpan(
  lines: readonly string[],
  lineStart: number,
  lineEnd: number,
): LineSpan | null {
  for (let i = Math.min(lineStart - 1, lines.length - 1); i >= 0; i--) {
    const line = lines[i] ?? '';
    if (/\bfunction\s+[A-Za-z_]\w*\s*\(/.test(line)) {
      let depth = 0;
      let sawOpen = false;
      for (let j = i; j < lines.length; j++) {
        for (const ch of lines[j] ?? '') {
          if (ch === '{') {
            depth++;
            sawOpen = true;
          } else if (ch === '}') {
            depth--;
            if (sawOpen && depth === 0) {
              if (j + 1 >= lineEnd) {
                return { startLine: i + 1, endLine: j + 1 };
              }
              return null;
            }
          }
        }
      }
      break;
    }
  }
  return null;
}

function findPythonDefSpan(
  lines: readonly string[],
  lineStart: number,
  lineEnd: number,
): LineSpan | null {
  for (let i = Math.min(lineStart - 1, lines.length - 1); i >= 0; i--) {
    const line = lines[i] ?? '';
    const m = /^(\s*)(?:async\s+)?def\s+[A-Za-z_]\w*\s*\(/.exec(line);
    if (!m) continue;
    const baseIndent = m[1]!.length;
    let end = i;
    for (let j = i + 1; j < lines.length; j++) {
      const cur = lines[j] ?? '';
      if (cur.trim() === '' || /^\s*#/.test(cur)) {
        if (j + 1 <= lineEnd) end = j;
        continue;
      }
      const indent = /^(\s*)/.exec(cur)?.[1]?.length ?? 0;
      if (indent <= baseIndent) break;
      end = j;
    }
    if (end + 1 >= lineEnd) {
      return { startLine: i + 1, endLine: end + 1 };
    }
    return null;
  }
  return null;
}

/**
 * Computes the strict line span (`startLine..endLine`, 1-based inclusive) that a per-finding
 * patch is allowed to edit: the innermost enclosing function/route-handler AST node, or the
 * minimal enclosing top-level statement when the finding is outside any function.
 */
export function computeFindingEnclosingSpan(
  filePath: string,
  fileContent: string,
  lineStart: number,
  lineEnd: number,
): LineSpan {
  const lines = normalizeLines(fileContent);
  const total = Math.max(1, lines.length);
  const clampedStart = Math.max(1, Math.min(total, lineStart));
  const clampedEnd = Math.max(clampedStart, Math.min(total, lineEnd));

  const lang = detectLanguage(filePath);
  if (lang === 'javascript' || lang === 'typescript') {
    const registry = createDefaultParserRegistry();
    if (registry.supports(lang)) {
      const parsed = registry.parse({ path: filePath, language: lang, sourceText: fileContent });
      if (parsed.ast) {
        let bestFn: AstNode | undefined;
        let smallestTopStmt: AstNode | undefined;

        for (const node of walk(parsed)) {
          if (node.loc.startLine > clampedStart || node.loc.endLine < clampedEnd) continue;
          const span = node.loc.endLine - node.loc.startLine + 1;

          if (node.type === 'Function' && span <= MAX_ENCLOSING_FN_LINES) {
            const bestSpan = bestFn ? bestFn.loc.endLine - bestFn.loc.startLine + 1 : Infinity;
            if (span <= bestSpan) bestFn = node;
          }

          if (node.parent === parsed.ast && node !== parsed.ast) {
            const bestTop = smallestTopStmt
              ? smallestTopStmt.loc.endLine - smallestTopStmt.loc.startLine + 1
              : Infinity;
            if (span < bestTop) smallestTopStmt = node;
          }
        }

        if (bestFn) {
          const parent = bestFn.parent;
          if (parent?.type === 'Call' || parent?.type === 'Assignment') {
            return {
              startLine: Math.min(parent.loc.startLine, bestFn.loc.startLine),
              endLine: Math.max(parent.loc.endLine, bestFn.loc.endLine),
            };
          }
          return { startLine: bestFn.loc.startLine, endLine: bestFn.loc.endLine };
        }

        if (smallestTopStmt) {
          return {
            startLine: smallestTopStmt.loc.startLine,
            endLine: smallestTopStmt.loc.endLine,
          };
        }
      }
    }
  }

  if (filePath.toLowerCase().endsWith('.php')) {
    const phpSpan = findPhpOrBraceFunctionSpan(lines, clampedStart, clampedEnd);
    if (phpSpan) return phpSpan;
  }

  if (filePath.toLowerCase().endsWith('.py')) {
    const pySpan = findPythonDefSpan(lines, clampedStart, clampedEnd);
    if (pySpan) return pySpan;
  }

  return { startLine: clampedStart, endLine: clampedEnd };
}

function isAllowedTopImportLine(line: string, vulnType: string): boolean {
  if (
    vulnType !== 'A12-security-misconfig' &&
    vulnType !== 'A4-xss' &&
    vulnType !== 'A6-weak-crypto' &&
    vulnType !== 'A1-sql-injection'
  ) {
    return false;
  }
  const trimmed = line.trim();
  const cjs =
    /^(?:const|let|var)\s+[A-Za-z_$][\w$]*\s*=\s*require\(\s*(['"])([^'"\r\n]+)\1\s*\)\s*;?$/.exec(
      trimmed,
    );
  if (cjs && ALLOWED_SECURITY_IMPORT_PACKAGES.has(cjs[2]!)) return true;

  const esm =
    /^import\s+(?:\*\s+as\s+[A-Za-z_$][\w$]*|[A-Za-z_$][\w$]*|\{[^}]+\})\s+from\s+(['"])([^'"\r\n]+)\1\s*;?$/.exec(
      trimmed,
    );
  if (esm && ALLOWED_SECURITY_IMPORT_PACKAGES.has(esm[2]!)) return true;

  return false;
}

/**
 * Strips ONLY newly inserted vetted-security-package `require`/`import` lines in the top header
 * (lines 1..25) so adding `const helmet = require('helmet');` for `A12-security-misconfig` is
 * permitted as an explicit side effect while any other edit outside `enclosingSpan` is caught.
 */
function stripAllowedInsertedImports(
  origLines: readonly string[],
  newLines: readonly string[],
  enclosingStartLine: number,
  vulnType: string,
): string[] {
  const maxHeaderIdx = Math.min(newLines.length, Math.max(enclosingStartLine, 25));
  const out: string[] = [];
  let origIdx = 0;

  for (let newIdx = 0; newIdx < newLines.length; newIdx++) {
    const nl = newLines[newIdx]!;
    if (origIdx < origLines.length && nl === origLines[origIdx]) {
      out.push(nl);
      origIdx++;
      continue;
    }
    if (newIdx < maxHeaderIdx && isAllowedTopImportLine(nl, vulnType)) {
      // Skip this pure inserted vetted import line so remaining lines align 1:1 with `origLines`.
      continue;
    }
    out.push(nl);
  }
  return out;
}

function countTopLevelStatements(filePath: string, sourceText: string): number | null {
  const lang = detectLanguage(filePath);
  if (lang !== 'javascript' && lang !== 'typescript') return null;
  const registry = createDefaultParserRegistry();
  if (!registry.supports(lang)) return null;
  const parsed = registry.parse({ path: filePath, language: lang, sourceText });
  if (!parsed.ast) return null;
  return parsed.ast.children.length;
}

/**
 * SCOPE GUARD: Diffs `afterFileContent` against `beforeFileContent` and rejects the patch if ANY
 * modified, inserted, or deleted line lies outside `enclosingSpan`, except explicitly allowed
 * vetted security imports per finding type. Also rejects patches that tack extra top-level
 * functions/routes onto an enclosing function replacement.
 */
export function verifyPatchScopeGuard(params: {
  filePath: string;
  vulnType: string;
  beforeFileContent: string;
  afterFileContent: string;
  enclosingSpan: LineSpan;
}): ScopeGuardResult {
  const { filePath, vulnType, beforeFileContent, afterFileContent, enclosingSpan } = params;

  const origLines = normalizeLines(beforeFileContent);
  const rawNewLines = normalizeLines(afterFileContent);
  const adjustedNewLines = stripAllowedInsertedImports(
    origLines,
    rawNewLines,
    enclosingSpan.startLine,
    vulnType,
  );

  let prefix = 0;
  while (
    prefix < origLines.length &&
    prefix < adjustedNewLines.length &&
    origLines[prefix] === adjustedNewLines[prefix]
  ) {
    prefix++;
  }

  let suffix = 0;
  while (
    suffix < origLines.length - prefix &&
    suffix < adjustedNewLines.length - prefix &&
    origLines[origLines.length - 1 - suffix] ===
      adjustedNewLines[adjustedNewLines.length - 1 - suffix]
  ) {
    suffix++;
  }

  const unchanged =
    prefix === origLines.length && origLines.length === adjustedNewLines.length;
  if (unchanged) {
    return { ok: false, reason: 'Patch made no changes to the source file' };
  }

  const firstChangedLine = prefix + 1;
  const lastChangedOrigLine = origLines.length - suffix;

  // Check leading boundary: no line strictly before `enclosingSpan.startLine` may change.
  if (firstChangedLine < enclosingSpan.startLine) {
    return {
      ok: false,
      reason: `Scope guard rejected patch: modified line ${firstChangedLine}, outside the finding's enclosing block (lines ${enclosingSpan.startLine}-${enclosingSpan.endLine})`,
    };
  }

  // Check trailing boundary: no line strictly after `enclosingSpan.endLine` may change.
  if (lastChangedOrigLine > enclosingSpan.endLine) {
    return {
      ok: false,
      reason: `Scope guard rejected patch: modified line ${lastChangedOrigLine}, outside the finding's enclosing block (lines ${enclosingSpan.startLine}-${enclosingSpan.endLine})`,
    };
  }

  // Pure insertion immediately after `enclosingSpan.endLine` (when suffix matched up to `endLine`
  // and extra lines were appended after `endLine`) is also outside the enclosing block!
  if (firstChangedLine > enclosingSpan.endLine) {
    return {
      ok: false,
      reason: `Scope guard rejected patch: inserted lines at line ${firstChangedLine}, outside the finding's enclosing block (lines ${enclosingSpan.startLine}-${enclosingSpan.endLine})`,
    };
  }

  // Guard against sneaking extra top-level statements/routes/functions alongside a single
  // enclosing function/route rewrite (except adding `app.use(helmet())` for A12).
  if (vulnType !== 'A12-security-misconfig') {
    const adjustedText = adjustedNewLines.join('\n');
    const beforeTopCount = countTopLevelStatements(filePath, beforeFileContent);
    const afterTopCount = countTopLevelStatements(filePath, adjustedText);
    if (
      beforeTopCount !== null &&
      afterTopCount !== null &&
      afterTopCount > beforeTopCount + 1
    ) {
      return {
        ok: false,
        reason: `Scope guard rejected patch: added ${afterTopCount - beforeTopCount} extra top-level statements outside the finding's scope`,
      };
    }
  }

  return { ok: true };
}
