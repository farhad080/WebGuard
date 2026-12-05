import {
  createDefaultParserRegistry,
  detectLanguage,
  walk,
  type AstNode,
} from '@webguard/analysis';
import { redactSecretLiteralsInLine, redactSecretValue } from './diff-hunks.js';

export interface ExtractedCodeBlock {
  /** 1-based start line in the file (inclusive). */
  startLine: number;
  /** 1-based end line in the file (inclusive). */
  endLine: number;
  /** Exact text of lines `startLine..endLine`. */
  code: string;
  /** Original line separator (`\r\n` or `\n`). */
  eol: '\r\n' | '\n';
}

const MAX_ENCLOSING_FN_LINES = 80;

function splitLines(text: string): {
  lines: string[];
  eol: '\r\n' | '\n';
  trailingNewline: boolean;
} {
  const eol: '\r\n' | '\n' = text.includes('\r\n') ? '\r\n' : '\n';
  const normalized = text.replace(/\r\n/g, '\n');
  const trailingNewline = normalized.endsWith('\n');
  const rawLines = normalized.split('\n');
  if (trailingNewline) rawLines.pop();
  return { lines: rawLines, eol, trailingNewline };
}

/**
 * Extracts ONLY the affected function or tight code block (plus `contextLines` surrounding
 * lines) for a finding so the entire project is never sent to the LLM.
 */
export function extractAffectedCodeBlock(
  filePath: string,
  fileContent: string,
  lineStart: number,
  lineEnd: number,
  contextLines = 10,
): ExtractedCodeBlock {
  const { lines, eol } = splitLines(fileContent);
  const total = Math.max(1, lines.length);
  const clampedStart = Math.max(1, Math.min(total, lineStart));
  const clampedEnd = Math.max(clampedStart, Math.min(total, lineEnd));

  let coreStart = clampedStart;
  let coreEnd = clampedEnd;
  let pad = contextLines;

  // For JS/TS files, prefer the innermost enclosing function/handler if reasonably compact.
  const lang = detectLanguage(filePath);
  if (lang === 'javascript' || lang === 'typescript') {
    const registry = createDefaultParserRegistry();
    if (registry.supports(lang)) {
      const parsed = registry.parse({ path: filePath, language: lang, sourceText: fileContent });
      if (parsed.ast) {
        let bestFn: AstNode | undefined;
        for (const node of walk(parsed)) {
          if (
            node.type === 'Function' &&
            node.loc.startLine <= clampedStart &&
            node.loc.endLine >= clampedEnd
          ) {
            const span = node.loc.endLine - node.loc.startLine + 1;
            if (span <= MAX_ENCLOSING_FN_LINES) {
              const bestSpan = bestFn ? bestFn.loc.endLine - bestFn.loc.startLine + 1 : Infinity;
              if (span <= bestSpan) bestFn = node;
            }
          }
        }
        if (bestFn) {
          // Include the statement/route registration line if the function is a callback argument
          // (e.g. `app.get('/search', (req, res) => { ... })`). Keep exact AST boundaries (pad = 0)
          // so neighboring functions' closing braces are never pulled into the block.
          const parentCall = bestFn.parent?.type === 'Call' ? bestFn.parent : undefined;
          coreStart = parentCall
            ? Math.min(parentCall.loc.startLine, bestFn.loc.startLine)
            : bestFn.loc.startLine;
          coreEnd = parentCall
            ? Math.max(parentCall.loc.endLine, bestFn.loc.endLine)
            : bestFn.loc.endLine;
          pad = 0;
        }
      }
    }
  }

  const startLine = Math.max(1, coreStart - pad);
  const endLine = Math.min(total, coreEnd + pad);
  const code = lines.slice(startLine - 1, endLine).join(eol);

  return { startLine, endLine, code, eol };
}

/**
 * Splices `replacementCode` over `block.startLine..block.endLine`, preserving untouched lines
 * above and below as well as the file's original newline convention.
 */
export function applyBlockReplacement(
  fileContent: string,
  block: ExtractedCodeBlock,
  replacementCode: string,
): string {
  const { lines, eol, trailingNewline } = splitLines(fileContent);
  const normalizedReplacement = replacementCode.replace(/\r\n/g, '\n').replace(/\n$/, '');
  const replacementLines = normalizedReplacement === '' ? [] : normalizedReplacement.split('\n');

  const updated = [
    ...lines.slice(0, block.startLine - 1),
    ...replacementLines,
    ...lines.slice(block.endLine),
  ];
  return updated.join(eol) + (trailingNewline ? eol : '');
}

/**
 * Generates a compact unified diff (`--- a/path` / `+++ b/path`) between `beforeContent` and
 * `afterContent` for `WEBGUARD_FIX_REPORT.md` and the UI.
 */
export function createUnifiedDiff(
  filePath: string,
  beforeContent: string,
  afterContent: string,
  contextLines = 3,
): string {
  const a = beforeContent.replace(/\r\n/g, '\n').split('\n');
  const b = afterContent.replace(/\r\n/g, '\n').split('\n');
  if (a.at(-1) === '') a.pop();
  if (b.at(-1) === '') b.pop();

  let prefix = 0;
  while (prefix < a.length && prefix < b.length && a[prefix] === b[prefix]) {
    prefix++;
  }

  let suffix = 0;
  while (
    suffix < a.length - prefix &&
    suffix < b.length - prefix &&
    a[a.length - 1 - suffix] === b[b.length - 1 - suffix]
  ) {
    suffix++;
  }

  if (prefix === a.length && prefix === b.length) return '';

  const hunkStartA = Math.max(0, prefix - contextLines);
  const hunkEndA = Math.min(a.length, a.length - suffix + contextLines);
  const hunkStartB = Math.max(0, prefix - contextLines);
  const hunkEndB = Math.min(b.length, b.length - suffix + contextLines);

  const countA = hunkEndA - hunkStartA;
  const countB = hunkEndB - hunkStartB;

  const out: string[] = [
    `--- a/${filePath}`,
    `+++ b/${filePath}`,
    `@@ -${hunkStartA + 1},${countA} +${hunkStartB + 1},${countB} @@`,
  ];

  for (let i = hunkStartA; i < prefix; i++) {
    out.push(` ${a[i] ?? ''}`);
  }
  for (let i = prefix; i < a.length - suffix; i++) {
    out.push(`-${a[i] ?? ''}`);
  }
  for (let i = prefix; i < b.length - suffix; i++) {
    out.push(`+${b[i] ?? ''}`);
  }
  for (let i = a.length - suffix; i < hunkEndA; i++) {
    out.push(` ${a[i] ?? ''}`);
  }

  return out.join('\n');
}

const CREDENTIAL_KEY_RE =
  /(?:pass(?:word|wd|phrase)?|pwd|secret|api[_.-]?key|access[_.-]?key|private[_.-]?key|auth[_.-]?token|token|credentials?|signing[_.-]?key)/i;
const KNOWN_TOKEN_VALUE_RE =
  /^(?:(?:sk|rk)_live_[0-9A-Za-z]{12,}|(?:ghp|gho|ghu|ghs|ghr)_[0-9A-Za-z]{20,}|github_pat_[0-9A-Za-z_]{20,}|(?:AKIA|ASIA)[0-9A-Z]{12,}|AIza[0-9A-Za-z_-]{20,}|xox[baprs]-[0-9A-Za-z-]{10,}|SG\.[\w-]{10,}\.[\w-]{10,}|eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,})/;

/**
 * Redacts literal secret values on removed (`-`) lines — AND any adjacent credential literals on
 * surrounding context (` `) lines — of a unified diff so `WEBGUARD_FIX_REPORT.md` never exposes
 * a credential even when two secrets sit on adjacent lines.
 */
export function redactSecretsInDiff(diff: string): string {
  return diff
    .split('\n')
    .map((line) => {
      if (
        line.startsWith('---') ||
        line.startsWith('+++') ||
        line.startsWith('@@') ||
        line.startsWith('+')
      ) {
        return line;
      }

      if (line.startsWith('-')) {
        return `-${redactSecretLiteralsInLine(line.slice(1), true)}`;
      }

      // Context lines (` `): redact sibling credential properties or known secret token formats
      // while leaving benign context (`host: 'localhost'`) readable.
      if (line.startsWith(' ')) {
        return line.replace(
          /((['"]?)([A-Za-z_$][\w$.-]*)\2\s*(?::|=|=>)\s*)(['"`])((?:\\.|(?!\4)[^\\\r\n])*)\4/g,
          (match, prefix: string, _qKey: string, keyName: string, quote: string, val: string) => {
            if (val.includes('…[redacted,')) return match;
            if (CREDENTIAL_KEY_RE.test(keyName) || KNOWN_TOKEN_VALUE_RE.test(val)) {
              return `${prefix}${quote}${redactSecretValue(val)}${quote}`;
            }
            return match;
          },
        );
      }

      return line;
    })
    .join('\n');
}
