import { structuredPatch } from 'diff';
import type {
  FindingFixHunk,
  FindingFixHunkLine,
  FindingFixSideEffectItem,
  FindingFixSideEffects,
} from '@webguard/core';

const CREDENTIAL_KEY_RE =
  /(?:pass(?:word|wd|phrase)?|pwd|secret|api[_.-]?key|access[_.-]?key|private[_.-]?key|auth[_.-]?token|token|credentials?|signing[_.-]?key|client[_.-]?secret)/i;

const KNOWN_SECRET_TOKEN_RE =
  /^(?:(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{10,}|(?:ghp|gho|ghu|ghs|ghr)_[0-9A-Za-z]{20,}|github_pat_[0-9A-Za-z_]{20,}|(?:AKIA|ASIA)[0-9A-Z]{12,}|AIza[0-9A-Za-z_-]{20,}|xox[baprs]-[0-9A-Za-z-]{10,}|SG\.[\w-]{10,}\.[\w-]{10,}|eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,})/;

/**
 * Matches WebGuard's report/detector secret redaction format (`packages/analysis/.../shared.ts`):
 * `"password123"` (11 chars) -> `"pa…[redacted, 11 chars]"`,
 * `"AKIA2E0A..."` (20 chars) -> `"AKIA…[redacted, 20 chars]"`.
 */
export function redactSecretValue(value: string, keep = 4): string {
  const shown =
    value.length > 12 ? value.slice(0, keep) : value.slice(0, Math.min(2, value.length));
  return `${shown}…[redacted, ${value.length} chars]`;
}

/** Splits file content into 1-based lines without trailing synthetic empty line from final `\n`. */
export function splitFileLines(content: string): string[] {
  if (content === '') return [];
  const normalized = content.replace(/\r\n/g, '\n');
  const lines = normalized.split('\n');
  if (normalized.endsWith('\n')) lines.pop();
  return lines;
}

function isAlreadyRedacted(value: string): boolean {
  return value.includes('…[redacted,') || value === '[redacted]';
}

/**
 * Redacts literal secret values on a single source line using `"pa…[redacted, N chars]"`.
 * When `forceFlaggedLine` is true (the line was flagged by `A5-hardcoded-secrets`), any
 * non-empty string literal assigned on that line is redacted even if the variable name is custom.
 * Environment variable lookups (`process.env.PASSWORD`, `os.environ[...]`, `getenv(...)`) are
 * non-quoted expressions and are left untouched.
 */
export function redactSecretLiteralsInLine(line: string, forceFlaggedLine = false): string {
  // 1. Key/variable assignment: `password: "secret"`, `"password": "secret"`, `const KEY = 'secret'`, `$pwd = "secret"`
  const afterKv = line.replace(
    /((?:['"][A-Za-z_$][\w$.-]*['"]|\$?[A-Za-z_$][\w$]*)\s*(?::|=|=>)\s*)(['"`])((?:\\.|(?!\2)[^\\\r\n])*)\2/g,
    (match, prefix: string, quote: string, rawVal: string) => {
      if (rawVal.length === 0 || isAlreadyRedacted(rawVal)) return match;
      // Extract identifier name from prefix to check if it's a credential key
      const keyMatch = /(['"]?)(\$?[A-Za-z_$][\w$.-]*)\1\s*(?::|=|=>)\s*$/.exec(prefix);
      const keyName = keyMatch?.[2] ?? '';
      if (
        forceFlaggedLine ||
        CREDENTIAL_KEY_RE.test(keyName) ||
        KNOWN_SECRET_TOKEN_RE.test(rawVal)
      ) {
        return `${prefix}${quote}${redactSecretValue(rawVal)}${quote}`;
      }
      return match;
    },
  );
  if (afterKv !== line) return afterKv;

  // 2. `.env` style `PASSWORD=supersecret` (unquoted value, not empty and not `$VAR`)
  const envMatch = /^([ \t]*[A-Za-z_][A-Za-z0-9_]*[ \t]*=[ \t]*)([^'"`\s#][^\r\n#]*)$/.exec(line);
  if (envMatch) {
    const lhs = envMatch[1]!;
    const rhs = envMatch[2]!.trim();
    const keyName = lhs.replace(/[=\s]/g, '');
    if (
      rhs.length > 0 &&
      !rhs.startsWith('$') &&
      !isAlreadyRedacted(rhs) &&
      (forceFlaggedLine || CREDENTIAL_KEY_RE.test(keyName) || KNOWN_SECRET_TOKEN_RE.test(rhs))
    ) {
      return `${lhs}${redactSecretValue(rhs)}`;
    }
  }

  // 3. Standalone known token prefixes (`sk_live_...`, `ghp_...`, `AKIA...`) or flagged literal
  return line.replace(
    /(['"`])((?:\\.|(?!\1)[^\\\r\n]){4,})\1/g,
    (match, quote: string, rawVal: string) => {
      if (isAlreadyRedacted(rawVal)) return match;
      if (forceFlaggedLine || KNOWN_SECRET_TOKEN_RE.test(rawVal)) {
        return `${quote}${redactSecretValue(rawVal)}${quote}`;
      }
      return match;
    },
  );
}

export interface SecretFindingSpan {
  lineStart: number;
  lineEnd: number;
  snippet?: string;
}

/**
 * Produces browser-safe lines for a file (`originalLines` or `fixedLines`), ensuring no raw
 * credential value ever leaves the server while keeping `process.env.*` replacements intact.
 */
export function redactFileLinesForBrowser(
  content: string,
  flaggedSecretSpans: readonly SecretFindingSpan[] = [],
): string[] {
  const lines = splitFileLines(content);
  const flaggedLineNumbers = new Set<number>();
  for (const span of flaggedSecretSpans) {
    for (let l = span.lineStart; l <= span.lineEnd; l++) {
      flaggedLineNumbers.add(l);
    }
  }

  return lines.map((line, idx) => {
    const lineNo = idx + 1;
    return redactSecretLiteralsInLine(line, flaggedLineNumbers.has(lineNo));
  });
}

/**
 * Builds structured unified diff hunks on the server using `diff.structuredPatch` (`context = 3`).
 * Expects `originalLines` and `fixedLines` to already be secret-redacted so line texts and line
 * numbers match `originalLines` and `fixedLines` 1-for-1.
 */
export function buildStructuredDiffHunks(
  filePath: string,
  originalLines: readonly string[],
  fixedLines: readonly string[],
  contextLines = 3,
): FindingFixHunk[] {
  const oldText = originalLines.length > 0 ? `${originalLines.join('\n')}\n` : '';
  const newText = fixedLines.length > 0 ? `${fixedLines.join('\n')}\n` : '';
  if (oldText === newText) return [];

  const patch = structuredPatch(filePath, filePath, oldText, newText, '', '', {
    context: contextLines,
  });

  return patch.hunks.map((hunk) => {
    let oldCursor = hunk.oldStart;
    let newCursor = hunk.newStart;
    const lines: FindingFixHunkLine[] = [];

    for (const rawLine of hunk.lines) {
      if (rawLine.startsWith('\\')) continue;
      const marker = rawLine[0];
      const text = rawLine.slice(1);
      if (marker === '-') {
        lines.push({
          type: 'del',
          text,
          oldLine: oldCursor,
        });
        oldCursor++;
      } else if (marker === '+') {
        lines.push({
          type: 'add',
          text,
          newLine: newCursor,
        });
        newCursor++;
      } else {
        lines.push({
          type: 'context',
          text,
          oldLine: oldCursor,
          newLine: newCursor,
        });
        oldCursor++;
        newCursor++;
      }
    }

    return {
      oldStart: hunk.oldStart,
      oldCount: hunk.oldLines,
      newStart: hunk.newStart,
      newCount: hunk.newLines,
      lines,
    };
  });
}

/** Formats Unified Diff text (`--- a/file` / `+++ b/file`) from structured hunks. */
export function formatUnifiedDiffFromHunks(
  filePath: string,
  hunks: readonly FindingFixHunk[],
): string {
  if (hunks.length === 0) return '';
  const out: string[] = [`--- a/${filePath}`, `+++ b/${filePath}`];
  for (const h of hunks) {
    out.push(`@@ -${h.oldStart},${h.oldCount} +${h.newStart},${h.newCount} @@`);
    for (const l of h.lines) {
      const prefix = l.type === 'add' ? '+' : l.type === 'del' ? '-' : ' ';
      out.push(`${prefix}${l.text}`);
    }
  }
  return out.join('\n');
}

/** Converts stored side effects into user-facing `{ file, description }` entries. */
export function buildSideEffectItems(
  details?: FindingFixSideEffects,
): FindingFixSideEffectItem[] {
  if (!details) return [];
  const items: FindingFixSideEffectItem[] = [];

  for (const envVar of details.requiredEnvVars ?? []) {
    items.push({
      file: '.env.example',
      description: `Adds ${envVar}= to .env.example — set the ${envVar} environment variable before running the app.`,
    });
  }

  for (const dep of details.addedDependencies ?? []) {
    items.push({
      file: dep.manifest,
      description: `Adds ${dep.name}@${dep.version} — run ${dep.installCommand} before starting the app.`,
    });
  }

  return items;
}
