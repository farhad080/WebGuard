import type { FindingFixHunk } from '@webguard/core';
import { Fragment, useEffect, useMemo, useRef, useState } from 'react';
import { languageForPath } from '../../lib/findings';

export type CodePanelMode = 'original' | 'fixed' | 'diff';

type TokenKind = 'plain' | 'keyword' | 'string' | 'comment' | 'number';

interface CodeToken {
  kind: TokenKind;
  text: string;
}

const KEYWORDS = new Set([
  'async',
  'await',
  'break',
  'case',
  'catch',
  'class',
  'const',
  'continue',
  'def',
  'default',
  'delete',
  'do',
  'echo',
  'elif',
  'else',
  'export',
  'extends',
  'false',
  'finally',
  'for',
  'from',
  'function',
  'if',
  'import',
  'in',
  'instanceof',
  'interface',
  'let',
  'new',
  'None',
  'null',
  'of',
  'private',
  'protected',
  'public',
  ' readonly',
  'require',
  'return',
  'static',
  'switch',
  'throw',
  'True',
  'False',
  'true',
  'try',
  'type',
  'typeof',
  'undefined',
  'use',
  'var',
  'void',
  'while',
  'yield',
]);

const TOKEN_RE =
  /(\/\/.*$|#.*$|\/\*[\s\S]*?\*\/|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`|\b\d+(?:\.\d+)?\b|\b[A-Za-z_$][\w$]*\b)/gm;

/**
 * Tokenizes a single line of source code into plain text segments so React renders every piece
 * via text nodes (`<span>{tok.text}</span>`), NEVER `innerHTML` or `dangerouslySetInnerHTML`.
 */
export function tokenizeCodeLine(line: string, language: string): CodeToken[] {
  if (!line) return [{ kind: 'plain', text: '' }];
  if (language === 'plaintext') return [{ kind: 'plain', text: line }];

  const tokens: CodeToken[] = [];
  let cursor = 0;
  TOKEN_RE.lastIndex = 0;

  let match: RegExpExecArray | null;
  while ((match = TOKEN_RE.exec(line)) !== null) {
    const idx = match.index;
    const raw = match[0];
    if (idx > cursor) {
      tokens.push({ kind: 'plain', text: line.slice(cursor, idx) });
    }

    let kind: TokenKind = 'plain';
    if (
      raw.startsWith('//') ||
      raw.startsWith('/*') ||
      (raw.startsWith('#') && language !== 'html')
    ) {
      kind = 'comment';
    } else if (raw.startsWith('"') || raw.startsWith("'") || raw.startsWith('`')) {
      kind = 'string';
    } else if (/^\d/.test(raw)) {
      kind = 'number';
    } else if (KEYWORDS.has(raw)) {
      kind = 'keyword';
    }

    tokens.push({ kind, text: raw });
    cursor = idx + raw.length;
  }

  if (cursor < line.length) {
    tokens.push({ kind: 'plain', text: line.slice(cursor) });
  }

  return tokens;
}

function HighlightedText({ text, language }: { text: string; language: string }) {
  const tokens = useMemo(() => tokenizeCodeLine(text, language), [text, language]);
  return (
    <span className="code-line-text">
      {tokens.map((tok, i) =>
        tok.kind === 'plain' ? (
          <Fragment key={i}>{tok.text}</Fragment>
        ) : (
          <span key={i} className={`tok-${tok.kind}`}>
            {tok.text}
          </span>
        ),
      )}
    </span>
  );
}

/**
 * Computes a human-readable summary such as `"1 line changed, 1 line added in server.js"` from
 * the server-computed structured hunks.
 */
export function describeHunkSummary(filePath: string, hunks: readonly FindingFixHunk[]): string {
  let changed = 0;
  let added = 0;
  let removed = 0;

  for (const hunk of hunks) {
    let delRun = 0;
    let addRun = 0;
    const flush = () => {
      const paired = Math.min(delRun, addRun);
      changed += paired;
      added += addRun - paired;
      removed += delRun - paired;
      delRun = 0;
      addRun = 0;
    };

    for (const line of hunk.lines) {
      if (line.type === 'del') {
        delRun++;
      } else if (line.type === 'add') {
        addRun++;
      } else {
        flush();
      }
    }
    flush();
  }

  const parts: string[] = [];
  if (changed > 0) parts.push(`${changed} ${changed === 1 ? 'line' : 'lines'} changed`);
  if (added > 0) parts.push(`${added} ${added === 1 ? 'line' : 'lines'} added`);
  if (removed > 0) parts.push(`${removed} ${removed === 1 ? 'line' : 'lines'} removed`);

  const baseName = filePath.split('/').pop() || filePath;
  if (parts.length === 0) return `No line changes in ${baseName}`;
  return `${parts.join(', ')} in ${baseName}`;
}

interface CollapsedGap {
  kind: 'gap';
  key: string;
  oldStart: number;
  newStart: number;
  count: number;
}

interface DiffLineEntry {
  kind: 'line';
  key: string;
  type: 'context' | 'add' | 'del';
  text: string;
  oldLine?: number;
  newLine?: number;
  isFirstChange: boolean;
}

type DiffRenderItem = CollapsedGap | DiffLineEntry;

function buildDiffRenderItems(
  originalLines: readonly string[],
  hunks: readonly FindingFixHunk[],
): DiffRenderItem[] {
  if (hunks.length === 0) {
    if (originalLines.length === 0) return [];
    return [
      {
        kind: 'gap',
        key: `gap-1-${originalLines.length}`,
        oldStart: 1,
        newStart: 1,
        count: originalLines.length,
      },
    ];
  }

  const items: DiffRenderItem[] = [];
  let prevOldEnd = 0;
  let prevNewEnd = 0;
  let markedFirstChange = false;

  for (let hIdx = 0; hIdx < hunks.length; hIdx++) {
    const hunk = hunks[hIdx]!;
    const gapOldStart = prevOldEnd + 1;
    const gapCount = hunk.oldStart - gapOldStart;
    if (gapCount > 0) {
      items.push({
        kind: 'gap',
        key: `gap-${gapOldStart}-${hunk.oldStart - 1}`,
        oldStart: gapOldStart,
        newStart: prevNewEnd + 1,
        count: gapCount,
      });
    }

    for (let lIdx = 0; lIdx < hunk.lines.length; lIdx++) {
      const l = hunk.lines[lIdx]!;
      const isChange = l.type === 'add' || l.type === 'del';
      const isFirstChange = isChange && !markedFirstChange;
      if (isFirstChange) markedFirstChange = true;
      items.push({
        kind: 'line',
        key: `hunk-${hIdx}-${lIdx}`,
        type: l.type,
        text: l.text,
        oldLine: l.oldLine,
        newLine: l.newLine,
        isFirstChange,
      });
    }

    prevOldEnd = hunk.oldStart + hunk.oldCount - 1;
    prevNewEnd = hunk.newStart + hunk.newCount - 1;
  }

  const tailOldStart = prevOldEnd + 1;
  const tailCount = originalLines.length - prevOldEnd;
  if (tailCount > 0) {
    items.push({
      kind: 'gap',
      key: `gap-${tailOldStart}-${originalLines.length}`,
      oldStart: tailOldStart,
      newStart: prevNewEnd + 1,
      count: tailCount,
    });
  }

  return items;
}

export interface SafeCodeLinesProps {
  path: string;
  mode: CodePanelMode;
  originalLines: readonly string[];
  fixedLines: readonly string[];
  hunks: readonly FindingFixHunk[];
  /** Highlighted vulnerable line start in `Original` view (1-based). */
  vulnStart?: number;
  /** Highlighted vulnerable line end in `Original` view (1-based). */
  vulnEnd?: number;
  /** Whether to highlight the vulnerable range in `Original` view. */
  highlightVulnerable?: boolean;
  /** Key that triggers auto-scrolling to the first changed line (or vulnerable line). */
  autoScrollTrigger?: string;
}

/**
 * Shared scroll container & XSS-safe syntax-highlighted code table for `Original`, `Fixed`, and
 * `Diff` modes. Keeps scroll position, line numbers, and token highlighting consistent across modes.
 */
export function SafeCodeLines({
  path,
  mode,
  originalLines,
  fixedLines,
  hunks,
  vulnStart,
  vulnEnd,
  highlightVulnerable = true,
  autoScrollTrigger,
}: SafeCodeLinesProps) {
  const scrollRef = useRef<HTMLDivElement | null>(null);
  const lastAutoScrollKey = useRef<string | undefined>(undefined);
  const [expandedGaps, setExpandedGaps] = useState<Set<string>>(() => new Set());
  const language = languageForPath(path);

  // Reset expanded diff gaps when hunks change
  useEffect(() => {
    setExpandedGaps(new Set());
  }, [hunks]);

  const addedNewLineSet = useMemo(() => {
    const set = new Set<number>();
    for (const h of hunks) {
      for (const l of h.lines) {
        if (l.type === 'add' && l.newLine !== undefined) {
          set.add(l.newLine);
        }
      }
    }
    return set;
  }, [hunks]);

  const firstAddedNewLine = useMemo(() => {
    let min: number | undefined;
    for (const n of addedNewLineSet) {
      if (min === undefined || n < min) min = n;
    }
    return min;
  }, [addedNewLineSet]);

  const diffItems = useMemo(
    () => buildDiffRenderItems(originalLines, hunks),
    [originalLines, hunks],
  );

  // Auto-scroll to the first changed line (or vulnerable line on initial mount) when trigger changes
  useEffect(() => {
    if (!autoScrollTrigger || lastAutoScrollKey.current === autoScrollTrigger) return;
    lastAutoScrollKey.current = autoScrollTrigger;
    const container = scrollRef.current;
    if (!container) return;

    const target =
      container.querySelector<HTMLElement>('[data-scroll-target="true"]') ??
      container.querySelector<HTMLElement>('.fix-line-del, .fix-line-add, .vuln-line');
    if (target && typeof target.scrollIntoView === 'function') {
      target.scrollIntoView({ block: 'center' });
    }
  }, [autoScrollTrigger, mode, hunks, originalLines.length, fixedLines.length]);

  const toggleGap = (gapKey: string) => {
    setExpandedGaps((prev) => {
      const next = new Set(prev);
      if (next.has(gapKey)) next.delete(gapKey);
      else next.add(gapKey);
      return next;
    });
  };

  const ariaLabel =
    mode === 'diff'
      ? `Unified diff of ${path}`
      : mode === 'fixed'
        ? `Fixed source of ${path}`
        : vulnStart !== undefined && highlightVulnerable
          ? `Source of ${path}, lines ${vulnStart} to ${vulnEnd ?? vulnStart} highlighted`
          : `Source of ${path}`;

  return (
    <div
      ref={scrollRef}
      className="code-panel-scroll mono"
      role="region"
      aria-label={ariaLabel}
      tabIndex={0}
      data-testid="code-panel-scroll"
      data-mode={mode}
    >
      <div className="code-lines-table" role="list">
        {mode === 'original' &&
          originalLines.map((text, idx) => {
            const lineNo = idx + 1;
            const isVuln =
              highlightVulnerable &&
              vulnStart !== undefined &&
              lineNo >= vulnStart &&
              lineNo <= (vulnEnd ?? vulnStart);
            const isFirstVuln = isVuln && lineNo === vulnStart;

            return (
              <div
                key={lineNo}
                role="listitem"
                className={`code-row ${isVuln ? 'vuln-line' : ''}`}
                data-line={lineNo}
                data-role={isVuln ? 'vulnerable' : undefined}
                data-scroll-target={isFirstVuln ? 'true' : undefined}
                aria-label={isVuln ? `Vulnerable line ${lineNo}: ${text.trim()}` : undefined}
              >
                <span className="code-ln" aria-hidden="true">
                  {lineNo}
                </span>
                <span className="code-marker" aria-hidden="true">
                  {isVuln ? '!' : ' '}
                </span>
                <HighlightedText text={text} language={language} />
              </div>
            );
          })}

        {mode === 'fixed' &&
          fixedLines.map((text, idx) => {
            const lineNo = idx + 1;
            const isAdded = addedNewLineSet.has(lineNo);
            const isFirstAdded = isAdded && lineNo === firstAddedNewLine;

            return (
              <div
                key={lineNo}
                role="listitem"
                className={`code-row ${isAdded ? 'fix-line-add' : ''}`}
                data-line={lineNo}
                data-marker={isAdded ? '+' : undefined}
                data-scroll-target={isFirstAdded ? 'true' : undefined}
                aria-label={isAdded ? `Added line ${lineNo}: ${text.trim()}` : undefined}
              >
                <span className="code-ln" aria-hidden="true">
                  {lineNo}
                </span>
                <span className="code-marker" aria-hidden="true">
                  {isAdded ? '+' : ' '}
                </span>
                <HighlightedText text={text} language={language} />
              </div>
            );
          })}

        {mode === 'diff' &&
          diffItems.map((item) => {
            if (item.kind === 'gap') {
              if (!expandedGaps.has(item.key)) {
                return (
                  <div key={item.key} role="listitem" className="code-row diff-gap-row">
                    <button
                      type="button"
                      className="diff-expand-btn"
                      onClick={() => toggleGap(item.key)}
                    >
                      Show {item.count} hidden {item.count === 1 ? 'line' : 'lines'}
                    </button>
                  </div>
                );
              }

              return Array.from({ length: item.count }, (_, offset) => {
                const oldLine = item.oldStart + offset;
                const newLine = item.newStart + offset;
                const text = originalLines[oldLine - 1] ?? '';
                return (
                  <div
                    key={`${item.key}-exp-${oldLine}`}
                    role="listitem"
                    className="code-row diff-ctx-row"
                    data-old-line={oldLine}
                    data-new-line={newLine}
                  >
                    <span className="code-ln code-ln-old" aria-hidden="true">
                      {oldLine}
                    </span>
                    <span className="code-ln code-ln-new" aria-hidden="true">
                      {newLine}
                    </span>
                    <span className="code-marker" aria-hidden="true">
                      {' '}
                    </span>
                    <HighlightedText text={text} language={language} />
                  </div>
                );
              });
            }

            const rowClass =
              item.type === 'add'
                ? 'fix-line-add'
                : item.type === 'del'
                  ? 'fix-line-del'
                  : 'diff-ctx-row';
            const marker = item.type === 'add' ? '+' : item.type === 'del' ? '-' : ' ';
            const lineAriaLabel =
              item.type === 'add'
                ? `Added line ${item.newLine}: ${item.text.trim()}`
                : item.type === 'del'
                  ? `Removed line ${item.oldLine}: ${item.text.trim()}`
                  : undefined;

            return (
              <div
                key={item.key}
                role="listitem"
                className={`code-row ${rowClass}`}
                data-old-line={item.oldLine}
                data-new-line={item.newLine}
                data-line={item.type === 'add' ? item.newLine : item.oldLine}
                data-marker={item.type === 'context' ? undefined : marker}
                data-scroll-target={item.isFirstChange ? 'true' : undefined}
                aria-label={lineAriaLabel}
              >
                <span className="code-ln code-ln-old" aria-hidden="true">
                  {item.oldLine ?? ''}
                </span>
                <span className="code-ln code-ln-new" aria-hidden="true">
                  {item.newLine ?? ''}
                </span>
                <span className="code-marker" aria-hidden="true">
                  {marker}
                </span>
                <HighlightedText text={item.text} language={language} />
              </div>
            );
          })}
      </div>
    </div>
  );
}
