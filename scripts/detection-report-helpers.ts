import { readFileSync } from 'node:fs';
import path from 'node:path';

export const REPO_ROOT = path.resolve(import.meta.dirname, '..');
export const ANALYSIS_SRC = path.join(REPO_ROOT, 'packages', 'analysis', 'src');

export interface ExtractedSnippet {
  relPath: string;
  startLine: number;
  endLine: number;
  code: string;
}

const fileCache = new Map<string, string[]>();

export function readAnalysisLines(relPath: string): string[] {
  const cached = fileCache.get(relPath);
  if (cached) return cached;
  const fullPath = path.join(ANALYSIS_SRC, relPath);
  const lines = readFileSync(fullPath, 'utf8').replace(/\r\n/g, '\n').split('\n');
  fileCache.set(relPath, lines);
  return lines;
}

/**
 * Extracts a verbatim slice of a source file under `packages/analysis/src`
 * using unique start/end substring anchors, returning exact 1-based line numbers.
 */
export function extractByMarkers(
  relPath: string,
  startAnchor: string,
  endAnchor?: string,
): ExtractedSnippet {
  const lines = readAnalysisLines(relPath);
  const startIdx = lines.findIndex((l) => l.includes(startAnchor));
  if (startIdx < 0) {
    throw new Error(`Start anchor not found in ${relPath}: ${JSON.stringify(startAnchor)}`);
  }

  let endIdx = startIdx;
  if (endAnchor !== undefined) {
    endIdx = lines.findIndex((l, idx) => idx >= startIdx && l.includes(endAnchor));
    if (endIdx < 0) {
      throw new Error(
        `End anchor not found in ${relPath} after line ${startIdx + 1}: ${JSON.stringify(endAnchor)}`,
      );
    }
  }

  return {
    relPath: `packages/analysis/src/${relPath}`,
    startLine: startIdx + 1,
    endLine: endIdx + 1,
    code: lines.slice(startIdx, endIdx + 1).join('\n'),
  };
}

/** Extracts an exact 1-based line range verbatim from `packages/analysis/src`. */
export function extractLines(
  relPath: string,
  startLine: number,
  endLine: number,
): ExtractedSnippet {
  const lines = readAnalysisLines(relPath);
  if (startLine < 1 || endLine > lines.length || startLine > endLine) {
    throw new Error(
      `Invalid line range ${startLine}-${endLine} for ${relPath} (${lines.length} lines)`,
    );
  }
  return {
    relPath: `packages/analysis/src/${relPath}`,
    startLine,
    endLine,
    code: lines.slice(startLine - 1, endLine).join('\n'),
  };
}

/** Escapes HTML special characters so code snippets are never interpreted as HTML or scripts. */
export function escapeHtml(text: string): string {
  return text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/** Converts a heading string into a GitHub-Flavored Markdown anchor slug. */
export function slugify(text: string): string {
  return text
    .toLowerCase()
    .replace(/[^a-z0-9\s-]/g, '')
    .trim()
    .replace(/\s+/g, '-');
}

const HIGHLIGHT_KEYWORDS = new Set([
  'import',
  'from',
  'export',
  'const',
  'let',
  'var',
  'function',
  'return',
  'if',
  'else',
  'for',
  'of',
  'in',
  'while',
  'switch',
  'case',
  'break',
  'continue',
  'try',
  'catch',
  'throw',
  'new',
  'async',
  'await',
  'class',
  'extends',
  'implements',
  'interface',
  'type',
  'readonly',
  'true',
  'false',
  'null',
  'undefined',
  'def',
  'SELECT',
  'FROM',
  'WHERE',
  'INSERT',
  'UPDATE',
  'DELETE',
  'OR',
  'AND',
]);

/**
 * Lightweight, strictly-escaped syntax highlighter for HTML `<pre><code>` blocks.
 * Always escapes raw text first or per-token so `<script>` / HTML tags remain literal text.
 */
export function highlightCodeHtml(code: string, lang: string): string {
  if (!code) return '';
  if (lang === 'text' || lang === 'plain') return escapeHtml(code);

  // Tokenize comments, strings, regex literals, numbers, and identifiers/words safely.
  const tokenRe =
    /(\/\/[^\n]*|\/\*[\s\S]*?\*\/|#[^\n]*|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`|\b\d+(?:_\d+)*\b|\b[A-Za-z_][A-Za-z0-9_]*\b)/g;

  let out = '';
  let lastIndex = 0;
  for (const match of code.matchAll(tokenRe)) {
    const idx = match.index ?? 0;
    if (idx > lastIndex) {
      out += escapeHtml(code.slice(lastIndex, idx));
    }
    const tok = match[0];
    if (
      tok.startsWith('//') ||
      tok.startsWith('/*') ||
      (tok.startsWith('#') && lang === 'python')
    ) {
      out += `<span class="tok-com">${escapeHtml(tok)}</span>`;
    } else if (tok.startsWith('"') || tok.startsWith("'") || tok.startsWith('`')) {
      out += `<span class="tok-str">${escapeHtml(tok)}</span>`;
    } else if (/^\d/.test(tok)) {
      out += `<span class="tok-num">${escapeHtml(tok)}</span>`;
    } else if (HIGHLIGHT_KEYWORDS.has(tok)) {
      out += `<span class="tok-kw">${escapeHtml(tok)}</span>`;
    } else {
      out += escapeHtml(tok);
    }
    lastIndex = idx + tok.length;
  }
  if (lastIndex < code.length) {
    out += escapeHtml(code.slice(lastIndex));
  }
  return out;
}

/**
 * Minimal Markdown-to-HTML converter for controlled report prose (headings, paragraphs,
 * unordered/ordered lists, tables, blockquotes, inline code, bold, and links).
 * All fenced code blocks are rendered via `highlightCodeHtml` with full HTML escaping.
 */
export function markdownToHtmlBody(md: string): string {
  const lines = md.replace(/\r\n/g, '\n').split('\n');
  const out: string[] = [];
  let i = 0;

  const formatInline = (text: string): string => {
    // Split on inline code spans first so code content is escaped literally and not parsed as bold/links.
    const parts = text.split(/(`[^`]+`)/g);
    return parts
      .map((part) => {
        if (part.startsWith('`') && part.endsWith('`') && part.length >= 2) {
          return `<code>${escapeHtml(part.slice(1, -1))}</code>`;
        }
        let escaped = escapeHtml(part);
        // Markdown links [label](#anchor) or [label](url)
        escaped = escaped.replace(/\[([^\]]+)\]\(([^)]+)\)/g, '<a href="$2">$1</a>');
        // Bold **text**
        escaped = escaped.replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>');
        return escaped;
      })
      .join('');
  };

  while (i < lines.length) {
    const line = lines[i]!;

    // Fenced code block
    if (line.startsWith('```')) {
      const lang = line.slice(3).trim() || 'text';
      i++;
      const codeLines: string[] = [];
      while (i < lines.length && !lines[i]!.startsWith('```')) {
        codeLines.push(lines[i]!);
        i++;
      }
      i++; // skip closing ```
      const highlighted = highlightCodeHtml(codeLines.join('\n'), lang);
      out.push(
        `<pre class="code-block" data-lang="${escapeHtml(lang)}"><code class="language-${escapeHtml(lang)}">${highlighted}</code></pre>`,
      );
      continue;
    }

    // Blank line
    if (!line.trim()) {
      i++;
      continue;
    }

    // Horizontal rule
    if (/^---+$/.test(line.trim())) {
      out.push('<hr />');
      i++;
      continue;
    }

    // Heading with optional explicit {#id}
    const headingMatch = line.match(/^(#{1,4})\s+(.+)$/);
    if (headingMatch) {
      const level = headingMatch[1]!.length;
      let rawTitle = headingMatch[2]!.trim();
      let explicitId: string | undefined;
      const idMatch = rawTitle.match(/\s*\{#([a-z0-9-]+)\}$/i);
      if (idMatch) {
        explicitId = idMatch[1];
        rawTitle = rawTitle.slice(0, idMatch.index).trim();
      }
      const id = explicitId ?? slugify(rawTitle);
      out.push(`<h${level} id="${escapeHtml(id)}">${formatInline(rawTitle)}</h${level}>`);
      i++;
      continue;
    }

    // Blockquote
    if (line.startsWith('> ')) {
      const quoteLines: string[] = [];
      while (i < lines.length && lines[i]!.startsWith('> ')) {
        quoteLines.push(lines[i]!.slice(2));
        i++;
      }
      out.push(`<blockquote><p>${formatInline(quoteLines.join(' '))}</p></blockquote>`);
      continue;
    }

    // Markdown table
    if (
      line.trim().startsWith('|') &&
      i + 1 < lines.length &&
      /^\|\s*[-:]+/.test(lines[i + 1]!.trim())
    ) {
      const splitRow = (row: string) =>
        row
          .trim()
          .replace(/^\|/, '')
          .replace(/\|$/, '')
          .split('|')
          .map((c) => c.trim());
      const headers = splitRow(line);
      i += 2; // skip header + separator
      const rows: string[][] = [];
      while (i < lines.length && lines[i]!.trim().startsWith('|')) {
        rows.push(splitRow(lines[i]!));
        i++;
      }
      const thead = `<thead><tr>${headers.map((h) => `<th>${formatInline(h)}</th>`).join('')}</tr></thead>`;
      const tbody = `<tbody>${rows
        .map((r) => `<tr>${r.map((c) => `<td>${formatInline(c)}</td>`).join('')}</tr>`)
        .join('')}</tbody>`;
      out.push(`<div class="table-wrap"><table>${thead}${tbody}</table></div>`);
      continue;
    }

    // Unordered list
    if (/^[-*]\s+/.test(line)) {
      const items: string[] = [];
      while (i < lines.length && /^[-*]\s+/.test(lines[i]!)) {
        items.push(`<li>${formatInline(lines[i]!.replace(/^[-*]\s+/, ''))}</li>`);
        i++;
      }
      out.push(`<ul>${items.join('')}</ul>`);
      continue;
    }

    // Ordered list
    if (/^\d+\.\s+/.test(line)) {
      const items: string[] = [];
      while (i < lines.length && /^\d+\.\s+/.test(lines[i]!)) {
        items.push(`<li>${formatInline(lines[i]!.replace(/^\d+\.\s+/, ''))}</li>`);
        i++;
      }
      out.push(`<ol>${items.join('')}</ol>`);
      continue;
    }

    // Paragraph
    const paraLines: string[] = [];
    while (
      i < lines.length &&
      lines[i]!.trim() !== '' &&
      !lines[i]!.startsWith('```') &&
      !lines[i]!.startsWith('#') &&
      !lines[i]!.startsWith('> ') &&
      !/^[-*]\s+/.test(lines[i]!) &&
      !/^\d+\.\s+/.test(lines[i]!) &&
      !(
        lines[i]!.trim().startsWith('|') &&
        i + 1 < lines.length &&
        /^\|\s*[-:]+/.test(lines[i + 1]!.trim())
      )
    ) {
      paraLines.push(lines[i]!);
      i++;
    }
    out.push(`<p>${formatInline(paraLines.join(' '))}</p>`);
  }

  return out.join('\n');
}
