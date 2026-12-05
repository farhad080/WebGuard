import { mkdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import {
  ADVISORY_SNAPSHOT,
  BINARY_EXTENSIONS,
  createDefaultDetectorRegistry,
  DEFAULT_IGNORED_DIRS,
  INFORMATIONAL_NOTES,
} from '@webguard/analysis';
import {
  DETECTOR_SECTIONS,
  GLOSSARY_TERMS,
  resolveDynamicPatterns,
  SHARED_FOUNDATIONS,
  type PatternSpec,
} from './detection-report-catalog.js';
import {
  escapeHtml,
  extractByMarkers,
  markdownToHtmlBody,
  REPO_ROOT,
} from './detection-report-helpers.js';

function renderPatternMd(p: PatternSpec, resolved: Record<string, string>): string[] {
  const lines: string[] = [];
  const extracted = extractByMarkers(p.relPath, p.startAnchor, p.endAnchor);

  lines.push(`#### ${p.id}: ${p.name}`);
  lines.push('');
  lines.push(
    `**Source:** [\`${extracted.relPath}\`](../${extracted.relPath}#L${extracted.startLine}-L${extracted.endLine}) (lines ${extracted.startLine}–${extracted.endLine})`,
  );
  lines.push('');
  lines.push('```typescript');
  lines.push(extracted.code);
  lines.push('```');
  lines.push('');

  if (p.resolvedNote) {
    lines.push(`**Dynamic Pattern Assembly:** ${p.resolvedNote}`);
    if (p.id === 'FOUND-2') {
      lines.push('');
      lines.push('Resolved effective regex:');
      lines.push('');
      lines.push('```text');
      lines.push(resolved.clientUrlResolved);
      lines.push('```');
    }
    lines.push('');
  }

  if (p.breakdown && p.breakdown.length > 0) {
    lines.push('**Pattern Breakdown:**');
    lines.push('');
    lines.push('| Piece / Token | What It Matches |');
    lines.push('| --- | --- |');
    for (const row of p.breakdown) {
      lines.push(`| \`${row.token.replace(/\|/g, '\\|')}\` | ${row.meaning} |`);
    }
    lines.push('');
  }

  lines.push(`**Why this pattern is used:** ${p.why}`);
  lines.push('');
  lines.push('**Detected (vulnerable) example:**');
  lines.push('');
  lines.push(`\`\`\`${p.detectedExample.lang}`);
  lines.push(p.detectedExample.code);
  lines.push('```');
  lines.push('');

  if (p.safeExample) {
    lines.push('**Not flagged (safe) example:**');
    lines.push('');
    lines.push(`\`\`\`${p.safeExample.lang}`);
    lines.push(p.safeExample.code);
    lines.push('```');
    lines.push('');
  }

  lines.push(`**Known limitations:** ${p.limitations}`);
  lines.push('');
  return lines;
}

export function buildReportMarkdown(): {
  markdown: string;
  detectorCount: number;
  patternCount: number;
} {
  const registry = createDefaultDetectorRegistry();
  const registered = registry.list();
  const registeredIds = new Set(registered.map((d) => d.id));
  const catalogById = new Map(DETECTOR_SECTIONS.map((s) => [s.detectorId, s]));

  for (const d of registered) {
    if (!catalogById.has(d.id)) {
      throw new Error(`Registered detector missing from catalog: ${d.id}`);
    }
  }
  for (const s of DETECTOR_SECTIONS) {
    if (!registeredIds.has(s.detectorId)) {
      throw new Error(`Catalog references unknown detector ID: ${s.detectorId}`);
    }
  }

  const resolved = resolveDynamicPatterns();
  const anchorErrors: string[] = [];
  for (const p of [...SHARED_FOUNDATIONS, ...DETECTOR_SECTIONS.flatMap((s) => s.patterns)]) {
    try {
      extractByMarkers(p.relPath, p.startAnchor, p.endAnchor);
    } catch (err) {
      anchorErrors.push(`${p.id} (${p.relPath}): ${(err as Error).message}`);
    }
  }
  if (anchorErrors.length > 0) {
    throw new Error(`Anchor validation failed:\n- ${anchorErrors.join('\n- ')}`);
  }

  const today = new Date().toISOString().slice(0, 10);
  const totalDetectorPatterns = DETECTOR_SECTIONS.reduce((sum, s) => sum + s.patterns.length, 0);
  const totalPatterns = SHARED_FOUNDATIONS.length + totalDetectorPatterns;

  const md: string[] = [];
  md.push('# WebGuard Security Scanner — Detection Methods Reference');
  md.push('');
  md.push(
    `**Generated:** ${today} | **Scanner Package:** \`@webguard/analysis\` | **Registered Detectors:** ${registered.length} | **Documented Pattern Rules:** ${totalPatterns} (${SHARED_FOUNDATIONS.length} shared + ${totalDetectorPatterns} detector-specific)`,
  );
  md.push('');
  md.push(
    '> This report documents the exact detection rules, regular expressions, AST visitors, taint flows, and configuration checks implemented in `@webguard/analysis`. It describes what WebGuard currently checks and its known static-analysis boundaries—no static scanner finds all vulnerabilities.',
  );
  md.push('');

  // Intro: 3 detection styles + 5 engine stages
  md.push('## Detection Styles Used by WebGuard {#detection-styles}');
  md.push('');
  md.push(
    'WebGuard combines three overarching static-analysis styles, executed across five internal `DetectionEngine` stages (`pattern` → `ast` → `dataflow` → `dependency` → `config`):',
  );
  md.push('');
  md.push(
    '1. **Pattern / Regex Matching (`pattern`)** — Line and source-text regular expressions, high-entropy string scoring, and vendor token prefixes (e.g. hardcoded secrets, `TODO`/`FIXME` comments, and multi-language fallback rules for Python, PHP, Java, Ruby, Go, C#, and HTML templates).',
  );
  md.push(
    '2. **AST / Structural & Taint Dataflow Checks (`ast`, `dataflow`)** — JavaScript/TypeScript files are parsed with `@babel/parser` into a normalized AST, tagged with source and sink markers (`tagFile()`), and traced intra-procedurally with `traceTaint()` so user input flowing into SQL, NoSQL, SSTI/eval, XSS, or ORM sinks is flagged while sanitized or parameterized flows are ignored.',
  );
  md.push(
    '3. **Dependency, Route-Model & Configuration Checks (`dependency`, `config`)** — Manifest/lockfile parsing against an offline advisory & EOL snapshot (`ADVISORY_SNAPSHOT`, `EOL_RULES`), Express/NestJS route & middleware table analysis (`buildRouteTable()`), and infrastructure/sensitive-file checks (`.env`, `.gitignore`, Dockerfile, Docker Compose, Terraform).',
  );
  md.push('');

  // Table of Contents
  md.push('## Table of Contents {#toc}');
  md.push('');
  md.push('- [Detection Styles Used by WebGuard](#detection-styles)');
  md.push('- [Summary Table](#summary-table)');
  md.push('- [Shared Detection Foundations](#shared-foundations)');
  for (const det of registered) {
    const sec = catalogById.get(det.id)!;
    md.push(`- [\`${det.id}\` — ${det.title}](#${sec.anchor})`);
  }
  md.push('- [How Detection Works End to End](#end-to-end)');
  md.push('- [Glossary of Regex and AST Terms](#glossary)');
  md.push('');

  // Summary Table
  md.push('## Summary Table {#summary-table}');
  md.push('');
  md.push(
    '| Rule ID | Vulnerability Name | OWASP Category | CWE | Severity | Patterns | Implementation File |',
  );
  md.push('| --- | --- | --- | --- | --- | ---: | --- |');
  for (const det of registered) {
    const sec = catalogById.get(det.id)!;
    md.push(
      `| [\`${det.id}\`](#${sec.anchor}) | ${det.title} | ${det.owasp} | ${sec.cwes} | ${sec.severities} | ${sec.patterns.length} | \`packages/analysis/src/${sec.file}\` |`,
    );
  }
  md.push('');

  // Shared Foundations
  md.push('## Shared Detection Foundations {#shared-foundations}');
  md.push('');
  md.push(
    'These shared AST, taint, route-table, and profiler rules run before or alongside individual detectors and supply the tags and models that detectors query.',
  );
  md.push('');
  for (const p of SHARED_FOUNDATIONS) {
    md.push(...renderPatternMd(p, resolved));
  }

  // Per-Detector Sections
  for (const det of registered) {
    const sec = catalogById.get(det.id)!;
    md.push('---');
    md.push('');
    md.push(`## ${det.id} — ${det.title} {#${sec.anchor}}`);
    md.push('');
    md.push(`- **Rule ID:** \`${det.id}\``);
    md.push(`- **OWASP Category:** \`${det.owasp}\``);
    md.push(`- **CWE:** ${sec.cwes}`);
    md.push(`- **Severity:** ${sec.severities}`);
    md.push(`- **Technique Stage:** \`${det.technique}\``);
    md.push(`- **Implementation:** \`packages/analysis/src/${sec.file}\``);
    md.push('');
    md.push(`### Overview`);
    md.push('');
    md.push(sec.overview);
    md.push('');
    md.push('### Detection Patterns');
    md.push('');
    for (const p of sec.patterns) {
      md.push(...renderPatternMd(p, resolved));
    }
    md.push('### Rule-Level Logic');
    md.push('');
    for (const item of sec.ruleLevelLogic) {
      md.push(`- ${item}`);
    }
    md.push('');
    md.push('### Coverage Gaps');
    md.push('');
    md.push(sec.coverageGaps);
    md.push('');
  }

  // Section 4: End-to-End Pipeline
  md.push('---');
  md.push('');
  md.push('## How Detection Works End to End {#end-to-end}');
  md.push('');
  md.push(
    '1. **File Discovery & Project Profiling (`ProfilerService`)** — Walks the extracted project directory while skipping `' +
      DEFAULT_IGNORED_DIRS.length +
      '` ignored directories (e.g. `node_modules`, `.git`, `dist`, `vendor`, `__pycache__`) and `' +
      BINARY_EXTENSIONS.size +
      '` binary extensions, detects languages (`javascript`, `typescript`, `python`, `php`, `java`, `ruby`, `go`, `csharp`, etc.), identifies manifests/lockfiles, and tags sensitive paths (`env`, `key-material`, `static-served`, `dockerfile`, `compose`, `terraform`).',
  );
  md.push(
    '2. **Parsing & AST Tagging (`BabelJsTsAdapter` + `tagFile`)** — JS/JSX/TS/TSX files are parsed with `@babel/parser` (`errorRecovery: true`) into a normalized AST (`AstNode`) using an explicit iterative stack. `tagFile()` annotates nodes with `source:http-input`, `source:client-url`, `source:user-profile`, `sink:dom-html`, `sink:code-exec`, and `sink:command-exec`.',
  );
  md.push(
    '3. **Rule Execution (`DetectionEngine`)** — Runs enabled detectors in fixed stage order (`pattern` → `ast` → `dataflow` → `dependency` → `config`) inside a `DetectionContext` that caps file reads (`5 MB`) and resolves project-relative snippets safely.',
  );
  md.push(
    '4. **Finding Normalization & Deduplication (`dedupeFindings`)** — Applies a 2-pass deduplication pipeline: Pass 1 merges findings with the same `(ruleId, filePath, lineStart)` and Pass 2 merges adjacent/overlapping findings of the same CWE/category on the same file, combining confidence via noisy-OR (`1 - Π(1 - c_i)`).',
  );
  md.push(
    '5. **UI Explanation Enrichment (`RemediationService`) & Informational Notes** — Each finding is enriched deterministically with a `templateId`, `why`, `impact`, numbered `steps`, `secureExample` (contextualized to the finding’s own AST code where possible, or optionally drafted by the configured LLM provider when enabled), and OWASP references. Additionally, `' +
      INFORMATIONAL_NOTES.length +
      '` `INFORMATIONAL_NOTES` entries capture non-vulnerability codebase observations, and `' +
      ADVISORY_SNAPSHOT.length +
      '` offline `ADVISORY_SNAPSHOT` entries (including CVEs and EOL packages) power dependency checks.',
  );
  md.push('');

  // Section 5: Glossary
  md.push('## Glossary of Regex and AST Terms {#glossary}');
  md.push('');
  md.push('| Term | Plain-English Meaning |');
  md.push('| --- | --- |');
  for (const g of GLOSSARY_TERMS) {
    md.push(`| **${g.term}** | ${g.definition} |`);
  }
  md.push('');

  return {
    markdown: md.join('\n'),
    detectorCount: registered.length,
    patternCount: totalPatterns,
  };
}

export function buildReportHtml(
  markdown: string,
  detectorCount: number,
  patternCount: number,
): string {
  const bodyHtml = markdownToHtmlBody(markdown);
  const today = new Date().toISOString().slice(0, 10);

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>WebGuard Detection Methods Reference</title>
  <style>
    :root {
      --bg: #ffffff;
      --fg: #1f2328;
      --muted: #59636e;
      --border: #d0d7de;
      --surface: #f6f8fa;
      --accent: #0969da;
      --code-bg: #f6f8fa;
      --tok-kw: #cf222e;
      --tok-str: #0a3069;
      --tok-com: #6e7781;
      --tok-num: #0550ae;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
      color: var(--fg);
      background: var(--bg);
      line-height: 1.6;
    }
    .container {
      max-width: 1020px;
      margin: 0 auto;
      padding: 32px 24px 64px;
    }
    .report-banner {
      border-bottom: 2px solid var(--border);
      padding-bottom: 12px;
      margin-bottom: 24px;
      display: flex;
      justify-content: space-between;
      align-items: center;
      flex-wrap: wrap;
      gap: 12px;
    }
    .badge {
      display: inline-block;
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 999px;
      padding: 2px 10px;
      font-size: 12px;
      color: var(--muted);
    }
    h1, h2, h3, h4 {
      color: var(--fg);
      margin-top: 1.5em;
      margin-bottom: 0.5em;
      line-height: 1.25;
      page-break-after: avoid;
    }
    h1 { font-size: 2rem; margin-top: 0; }
    h2 { font-size: 1.45rem; border-bottom: 1px solid var(--border); padding-bottom: 6px; }
    h3 { font-size: 1.15rem; }
    h4 { font-size: 1rem; color: var(--accent); }
    a { color: var(--accent); text-decoration: none; }
    a:hover { text-decoration: underline; }
    code {
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      font-size: 0.88em;
      background: var(--surface);
      padding: 1px 5px;
      border-radius: 4px;
    }
    pre.code-block {
      background: var(--code-bg);
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 12px 14px;
      overflow-x: auto;
      font-size: 12.5px;
      line-height: 1.45;
      page-break-inside: avoid;
    }
    pre.code-block code {
      background: transparent;
      padding: 0;
      font-size: inherit;
    }
    .tok-kw { color: var(--tok-kw); font-weight: 600; }
    .tok-str { color: var(--tok-str); }
    .tok-com { color: var(--tok-com); font-style: italic; }
    .tok-num { color: var(--tok-num); }
    blockquote {
      margin: 16px 0;
      padding: 8px 16px;
      border-left: 4px solid var(--accent);
      background: var(--surface);
      color: var(--muted);
    }
    .table-wrap { overflow-x: auto; margin: 14px 0; }
    table {
      width: 100%;
      border-collapse: collapse;
      font-size: 13.5px;
    }
    th, td {
      border: 1px solid var(--border);
      padding: 7px 10px;
      text-align: left;
      vertical-align: top;
    }
    th { background: var(--surface); font-weight: 600; }
    hr { border: 0; border-top: 1px solid var(--border); margin: 28px 0; }
    @media print {
      body { font-size: 11pt; }
      .container { max-width: 100%; padding: 0; }
      pre.code-block { white-space: pre-wrap; word-break: break-word; }
      a { color: #000; text-decoration: none; }
    }
  </style>
</head>
<body>
  <div class="container">
    <div class="report-banner">
      <span class="badge">WebGuard Static Analysis Reference</span>
      <span class="badge">${escapeHtml(String(detectorCount))} Detectors &middot; ${escapeHtml(String(patternCount))} Patterns &middot; ${escapeHtml(today)}</span>
    </div>
    ${bodyHtml}
  </div>
</body>
</html>
`;
}

export function generateReports(): {
  mdPath: string;
  htmlPath: string;
  detectorCount: number;
  patternCount: number;
} {
  const docsDir = path.join(REPO_ROOT, 'docs');
  mkdirSync(docsDir, { recursive: true });

  const { markdown, detectorCount, patternCount } = buildReportMarkdown();
  const html = buildReportHtml(markdown, detectorCount, patternCount);

  const mdPath = path.join(docsDir, 'DETECTION_METHODS.md');
  const htmlPath = path.join(docsDir, 'DETECTION_METHODS.html');

  writeFileSync(mdPath, markdown, 'utf8');
  writeFileSync(htmlPath, html, 'utf8');

  return { mdPath, htmlPath, detectorCount, patternCount };
}

// Run when executed directly as a script
const isMain =
  process.argv[1] && path.resolve(process.argv[1]) === path.resolve(import.meta.filename);
if (isMain) {
  const res = generateReports();
  console.log(
    `Generated ${res.mdPath} and ${res.htmlPath} (${res.detectorCount} detectors, ${res.patternCount} patterns).`,
  );
}
