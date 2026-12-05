import path from 'node:path';
import type { Scan } from '@prisma/client';
import { createDefaultDetectorRegistry, detectLanguage, scrubSecrets } from '@webguard/analysis';
import type { AiFixPrompt, AiPromptTool, Finding, Severity } from '@webguard/core';
import { readScanFile } from '../domain/scan-file.js';

/**
 * AI fix prompts: copy-ready instructions a developer pastes into an external AI coding agent.
 * They are assembled deterministically from what the scan stored: the finding, its
 * remediation (why / impact / steps / secure example), and the code around it from the scan's
 * extracted copy. WebGuard never calls an LLM for them.
 *
 * Secrets: the code context comes from readScanFile, which already replaces every line a
 * secrets finding flagged with that finding's redacted snippet. Every finished prompt then
 * goes through scrubSecrets (one place, every path), so no credential-looking value survives.
 */

/** Lines of code shown above and below the flagged range. */
export const CONTEXT_LINES = 4;
const MAX_CONTEXT_LINES = 60;

const SEVERITY_ORDER: Severity[] = ['critical', 'high', 'medium', 'low', 'info'];
const SEVERITY_LABEL: Record<Severity, string> = {
  critical: 'Critical',
  high: 'High',
  medium: 'Medium',
  low: 'Low',
  info: 'Info',
};

/** Detector id → its title and CWE (the CWE is the fallback for rows stored without one). */
let detectorInfo: Map<string, { title: string; cwe?: string }> | undefined;
function detectorOf(id: string) {
  detectorInfo ??= new Map(
    createDefaultDetectorRegistry()
      .list()
      .map((d) => [d.id, { title: d.title, cwe: d.cwe }]),
  );
  return detectorInfo.get(id);
}
function cweOf(f: Finding): string | null {
  return f.cwe ?? detectorOf(f.detectorId)?.cwe ?? null;
}
/** The issue's name ("SQL injection"); the remediation title names the fix instead. */
function issueOf(f: Finding): string {
  return detectorOf(f.detectorId)?.title ?? titleOf(f);
}

const titleOf = (f: Finding) =>
  f.remediation?.title ?? f.explanation.split('. ')[0] ?? f.explanation;
const linesOf = (f: Finding) =>
  f.lineEnd > f.lineStart ? `lines ${f.lineStart}–${f.lineEnd}` : `line ${f.lineStart}`;
const owaspLabel = (category: string) => {
  const m = /^(A\d\d):(\d{4})-(.+)$/.exec(category);
  return m ? `${m[1]}:${m[2]} ${m[3]}` : category;
};

const FENCE_LANG: Record<string, string> = {
  javascript: 'js',
  typescript: 'ts',
  python: 'python',
  php: 'php',
  ruby: 'ruby',
  java: 'java',
  go: 'go',
  csharp: 'csharp',
  html: 'html',
  css: 'css',
  json: 'json',
  yaml: 'yaml',
  toml: 'toml',
  xml: 'xml',
  sql: 'sql',
  shell: 'sh',
  dockerfile: 'dockerfile',
  terraform: 'hcl',
  markdown: 'md',
  vue: 'vue',
  svelte: 'svelte',
};
const fenceLang = (filePath: string) =>
  FENCE_LANG[detectLanguage(path.posix.basename(filePath)) ?? ''] ?? '';

/** A fence that the content can't close early (content containing ``` gets ````). */
function fence(code: string, lang = ''): string {
  const longest = Math.max(2, ...[...code.matchAll(/`+/g)].map((m) => m[0].length));
  const ticks = '`'.repeat(longest + 1);
  return `${ticks}${lang}\n${code.replace(/\n+$/, '')}\n${ticks}`;
}

/** How to check, by hand, that the exploit no longer works. */
const EXPLOIT_CHECK: Array<[RegExp, string]> = [
  [/^A1-/, "send a SQL metacharacter payload (e.g. `' OR '1'='1`) in the affected input and confirm it is treated as plain data: no extra rows, no SQL error"],
  [/^A2-/, 'send an operator object instead of a value (e.g. `{"$ne": null}`) and confirm it is rejected or matched literally'],
  [/^A3-/, 'send a template expression (e.g. `{{7*7}}` or `${7*7}`) and confirm it is rendered literally, not evaluated'],
  [/^A4-/, 'send `<script>alert(1)</script>` / `"><img src=x onerror=alert(1)>` and confirm the page shows it as text and no script runs'],
  [/^A5-/, 'confirm the value is read from the environment / a secret store, no longer appears anywhere in the source, and that the exposed credential has been rotated (it is still in git history)'],
  [/^A6-/, 'confirm new hashes / ciphertexts use the strong algorithm (e.g. bcrypt/argon2, AES-GCM) and that the weak one is no longer called'],
  [/^A7-/, 'request the sensitive file over HTTP and confirm it is no longer served (404/403)'],
  [/^A8-/, 'call the route without credentials and as a user who lacks the permission, and confirm both get 401/403'],
  [/^A9-/, 'send an extra privileged field (e.g. `"isAdmin": true` or `"role": "admin"`) and confirm it is ignored'],
  [/^A10-/, 'submit the state-changing request without a valid CSRF token and confirm it is rejected'],
  [/^A11-/, 'run `npm ls <package>` (or your package manager’s equivalent) and confirm only the fixed version is installed; `npm audit` should no longer report it'],
  [/^A12-/, 'check the running app’s response headers / configuration and confirm the insecure setting is gone'],
]; // prettier-ignore
function exploitCheck(detectorId: string): string {
  return (
    EXPLOIT_CHECK.find(([re]) => re.test(detectorId))?.[1] ??
    'try the attack described above and confirm it no longer succeeds'
  );
}

// ---------------------------------------------------------------------------
// Code context
// ---------------------------------------------------------------------------

export interface CodeContext {
  /** Numbered lines (flagged lines marked with ">"), or the stored snippet as a fallback. */
  text: string;
  /** Why the full file could not be used, if it couldn't. */
  note?: string;
}

/** Reads each file once per prompt (combined prompts often cite one file many times). */
export class FileCache {
  private readonly files = new Map<string, ReturnType<typeof readScanFile>>();
  constructor(private readonly scan: Scan) {}
  get(filePath: string) {
    let entry = this.files.get(filePath);
    if (!entry) {
      entry = readScanFile(this.scan, filePath);
      this.files.set(filePath, entry);
    }
    return entry;
  }
}

export async function codeContext(f: Finding, files: FileCache): Promise<CodeContext> {
  const fallback = (note: string): CodeContext => ({
    text: fence(f.snippet || '(no snippet stored)', fenceLang(f.filePath)),
    note,
  });
  const result = await files.get(f.filePath);
  if (!result.ok) {
    const reason =
      result.status === 404 ? result.error : 'The file could not be read from the scan.';
    return fallback(`${reason} Showing the snippet stored with the finding.`);
  }
  if (result.file.binary) return fallback('The file is binary. Showing the stored snippet.');

  const lines = result.file.content.split('\n');
  if (lines[lines.length - 1] === '') lines.pop();
  if (f.lineStart > lines.length) {
    return fallback('The flagged lines are past the part of the file WebGuard keeps.');
  }
  const from = Math.max(1, f.lineStart - CONTEXT_LINES);
  const to = Math.min(lines.length, f.lineEnd + CONTEXT_LINES, from + MAX_CONTEXT_LINES - 1);
  const width = String(to).length;
  const numbered = lines.slice(from - 1, to).map((line, i) => {
    const n = from + i;
    const mark = n >= f.lineStart && n <= f.lineEnd ? '>' : ' ';
    return `${mark} ${String(n).padStart(width)} | ${line}`;
  });
  return { text: fence(numbered.join('\n'), fenceLang(f.filePath)) };
}

// ---------------------------------------------------------------------------
// Prompt sections
// ---------------------------------------------------------------------------

function header(f: Finding, level: '#' | '###', index?: number): string {
  const cwe = cweOf(f);
  return [
    `${level} ${index !== undefined ? `${index}. ` : ''}${issueOf(f)} in \`${f.filePath}\``,
    '',
    ...(f.remediation ? [`- **Fix:** ${f.remediation.title}`] : []),
    `- **Severity:** ${SEVERITY_LABEL[f.severity]} (detector confidence ${Math.round(f.confidence * 100)}%)`,
    `- **OWASP Top 10:** ${owaspLabel(f.owaspCategory)}`,
    `- **CWE:** ${cwe ? `${cwe} (https://cwe.mitre.org/data/definitions/${cwe.replace(/^CWE-/, '')}.html)` : 'not mapped'}`,
    `- **Location:** \`${f.filePath}\`, ${linesOf(f)}`,
  ].join('\n');
}

function locationSection(f: Finding, ctx: CodeContext, level: string): string {
  return [
    `${level} Code`,
    '',
    `\`${f.filePath}\`, ${linesOf(f)} (flagged lines marked with \`>\`):`,
    '',
    ctx.text,
    ...(ctx.note ? ['', `_${ctx.note}_`] : []),
  ].join('\n');
}

function dangerSection(f: Finding, level: string): string {
  const r = f.remediation;
  const parts = [`${level} Why it's dangerous`, '', f.explanation];
  if (r?.why && r.why !== f.explanation) parts.push('', r.why);
  if (r?.impact) parts.push('', `**Impact:** ${r.impact}`);
  if (f.evidence.length > 0) {
    parts.push('', '**What WebGuard traced (source → sink):**', ...f.evidence.map((e) => `- ${e}`));
  }
  return parts.join('\n');
}

function fixSection(f: Finding, level: string): string {
  const r = f.remediation;
  if (!r) return [`${level} Secure fix approach`, '', f.fixSuggestion].join('\n');
  const ex = r.secureExample;
  const lang = FENCE_LANG[ex.language] ?? ex.language ?? '';
  const parts = [
    `${level} Secure fix approach`,
    '',
    ...r.steps.map((s, i) => `${i + 1}. ${s}`),
    '',
    `Example (${ex.contextualized ? 'rewritten from this code' : 'generic pattern; adapt it to this code'}):`,
    '',
    'Before (vulnerable):',
    '',
    fence(ex.before, lang),
    '',
    'After (secure):',
    '',
    fence(ex.after, lang),
  ];
  if (ex.note) parts.push('', `Note: ${ex.note}`);
  if (r.references.length > 0) {
    parts.push('', 'References:', ...r.references.map((ref) => `- ${ref.title}: ${ref.url}`));
  }
  return parts.join('\n');
}

const RULES = [
  'Fix only the issue(s) described here. Do not refactor, rename, reformat or "improve" unrelated code.',
  'Keep the existing behaviour unchanged for legitimate input: same routes, responses, and public interfaces.',
  'Change as little as possible: the smallest diff that removes the vulnerability.',
  'Follow the project’s existing style, conventions, and libraries. Do not add a dependency unless the fix requires it (and say why).',
  'Add or update a test that fails on the vulnerable code and passes on the fix (for example, the attack input is rejected or treated as data).',
  'Never put real secrets, keys or passwords in code, tests or comments. Use environment variables / the existing config mechanism.',
  'If something is ambiguous or the fix would change behaviour, stop and explain the trade-off instead of guessing.',
];

function rulesSection(level: string): string {
  return [`${level} Rules for this change`, '', ...RULES.map((r) => `- ${r}`)].join('\n');
}

function verifySection(findings: readonly Finding[], level: string): string {
  const checks = [...new Set(findings.map((f) => exploitCheck(f.detectorId)))];
  return [
    `${level} How to verify`,
    '',
    '1. Run the project’s test suite (including the new test) and make sure everything passes.',
    `2. Manually confirm the exploit no longer works: ${checks.length === 1 ? checks[0] : ''}`,
    ...(checks.length > 1 ? checks.map((c) => `   - ${c}`) : []),
    `3. Re-scan with WebGuard (upload a fresh ZIP of the project) and confirm ${
      findings.length === 1
        ? `the ${issueOf(findings[0]!)} finding at \`${findings[0]!.filePath}\` (${linesOf(findings[0]!)}) is gone`
        : 'these findings are gone'
    } and that no new findings appeared.`,
  ].join('\n');
}

// ---------------------------------------------------------------------------
// Tool wrappers: only the framing differs; the content above is identical.
// ---------------------------------------------------------------------------

interface Wrapper {
  intro: (files: string[]) => string;
  outro: (files: string[]) => string;
}

const fileList = (files: string[]) => files.map((f) => `\`${f}\``).join(', ');

const WRAPPERS: Record<AiPromptTool, Wrapper> = {
  generic: {
    intro: (files) =>
      `You are an AI coding agent working in this repository. A static security scan (WebGuard) found the vulnerability described below in ${fileList(files)}. Fix it following the rules, then verify.`,
    outro: () =>
      'When you are done, summarize the change: the files you edited, why the fix closes the vulnerability, and the test you added.',
  },
  'claude-code': {
    intro: (files) =>
      `Claude Code: you are working in this repository. A static security scan (WebGuard) found the vulnerability described below. Open ${fileList(files)}, read the surrounding code, and fix the issue directly in the repository. Plan briefly before editing.`,
    outro: () =>
      'Run the relevant tests yourself before finishing. Then summarize the diff, why it closes the vulnerability, and the test you added.',
  },
  cursor: {
    intro: (files) =>
      `Cursor (use Agent mode): a static security scan (WebGuard) found the vulnerability described below in ${fileList(files)}. Open the file(s), apply the fix in place across the codebase where needed, and keep the diff minimal.`,
    outro: () =>
      'Run the tests in the terminal before finishing, then summarize the changes and the test you added.',
  },
  copilot: {
    intro: (files) =>
      `GitHub Copilot: with ${fileList(files)} open in the editor (reference it with #file if you are in Copilot Chat), propose an inline edit that fixes the vulnerability described below. A static security scan (WebGuard) reported it.`,
    outro: () =>
      'Show the edit as a diff I can accept, plus the test to add, and explain in one or two sentences why it is safe.',
  },
  chatgpt: {
    intro: (files) =>
      `ChatGPT: a static security scan (WebGuard) found the vulnerability described below. You can't see my repository, so I will paste the full current contents of ${fileList(files)} after this prompt. Use it to write the fix.`,
    outro: (files) =>
      `Reply with the complete corrected version of ${fileList(files)} (or a unified diff), plus the test to add. Do not change anything unrelated.\n\n` +
      // The user pastes the raw file into a third-party chat: WebGuard can't redact that part.
      `_Before pasting: replace any real secrets in the file (keys, passwords, tokens) with placeholders. WebGuard redacted them in this prompt, but not in your copy of the file._\n\n` +
      `--- Paste the full contents of ${fileList(files)} below this line ---`,
  },
};

function wrap(tool: AiPromptTool, files: string[], body: string): string {
  const w = WRAPPERS[tool];
  const note =
    '_This prompt was generated by WebGuard from its scan results for you to paste into an AI coding agent. WebGuard does not run it. Secret values in it are redacted._';
  // Single, central redaction point for every prompt path.
  // The tool's closing instructions come last (ChatGPT's ends with "paste the file below").
  return scrubSecrets([w.intro(files), '', body, '', note, '', w.outro(files)].join('\n'));
}

// ---------------------------------------------------------------------------
// Builders
// ---------------------------------------------------------------------------

export class AiFixPromptService {
  constructor(
    private readonly scan: Scan,
    private readonly maxFindings: number,
  ) {}

  /** One finding. */
  async forFinding(f: Finding, tool: AiPromptTool): Promise<AiFixPrompt> {
    const files = new FileCache(this.scan);
    const ctx = await codeContext(f, files);
    const body = [
      header(f, '#'),
      locationSection(f, ctx, '##'),
      dangerSection(f, '##'),
      fixSection(f, '##'),
      rulesSection('##'),
      verifySection([f], '##'),
    ].join('\n\n');
    return {
      tool,
      scope: 'finding',
      title: `Fix ${issueOf(f)} in ${f.filePath} (${linesOf(f)})`,
      prompt: wrap(tool, [f.filePath], body),
      totalFindings: 1,
      includedFindings: 1,
      truncated: false,
    };
  }

  /** Several findings (one file, or one severity band), most severe first, capped. */
  async combined(
    findings: readonly Finding[],
    tool: AiPromptTool,
    scope: 'file' | 'severity',
    heading: string,
  ): Promise<AiFixPrompt> {
    const sorted = [...findings].sort(
      (a, b) =>
        SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity) ||
        a.filePath.localeCompare(b.filePath) ||
        a.lineStart - b.lineStart,
    );
    const included = sorted.slice(0, this.maxFindings);
    const truncated = sorted.length > included.length;
    const files = new FileCache(this.scan);
    const fileNames = [...new Set(included.map((f) => f.filePath))];

    const sections: string[] = [];
    for (const [i, f] of included.entries()) {
      const ctx = await codeContext(f, files);
      sections.push(
        [
          header(f, '###', i + 1),
          locationSection(f, ctx, '####'),
          dangerSection(f, '####'),
          fixSection(f, '####'),
        ].join('\n\n'),
      );
    }

    const overview = [
      `# ${heading}`,
      '',
      `${included.length} ${included.length === 1 ? 'issue' : 'issues'} below, most severe first. Fix each one; they are independent unless they touch the same code.`,
      ...(truncated
        ? [
            '',
            `**Note:** this prompt includes ${included.length} of ${sorted.length} matching findings (the cap is MAX_PROMPT_FINDINGS = ${this.maxFindings}). Fix these, re-scan, then generate a new prompt for the rest.`,
          ]
        : []),
      '',
      'Issues:',
      ...included.map(
        (f, i) =>
          `${i + 1}. [${SEVERITY_LABEL[f.severity]}] ${issueOf(f)}: ${titleOf(f)} (\`${f.filePath}\`, ${linesOf(f)})`,
      ),
    ].join('\n');

    const body = [overview, ...sections, rulesSection('##'), verifySection(included, '##')].join(
      '\n\n',
    );

    return {
      tool,
      scope,
      title: heading,
      prompt: wrap(tool, fileNames, body),
      totalFindings: sorted.length,
      includedFindings: included.length,
      truncated,
    };
  }
}

export const PROMPT_TOOLS = Object.keys(WRAPPERS) as AiPromptTool[];

export function parsePromptTool(raw: unknown): AiPromptTool | null {
  if (raw === undefined || raw === '') return 'generic';
  return typeof raw === 'string' && Object.hasOwn(WRAPPERS, raw) ? (raw as AiPromptTool) : null;
}
