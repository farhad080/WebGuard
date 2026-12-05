import type { AutoFixItemResult, AutoFixSummary } from '@webguard/core';

export const AUTOFIX_DISCLAIMER =
  'This archive is NOT guaranteed to be "100% vulnerability free". Repaired files are verified ' +
  "clean ONLY according to WebGuard's static analysis rules and language syntax checks. Static " +
  'rule-based scanners cannot catch every vulnerability class (such as business-logic flaws, ' +
  'authorization design errors, or runtime configuration issues). Review every diff and run your ' +
  'test suite before deploying.';

export interface ReportMarkdownInput {
  originalFilename: string;
  generatedAt: string;
  summary: AutoFixSummary;
}

function methodLabel(method: AutoFixItemResult['method'], model: string): string {
  if (method === 'deterministic-template') return 'Deterministic rule template';
  if (method === 'llm') return `LLM (${model})`;
  return 'Not auto-patched';
}

/**
 * Renders `WEBGUARD_FIX_REPORT.md` (included at the root of the fixed ZIP and displayed in the
 * WebGuard UI) with explicit scope disclaimer, post-fix setup steps (`npm install` & `.env.example`),
 * and dedicated sections for Fixed, Failed Verification, Not Attempted (LLM Unavailable), and
 * Needs Manual Fix.
 */
export function buildAutoFixReportMarkdown({
  originalFilename,
  generatedAt,
  summary,
}: ReportMarkdownInput): string {
  const fixed = summary.items.filter((i) => i.outcome === 'fixed');
  const failed = summary.items.filter((i) => i.outcome === 'failed_verification');
  const llmSkipped = summary.items.filter((i) => i.outcome === 'llm_unavailable');
  const manual = summary.items.filter((i) => i.outcome === 'needs_manual_fix');

  const lines: string[] = [
    '# WebGuard Auto-Fix Report',
    '',
    `> **Important Security Notice:** ${summary.disclaimer}`,
    '',
  ];

  if (!summary.llmAvailable && summary.llmUnavailableReason) {
    lines.push(
      `> **LLM Unavailable (\`llm_unavailable\`):** ${summary.llmUnavailableReason}`,
      '> Deterministic rule-based templates were still applied and verified; LLM-dependent findings were skipped without wasted retries.',
      '',
    );
  }

  lines.push(
    '## Summary',
    '',
    '| Property | Value |',
    '| :--- | :--- |',
    `| **Original Archive** | \`${originalFilename}\` |`,
    `| **Generated At** | \`${generatedAt}\` |`,
    `| **Configured Model** | \`${summary.model}\` (${summary.llmAvailable ? 'available' : 'unavailable'}) |`,
    `| **Endpoint** | \`${summary.endpointUrl}\` |`,
    `| **Files Extracted** | ${summary.filesExtracted} |`,
    `| **Total Findings Detected** | ${summary.totalFindings} |`,
    `| **Fixed & Verified** | ${summary.fixedCount} |`,
    `| **Fix Failed Verification (Rolled Back)** | ${summary.failedVerificationCount} |`,
    `| **Not Attempted (LLM Unavailable)** | ${summary.notAttemptedLlmCount} |`,
    `| **Needs Manual Fix** | ${summary.needsManualCount} |`,
    '',
  );

  const envVars = summary.requiredEnvVars ?? [];
  const addedDeps = summary.addedDependencies ?? [];
  const installCmds = summary.installCommands ?? [];
  if (envVars.length > 0 || addedDeps.length > 0 || installCmds.length > 0) {
    lines.push('## Post-Fix Setup Required', '');
    if (installCmds.length > 0) {
      lines.push('### Install Added Dependencies', '');
      for (const dep of addedDeps) {
        lines.push(`- Added \`${dep.name}@${dep.version}\` to \`${dep.manifest}\``);
      }
      lines.push(
        '',
        `Before starting the project, run: ${installCmds.map((c) => `\`${c}\``).join(' / ')}`,
        '',
      );
    }
    if (envVars.length > 0) {
      lines.push(
        '### Required Environment Variables (`.env.example`)',
        '',
        'Hardcoded credentials were replaced with environment lookups and added with empty placeholders to `.env.example`. Set real values in your runtime environment (and rotate any previously exposed keys):',
        '',
        ...envVars.map((v) => `- \`${v}\``),
        '',
      );
    }
  }

  // Section 1: Fixed and verified
  lines.push('## 1. Fixed and Verified', '');
  if (fixed.length === 0) {
    lines.push('_No findings were automatically patched and verified in this run._', '');
  } else {
    for (const item of fixed) {
      const f = item.finding;
      lines.push(
        `### \`${f.file}:${f.line}\` — ${f.vuln_type}${f.cwe ? ` (${f.cwe})` : ''} [${f.severity.toUpperCase()}]`,
        '',
        `- **Fix Method:** ${methodLabel(item.method, summary.model)} (verified in ${item.attempts} attempt${item.attempts === 1 ? '' : 's'})`,
        `- **Why It Occurred:** ${f.explanation}`,
        '- **Verification:** Language syntax check passed, structure check passed, and WebGuard re-scan confirmed the finding is gone with zero new findings introduced.',
        '',
      );
      if (item.diff) {
        lines.push('```diff', item.diff, '```', '');
      }
    }
  }

  // Section 2: Fix failed verification
  lines.push('## 2. Fix Failed Verification', '');
  if (failed.length === 0) {
    lines.push('_No automated patches failed verification._', '');
  } else {
    for (const item of failed) {
      const f = item.finding;
      lines.push(
        `### \`${f.file}:${f.line}\` — ${f.vuln_type}${f.cwe ? ` (${f.cwe})` : ''} [${f.severity.toUpperCase()}]`,
        '',
        `- **Status:** Rolled back to original file after ${item.attempts} attempt${item.attempts === 1 ? '' : 's'} — **Needs manual fix**`,
        `- **Why It Occurred:** ${f.explanation}`,
      );
      if (item.failureReasons && item.failureReasons.length > 0) {
        lines.push('- **Verification Failure Reasons:**');
        item.failureReasons.forEach((reason, idx) => {
          lines.push(`  ${idx + 1}. ${reason}`);
        });
      }
      lines.push(
        `- **Suggested Manual Remediation:** ${item.suggestedRemediation ?? f.fixSuggestion}`,
        '',
      );
    }
  }

  // Separate section when LLM was unavailable (Problem 1)
  if (!summary.llmAvailable || llmSkipped.length > 0) {
    lines.push('## Not attempted: LLM unavailable', '');
    if (summary.llmUnavailableReason) {
      lines.push(`_${summary.llmUnavailableReason}_`, '');
    }
    if (llmSkipped.length === 0) {
      lines.push(
        '_All detected findings were handled by deterministic templates or manual rules._',
        '',
      );
    } else {
      for (const item of llmSkipped) {
        const f = item.finding;
        lines.push(
          `### \`${f.file}:${f.line}\` — ${f.vuln_type}${f.cwe ? ` (${f.cwe})` : ''} [${f.severity.toUpperCase()}]`,
          '',
          `- **Status:** Not attempted because the configured LLM (\`${summary.model}\` at \`${summary.endpointUrl}\`) was unavailable.`,
          `- **Why It Occurs:** ${f.explanation}`,
          `- **Suggested Remediation:** ${item.suggestedRemediation ?? f.fixSuggestion}`,
          '',
        );
      }
    }
  }

  // Section 3: Needs manual fix
  lines.push('## 3. Needs Manual Fix', '');
  if (manual.length === 0 && failed.length === 0) {
    lines.push('_No findings remain flagged for manual remediation under WebGuard rules._', '');
  } else {
    if (manual.length === 0 && failed.length > 0) {
      lines.push(
        `_See Section 2 above for ${failed.length} rolled-back finding${failed.length === 1 ? '' : 's'} that require manual remediation._`,
        '',
      );
    }
    for (const item of manual) {
      const f = item.finding;
      lines.push(
        `### \`${f.file}:${f.line}\` — ${f.vuln_type}${f.cwe ? ` (${f.cwe})` : ''} [${f.severity.toUpperCase()}]`,
        '',
        `- **Why It Occurs:** ${f.explanation}`,
        ...(f.evidence.length > 0 ? [`- **Evidence:** ${f.evidence.join('; ')}`] : []),
        '- **Suggested Remediation:**',
        '',
        item.suggestedRemediation ?? f.fixSuggestion,
        '',
      );
    }
  }

  return lines.join('\n');
}
