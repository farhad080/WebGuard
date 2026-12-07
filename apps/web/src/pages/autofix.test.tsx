import type { AutoFixJob } from '@webguard/core';
import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { installFakeXhr, mockApi, renderApp, user } from '../test/utils';
import { autoFixPolling } from './AutoFixPage';

function makeAutoFixJob(overrides: Partial<AutoFixJob> = {}): AutoFixJob {
  return {
    id: 'af-11111111',
    userId: user.id,
    projectId: null,
    scanId: null,
    originalFilename: 'shop.zip',
    status: 'queued',
    progressFixed: 0,
    progressTotal: 0,
    currentFile: null,
    summary: null,
    reportMarkdown: null,
    downloadAvailable: false,
    expiresAt: null,
    error: null,
    startedAt: null,
    finishedAt: null,
    createdAt: '2026-11-24T12:00:00.000Z',
    ...overrides,
  };
}

describe('Auto-Fix UI: upload → progress polling → report & download', () => {
  beforeEach(() => {
    autoFixPolling.intervalMs = 20;
  });

  afterEach(() => {
    autoFixPolling.intervalMs = 1500;
  });

  it('uploads a ZIP, displays live progress (queued → fixing X/Y → done), renders the 3 report sections and disclaimer', async () => {
    const states: AutoFixJob[] = [
      makeAutoFixJob({ status: 'queued' }),
      makeAutoFixJob({ status: 'scanning', startedAt: '2026-11-24T12:00:01.000Z' }),
      makeAutoFixJob({
        status: 'fixing',
        progressFixed: 1,
        progressTotal: 3,
        currentFile: 'app.js',
        startedAt: '2026-11-24T12:00:01.000Z',
      }),
      makeAutoFixJob({
        status: 'verifying',
        progressFixed: 3,
        progressTotal: 3,
        startedAt: '2026-11-24T12:00:01.000Z',
      }),
      makeAutoFixJob({
        status: 'completed',
        progressFixed: 3,
        progressTotal: 3,
        downloadAvailable: true,
        expiresAt: '2026-11-25T12:00:05.000Z',
        startedAt: '2026-11-24T12:00:01.000Z',
        finishedAt: '2026-11-24T12:00:05.000Z',
        reportMarkdown: '# WebGuard Auto-Fix Report\n\n## 1. Fixed and Verified',
        summary: {
          model: 'qwen2.5-coder:7b',
          endpointUrl: 'http://localhost:11434/v1/chat/completions',
          llmAvailable: true,
          filesExtracted: 4,
          totalFindings: 3,
          fixedCount: 1,
          failedVerificationCount: 1,
          notAttemptedLlmCount: 0,
          needsManualCount: 1,
          requiredEnvVars: ['DB_PASSWORD'],
          installCommands: ['npm install'],
          addedDependencies: [
            {
              name: 'helmet',
              version: '^8.0.0',
              manifest: 'package.json',
              installCommand: 'npm install',
            },
          ],
          disclaimer:
            'This archive is NOT guaranteed to be "100% vulnerability free". Repaired files are verified clean ONLY according to WebGuard\'s static analysis rules and language syntax checks.',
          items: [
            {
              finding: {
                id: 'f1',
                file: 'app.js',
                line: 10,
                lineEnd: 10,
                vuln_type: 'A1-sql-injection',
                cwe: 'CWE-89',
                owaspCategory: 'A05:2025-Injection',
                severity: 'critical',
                explanation: 'Concatenated SQL query.',
                fixSuggestion: 'Use parameterized placeholders.',
                snippet: 'db.query("SELECT * FROM users WHERE id=" + req.query.id)',
                evidence: ['req.query.id reaches db.query()'],
              },
              outcome: 'fixed',
              method: 'llm',
              attempts: 1,
              needsManualFix: false,
              diff: '--- a/app.js\n+++ b/app.js\n@@ -10,1 +10,1 @@\n-db.query("SELECT * FROM users WHERE id=" + req.query.id)\n+db.query("SELECT * FROM users WHERE id=?", [req.query.id])',
            },
            {
              finding: {
                id: 'f2',
                file: 'broken.js',
                line: 4,
                lineEnd: 4,
                vuln_type: 'A4-xss',
                cwe: 'CWE-79',
                owaspCategory: 'A05:2025-Injection',
                severity: 'high',
                explanation: 'Reflected HTML output.',
                fixSuggestion: 'Encode HTML output.',
                snippet: 'res.send(req.query.q)',
                evidence: ['Reflected XSS'],
              },
              outcome: 'failed_verification',
              method: 'none',
              attempts: 2,
              needsManualFix: true,
              failureReasons: ['Attempt 1: Syntax verification failed — node --check failed'],
              suggestedRemediation: 'Escape output with escape-html or return res.json().',
            },
            {
              finding: {
                id: 'f3',
                file: 'package.json',
                line: 8,
                lineEnd: 8,
                vuln_type: 'A11-vulnerable-deps',
                cwe: 'CWE-1395',
                owaspCategory: 'A03:2025-Software Supply Chain Failures',
                severity: 'high',
                explanation: 'Known prototype pollution vulnerability in lodash 4.17.4.',
                fixSuggestion: 'Upgrade lodash to ^4.17.21 and run npm install.',
                snippet: '"lodash": "4.17.4"',
                evidence: ['lodash@4.17.4'],
              },
              outcome: 'needs_manual_fix',
              method: 'none',
              attempts: 0,
              needsManualFix: true,
              suggestedRemediation: 'Upgrade lodash to ^4.17.21 and run your test suite.',
            },
          ],
        },
      }),
    ];

    let polls = 0;
    mockApi({
      'GET /api/auth/me': () => ({ body: user }),
      'GET /api/limits': () => ({
        body: { maxUploadMb: 512, maxUploadBytes: 536870912, autoFixMaxUploadMb: 512 },
      }),
      'GET /api/autofix': () => ({ body: [] }),
      'GET /api/autofix/:id': () => {
        const current = states[Math.min(polls, states.length - 1)]!;
        polls += 1;
        return { body: current };
      },
    });
    const xhr = installFakeXhr(() => ({ status: 201, body: states[0] }));

    renderApp('/autofix');
    expect(await screen.findByRole('heading', { name: 'Auto-Fix' })).toBeInTheDocument();

    const file = new File(['PK\u0003\u0004'], 'shop.zip', { type: 'application/zip' });
    const input = screen.getByLabelText(/drop a project zip/i);
    await userEvent.upload(input, file);

    expect(xhr.sent[0]!.url).toBe('/api/autofix');
    expect(await screen.findByTestId('autofix-live')).toBeInTheDocument();

    const disclaimer = await screen.findByTestId('autofix-disclaimer', {}, { timeout: 3000 });
    expect(disclaimer).toHaveTextContent(/NOT guaranteed to be "100% vulnerability free"/i);
    expect(disclaimer).toHaveTextContent(/ONLY according to WebGuard's static analysis rules/i);

    expect(screen.getByTestId('autofix-post-setup')).toHaveTextContent(/npm install/);
    expect(screen.getByTestId('autofix-post-setup')).toHaveTextContent(/DB_PASSWORD/);
    expect(screen.getByRole('button', { name: /Download fixed ZIP/i })).toBeEnabled();
    expect(
      screen.getByRole('heading', { name: /1\. Fixed and Verified \(1\)/i }),
    ).toBeInTheDocument();
    expect(
      screen.getByRole('heading', { name: /2\. Fix Failed Verification \(1\)/i }),
    ).toBeInTheDocument();
    expect(
      screen.getByRole('heading', { name: /3\. Needs Manual Fix \(1\)/i }),
    ).toBeInTheDocument();
  });

  it('displays the llm_unavailable stepper state, ollama pull instruction, and "Not attempted: LLM unavailable" section', async () => {
    const llmDownJob = makeAutoFixJob({
      id: 'af-llmdown',
      status: 'llm_unavailable',
      downloadAvailable: true,
      error:
        'LLM unavailable at http://localhost:11434/v1/chat/completions for model "qwen2.5-coder:7b" (HTTP 404: model \'qwen2.5-coder:7b\' not found). Start Ollama ("ollama serve") and install the model — run: ollama pull qwen2.5-coder:7b',
      summary: {
        model: 'qwen2.5-coder:7b',
        endpointUrl: 'http://localhost:11434/v1/chat/completions',
        llmAvailable: false,
        llmUnavailableReason:
          'LLM unavailable at http://localhost:11434/v1/chat/completions for model "qwen2.5-coder:7b" (HTTP 404: model \'qwen2.5-coder:7b\' not found). Start Ollama ("ollama serve") and install the model — run: ollama pull qwen2.5-coder:7b',
        filesExtracted: 2,
        totalFindings: 2,
        fixedCount: 1,
        failedVerificationCount: 0,
        notAttemptedLlmCount: 1,
        needsManualCount: 0,
        disclaimer: 'Clean only according to WebGuard rules.',
        items: [
          {
            finding: {
              id: 'f-det',
              file: 'auth.js',
              line: 3,
              lineEnd: 3,
              vuln_type: 'A6-weak-crypto',
              cwe: 'CWE-916',
              owaspCategory: 'A04:2025-Cryptographic Failures',
              severity: 'high',
              explanation: 'Weak MD5 password hash.',
              fixSuggestion: 'Use scrypt or argon2.',
              snippet: "crypto.createHash('md5').update(password).digest('hex')",
              evidence: ['md5 password hash'],
            },
            outcome: 'fixed',
            method: 'deterministic-template',
            attempts: 1,
            needsManualFix: false,
          },
          {
            finding: {
              id: 'f-sqli',
              file: 'server.js',
              line: 12,
              lineEnd: 12,
              vuln_type: 'A1-sql-injection',
              cwe: 'CWE-89',
              owaspCategory: 'A05:2025-Injection',
              severity: 'critical',
              explanation: 'SQL concatenation.',
              fixSuggestion: 'Parameterize query.',
              snippet: 'db.query("SELECT * FROM t WHERE id=" + req.query.id)',
              evidence: ['tainted SQL'],
            },
            outcome: 'llm_unavailable',
            method: 'none',
            attempts: 0,
            needsManualFix: true,
          },
        ],
      },
    });

    mockApi({
      'GET /api/auth/me': () => ({ body: user }),
      'GET /api/autofix/:id': () => ({ body: llmDownJob }),
    });

    renderApp('/autofix/af-llmdown');
    const banner = await screen.findByTestId('autofix-llm-unavailable');
    expect(banner).toHaveTextContent(/ollama pull qwen2\.5-coder:7b/i);
    expect(screen.getByText(/LLM unavailable \(templates only\)/i)).toBeInTheDocument();
    expect(
      screen.getByRole('heading', { name: /Not attempted: LLM unavailable \(1\)/i }),
    ).toBeInTheDocument();
    expect(
      screen.getByRole('heading', { name: /2\. Fix Failed Verification \(0\)/i }),
    ).toBeInTheDocument();
  });
});
