import type { Finding, FindingFixStatusResponse } from '@webguard/core';
import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { finding, mockApi, renderApp, user } from '../test/utils';
import { findingFixPolling } from './FindingPage';

const sampleFileLines = [
  "const express = require('express');",
  'const app = express();',
  '',
  'function getUser(req, res, db) {',
  '  const id = req.params.id;',
  '  // query user',
  '  // line 7',
  '  // line 8',
  '  // line 9',
  '  db.query("SELECT * FROM users WHERE id = " + id);',
  '}',
  'module.exports = getUser;',
];

const withRemediation = finding({
  id: 'f-sqli',
  severity: 'critical',
  confidence: 0.92,
  filePath: 'src/db.js',
  lineStart: 10,
  lineEnd: 10,
  remediation: {
    templateId: 'A1-sql-injection',
    title: 'SQL injection in db.query',
    why: 'An attacker controls part of the SQL text.',
    impact: 'Read or modify any row in the database.',
    steps: ['Use placeholders for every value.', 'Validate the id as an integer.'],
    secureExample: {
      language: 'javascript',
      before: 'db.query("SELECT * FROM users WHERE id = " + req.params.id)',
      after: 'db.query("SELECT * FROM users WHERE id = ?", [req.params.id])',
      contextualized: true,
      note: 'Verify the column list.',
    },
    references: [
      { title: 'OWASP SQL Injection Prevention', url: 'https://cheatsheetseries.owasp.org/' },
    ],
    generatedBy: 'template+context',
  },
});

describe('finding detail', () => {
  beforeEach(() => {
    findingFixPolling.intervalMs = 20;
  });
  afterEach(() => {
    findingFixPolling.intervalMs = 1200;
  });

  it('shows badges, the code view, and Explanation / Exploit / Fix tabs', async () => {
    mockApi({
      'GET /api/auth/me': () => ({ body: user }),
      'GET /api/findings/:id': () => ({ body: withRemediation }),
      'GET /api/scans/:id/file': () => ({
        body: {
          path: 'src/db.js',
          language: 'javascript',
          size: sampleFileLines.join('\n').length,
          lineCount: sampleFileLines.length,
          content: sampleFileLines.join('\n') + '\n',
          truncated: false,
          binary: false,
          maxBytes: 2048 * 1024,
        },
      }),
    });
    renderApp('/findings/f-sqli');
    expect(
      await screen.findByRole('heading', { name: 'SQL injection in db.query' }),
    ).toBeInTheDocument();

    const badges = screen.getByTestId('finding-badges');
    expect(within(badges).getByText('Critical')).toBeInTheDocument();
    expect(within(badges).getByText('92%')).toBeInTheDocument();
    expect(within(badges).getByText('A05')).toBeInTheDocument();
    expect(within(badges).getByRole('link', { name: 'CWE-89' })).toHaveAttribute(
      'href',
      'https://cwe.mitre.org/data/definitions/89.html',
    );
    expect(await screen.findByTestId('code-view')).toHaveTextContent('src/db.js');
    expect(screen.getByTestId('code-view')).toHaveTextContent('lines 10–10');

    const ue = userEvent.setup();
    const tabs = screen.getByRole('tablist', { name: 'Finding details' });
    expect(within(tabs).getByRole('tab', { name: 'Explanation' })).toHaveAttribute(
      'aria-selected',
      'true',
    );
    expect(screen.getByRole('tabpanel')).toHaveTextContent(
      'User input is concatenated into a SQL query.',
    );
    expect(screen.getByRole('tabpanel')).toHaveTextContent('req.params.id flows into db.query');

    await ue.click(within(tabs).getByRole('tab', { name: 'Exploit / Impact' }));
    expect(screen.getByRole('tabpanel')).toHaveTextContent(
      'Read or modify any row in the database.',
    );

    // Keyboard navigation between tabs.
    await ue.keyboard('{ArrowRight}');
    const fixTab = within(tabs).getByRole('tab', { name: 'Fix' });
    expect(fixTab).toHaveAttribute('aria-selected', 'true');
    expect(fixTab).toHaveFocus();

    const panel = screen.getByRole('tabpanel');
    const steps = within(panel).getAllByRole('listitem').slice(0, 2);
    expect(steps.map((s) => s.textContent)).toEqual([
      'Use placeholders for every value.',
      'Validate the id as an integer.',
    ]);
    expect(within(panel).getByText('Before (vulnerable)')).toBeInTheDocument();
    expect(within(panel).getByText('After (secure)')).toBeInTheDocument();
    expect(within(panel).getByText('rewritten from your code')).toBeInTheDocument();

    await ue.click(within(panel).getByRole('button', { name: /Copy secure code/ }));
    expect(await navigator.clipboard.readText()).toBe(
      withRemediation.remediation!.secureExample.after,
    );
    expect(await within(panel).findByText('Copied ✓')).toBeInTheDocument();
  });

  it('flags candidate findings for manual confirmation', async () => {
    mockApi({
      'GET /api/auth/me': () => ({ body: user }),
      'GET /api/findings/:id': () => ({
        body: finding({
          id: 'f-ac',
          severity: 'high',
          confidence: 0.45,
          owaspCategory: 'A01:2025-Broken Access Control',
          evidence: ['Candidate (missing authorization): DELETE /api/users/:id'],
          explanation: 'State-changing route without an authorization check.',
        }),
      }),
    });
    renderApp('/findings/f-ac');
    expect(await screen.findByText('Candidate')).toBeInTheDocument();
    expect(screen.getByRole('note')).toHaveTextContent(/Confirm it manually/);
    await userEvent.click(screen.getByRole('tab', { name: 'Fix' }));
    expect(screen.getByRole('tabpanel')).toHaveTextContent('Use parameterized queries.');
  });

  it('shows an error state for an unknown finding', async () => {
    mockApi({
      'GET /api/auth/me': () => ({ body: user }),
      'GET /api/findings/:id': () => ({ status: 404, body: { error: 'Not found' } }),
    });
    renderApp('/findings/nope');
    expect(await screen.findByRole('alert')).toHaveTextContent('Finding unavailable');
  });

  it('runs per-finding Fix inside the left code panel: idle → Fixing… → Diff preview → Apply fix → Fixed + Undo → Original', async () => {
    let currentFinding: Finding = { ...withRemediation, status: 'open' };
    const fixedLines = [
      ...sampleFileLines.slice(0, 9),
      '  db.query("SELECT * FROM users WHERE id = ?", [id]);',
      ...sampleFileLines.slice(10),
    ];
    const hunks = [
      {
        oldStart: 7,
        oldCount: 6,
        newStart: 7,
        newCount: 6,
        lines: [
          { type: 'context' as const, text: '  // line 7', oldLine: 7, newLine: 7 },
          { type: 'context' as const, text: '  // line 8', oldLine: 8, newLine: 8 },
          { type: 'context' as const, text: '  // line 9', oldLine: 9, newLine: 9 },
          {
            type: 'del' as const,
            text: '  db.query("SELECT * FROM users WHERE id = " + id);',
            oldLine: 10,
          },
          {
            type: 'add' as const,
            text: '  db.query("SELECT * FROM users WHERE id = ?", [id]);',
            newLine: 10,
          },
          { type: 'context' as const, text: '}', oldLine: 11, newLine: 11 },
          { type: 'context' as const, text: 'module.exports = getUser;', oldLine: 12, newLine: 12 },
        ],
      },
    ];

    const idleState: FindingFixStatusResponse = {
      status: 'idle',
      file: 'src/db.js',
      originalLines: sampleFileLines,
      fixedLines: [],
      hunks: [],
      sideEffects: [],
      verification: { syntaxOk: false, targetFindingGone: false, newFindings: 0 },
      findingId: 'f-sqli',
      findingStatus: 'open',
      state: 'idle',
      sourceAvailable: true,
      canUndo: false,
    };

    const previewState: FindingFixStatusResponse = {
      status: 'preview',
      file: 'src/db.js',
      originalLines: sampleFileLines,
      fixedLines,
      hunks,
      sideEffects: [],
      verification: { syntaxOk: true, targetFindingGone: true, newFindings: 0 },
      findingId: 'f-sqli',
      findingStatus: 'open',
      state: 'preview',
      sourceAvailable: true,
      sessionId: 'sess-1',
      method: 'llm',
      canUndo: false,
    };

    let fixState: FindingFixStatusResponse = idleState;

    mockApi({
      'GET /api/auth/me': () => ({ body: user }),
      'GET /api/findings/:id': () => ({ body: currentFinding }),
      'GET /api/findings/:id/fix': () => ({ body: fixState }),
      'POST /api/findings/:id/fix': () => {
        fixState = previewState;
        return { status: 200, body: fixState };
      },
      'POST /api/findings/:id/fix/apply': () => {
        currentFinding = { ...currentFinding, status: 'fixed' };
        fixState = {
          ...previewState,
          status: 'applied',
          state: 'applied',
          findingStatus: 'fixed',
          canUndo: true,
        };
        return { body: fixState };
      },
      'POST /api/findings/:id/fix/undo': () => {
        currentFinding = { ...currentFinding, status: 'open' };
        fixState = idleState;
        return { body: fixState };
      },
    });

    const ue = userEvent.setup();
    renderApp('/findings/f-sqli');
    await screen.findByRole('heading', { name: 'SQL injection in db.query' });

    const codePanel = screen.getByTestId('code-view');
    expect(within(codePanel).queryByTestId('code-mode-toggle')).not.toBeInTheDocument();

    await ue.click(screen.getByRole('tab', { name: 'Fix' }));
    await ue.click(await screen.findByRole('button', { name: 'Fix this issue' }));

    // Preview arrives in the left code panel, defaulting to Diff mode with sticky Apply fix / Cancel bar
    const modeToggle = await within(codePanel).findByTestId('code-mode-toggle');
    expect(within(modeToggle).getByRole('button', { name: 'Diff' })).toHaveAttribute(
      'aria-pressed',
      'true',
    );
    const stickyBar = within(codePanel).getByTestId('code-fix-sticky-bar');
    expect(within(stickyBar).getByRole('button', { name: 'Apply fix' })).toBeInTheDocument();
    expect(within(stickyBar).getByRole('button', { name: 'Cancel' })).toBeInTheDocument();

    // Apply switches the code panel to Fixed mode, shows Fixed and verified + Undo
    await ue.click(within(stickyBar).getByRole('button', { name: 'Apply fix' }));
    expect(await within(codePanel).findByTestId('fixed-verified-chip')).toHaveTextContent(
      /Fixed and verified/,
    );
    expect(within(modeToggle).getByRole('button', { name: 'Fixed' })).toHaveAttribute(
      'aria-pressed',
      'true',
    );
    expect(within(codePanel).getByTestId('code-fixed-badge')).toHaveTextContent('Fixed');

    // Undo restores the backup and returns to Original view
    await ue.click(within(codePanel).getByRole('button', { name: 'Undo' }));
    expect(await screen.findByRole('button', { name: 'Fix this issue' })).toBeEnabled();
    expect(within(codePanel).queryByTestId('code-mode-toggle')).not.toBeInTheDocument();
  });

  it('shows unavailable explanation instead of "Fix this issue" when scan source is not stored', async () => {
    mockApi({
      'GET /api/auth/me': () => ({ body: user }),
      'GET /api/findings/:id': () => ({ body: withRemediation }),
      'GET /api/findings/:id/fix': () => ({
        body: {
          status: 'unavailable',
          reason:
            'Source files are not stored for this scan, so automatic patching is unavailable.',
          file: 'src/db.js',
          originalLines: [],
          fixedLines: [],
          hunks: [],
          sideEffects: [],
          verification: { syntaxOk: false, targetFindingGone: false, newFindings: 0 },
          findingId: 'f-sqli',
          findingStatus: 'open',
          state: 'unavailable',
          sourceAvailable: false,
          unavailableReason:
            'Source files are not stored for this scan, so automatic patching is unavailable.',
          canUndo: false,
        } satisfies FindingFixStatusResponse,
      }),
    });

    const ue = userEvent.setup();
    renderApp('/findings/f-sqli');
    await screen.findByRole('heading', { name: 'SQL injection in db.query' });
    await ue.click(screen.getByRole('tab', { name: 'Fix' }));

    expect(await screen.findByTestId('finding-fix-unavailable')).toHaveTextContent(
      /Source files are not stored for this scan/i,
    );
    expect(screen.queryByRole('button', { name: 'Fix this issue' })).not.toBeInTheDocument();
  });
});
