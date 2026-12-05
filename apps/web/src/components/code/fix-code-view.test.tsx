import type { FindingFixHunk, FindingFixStatusResponse } from '@webguard/core';
import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { Providers, createQueryClient } from '../../App';
import { CodeView, type CodeViewFixProps } from './CodeView';

const originalServerLines = [
  "const express = require('express');", // 1
  'const app = express();', // 2
  '// line 3', // 3
  '// line 4', // 4
  '// line 5', // 5
  '// line 6', // 6
  '// line 7', // 7
  '// line 8', // 8
  "app.get('/login', (req, res) => {", // 9
  '  const password = "pa…[redacted, 11 chars]";', // 10 (vulnerable line)
  '  res.json({ ok: Boolean(password) });', // 11
  '});', // 12
  '// line 13', // 13
  '// line 14', // 14
  '// line 15', // 15
  '// line 16', // 16
  'module.exports = app;', // 17
];

const fixedServerLines = [
  "const express = require('express');", // 1
  'const app = express();', // 2
  '// line 3', // 3
  '// line 4', // 4
  '// line 5', // 5
  '// line 6', // 6
  '// line 7', // 7
  '// line 8', // 8
  "app.get('/login', (req, res) => {", // 9
  '  const password = process.env.PASSWORD;', // 10 (changed)
  '  if (!password) throw new Error("Missing PASSWORD");', // 11 (added)
  '  res.json({ ok: Boolean(password) });', // 12
  '});', // 13
  '// line 13', // 14
  '// line 14', // 15
  '// line 15', // 16
  '// line 16', // 17
  'module.exports = app;', // 18
];

const sampleHunks: FindingFixHunk[] = [
  {
    oldStart: 7,
    oldCount: 7,
    newStart: 7,
    newCount: 8,
    lines: [
      { type: 'context', text: '// line 7', oldLine: 7, newLine: 7 },
      { type: 'context', text: '// line 8', oldLine: 8, newLine: 8 },
      { type: 'context', text: "app.get('/login', (req, res) => {", oldLine: 9, newLine: 9 },
      {
        type: 'del',
        text: '  const password = "pa…[redacted, 11 chars]";',
        oldLine: 10,
      },
      {
        type: 'add',
        text: '  const password = process.env.PASSWORD;',
        newLine: 10,
      },
      {
        type: 'add',
        text: '  if (!password) throw new Error("Missing PASSWORD");',
        newLine: 11,
      },
      {
        type: 'context',
        text: '  res.json({ ok: Boolean(password) });',
        oldLine: 11,
        newLine: 12,
      },
      { type: 'context', text: '});', oldLine: 12, newLine: 13 },
      { type: 'context', text: '// line 13', oldLine: 13, newLine: 14 },
    ],
  },
];

function makeStatus(overrides: Partial<FindingFixStatusResponse> = {}): FindingFixStatusResponse {
  return {
    status: 'preview',
    file: 'server.js',
    originalLines: originalServerLines,
    fixedLines: fixedServerLines,
    hunks: sampleHunks,
    sideEffects: [
      {
        file: '.env.example',
        description:
          'Adds PASSWORD= to .env.example — set the PASSWORD environment variable before running the app.',
      },
    ],
    verification: { syntaxOk: true, targetFindingGone: true, newFindings: 0 },
    findingId: 'f-secret',
    findingStatus: 'open',
    state: 'preview',
    sourceAvailable: true,
    sessionId: 'sess-preview-1',
    method: 'deterministic-template',
    canUndo: false,
    ...overrides,
  };
}

function renderCodePanel(fixOverrides: Partial<CodeViewFixProps> = {}, status?: FindingFixStatusResponse) {
  const client = createQueryClient();
  client.setDefaultOptions({ queries: { retry: false } });
  const onApply = vi.fn();
  const onCancel = vi.fn();
  const onUndo = vi.fn();
  const fix: CodeViewFixProps = {
    status: status ?? makeStatus(),
    isFixing: false,
    busyAction: null,
    actionError: null,
    onApply,
    onCancel,
    onUndo,
    ...fixOverrides,
  };

  const view = render(
    <Providers client={client}>
      <CodeView
        scanId="s1"
        path="server.js"
        lineStart={10}
        lineEnd={10}
        fallbackSnippet={originalServerLines[9]!}
        fix={fix}
      />
    </Providers>,
  );

  return { ...view, onApply, onCancel, onUndo, ue: userEvent.setup() };
}

describe('CodeView in-panel Fix modes, button states, XSS safety, and secret redaction', () => {
  it('renders Diff mode by default on preview, expands "Show N hidden lines", and switches cleanly between Original, Fixed, and Diff with exact + / - markers', async () => {
    const { container, ue } = renderCodePanel();

    // Summary line above the code: 1 replaced line + 1 net added line in server.js
    expect(screen.getByTestId('code-change-summary')).toHaveTextContent(
      '1 line changed, 1 line added in server.js',
    );

    // Default mode on preview is Diff
    const toggle = screen.getByTestId('code-mode-toggle');
    expect(within(toggle).getByRole('button', { name: 'Diff' })).toHaveAttribute(
      'aria-pressed',
      'true',
    );

    // Red "-" marker on removed oldLine 10 and green "+" markers on added newLines 10 and 11
    const delRow = screen.getByLabelText(
      'Removed line 10: const password = "pa…[redacted, 11 chars]";',
    );
    expect(delRow).toHaveAttribute('data-old-line', '10');
    expect(delRow).toHaveAttribute('data-marker', '-');
    expect(delRow).toHaveClass('fix-line-del');

    const addRow10 = screen.getByLabelText(
      'Added line 10: const password = process.env.PASSWORD;',
    );
    expect(addRow10).toHaveAttribute('data-new-line', '10');
    expect(addRow10).toHaveAttribute('data-marker', '+');
    expect(addRow10).toHaveClass('fix-line-add');

    const addRow11 = screen.getByLabelText(
      'Added line 11: if (!password) throw new Error("Missing PASSWORD");',
    );
    expect(addRow11).toHaveAttribute('data-new-line', '11');
    expect(addRow11).toHaveAttribute('data-marker', '+');
    expect(addRow11).toHaveClass('fix-line-add');

    // Unchanged lines 1..6 and 14..17 are collapsed behind "Show N hidden lines" buttons
    const expandTop = screen.getByRole('button', { name: 'Show 6 hidden lines' });
    expect(screen.getByRole('button', { name: 'Show 4 hidden lines' })).toBeInTheDocument();
    expect(screen.queryByText("const express = require('express');")).not.toBeInTheDocument();

    // Clicking "Show 6 hidden lines" expands lines 1..6
    await ue.click(expandTop);
    expect(screen.getByText(/require/)).toBeInTheDocument();
    expect(container.querySelector('[data-old-line="1"]')).toHaveTextContent(
      "const express = require('express');",
    );

    // Switch to Fixed mode: shows full fixed file, green "+" markers on lines 10 & 11, "Fixed" badge, and "Copy fixed code"
    const scrollElBefore = screen.getByTestId('code-panel-scroll');
    await ue.click(within(toggle).getByRole('button', { name: 'Fixed' }));
    expect(screen.getByTestId('code-panel-scroll')).toBe(scrollElBefore); // same scroll element preserved
    expect(screen.getByTestId('code-fixed-badge')).toHaveTextContent('Fixed');

    expect(container.querySelector('[data-line="10"]')).toHaveAttribute('data-marker', '+');
    expect(container.querySelector('[data-line="11"]')).toHaveAttribute('data-marker', '+');
    expect(container.querySelector('[data-line="9"]')).not.toHaveAttribute('data-marker');
    expect(container.querySelector('[data-line="18"]')).toHaveTextContent('module.exports = app;');

    await ue.click(screen.getByRole('button', { name: /Copy fixed code/ }));
    expect(await navigator.clipboard.readText()).toBe(fixedServerLines.join('\n'));

    // Switch to Original mode: shows original 17 lines with line 10 marked vulnerable in red
    await ue.click(within(toggle).getByRole('button', { name: 'Original' }));
    expect(screen.queryByTestId('code-fixed-badge')).not.toBeInTheDocument();
    const vulnRow = screen.getByLabelText(
      'Vulnerable line 10: const password = "pa…[redacted, 11 chars]";',
    );
    expect(vulnRow).toHaveClass('vuln-line');
    expect(vulnRow).toHaveAttribute('data-line', '10');
  });

  it('shows Apply fix, Cancel, Undo, Fixing… overlay, and failure banners only in the right states', async () => {
    // 1. Idle + Fixing: shows "Fixing…" overlay over Original code, no mode toggle, no Apply/Cancel/Undo
    const idleStatus = makeStatus({
      status: 'idle',
      state: 'idle',
      fixedLines: [],
      hunks: [],
      sideEffects: [],
    });
    const { rerender, onApply, onCancel, onUndo, ue } = renderCodePanel(
      { isFixing: true },
      idleStatus,
    );
    const client = createQueryClient();

    expect(screen.getByTestId('code-fixing-overlay')).toHaveTextContent('Fixing…');
    expect(screen.queryByTestId('code-mode-toggle')).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Apply fix' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Cancel' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Undo' })).not.toBeInTheDocument();

    // 2. Preview: shows Apply fix and Cancel, NOT Undo
    const previewStatus = makeStatus();
    rerender(
      <Providers client={client}>
        <CodeView
          scanId="s1"
          path="server.js"
          lineStart={10}
          lineEnd={10}
          fallbackSnippet=""
          fix={{
            status: previewStatus,
            isFixing: false,
            busyAction: null,
            actionError: null,
            onApply,
            onCancel,
            onUndo,
          }}
        />
      </Providers>,
    );
    expect(screen.queryByTestId('code-fixing-overlay')).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Apply fix' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Cancel' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Undo' })).not.toBeInTheDocument();

    await ue.click(screen.getByRole('button', { name: 'Apply fix' }));
    expect(onApply).toHaveBeenCalledTimes(1);
    await ue.click(screen.getByRole('button', { name: 'Cancel' }));
    expect(onCancel).toHaveBeenCalledTimes(1);

    // 3. Applied: shows Fixed view, "Fixed and verified" chip, and Undo (no Apply fix / Cancel)
    const appliedStatus = makeStatus({
      status: 'applied',
      state: 'applied',
      findingStatus: 'fixed',
      canUndo: true,
    });
    rerender(
      <Providers client={client}>
        <CodeView
          scanId="s1"
          path="server.js"
          lineStart={10}
          lineEnd={10}
          fallbackSnippet=""
          fix={{
            status: appliedStatus,
            isFixing: false,
            busyAction: null,
            actionError: null,
            onApply,
            onCancel,
            onUndo,
          }}
        />
      </Providers>,
    );
    expect(screen.getByTestId('fixed-verified-chip')).toHaveTextContent('Fixed and verified');
    expect(screen.getByRole('button', { name: 'Undo' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Apply fix' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Cancel' })).not.toBeInTheDocument();

    await ue.click(screen.getByRole('button', { name: 'Undo' }));
    expect(onUndo).toHaveBeenCalledTimes(1);

    // 4. Failed / LLM unavailable: keeps Original view, hides segmented toggle & buttons, shows clear reason
    const failedStatus = makeStatus({
      status: 'llm_unavailable',
      state: 'llm_unavailable',
      reason: 'run ollama pull qwen2.5-coder:7b',
      fixedLines: [],
      hunks: [],
      sideEffects: [],
    });
    rerender(
      <Providers client={client}>
        <CodeView
          scanId="s1"
          path="server.js"
          lineStart={10}
          lineEnd={10}
          fallbackSnippet=""
          fix={{
            status: failedStatus,
            isFixing: false,
            busyAction: null,
            actionError: null,
            onApply,
            onCancel,
            onUndo,
          }}
        />
      </Providers>,
    );
    expect(screen.queryByTestId('code-mode-toggle')).not.toBeInTheDocument();
    expect(screen.getByTestId('code-fix-message')).toHaveTextContent(
      'LLM unavailable: run ollama pull qwen2.5-coder:7b',
    );
    expect(screen.queryByRole('button', { name: 'Apply fix' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Undo' })).not.toBeInTheDocument();
  });

  it('renders analyzed code containing "<script>alert(1)</script>" strictly as text (XSS-safe) and never exposes raw secrets in the DOM', async () => {
    const rawSecret = ['pass', 'word', '123'].join('');
    const xssPayload = '<script>alert(1)</script><img src=x onerror=alert(1)>';

    const xssOriginal = [
      'const html = `' + xssPayload + '`;',
      'const password = "pa…[redacted, 11 chars]";',
      'el.innerHTML = userText;',
    ];
    const xssFixed = [
      'const html = `' + xssPayload + '`;',
      'const password = process.env.PASSWORD;',
      'el.textContent = userText;',
    ];
    const xssHunks: FindingFixHunk[] = [
      {
        oldStart: 1,
        oldCount: 3,
        newStart: 1,
        newCount: 3,
        lines: [
          { type: 'context', text: xssOriginal[0]!, oldLine: 1, newLine: 1 },
          { type: 'del', text: xssOriginal[1]!, oldLine: 2 },
          { type: 'del', text: xssOriginal[2]!, oldLine: 3 },
          { type: 'add', text: xssFixed[1]!, newLine: 2 },
          { type: 'add', text: xssFixed[2]!, newLine: 3 },
        ],
      },
    ];

    const { container, ue } = renderCodePanel(
      {},
      makeStatus({
        file: 'widget.js',
        originalLines: xssOriginal,
        fixedLines: xssFixed,
        hunks: xssHunks,
      }),
    );

    // No <script> or injected <img> tag exists anywhere in the rendered DOM across all 3 view modes
    for (const modeName of ['Diff', 'Fixed', 'Original'] as const) {
      await ue.click(
        within(screen.getByTestId('code-mode-toggle')).getByRole('button', { name: modeName }),
      );
      expect(container.querySelectorAll('script')).toHaveLength(0);
      expect(container.querySelectorAll('img')).toHaveLength(0);
      expect(container.textContent).toContain('<script>alert(1)</script>');
      expect(container.innerHTML).not.toContain(rawSecret);
      expect(container.textContent).not.toContain(rawSecret);
    }

    // Side effects under the code panel show .env.example and setting PASSWORD
    expect(screen.getByTestId('code-side-effects')).toHaveTextContent('.env.example');
    expect(screen.getByTestId('code-side-effects')).toHaveTextContent(
      /set the PASSWORD environment variable/i,
    );
  });
});
