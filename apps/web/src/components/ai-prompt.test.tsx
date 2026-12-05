import type { AiFixPrompt } from '@webguard/core';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { Providers, createQueryClient } from '../App';
import { finding, mockApi, renderApp, user, type MockRequest } from '../test/utils';
import { setAiTool } from './ai/AiPromptButton';
import { FindingsTable } from './FindingsTable';

// Monaco and the code view need a real browser; they're not what these tests cover.
vi.mock('./code/CodeView', () => ({ CodeView: () => <div data-testid="code-view" /> }));
vi.mock('./code/MonacoCodeView', () => ({ default: () => <pre data-testid="code" /> }));

// The tool choice is remembered for the page; start every test from the default.
beforeEach(() => setAiTool('generic'));

const prompt = (overrides: Partial<AiFixPrompt> = {}): AiFixPrompt => ({
  tool: 'generic',
  scope: 'finding',
  title: 'Fix SQL injection in src/db.js (line 10)',
  prompt: '# SQL injection in `src/db.js`\n\nRules for this change…',
  totalFindings: 1,
  includedFindings: 1,
  truncated: false,
  ...overrides,
});

const promptRoute = (req: MockRequest) => ({
  body: prompt({
    tool: (req.query.get('tool') ?? 'generic') as AiFixPrompt['tool'],
    prompt: `PROMPT for ${req.path}?${req.query.toString()}`,
  }),
});

describe('AI fix prompt on the finding detail page', () => {
  it('copies the prompt for the chosen tool and says it is for an external agent', async () => {
    const api = mockApi({
      'GET /api/auth/me': () => ({ body: user }),
      'GET /api/findings/:id': () => ({ body: finding({ id: 'f-sqli' }) }),
      'GET /api/findings/:id/ai-prompt': promptRoute,
    });
    const ue = userEvent.setup();
    renderApp('/findings/f-sqli');
    const card = (await screen.findByRole('heading', { name: 'AI fix prompt' })).closest(
      'section',
    )!;
    expect(card).toHaveTextContent('For pasting into an external AI coding agent');
    expect(card).toHaveTextContent('doesn’t run any AI itself');

    await ue.click(within(card).getByRole('button', { name: /Copy AI fix prompt/ }));
    expect(await within(card).findByRole('button', { name: /Copied ✓/ })).toBeInTheDocument();
    expect(await navigator.clipboard.readText()).toBe(
      'PROMPT for /api/findings/f-sqli/ai-prompt?tool=generic',
    );

    // Another tool: same endpoint, different wording.
    await ue.selectOptions(within(card).getByRole('combobox', { name: /AI tool/ }), 'Claude Code');
    await ue.click(within(card).getByRole('button', { name: /Copy AI fix prompt/ }));
    await waitFor(async () =>
      expect(await navigator.clipboard.readText()).toBe(
        'PROMPT for /api/findings/f-sqli/ai-prompt?tool=claude-code',
      ),
    );
    expect(api.calls.filter((c) => c.path.endsWith('/ai-prompt'))).toHaveLength(2);
  });

  it('shows the prompt in a dialog when the clipboard is unavailable, and on request', async () => {
    mockApi({
      'GET /api/auth/me': () => ({ body: user }),
      'GET /api/findings/:id': () => ({ body: finding({ id: 'f-sqli' }) }),
      'GET /api/findings/:id/ai-prompt': promptRoute,
    });
    const ue = userEvent.setup();
    const writeText = vi.fn(() => Promise.reject(new Error('denied')));
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText, readText: vi.fn() },
      configurable: true,
    });
    renderApp('/findings/f-sqli');
    await ue.click(await screen.findByRole('button', { name: /Copy AI fix prompt/ }));

    const dialog = await screen.findByRole('dialog', {
      name: 'Fix SQL injection in src/db.js (line 10)',
    });
    expect(within(dialog).getByRole('note')).toHaveTextContent('didn’t allow copying');
    const text = within(dialog).getByRole('textbox', { name: 'Prompt text' });
    expect(text).toHaveValue('PROMPT for /api/findings/f-sqli/ai-prompt?tool=generic');
    expect(text).toHaveFocus();
    await ue.keyboard('{Escape}');
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());

    // "View prompt" opens it without trying the clipboard.
    writeText.mockClear();
    await ue.click(screen.getByRole('button', { name: 'View prompt' }));
    expect(await screen.findByRole('dialog')).toBeInTheDocument();
    expect(writeText).not.toHaveBeenCalled();
  });
});

describe('combined AI fix prompts', () => {
  const findings = [
    finding({ id: 'c1', severity: 'critical', filePath: 'src/db.js', lineStart: 3 }),
    finding({ id: 'h1', severity: 'high', filePath: 'src/db.js', lineStart: 9 }),
    finding({ id: 'm1', severity: 'medium', filePath: 'server.js', lineStart: 1 }),
  ];

  function setup(routeBody?: (req: MockRequest) => AiFixPrompt) {
    const api = mockApi({
      'GET /api/scans/:id/ai-prompt': (req) => ({
        body: routeBody ? routeBody(req) : promptRoute(req).body,
      }),
      'GET /api/scans/:id/file': () => ({
        body: {
          path: 'src/db.js',
          language: 'javascript',
          size: 10,
          lineCount: 1,
          content: 'x\n',
          truncated: false,
          binary: false,
          maxBytes: 1,
        },
      }),
    });
    const client = createQueryClient();
    client.setDefaultOptions({ queries: { retry: false } });
    render(
      <Providers client={client}>
        <MemoryRouter>
          <FindingsTable findings={findings} />
        </MemoryRouter>
      </Providers>,
    );
    return { api, ue: userEvent.setup() };
  }

  it('"Fix all Critical & High" copies the scan-wide prompt for those severities', async () => {
    const { api, ue } = setup((req) =>
      prompt({
        scope: 'severity',
        prompt: `ALL ${req.query.get('severity')}`,
        totalFindings: 30,
        includedFindings: 25,
        truncated: true,
      }),
    );
    const box = screen.getByTestId('fix-all-severe');
    await ue.click(within(box).getByRole('button', { name: 'Fix all Critical & High (2)' }));
    expect(await navigator.clipboard.readText()).toBe('ALL critical,high');
    const call = api.calls.find((c) => c.path === '/api/scans/s1/ai-prompt')!;
    expect(call.query.get('severity')).toBe('critical,high');
    expect(call.query.get('file')).toBeNull();
    expect(within(box).getByTestId('prompt-truncated')).toHaveTextContent(
      'Includes 25 of 30 findings',
    );
    expect(box).toHaveTextContent('external AI coding agent');
  });

  it('"Fix all in this file" in the file viewer copies the per-file prompt', async () => {
    const { api, ue } = setup();
    await ue.click(screen.getByRole('button', { name: 'Open src/db.js at line 3' }));
    const dialog = await screen.findByRole('dialog', { name: 'src/db.js' });
    await ue.click(within(dialog).getByRole('button', { name: /Fix all in this file/ }));
    expect(await navigator.clipboard.readText()).toBe(
      'PROMPT for /api/scans/s1/ai-prompt?tool=generic&file=src%2Fdb.js',
    );
    expect(api.calls.find((c) => c.path === '/api/scans/s1/ai-prompt')!.query.get('file')).toBe(
      'src/db.js',
    );
  });

  it('offers no severe-findings prompt when there are none', () => {
    mockApi({});
    render(
      <MemoryRouter>
        <FindingsTable findings={[finding({ severity: 'low' })]} />
      </MemoryRouter>,
    );
    expect(screen.queryByTestId('fix-all-severe')).not.toBeInTheDocument();
  });
});
