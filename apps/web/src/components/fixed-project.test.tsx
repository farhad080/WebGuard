import type { FixedProjectStatus } from '@webguard/core';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';
import { mockApi } from '../test/utils';
import { FixedProjectPanel } from './FixedProjectPanel';

function status(overrides: Partial<FixedProjectStatus> = {}): FixedProjectStatus {
  return {
    available: true,
    fixedFindings: 3,
    appliedFixes: 3,
    modifiedFiles: ['.env.example', 'a.js', 'lib/b.js'],
    updatedAt: '2026-12-05T10:00:00.000Z',
    activeAutoFixJobId: null,
    ...overrides,
  };
}

function renderPanel() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={['/scans/s1']}>
        <Routes>
          <Route path="/scans/:scanId" element={<FixedProjectPanel scanId="s1" />} />
          <Route path="/autofix/:jobId" element={<p>Auto-Fix job page</p>} />
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe('Fixed project panel', () => {
  it('keeps the Fixed Project button disabled until a fix has been applied', async () => {
    mockApi({
      'GET /api/scans/:id/fixed-project/status': () => ({
        body: status({ available: false, fixedFindings: 0, appliedFixes: 0, modifiedFiles: [] }),
      }),
    });
    renderPanel();
    // Auto-Fix becomes available once the status has loaded; the download stays disabled.
    await waitFor(() =>
      expect(screen.getByRole('button', { name: 'Auto-Fix all issues' })).toBeEnabled(),
    );
    expect(screen.getByText(/Every applied fix is merged/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Fixed Project' })).toBeDisabled();
  });

  it('shows what was fixed and downloads the current fixed project ZIP', async () => {
    const api = mockApi({
      'GET /api/scans/:id/fixed-project/status': () => ({ body: status() }),
      'GET /api/scans/:id/fixed-project': () => ({
        body: 'PK-zip-bytes',
        headers: {
          'Content-Type': 'application/zip',
          'Content-Disposition': 'attachment; filename="Shop-fixed-project.zip"',
        },
      }),
    });
    const saved = { create: URL.createObjectURL, revoke: URL.revokeObjectURL };
    URL.createObjectURL = vi.fn(() => 'blob:fixed');
    URL.revokeObjectURL = vi.fn();
    let downloadedAs = '';
    const click = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (
      this: HTMLAnchorElement,
    ) {
      downloadedAs = this.download;
    });
    try {
      renderPanel();
      expect(await screen.findByTestId('fixed-project-summary')).toHaveTextContent(
        '3 issues fixed · 3 files changed from your upload',
      );
      expect(screen.getByText('lib/b.js')).toBeInTheDocument();
      await userEvent.click(screen.getByRole('button', { name: 'Fixed Project' }));
      await waitFor(() => expect(click).toHaveBeenCalled());
      expect(downloadedAs).toBe('Shop-fixed-project.zip');
      expect(api.calls.some((c) => c.path === '/api/scans/s1/fixed-project')).toBe(true);
    } finally {
      click.mockRestore();
      URL.createObjectURL = saved.create;
      URL.revokeObjectURL = saved.revoke;
    }
  });

  it('shows the server error when the download is refused', async () => {
    mockApi({
      'GET /api/scans/:id/fixed-project/status': () => ({ body: status() }),
      'GET /api/scans/:id/fixed-project': () => ({
        status: 409,
        body: { error: 'A fix is being applied to this project right now. Try again in a moment.' },
      }),
    });
    renderPanel();
    await userEvent.click(await screen.findByRole('button', { name: 'Fixed Project' }));
    expect(await screen.findByText(/A fix is being applied/)).toBeInTheDocument();
  });

  it('starts Auto-Fix on the fixed project and opens its progress page', async () => {
    const api = mockApi({
      'GET /api/scans/:id/fixed-project/status': () => ({ body: status() }),
      'POST /api/scans/:id/autofix': () => ({ status: 201, body: { id: 'job-9', scanId: 's1' } }),
    });
    renderPanel();
    await userEvent.click(await screen.findByRole('button', { name: 'Auto-Fix all issues' }));
    expect(await screen.findByText('Auto-Fix job page')).toBeInTheDocument();
    expect(api.calls.some((c) => c.method === 'POST' && c.path === '/api/scans/s1/autofix')).toBe(
      true,
    );
  });

  it('disables both actions and links to the run while Auto-Fix is working', async () => {
    mockApi({
      'GET /api/scans/:id/fixed-project/status': () => ({
        body: status({ activeAutoFixJobId: 'job-7' }),
      }),
    });
    renderPanel();
    expect(await screen.findByTestId('fixed-project-autofix-running')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'View progress' })).toHaveAttribute(
      'href',
      '/autofix/job-7',
    );
    expect(screen.getByRole('button', { name: 'Fixed Project' })).toBeDisabled();
    expect(screen.getByRole('button', { name: 'Auto-Fix all issues' })).toBeDisabled();
  });
});
