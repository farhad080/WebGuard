import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';
import { mockApi } from '../test/utils';
import { ReportButtons } from './ReportButtons';

describe('report exports', () => {
  it('offers the HTML and PDF reports only', () => {
    mockApi({});
    render(
      <MemoryRouter>
        <ReportButtons scanId="s1" />
      </MemoryRouter>,
    );
    expect(screen.getByRole('link', { name: 'Open HTML report' })).toHaveAttribute(
      'href',
      '/scans/s1/report',
    );
    expect(screen.getByRole('button', { name: 'Download PDF' })).toBeInTheDocument();
    expect(screen.queryByText(/JSON/i)).not.toBeInTheDocument();
    expect(screen.getAllByRole('button')).toHaveLength(1);
  });

  it('downloads the PDF from report.pdf', async () => {
    const api = mockApi({
      'GET /api/scans/:id/report.pdf': () => ({
        body: '%PDF-1.7',
        headers: { 'Content-Type': 'application/pdf' },
      }),
    });
    // jsdom has no object URLs: provide them for this test only.
    const saved = { create: URL.createObjectURL, revoke: URL.revokeObjectURL };
    const createObjectURL = vi.fn(() => 'blob:report');
    URL.createObjectURL = createObjectURL;
    URL.revokeObjectURL = vi.fn();
    const click = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});
    try {
      render(
        <MemoryRouter>
          <ReportButtons scanId="s1" />
        </MemoryRouter>,
      );
      await userEvent.click(screen.getByRole('button', { name: 'Download PDF' }));
      await waitFor(() => expect(click).toHaveBeenCalled());
      expect(api.calls.map((c) => c.path)).toEqual(['/api/scans/s1/report.pdf']);
      expect(createObjectURL).toHaveBeenCalledTimes(1);
    } finally {
      click.mockRestore();
      URL.createObjectURL = saved.create;
      URL.revokeObjectURL = saved.revoke;
    }
  });
});
