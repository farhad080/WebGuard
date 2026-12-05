import type { AutoFixJob, Scan } from '@webguard/core';
import { fireEvent, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { strFromU8, unzipSync } from 'fflate';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  buildStreamingFolderZip,
  FOLDER_UPLOAD_CONFIG,
  prepareFolderSelection,
} from '../lib/folder-upload';
import { finding, installFakeXhr, mockApi, renderApp, rollup, scan, user } from '../test/utils';
import { scanPolling } from './ScanPage';

describe('upload → poll → dashboard', () => {
  beforeEach(() => {
    scanPolling.intervalMs = 20;
  });
  afterEach(() => {
    scanPolling.intervalMs = 2000;
  });

  it('uploads a ZIP with progress, polls the scan until completed, then shows the dashboard', async () => {
    const previous = scan({
      id: 's0',
      status: 'completed',
      createdAt: '2026-11-11T10:00:00.000Z',
      startedAt: '2026-11-11T10:00:01.000Z',
      finishedAt: '2026-11-11T10:00:05.000Z',
      summary: { rollup: rollup({ total: 6, riskScore: 70, grade: 'F' }) },
    });
    const statuses: Scan['status'][] = ['queued', 'running', 'running', 'completed'];
    let polls = 0;
    const { calls } = mockApi({
      'GET /api/auth/me': () => ({ body: user }),
      'GET /api/projects/:id': () => ({
        body: { id: 'p1', userId: 'u1', name: 'Shop', createdAt: '2026-11-10T00:00:00.000Z' },
      }),
      'GET /api/projects/:id/scans': () => ({ body: [previous] }),
      'GET /api/scans/:id': () => {
        const status = statuses[Math.min(polls, statuses.length - 1)]!;
        polls += 1;
        return {
          body: scan({
            id: 's1',
            status,
            createdAt: '2026-11-12T10:00:00.000Z',
            startedAt: status === 'queued' ? null : '2026-11-12T10:00:01.000Z',
            finishedAt: status === 'completed' ? '2026-11-12T10:00:04.000Z' : null,
            summary:
              status === 'completed'
                ? {
                    rollup: rollup(),
                    informationalNotes: [
                      {
                        id: 'captcha',
                        title: 'CAPTCHA bypass',
                        references: ['#15'],
                        note: 'Runtime behavior; test dynamically.',
                      },
                    ],
                  }
                : null,
          }),
        };
      },
      'GET /api/scans/:id/findings': () => ({
        body: [finding({ severity: 'critical' }), finding({ severity: 'high', confidence: 0.3 })],
      }),
    });
    const xhr = installFakeXhr(() => ({ status: 201, body: scan({ id: 's1' }) }));

    renderApp('/projects/p1');
    expect(await screen.findByRole('heading', { name: 'Shop' })).toBeInTheDocument();

    const file = new File(['PK\u0003\u0004'], 'site.zip', { type: 'application/zip' });
    const input = screen.getByLabelText(/drop a project zip/i);
    await userEvent.upload(input, file);

    // Upload progress is visible while the bytes are in flight.
    expect(await screen.findByRole('progressbar', { name: 'Upload progress' })).toBeInTheDocument();
    expect(xhr.sent[0]!.url).toBe('/api/projects/p1/scans');
    expect(xhr.sent[0]!.headers.Authorization).toMatch(/^Bearer /);
    expect((xhr.sent[0]!.body as FormData).get('file')).toBeInstanceOf(File);

    // Navigates to the live scan view, which polls without blocking.
    expect(await screen.findByTestId('scan-live')).toBeInTheDocument();

    // ...until the scan completes and the dashboard renders.
    const dashboard = await screen.findByTestId('dashboard', {}, { timeout: 3000 });
    expect(polls).toBeGreaterThanOrEqual(4);
    expect(screen.queryByTestId('scan-live')).not.toBeInTheDocument();
    expect(within(dashboard).getByTestId('total-findings')).toHaveTextContent('4');
    expect(within(dashboard).getByLabelText('Risk grade D')).toBeInTheDocument();

    // Trend against the previous completed scan of the project.
    const trend = within(dashboard).getByTestId('trend-tile');
    expect(trend).toHaveTextContent('6 → 4');
    expect(trend).toHaveTextContent('2 fewer findings');

    // Severity legend (HTML, not only the chart) and the OWASP chart.
    const legend = within(dashboard).getByRole('list', { name: 'Findings by severity' });
    expect(within(legend).getByText('Critical').parentElement).toHaveTextContent('Critical125%');
    expect(
      within(dashboard).getByRole('heading', { name: /OWASP Top 10:2025/ }),
    ).toBeInTheDocument();

    // Findings table and the separate informational section.
    expect(await screen.findByTestId('findings-count')).toHaveTextContent(
      'Showing 2 of 2 findings',
    );
    expect(screen.getByText(/1 need manual review/)).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: /Informational/ })).toBeInTheDocument();
    expect(screen.getByText('CAPTCHA bypass')).toBeInTheDocument();

    // No more polling once completed.
    const after = polls;
    await new Promise((r) => setTimeout(r, 100));
    expect(polls).toBe(after);
    expect(calls.filter((c) => c.path === '/api/scans/s1/findings')).toHaveLength(1);
  });

  it('shows the failure reason for a failed scan', async () => {
    mockApi({
      'GET /api/auth/me': () => ({ body: user }),
      'GET /api/scans/:id': () => ({
        body: scan({ status: 'failed', summary: { error: 'ZIP contains no files' } }),
      }),
    });
    renderApp('/scans/s1');
    expect(await screen.findByText('The scan failed')).toBeInTheDocument();
    expect(screen.getByText('ZIP contains no files')).toBeInTheDocument();
  });

  it('rejects a non-ZIP file before uploading', async () => {
    mockApi({
      'GET /api/auth/me': () => ({ body: user }),
      'GET /api/projects/:id': () => ({
        body: { id: 'p1', userId: 'u1', name: 'Shop', createdAt: '2026-11-10T00:00:00.000Z' },
      }),
      'GET /api/projects/:id/scans': () => ({ body: [] }),
    });
    const xhr = installFakeXhr(() => ({ status: 201, body: {} }));
    renderApp('/projects/p1');
    const input = await screen.findByLabelText(/drop a project zip/i);
    await userEvent.upload(input, new File(['x'], 'notes.txt', { type: 'text/plain' }), {
      applyAccept: false,
    });
    expect(await screen.findByRole('alert')).toHaveTextContent('"notes.txt" is not a .zip file.');
    expect(xhr.sent).toHaveLength(0);
  });
  it('shows how many dependency/build files were ignored during extraction', async () => {
    mockApi({
      'GET /api/auth/me': () => ({ body: user }),
      'GET /api/scans/:id': () => ({
        body: scan({
          status: 'completed',
          startedAt: '2026-11-12T10:00:01.000Z',
          finishedAt: '2026-11-12T10:00:04.000Z',
          summary: {
            rollup: rollup(),
            filesParsed: 3,
            extractedFiles: 3,
            skippedFileCount: 89654,
            skippedDirs: ['.git', 'node_modules'],
            profile: {
              languages: [{ language: 'javascript', files: 3, bytes: 300 }],
              frameworks: [],
              manifests: [],
              sensitivePaths: [],
              sourceFiles: [],
              ignored: {
                total: 0,
                byReason: { 'ignored-dir': 0, binary: 0, 'too-large': 0, unrecognized: 0 },
              },
              totals: { files: 3, bytes: 300 },
            },
          },
        }),
      }),
      'GET /api/projects/:id/scans': () => ({ body: [] }),
      'GET /api/scans/:id/findings': () => ({ body: [] }),
    });
    renderApp('/scans/s1');
    const line = await screen.findByTestId('skipped-files');
    expect(line).toHaveTextContent(
      `${(89654).toLocaleString()} dependency/build files in .git, node_modules (not extracted or scanned)`,
    );
  });

  describe('client-side size check (server MAX_UPLOAD_MB via GET /api/limits)', () => {
    const MiB = 1024 * 1024;
    const zipOf = (bytes: number) => {
      const file = new File(['PK'], 'project.zip', { type: 'application/zip' });
      Object.defineProperty(file, 'size', { value: bytes });
      return file;
    };
    const routes = () => ({
      'GET /api/auth/me': () => ({ body: user }),
      'GET /api/projects/:id': () => ({
        body: { id: 'p1', userId: 'u1', name: 'Shop', createdAt: '2026-11-10T00:00:00.000Z' },
      }),
      'GET /api/projects/:id/scans': () => ({ body: [] }),
      'GET /api/limits': () => ({ body: { maxUploadMb: 512, maxUploadBytes: 512 * MiB } }),
    });

    it('shows the server limit and sends a ~300 MB ZIP (over the old 50 MB cap)', async () => {
      mockApi(routes());
      const xhr = installFakeXhr(() => ({ status: 201, body: scan({ id: 's9' }) }));
      renderApp('/projects/p1');
      expect(await screen.findByText(/Max 512 MB\./)).toBeInTheDocument();
      const input = screen.getByLabelText(/drop a project zip/i);
      await userEvent.upload(input, zipOf(300 * MiB));
      await screen.findByText('Uploading…');
      expect(xhr.sent).toHaveLength(1);
    });

    it('rejects a ZIP over the server limit before uploading, stating the limit', async () => {
      mockApi(routes());
      const xhr = installFakeXhr(() => ({ status: 201, body: {} }));
      renderApp('/projects/p1');
      await screen.findByText(/Max 512 MB\./);
      await userEvent.upload(screen.getByLabelText(/drop a project zip/i), zipOf(600 * MiB));
      expect(await screen.findByRole('alert')).toHaveTextContent(
        '"project.zip" is 600 MB; the upload limit is 512 MB.',
      );
      expect(xhr.sent).toHaveLength(0);
    });
  });

  describe('folder upload on New scan card (scope, filtering, batching, edge cases)', () => {
    const MiB = 1024 * 1024;

    function folderFile(relPath: string, content: string, byteSize?: number): File {
      const f = new File([content], relPath.split('/').pop()!, { type: 'text/plain' });
      Object.defineProperty(f, 'webkitRelativePath', {
        value: relPath,
        configurable: true,
      });
      if (byteSize !== undefined) {
        Object.defineProperty(f, 'size', { value: byteSize, configurable: true });
      }
      return f;
    }

    function baseProjectRoutes(limitOverrides: Record<string, number> = {}) {
      return {
        'GET /api/auth/me': () => ({ body: user }),
        'GET /api/projects/:id': () => ({
          body: { id: 'p1', userId: 'u1', name: 'Shop', createdAt: '2026-11-10T00:00:00.000Z' },
        }),
        'GET /api/projects/:id/scans': () => ({ body: [] }),
        'GET /api/scans/:id': () => ({ body: scan({ id: 's-folder', status: 'queued' }) }),
        'GET /api/limits': () => ({
          body: {
            maxUploadMb: 512,
            maxUploadBytes: 512 * MiB,
            maxExtractedMb: 2048,
            maxExtractedBytes: 2048 * MiB,
            maxExtractedFiles: 100_000,
            ...limitOverrides,
          },
        }),
      };
    }

    it('filters ignored dirs/binaries while keeping .env, manifests, lockfiles & non-ASCII names, shows summary, and streams a valid ZIP to the existing scan endpoint', async () => {
      mockApi(baseProjectRoutes());
      const xhr = installFakeXhr(() => ({ status: 201, body: scan({ id: 's-folder' }) }));
      const ue = userEvent.setup();

      renderApp('/projects/p1');
      expect(await screen.findByRole('button', { name: 'Choose folder' })).toBeInTheDocument();
      expect(screen.getByText('or upload a project folder')).toBeInTheDocument();

      const files = [
        // Kept (6 files: .env, manifests/lockfiles, source, non-ASCII source)
        folderFile('acme-app/.env', 'STRIPE_KEY=sk_live_1234567890abcdef\n'),
        folderFile('acme-app/package.json', '{"name":"acme-app"}\n'),
        folderFile('acme-app/package-lock.json', '{"lockfileVersion":3}\n'),
        folderFile('acme-app/composer.json', '{"name":"acme/php"}\n'),
        folderFile('acme-app/src/server.js', 'console.log("hi");\n'),
        folderFile('acme-app/src/café-sécurité/αρχείο.js', 'export const x = 1;\n'),
        // Ignored (6 files: node_modules, .git, vendor, .DS_Store, binary .png, oversize file)
        folderFile('acme-app/node_modules/express/index.js', 'module.exports = {};'),
        folderFile('acme-app/.git/HEAD', 'ref: refs/heads/main\n'),
        folderFile('acme-app/vendor/autoload.php', '<?php // vendor'),
        folderFile('acme-app/.DS_Store', '\u0000\u0000'),
        folderFile('acme-app/public/logo.png', 'PNGDATA'),
        folderFile(
          'acme-app/src/giant-bundle.js',
          'x',
          FOLDER_UPLOAD_CONFIG.maxSingleFileBytes + 1024,
        ),
      ];

      const folderInput = screen.getByTestId('folder-input');
      fireEvent.change(folderInput, { target: { files } });

      const summary = await screen.findByTestId('folder-summary');
      expect(within(summary).getByTestId('folder-summary-name')).toHaveTextContent('acme-app');
      expect(within(summary).getByTestId('folder-summary-kept')).toHaveTextContent('6');
      expect(within(summary).getByTestId('folder-summary-ignored')).toHaveTextContent('6');
      expect(xhr.sent).toHaveLength(0);

      // Clicking "Start scan" zips in-browser and posts to the EXISTING /api/projects/p1/scans endpoint
      await ue.click(within(summary).getByRole('button', { name: 'Start scan' }));
      expect(await screen.findByTestId('scan-live')).toBeInTheDocument();
      expect(xhr.sent).toHaveLength(1);
      expect(xhr.sent[0]!.url).toBe('/api/projects/p1/scans');

      const sentFile = (xhr.sent[0]!.body as FormData).get('file') as File;
      expect(sentFile.name).toBe('acme-app.zip');
      expect(sentFile.type).toBe('application/zip');

      const rawZipBytes =
        typeof sentFile.arrayBuffer === 'function'
          ? new Uint8Array(await sentFile.arrayBuffer())
          : await new Promise<Uint8Array>((resolve, reject) => {
              const r = new FileReader();
              r.onload = () => resolve(new Uint8Array(r.result as ArrayBuffer));
              r.onerror = () => reject(r.error);
              r.readAsArrayBuffer(sentFile);
            });
      const unzipped = unzipSync(rawZipBytes);
      expect(Object.keys(unzipped).sort()).toEqual([
        '.env',
        'composer.json',
        'package-lock.json',
        'package.json',
        'src/café-sécurité/αρχείο.js',
        'src/server.js',
      ]);
      expect(strFromU8(unzipped['.env']!)).toBe('STRIPE_KEY=sk_live_1234567890abcdef\n');
    });

    it('reads dragged nested folders with >100 files across multiple readEntries() batches and rejects mixed zip+folder drops', async () => {
      mockApi(baseProjectRoutes());
      installFakeXhr(() => ({ status: 201, body: scan({ id: 's-batch' }) }));

      renderApp('/projects/p1');
      const dropzone = await screen.findByTestId('dropzone');

      // Build a fake WebKitDirectoryEntry tree where `src/routes` has 135 files returned in 3 batches (60 + 60 + 15 + 0)
      function makeFileEntry(name: string, content: string) {
        return {
          isFile: true,
          isDirectory: false,
          name,
          file: (cb: (f: File) => void) => cb(new File([content], name, { type: 'text/plain' })),
        };
      }
      function makeDirEntry(name: string, children: unknown[], batchSize = 60) {
        return {
          isFile: false,
          isDirectory: true,
          name,
          createReader: () => {
            let offset = 0;
            return {
              readEntries: (cb: (entries: unknown[]) => void) => {
                const slice = children.slice(offset, offset + batchSize);
                offset += batchSize;
                cb(slice);
              },
            };
          },
        };
      }

      const routeFiles = Array.from({ length: 135 }, (_, i) =>
        makeFileEntry(`route-${i + 1}.js`, `export const r${i + 1} = ${i + 1};\n`),
      );
      const nestedDir = makeDirEntry('routes', routeFiles, 60);
      const ignoredGit = makeDirEntry('.git', [makeFileEntry('config', '[core]')]);
      const rootDir = makeDirEntry('big-project', [
        makeFileEntry('.env', 'PORT=3000\n'),
        nestedDir,
        ignoredGit,
      ]);

      // 1. Mixed drop (a .zip AND a folder together) -> rejected with clear message
      fireEvent.drop(dropzone, {
        dataTransfer: {
          items: [
            {
              kind: 'file',
              webkitGetAsEntry: () => makeFileEntry('archive.zip', 'PK\u0003\u0004'),
            },
            {
              kind: 'file',
              webkitGetAsEntry: () => rootDir,
            },
          ],
          files: [],
        },
      });
      expect(await screen.findByRole('alert')).toHaveTextContent(/one source at a time/i);

      // 2. Single dragged folder with 135 nested route files + .env + 1 ignored .git file
      fireEvent.drop(dropzone, {
        dataTransfer: {
          items: [{ kind: 'file', webkitGetAsEntry: () => rootDir }],
          files: [],
        },
      });

      const summary = await screen.findByTestId('folder-summary');
      expect(within(summary).getByTestId('folder-summary-name')).toHaveTextContent('big-project');
      expect(within(summary).getByTestId('folder-summary-kept')).toHaveTextContent('136');
      expect(within(summary).getByTestId('folder-summary-ignored')).toHaveTextContent('1');

      // Clear button resets the selection cleanly
      await userEvent.click(within(summary).getByRole('button', { name: 'Clear' }));
      expect(screen.queryByTestId('folder-summary')).not.toBeInTheDocument();
    });

    it('handles empty folder, no scannable files, over-limit counts/MB, midway cancel, HTML-like names safely, and unsupported browsers', async () => {
      mockApi(baseProjectRoutes({ maxExtractedFiles: 3, maxUploadMb: 1 }));

      // Controllable slow XHR so midway cancellation can be tested reliably
      class SlowFakeXhr {
        status = 0;
        response: unknown = null;
        responseType = '';
        upload: {
          onprogress:
            | ((e: { lengthComputable: boolean; loaded: number; total: number }) => void)
            | null;
        } = { onprogress: null };
        onload: (() => void) | null = null;
        onerror: (() => void) | null = null;
        onabort: (() => void) | null = null;
        open() {}
        setRequestHeader() {}
        abort() {
          this.onabort?.();
        }
        send() {
          setTimeout(
            () => this.upload.onprogress?.({ lengthComputable: true, loaded: 40, total: 100 }),
            5,
          );
        }
      }
      vi.stubGlobal('XMLHttpRequest', SlowFakeXhr);

      const { container, unmount } = renderApp('/projects/p1');
      const folderInput = await screen.findByTestId('folder-input');

      // 1. Empty folder
      fireEvent.change(folderInput, { target: { files: [] } });
      expect(await screen.findByRole('alert')).toHaveTextContent(/is empty/i);

      // 2. Folder with no scannable files (only node_modules + .png)
      fireEvent.change(folderInput, {
        target: {
          files: [
            folderFile('img-only/node_modules/a/index.js', '1'),
            folderFile('img-only/banner.png', 'PNG'),
          ],
        },
      });
      expect(await screen.findByRole('alert')).toHaveTextContent(
        /No scannable source files were found in "img-only" \(2 ignored/i,
      );

      // 3. Over file-count limit (5 kept files vs limit 3 -> states "2 files over the 3-file limit")
      fireEvent.change(folderInput, {
        target: {
          files: [
            folderFile('too-many/a.js', '1'),
            folderFile('too-many/b.js', '2'),
            folderFile('too-many/c.js', '3'),
            folderFile('too-many/d.js', '4'),
            folderFile('too-many/e.js', '5'),
          ],
        },
      });
      expect(await screen.findByRole('alert')).toHaveTextContent(
        /2 files over the 3-file limit/i,
      );

      // 3b. Resulting ZIP over maxUploadMb states exact MB over the upload limit
      const highEntropyA = crypto.getRandomValues(new Uint8Array(65_536));
      const highEntropyB = crypto.getRandomValues(new Uint8Array(65_536));
      const selOverZip = prepareFolderSelection('huge-zip', [
        {
          relativePath: 'src/blob-a.js',
          file: new File([highEntropyA], 'blob-a.js', { type: 'text/javascript' }),
        },
        {
          relativePath: 'src/blob-b.js',
          file: new File([highEntropyB], 'blob-b.js', { type: 'text/javascript' }),
        },
      ]);
      await expect(
        buildStreamingFolderZip(selOverZip, { maxUploadMb: 0.1 }),
      ).rejects.toThrow(/over the 0\.1 MB upload limit/i);

      // 4. Folder name containing HTML (`<img src=x onerror=alert(1)>`) is escaped as text + midway cancel works
      fireEvent.change(folderInput, {
        target: {
          files: [folderFile('<img src=x onerror=alert(1)>/index.js', 'const a = 1;\n')],
        },
      });
      const summary = await screen.findByTestId('folder-summary');
      expect(within(summary).getByTestId('folder-summary-name')).toHaveTextContent(
        '<img src=x onerror=alert(1)>',
      );
      expect(container.querySelectorAll('img')).toHaveLength(0);

      await userEvent.click(within(summary).getByRole('button', { name: 'Start scan' }));
      const cancelBtn = await screen.findByRole('button', { name: 'Cancel upload' });
      await userEvent.click(cancelBtn);
      expect(await screen.findByRole('alert')).toHaveTextContent(/Upload cancelled/i);
      unmount();

      // 5. Browser without directory-upload support hides the button and shows a short note
      const proto = HTMLInputElement.prototype as unknown as Record<string, unknown>;
      const prevDesc = Object.getOwnPropertyDescriptor(proto, 'webkitdirectory');
      delete proto.webkitdirectory;
      try {
        renderApp('/projects/p1');
        expect(await screen.findByTestId('folder-unsupported-note')).toHaveTextContent(
          /Folder upload is not supported in this browser/i,
        );
        expect(screen.queryByRole('button', { name: 'Choose folder' })).not.toBeInTheDocument();
      } finally {
        if (prevDesc) Object.defineProperty(proto, 'webkitdirectory', prevDesc);
      }
    });

    it('leaves the Auto-Fix page completely untouched (no Choose folder button, ZIP upload works as before)', async () => {
      const queuedJob: AutoFixJob = {
        id: 'af-check',
        userId: user.id,
        projectId: null,
        originalFilename: 'clean.zip',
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
        createdAt: '2026-12-02T00:00:00.000Z',
      };

      mockApi({
        'GET /api/auth/me': () => ({ body: user }),
        'GET /api/limits': () => ({
          body: { maxUploadMb: 512, maxUploadBytes: 512 * MiB, autoFixMaxUploadMb: 512 },
        }),
        'GET /api/autofix': () => ({ body: [] }),
        'GET /api/autofix/:id': () => ({ body: queuedJob }),
      });
      const xhr = installFakeXhr(() => ({ status: 201, body: queuedJob }));

      renderApp('/autofix');
      expect(await screen.findByRole('heading', { name: 'Auto-Fix' })).toBeInTheDocument();
      expect(screen.queryByRole('button', { name: 'Choose folder' })).not.toBeInTheDocument();
      expect(screen.queryByTestId('folder-input')).not.toBeInTheDocument();
      expect(screen.queryByText(/or upload a project folder/i)).not.toBeInTheDocument();

      const zip = new File(['PK\u0003\u0004'], 'clean.zip', { type: 'application/zip' });
      await userEvent.upload(screen.getByLabelText(/drop a project zip/i), zip);
      expect(xhr.sent).toHaveLength(1);
      expect(xhr.sent[0]!.url).toBe('/api/autofix');
    });
  });
});
