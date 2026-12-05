import { existsSync } from 'node:fs';
import { mkdtemp, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import type { Finding } from '@webguard/core';
import request from 'supertest';
import { afterAll, afterEach, beforeEach, describe, expect, it } from 'vitest';
import {
  buildStreamingFolderZip,
  prepareFolderSelection,
} from '../../../web/src/lib/folder-upload.js';
import { createUserWithToken, resetDatabase } from '../../test/helpers.js';
import { buildZip } from '../../test/zip-writer.js';
import { createApp } from '../app.js';
import { prisma } from '../db.js';
import { processScan } from './process-scan.js';
import { closeScanQueue, getScanQueue } from './queue.js';
import { getStorage } from './storage.js';

const app = createApp();
const TEST_ENV_SECRET = ['sk_', 'live_', 'FolderUploadParitySecret123456'].join('');

let auth: string;
let projectId: string;
let scratchDir: string;

beforeEach(async () => {
  await resetDatabase();
  await getScanQueue().obliterate({ force: true });
  await getStorage()
    .deletePrefix('scans')
    .catch(() => undefined);
  auth = (await createUserWithToken('alice@example.com')).auth;
  const projRes = await request(app)
    .post('/api/projects')
    .set('Authorization', auth)
    .send({ name: 'Folder Parity Project' });
  projectId = projRes.body.id;
  scratchDir = await mkdtemp(path.join(os.tmpdir(), 'webguard-folder-parity-'));
});

afterEach(async () => {
  await rm(scratchDir, { recursive: true, force: true }).catch(() => undefined);
});

afterAll(async () => {
  await getScanQueue().obliterate({ force: true });
  await closeScanQueue();
  await prisma.$disconnect();
});

describe('Folder-built ZIP scan parity & server-side zip-slip enforcement', () => {
  it('produces identical findings and relative paths when scanning a folder-built ZIP vs. an equivalent archive ZIP', async () => {
    const files: Array<{ relPath: string; content: string }> = [
      {
        relPath: '.env',
        content: `STRIPE_SECRET_KEY=${TEST_ENV_SECRET}\n`,
      },
      {
        relPath: 'package.json',
        content: JSON.stringify(
          {
            name: 'shop-demo',
            version: '1.0.0',
            dependencies: { express: '^4.21.0', helmet: '^8.0.0', mysql2: '^3.11.0' },
          },
          null,
          2,
        ),
      },
      {
        relPath: 'src/café/users.js',
        content: [
          "const express = require('express');",
          "const helmet = require('helmet');",
          "const mysql = require('mysql2');",
          'const app = express();',
          'app.use(helmet());',
          'const db = mysql.createConnection({ host: "localhost" });',
          "app.get('/users', (req, res) => {",
          '  db.query("SELECT * FROM users WHERE id = \'" + req.query.id + "\'", (e, r) => res.json(r));',
          '});',
          'module.exports = app;',
          '',
        ].join('\n'),
      },
    ];

    // 1. Build a folder ZIP in memory using the browser's `prepareFolderSelection` + `buildStreamingFolderZip`
    //    (also include ignored `node_modules` and `.git` entries to confirm parity!)
    const selection = prepareFolderSelection('shop-demo', [
      ...files.map((f) => ({
        relativePath: f.relPath,
        file: new File([f.content], f.relPath.split('/').pop()!, { type: 'text/plain' }),
      })),
      {
        relativePath: 'node_modules/left-pad/index.js',
        file: new File(['module.exports = 1;'], 'index.js'),
      },
      {
        relativePath: '.git/HEAD',
        file: new File(['ref: refs/heads/main\n'], 'HEAD'),
      },
    ]);
    const folderZipFile = await buildStreamingFolderZip(selection, { maxUploadMb: 512 });
    const folderZipBuffer = Buffer.from(await folderZipFile.arrayBuffer());

    // Upload folder-built ZIP through existing POST /api/projects/:id/scans endpoint
    const uploadFolderRes = await request(app)
      .post(`/api/projects/${projectId}/scans`)
      .set('Authorization', auth)
      .attach('file', folderZipBuffer, {
        filename: folderZipFile.name,
        contentType: 'application/zip',
      });
    expect(uploadFolderRes.status).toBe(201);
    const folderScanId = uploadFolderRes.body.id as string;
    await processScan(folderScanId);

    // 2. Upload equivalent server-built ZIP through the same endpoint
    const referenceZipBuffer = buildZip(
      files.map((f) => ({ name: f.relPath, data: f.content, deflate: true })),
    );
    const uploadRefRes = await request(app)
      .post(`/api/projects/${projectId}/scans`)
      .set('Authorization', auth)
      .attach('file', referenceZipBuffer, {
        filename: 'shop-demo.zip',
        contentType: 'application/zip',
      });
    expect(uploadRefRes.status).toBe(201);
    const refScanId = uploadRefRes.body.id as string;
    await processScan(refScanId);

    const folderFindings = (
      await request(app).get(`/api/scans/${folderScanId}/findings`).set('Authorization', auth)
    ).body as Finding[];
    const refFindings = (
      await request(app).get(`/api/scans/${refScanId}/findings`).set('Authorization', auth)
    ).body as Finding[];

    expect(folderFindings.length).toBeGreaterThanOrEqual(2);
    const normalize = (list: Finding[]) =>
      list.map((f) => ({
        detectorId: f.detectorId,
        filePath: f.filePath,
        lineStart: f.lineStart,
        lineEnd: f.lineEnd,
        severity: f.severity,
        snippet: f.snippet,
      }));

    expect(normalize(folderFindings)).toEqual(normalize(refFindings));
    expect(folderFindings.some((f) => f.filePath === '.env')).toBe(true);
    expect(folderFindings.some((f) => f.filePath === 'src/café/users.js')).toBe(true);
  });

  it('still rejects a crafted ZIP containing "../" zip-slip entries on the server without writing outside destination', async () => {
    const escapedTarget = path.join(scratchDir, 'escaped-pwned.txt');
    const maliciousZip = buildZip([
      { name: 'src/ok.js', data: 'console.log(1);\n' },
      { name: '../../../escaped-pwned.txt', data: 'pwned' },
    ]);

    const uploadRes = await request(app)
      .post(`/api/projects/${projectId}/scans`)
      .set('Authorization', auth)
      .attach('file', maliciousZip, {
        filename: 'crafted.zip',
        contentType: 'application/zip',
      });
    expect(uploadRes.status).toBe(201);
    const scanId = uploadRes.body.id as string;

    await expect(processScan(scanId)).rejects.toThrow(/Unsafe path in archive/i);

    const scanRes = await request(app).get(`/api/scans/${scanId}`).set('Authorization', auth);
    expect(scanRes.body.status).toBe('failed');
    expect(scanRes.body.summary?.error).toMatch(/Unsafe path in archive/i);
    expect(existsSync(escapedTarget)).toBe(false);
  });
});
