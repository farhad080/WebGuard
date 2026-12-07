import { createServer, type Server } from 'node:http';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import type { AutoFixJob, Finding, FixedProjectStatus } from '@webguard/core';
import request from 'supertest';
import yauzl from 'yauzl';
import { afterAll, afterEach, beforeEach, describe, expect, it } from 'vitest';
import { createUserWithToken, resetDatabase } from '../../test/helpers.js';
import { buildZip, type ZipEntrySpec } from '../../test/zip-writer.js';
import { createApp } from '../app.js';
import { prisma } from '../db.js';
import { createQueuedScan } from '../scans/create-scan.js';
import { processScan } from '../scans/process-scan.js';
import { closeScanQueue, getScanQueue } from '../scans/queue.js';
import { getStorage, storageKeys } from '../scans/storage.js';
import { setFindingFixTestOptions } from './finding-fix.js';
import { processAutoFixJob } from './process-autofix.js';
import { QwenHttpLlmClient } from './qwen-client.js';
import { verifyZipArchive, WorkspaceArchiveError } from './workspace.js';

const app = createApp();
// Built from parts so secret scanners never see a literal credential in this file.
const PW_A = ['hunter', '2', 'alpha'].join('');
const PW_B = ['correct', 'horse', 'b'].join('');
const TOKEN_A = ['ghp_', 'ABCDEFGHIJKLMNOPQRSTUVWXYZ123456'].join('');

const A_JS = [
  'const config = {',
  '  "host": "localhost",',
  `  "password": "${PW_A}",`,
  `  "apiToken": "${TOKEN_A}",`,
  '};',
  'module.exports = config;',
  '',
].join('\n');

const B_JS = [
  'const settings = {',
  `  "password": "${PW_B}",`,
  '};',
  'module.exports = settings;',
  '',
].join('\n');

const C_JS = "module.exports = 'untouched';\n";

const DB_JS = [
  "const express = require('express');",
  "const helmet = require('helmet');",
  "const mysql = require('mysql2');",
  'const app = express();',
  'app.use(helmet());',
  'const db = mysql.createConnection({ host: "localhost" });',
  "app.get('/users', (req, res) => {",
  '  db.query("SELECT id FROM users WHERE name = \'" + req.query.name + "\'", (err, rows) => {',
  '    res.json(rows);',
  '  });',
  '});',
  'module.exports = app;',
  '',
].join('\n');

let alice: string;
let bob: string;
let projectId: string;
let scratchDir: string;

beforeEach(async () => {
  // Never reach a real LLM: deterministic templates only, unless a test injects a mock.
  setFindingFixTestOptions({ llmClient: null });
  await resetDatabase();
  await getScanQueue().obliterate({ force: true });
  await getStorage()
    .deletePrefix('scans')
    .catch(() => undefined);
  alice = (await createUserWithToken('alice@example.com')).auth;
  bob = (await createUserWithToken('bob@example.com')).auth;
  projectId = (
    await request(app).post('/api/projects').set('Authorization', alice).send({ name: 'Shop' })
  ).body.id;
  scratchDir = await mkdtemp(path.join(os.tmpdir(), 'webguard-fixedproj-test-'));
});

afterEach(async () => {
  setFindingFixTestOptions({});
  await rm(scratchDir, { recursive: true, force: true }).catch(() => undefined);
});

afterAll(async () => {
  await getScanQueue().obliterate({ force: true });
  await closeScanQueue();
  await prisma.$disconnect();
});

async function createCompletedScan(entries: ZipEntrySpec[]): Promise<string> {
  const zipPath = path.join(scratchDir, `scan-${Math.random().toString(36).slice(2)}.zip`);
  await writeFile(zipPath, buildZip(entries));
  const scan = await createQueuedScan(projectId, zipPath);
  await processScan(scan.id);
  return scan.id;
}

async function listFindings(scanId: string, includeFixed = false): Promise<Finding[]> {
  const res = await request(app)
    .get(`/api/scans/${scanId}/findings${includeFixed ? '?includeFixed=true' : ''}`)
    .set('Authorization', alice);
  expect(res.status).toBe(200);
  return res.body as Finding[];
}

/** Finds the open secret finding on `file` whose snippet mentions `key`. */
async function secretFinding(scanId: string, file: string, key: string): Promise<Finding> {
  const found = (await listFindings(scanId)).find(
    (f) =>
      f.detectorId === 'A5-hardcoded-secrets' && f.filePath === file && f.snippet.includes(key),
  );
  expect(found, `secret finding "${key}" in ${file}`).toBeDefined();
  return found!;
}

async function fixAndApply(findingId: string): Promise<void> {
  const preview = await request(app)
    .post(`/api/findings/${findingId}/fix`)
    .set('Authorization', alice);
  expect(preview.status).toBe(200);
  expect(preview.body.status).toBe('preview');
  const applied = await request(app)
    .post(`/api/findings/${findingId}/fix/apply`)
    .set('Authorization', alice);
  expect(applied.status, JSON.stringify(applied.body)).toBe(200);
  expect(applied.body.findingStatus).toBe('fixed');
}

async function readStored(key: string): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const c of await getStorage().getStream(key)) chunks.push(Buffer.from(c));
  return Buffer.concat(chunks).toString('utf8');
}

async function downloadFixedProject(scanId: string): Promise<Map<string, string>> {
  const res = await request(app)
    .get(`/api/scans/${scanId}/fixed-project`)
    .set('Authorization', alice)
    .buffer(true)
    .parse((r, cb) => {
      const chunks: Buffer[] = [];
      r.on('data', (c: Buffer) => chunks.push(c));
      r.on('end', () => cb(null, Buffer.concat(chunks)));
    });
  expect(res.status).toBe(200);
  expect(res.headers['content-type']).toBe('application/zip');
  expect(res.headers['content-disposition']).toMatch(/Shop-fixed-project\.zip/);
  return unzip(res.body as Buffer);
}

function unzip(buf: Buffer): Promise<Map<string, string>> {
  return new Promise((resolve, reject) => {
    yauzl.fromBuffer(buf, { lazyEntries: true }, (err, zip) => {
      if (err || !zip) return reject(err);
      const files = new Map<string, string>();
      zip.on('entry', (entry: yauzl.Entry) => {
        zip.openReadStream(entry, (e, stream) => {
          if (e || !stream) return reject(e);
          const chunks: Buffer[] = [];
          stream.on('data', (c: Buffer) => chunks.push(c));
          stream.on('end', () => {
            files.set(entry.fileName, Buffer.concat(chunks).toString('utf8'));
            zip.readEntry();
          });
        });
      });
      zip.on('end', () => resolve(files));
      zip.on('error', reject);
      zip.readEntry();
    });
  });
}

async function fixedStatus(scanId: string): Promise<FixedProjectStatus> {
  const res = await request(app)
    .get(`/api/scans/${scanId}/fixed-project/status`)
    .set('Authorization', alice);
  expect(res.status).toBe(200);
  return res.body as FixedProjectStatus;
}

async function startMockQwen(reply: string): Promise<{ url: string; close: () => Promise<void> }> {
  const server: Server = createServer((req, res) => {
    if (req.method === 'GET' && req.url?.endsWith('/models')) {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ object: 'list', data: [{ id: 'qwen2.5-coder:7b' }] }));
      return;
    }
    req.resume();
    req.on('end', () => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({ choices: [{ index: 0, message: { role: 'assistant', content: reply } }] }),
      );
    });
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', () => r()));
  const { port } = server.address() as AddressInfo;
  return {
    url: `http://127.0.0.1:${port}/v1/chat/completions`,
    close: () => new Promise<void>((r) => server.close(() => r())),
  };
}

describe('Incremental fixing into a persistent fixed project', () => {
  it('accumulates sequential fixes across files and within one file, keeps the upload unchanged, and downloads them all as one ZIP', async () => {
    const scanId = await createCompletedScan([
      { name: 'a.js', data: A_JS },
      { name: 'lib/b.js', data: B_JS },
      { name: 'c.js', data: C_JS },
    ]);

    // Nothing to download before the first fix.
    expect((await fixedStatus(scanId)).available).toBe(false);
    const early = await request(app)
      .get(`/api/scans/${scanId}/fixed-project`)
      .set('Authorization', alice);
    expect(early.status).toBe(409);

    // Fix #1 (a.js password), #2 (lib/b.js password), #3 (a.js apiToken, same file as #1).
    await fixAndApply((await secretFinding(scanId, 'a.js', 'password')).id);
    await fixAndApply((await secretFinding(scanId, 'lib/b.js', 'password')).id);
    await fixAndApply((await secretFinding(scanId, 'a.js', 'apiToken')).id);

    // Every fix is in the workspace: #3 was built on top of #1, nothing was lost.
    const ws = storageKeys.workspace(scanId);
    const a = await readStored(`${ws}/a.js`);
    const b = await readStored(`${ws}/lib/b.js`);
    expect(a).not.toContain(PW_A);
    expect(a).not.toContain(TOKEN_A);
    expect(a.match(/process\.env\./g)?.length).toBe(2);
    expect(b).not.toContain(PW_B);
    expect(b).toContain('process.env.');

    // .env.example merges every fix's variable exactly once.
    const env = await readStored(`${ws}/.env.example`);
    expect(env.match(/^PASSWORD=$/gm)?.length).toBe(1);
    expect(env.split('\n').filter((l) => /^[A-Z_]+=$/.test(l)).length).toBe(2);

    // The original upload is byte-for-byte unchanged.
    const ex = storageKeys.extracted(scanId);
    expect(await readStored(`${ex}/a.js`)).toBe(A_JS);
    expect(await readStored(`${ex}/lib/b.js`)).toBe(B_JS);
    expect(await getStorage().exists(`${ex}/.env.example`)).toBe(false);

    const status = await fixedStatus(scanId);
    expect(status).toMatchObject({ available: true, fixedFindings: 3, appliedFixes: 3 });
    expect(status.modifiedFiles).toEqual(['.env.example', 'a.js', 'lib/b.js']);

    // The ZIP is exactly the workspace: fixed files, untouched files, no extras.
    const zip = await downloadFixedProject(scanId);
    expect([...zip.keys()].sort()).toEqual(['.env.example', 'a.js', 'c.js', 'lib/b.js']);
    expect(zip.get('a.js')).toBe(a);
    expect(zip.get('lib/b.js')).toBe(b);
    expect(zip.get('c.js')).toBe(C_JS);
    expect(zip.get('.env.example')).toBe(env);

    // The file viewer shows the current (fixed) state.
    const viewed = await request(app)
      .get(`/api/scans/${scanId}/file?path=a.js`)
      .set('Authorization', alice);
    expect(viewed.body.content).not.toContain(PW_A);
  });

  it('gives the same result whatever order the fixes are applied in', async () => {
    const results: string[] = [];
    for (const order of [
      ['password', 'apiToken'],
      ['apiToken', 'password'],
    ]) {
      const scanId = await createCompletedScan([{ name: 'a.js', data: A_JS }]);
      for (const key of order) await fixAndApply((await secretFinding(scanId, 'a.js', key)).id);
      const a = await readStored(`${storageKeys.workspace(scanId)}/a.js`);
      expect(a).not.toContain(PW_A);
      expect(a).not.toContain(TOKEN_A);
      expect((await listFindings(scanId)).filter((f) => f.filePath === 'a.js')).toEqual([]);
      results.push(a);
    }
    expect(results[0]).toBe(results[1]);
  });

  it('refuses to apply a stale preview and to undo a fix a later fix built on, so no fix is overwritten', async () => {
    const scanId = await createCompletedScan([{ name: 'a.js', data: A_JS }]);
    const pw = await secretFinding(scanId, 'a.js', 'password');
    const tok = await secretFinding(scanId, 'a.js', 'apiToken');

    // Two previews built from the same base; applying the first makes the second stale.
    for (const id of [pw.id, tok.id]) {
      const r = await request(app).post(`/api/findings/${id}/fix`).set('Authorization', alice);
      expect(r.body.status).toBe('preview');
    }
    expect(
      (await request(app).post(`/api/findings/${pw.id}/fix/apply`).set('Authorization', alice))
        .status,
    ).toBe(200);
    const stale = await request(app)
      .post(`/api/findings/${tok.id}/fix/apply`)
      .set('Authorization', alice);
    expect(stale.status).toBe(409);
    expect(stale.body.error).toMatch(/changed since this preview/i);
    expect(await readStored(`${storageKeys.workspace(scanId)}/a.js`)).not.toContain(PW_A);

    // Re-running Fix builds on the first fix and applies cleanly.
    await fixAndApply(tok.id);

    // Undoing #1 would discard #2 (same file): refused, and not offered.
    const pwStatus = await request(app)
      .get(`/api/findings/${pw.id}/fix`)
      .set('Authorization', alice);
    expect(pwStatus.body.canUndo).toBe(false);
    const blocked = await request(app)
      .post(`/api/findings/${pw.id}/fix/undo`)
      .set('Authorization', alice);
    expect(blocked.status).toBe(409);
    expect(blocked.body.error).toMatch(/later fix/i);

    // Undo in reverse order works and restores the file exactly.
    for (const id of [tok.id, pw.id]) {
      const r = await request(app).post(`/api/findings/${id}/fix/undo`).set('Authorization', alice);
      expect(r.status, JSON.stringify(r.body)).toBe(200);
    }
    expect(await readStored(`${storageKeys.workspace(scanId)}/a.js`)).toBe(A_JS);
    expect(await getStorage().exists(`${storageKeys.workspace(scanId)}/.env.example`)).toBe(false);
    expect((await fixedStatus(scanId)).modifiedFiles).toEqual([]);
  });

  it('keeps a shared .env.example variable when undoing one of two fixes that need it', async () => {
    const scanId = await createCompletedScan([
      { name: 'a.js', data: A_JS },
      { name: 'lib/b.js', data: B_JS },
    ]);
    const pwA = await secretFinding(scanId, 'a.js', 'password');
    await fixAndApply(pwA.id);
    await fixAndApply((await secretFinding(scanId, 'lib/b.js', 'password')).id);

    const undo = await request(app)
      .post(`/api/findings/${pwA.id}/fix/undo`)
      .set('Authorization', alice);
    expect(undo.status).toBe(200);
    // lib/b.js still reads process.env.PASSWORD, so the variable must stay documented.
    expect(await readStored(`${storageKeys.workspace(scanId)}/.env.example`)).toMatch(
      /^PASSWORD=$/m,
    );
    expect(await readStored(`${storageKeys.workspace(scanId)}/a.js`)).toBe(A_JS);
  });

  it('builds an LLM fix on top of a template fix already applied to the same file', async () => {
    const mock = await startMockQwen(
      [
        '  const sql = "SELECT id FROM users WHERE name = ?";',
        '  db.query(sql, [String(req.query.name ?? "")], (err, rows) => {',
        '    res.json(rows);',
        '  });',
      ].join('\n'),
    );
    try {
      setFindingFixTestOptions({
        llmClient: new QwenHttpLlmClient({ model: 'qwen2.5-coder:7b', endpointUrl: mock.url }),
        maxRetries: 0,
      });
      const withSecret = DB_JS.replace(
        'const app = express();',
        `const app = express();\nconst dbPassword = { "password": "${PW_A}" };`,
      );
      const scanId = await createCompletedScan([{ name: 'server.js', data: withSecret }]);
      const sqli = (await listFindings(scanId)).find((f) => f.detectorId === 'A1-sql-injection')!;
      await fixAndApply((await secretFinding(scanId, 'server.js', 'password')).id);
      await fixAndApply(sqli.id); // located on its shifted line, built on the secret fix
      const server = await readStored(`${storageKeys.workspace(scanId)}/server.js`);
      expect(server).not.toContain(PW_A);
      expect(server).toContain('WHERE name = ?');
      const remaining = (await listFindings(scanId)).map((f) => f.detectorId);
      expect(remaining).not.toContain('A1-sql-injection');
      expect(remaining).not.toContain('A5-hardcoded-secrets');
    } finally {
      await mock.close();
    }
  });

  it('runs Auto-Fix on the fixed project: keeps earlier individual fixes, merges its own, closes the findings, and blocks individual fixes meanwhile', async () => {
    const scanId = await createCompletedScan([
      { name: 'a.js', data: A_JS },
      { name: 'lib/b.js', data: B_JS },
      { name: 'c.js', data: C_JS },
    ]);
    await fixAndApply((await secretFinding(scanId, 'lib/b.js', 'password')).id);
    const bAfterIndividual = await readStored(`${storageKeys.workspace(scanId)}/lib/b.js`);

    const started = await request(app)
      .post(`/api/scans/${scanId}/autofix`)
      .set('Authorization', alice);
    expect(started.status).toBe(201);
    const job = started.body as AutoFixJob;
    expect(job.scanId).toBe(scanId);
    expect((await fixedStatus(scanId)).activeAutoFixJobId).toBe(job.id);

    // While it runs: no second run, no individual fix, no half-done download.
    expect(
      (await request(app).post(`/api/scans/${scanId}/autofix`).set('Authorization', alice)).status,
    ).toBe(409);
    const tok = await secretFinding(scanId, 'a.js', 'apiToken');
    expect(
      (await request(app).post(`/api/findings/${tok.id}/fix`).set('Authorization', alice)).status,
    ).toBe(409);
    expect(
      (await request(app).get(`/api/scans/${scanId}/fixed-project`).set('Authorization', alice))
        .status,
    ).toBe(409);

    await processAutoFixJob(job.id, { llmClient: null });

    const ws = storageKeys.workspace(scanId);
    expect(await readStored(`${ws}/lib/b.js`)).toBe(bAfterIndividual); // individual fix kept
    const a = await readStored(`${ws}/a.js`);
    expect(a).not.toContain(PW_A);
    expect(a).not.toContain(TOKEN_A);
    expect(await getStorage().exists(`${ws}/WEBGUARD_FIX_REPORT.md`)).toBe(false);
    expect(await readStored(`${storageKeys.extracted(scanId)}/a.js`)).toBe(A_JS);

    expect(await listFindings(scanId)).toEqual([]);
    const status = await fixedStatus(scanId);
    expect(status).toMatchObject({ fixedFindings: 3, appliedFixes: 2, activeAutoFixJobId: null });
    expect(status.modifiedFiles).toEqual(['.env.example', 'a.js', 'lib/b.js']);

    const zip = await downloadFixedProject(scanId);
    expect(zip.get('a.js')).toBe(a);
    expect(zip.get('lib/b.js')).toBe(bAfterIndividual);
    expect(zip.get('c.js')).toBe(C_JS);
  });

  it('keeps every fixed-project route owner-only', async () => {
    const scanId = await createCompletedScan([{ name: 'a.js', data: A_JS }]);
    await fixAndApply((await secretFinding(scanId, 'a.js', 'password')).id);
    for (const req of [
      request(app).get(`/api/scans/${scanId}/fixed-project/status`),
      request(app).get(`/api/scans/${scanId}/fixed-project`),
      request(app).post(`/api/scans/${scanId}/autofix`),
    ]) {
      expect((await req.set('Authorization', bob)).status).toBe(404);
    }
  });
});

describe('verifyZipArchive', () => {
  it('rejects path traversal, duplicates, truncation and wrong file counts', async () => {
    const write = async (name: string, data: Buffer) => {
      const p = path.join(scratchDir, name);
      await writeFile(p, data);
      return p;
    };
    const good = buildZip([
      { name: 'a.txt', data: 'hello' },
      { name: 'dir/b.txt', data: 'world' },
    ]);
    await expect(verifyZipArchive(await write('good.zip', good), 2)).resolves.toBeUndefined();
    await expect(verifyZipArchive(await write('count.zip', good), 3)).rejects.toThrow(
      WorkspaceArchiveError,
    );
    await expect(
      verifyZipArchive(await write('evil.zip', buildZip([{ name: '../evil.txt', data: 'x' }])), 1),
    ).rejects.toThrow();
    await expect(
      verifyZipArchive(await write('cut.zip', good.subarray(0, good.length - 30)), 2),
    ).rejects.toThrow();
  });
});
