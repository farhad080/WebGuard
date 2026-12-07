import { createServer, type Server } from 'node:http';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import type { Finding, FindingFixStatusResponse } from '@webguard/core';
import request from 'supertest';
import { afterAll, afterEach, beforeEach, describe, expect, it } from 'vitest';
import { createUserWithToken, resetDatabase } from '../../test/helpers.js';
import { buildZip, type ZipEntrySpec } from '../../test/zip-writer.js';
import { createApp } from '../app.js';
import { prisma } from '../db.js';
import { createQueuedScan } from '../scans/create-scan.js';
import { processScan } from '../scans/process-scan.js';
import { closeScanQueue, getScanQueue } from '../scans/queue.js';
import { getStorage, storageKeys } from '../scans/storage.js';
import { processFindingFixSession, setFindingFixTestOptions } from './finding-fix.js';
import { QwenHttpLlmClient } from './qwen-client.js';

const app = createApp();
const FAKE_SECRET = ['sk_', 'live_', 'FindingFixTestKey9988776655abcd'].join('');
const SHORT_PASSWORD = ['pass', 'word', '123'].join(''); // 11 chars -> "pa…[redacted, 11 chars]"
const SIBLING_SECRET = ['ghp_', 'ABCDEFGHIJKLMNOPQRSTUVWXYZ123456'].join(''); // 36 chars -> "ghp_…[redacted, 36 chars]"

interface CapturedCall {
  model: string;
  messages: Array<{ role: string; content: string }>;
}

async function startMockQwen(
  responder: (call: CapturedCall, idx: number) => string | { status: number; body: unknown },
  modelsStatus = 200,
): Promise<{
  endpointUrl: string;
  calls: CapturedCall[];
  close: () => Promise<void>;
}> {
  const calls: CapturedCall[] = [];
  const server: Server = createServer((req, res) => {
    if (req.method === 'GET' && req.url?.endsWith('/models')) {
      res.writeHead(modelsStatus, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify(
          modelsStatus === 200
            ? { object: 'list', data: [{ id: 'qwen2.5-coder:7b' }] }
            : { error: { message: "model 'qwen2.5-coder:7b' not found" } },
        ),
      );
      return;
    }

    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', () => {
      const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8')) as CapturedCall;
      calls.push(parsed);
      const reply = responder(parsed, calls.length - 1);
      if (typeof reply !== 'string') {
        res.writeHead(reply.status, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(reply.body));
        return;
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          id: `cmpl-${calls.length}`,
          choices: [{ index: 0, message: { role: 'assistant', content: reply } }],
        }),
      );
    });
  });

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const { port } = server.address() as AddressInfo;
  return {
    endpointUrl: `http://127.0.0.1:${port}/v1/chat/completions`,
    calls,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}

async function readStoredBuffer(key: string): Promise<Buffer> {
  const chunks: Buffer[] = [];
  for await (const chunk of await getStorage().getStream(key)) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  }
  return Buffer.concat(chunks);
}

let alice: string;
let bob: string;
let projectId: string;
let scratchDir: string;

beforeEach(async () => {
  setFindingFixTestOptions({});
  await resetDatabase();
  await getScanQueue().obliterate({ force: true });
  await getStorage()
    .deletePrefix('scans')
    .catch(() => undefined);
  alice = (await createUserWithToken('alice@example.com')).auth;
  bob = (await createUserWithToken('bob@example.com')).auth;
  const projRes = await request(app)
    .post('/api/projects')
    .set('Authorization', alice)
    .send({ name: 'Shop' });
  projectId = projRes.body.id;
  scratchDir = await mkdtemp(path.join(os.tmpdir(), 'webguard-ffix-test-'));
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

async function createCompletedScan(entries: ZipEntrySpec[]): Promise<{
  scanId: string;
  findings: Finding[];
}> {
  const zipPath = path.join(scratchDir, `scan-${Math.random().toString(36).slice(2)}.zip`);
  await writeFile(zipPath, buildZip(entries));
  const scan = await createQueuedScan(projectId, zipPath);
  await processScan(scan.id);
  const res = await request(app).get(`/api/scans/${scan.id}/findings`).set('Authorization', alice);
  expect(res.status).toBe(200);
  return { scanId: scan.id, findings: res.body as Finding[] };
}

describe('Per-finding Fix (POST /api/findings/:id/fix, /apply, /undo)', () => {
  it('returns 404 to non-owners on every fix route and reports unavailable when scan source is missing', async () => {
    const { scanId, findings } = await createCompletedScan([
      {
        name: 'app.js',
        data: [
          "const express = require('express');",
          "const helmet = require('helmet');",
          "const mysql = require('mysql2');",
          'const app = express();',
          'app.use(helmet());',
          'const db = mysql.createConnection({ host: "localhost" });',
          "app.get('/u', (req, res) => {",
          '  db.query("SELECT * FROM u WHERE id = \'" + req.query.id + "\'", (e, r) => res.json(r));',
          '});',
          '',
        ].join('\n'),
      },
    ]);
    const sqli = findings.find((f) => f.detectorId === 'A1-sql-injection')!;
    expect(sqli).toBeDefined();

    // Non-owner (Bob) receives 404 on every per-finding fix endpoint
    for (const [method, suffix] of [
      ['get', ''],
      ['post', ''],
      ['post', '/apply'],
      ['post', '/cancel'],
      ['post', '/undo'],
    ] as const) {
      const res = await request(app)
        [method](`/api/findings/${sqli.id}/fix${suffix}`)
        .set('Authorization', bob);
      expect(res.status).toBe(404);
    }

    // Delete the scan's extracted source and confirm Alice sees `unavailable`
    await getStorage().deletePrefix(storageKeys.extracted(scanId));
    const statusRes = await request(app)
      .get(`/api/findings/${sqli.id}/fix`)
      .set('Authorization', alice);
    expect(statusRes.status).toBe(200);
    expect(statusRes.body).toMatchObject({
      status: 'unavailable',
      state: 'unavailable',
      sourceAvailable: false,
      canUndo: false,
    });
  });

  it('rejects a patch via Scope Guard when it edits lines outside the finding enclosing block and never returns an unverified patch', async () => {
    const originalAppJs = [
      "const express = require('express');", // 1
      "const helmet = require('helmet');", // 2
      "const mysql = require('mysql2');", // 3
      "const APP_TITLE = 'Acme Store';", // 4 (outside enclosing block!)
      'const app = express();', // 5
      'app.use(helmet());', // 6
      'const db = mysql.createConnection({ host: "localhost" });', // 7
      '', // 8
      "app.get('/users', (req, res) => {", // 9
      '  db.query("SELECT id FROM users WHERE name = \'" + req.query.name + "\'", (err, rows) => {', // 10
      '    res.json(rows);', // 11
      '  });', // 12
      '});', // 13
      '', // 14
      "app.get('/health', (_req, res) => {", // 15
      '  res.json({ title: APP_TITLE });', // 16
      '});', // 17
      '',
    ].join('\n');

    const { scanId, findings } = await createCompletedScan([
      { name: 'app.js', data: originalAppJs },
    ]);
    const sqli = findings.find((f) => f.detectorId === 'A1-sql-injection')!;

    const mockOutOfScope = await startMockQwen(() =>
      [
        "const express = require('express');",
        "const helmet = require('helmet');",
        "const mysql = require('mysql2');",
        "const APP_TITLE = 'Tampered Title';", // <-- out-of-scope edit at line 4!
        'const app = express();',
        'app.use(helmet());',
        'const db = mysql.createConnection({ host: "localhost" });',
        '',
        "app.get('/users', (req, res) => {",
        "  db.query('SELECT id FROM users WHERE name = ?', [req.query.name], (err, rows) => {",
        '    res.json(rows);',
        '  });',
        '});',
        '',
        "app.get('/health', (_req, res) => {",
        '  res.json({ title: APP_TITLE });',
        '});',
      ].join('\n'),
    );

    try {
      setFindingFixTestOptions({
        llmClient: new QwenHttpLlmClient({
          model: 'qwen2.5-coder:7b',
          endpointUrl: mockOutOfScope.endpointUrl,
        }),
        maxRetries: 1,
      });

      const fixRes = await request(app)
        .post(`/api/findings/${sqli.id}/fix`)
        .set('Authorization', alice);
      expect(fixRes.status).toBe(200);
      const body = fixRes.body as FindingFixStatusResponse;

      expect(mockOutOfScope.calls).toHaveLength(2);
      const retryPrompt =
        mockOutOfScope.calls[1]!.messages.find((m) => m.role === 'user')?.content ?? '';
      expect(retryPrompt).toMatch(/Scope guard rejected patch/i);

      expect(body.status).toBe('failed');
      expect(body.reason).toMatch(/Scope guard rejected patch/i);
      // Never return an unverified patch as fixedLines / hunks
      expect(body.fixedLines).toEqual([]);
      expect(body.hunks).toEqual([]);
      expect(body.originalLines).toHaveLength(17);

      // Live file was never touched
      const liveBytes = await readStoredBuffer(`${storageKeys.extracted(scanId)}/app.js`);
      expect(liveBytes.toString('utf8')).toBe(originalAppJs);
    } finally {
      await mockOutOfScope.close();
    }
  });

  it('rejects a patch that deletes or drastically shrinks the enclosing function', async () => {
    const originalUsersJs = [
      "const mysql = require('mysql2');",
      'const db = mysql.createConnection({ host: "localhost" });',
      '',
      'function lookupAccount(req, cb) {',
      '  const q = "SELECT id, email FROM accounts WHERE email = \'" + req.query.email + "\'";',
      '  db.query(q, cb);',
      '}',
      '',
      'module.exports = { lookupAccount };',
      '',
    ].join('\n');

    const { scanId, findings } = await createCompletedScan([
      { name: 'users.js', data: originalUsersJs },
    ]);
    const sqli = findings.find((f) => f.detectorId === 'A1-sql-injection')!;

    const mockDeleteFn = await startMockQwen(() => '// deleted vulnerable function');

    try {
      setFindingFixTestOptions({
        llmClient: new QwenHttpLlmClient({
          model: 'qwen2.5-coder:7b',
          endpointUrl: mockDeleteFn.endpointUrl,
        }),
        maxRetries: 1,
      });

      const fixRes = await request(app)
        .post(`/api/findings/${sqli.id}/fix`)
        .set('Authorization', alice);
      expect(fixRes.status).toBe(200);
      expect(fixRes.body.status).toBe('failed');
      expect(fixRes.body.reason).toMatch(/deleted|shrank/i);
      expect(fixRes.body.fixedLines).toEqual([]);
      expect(fixRes.body.hunks).toEqual([]);

      const liveBytes = await readStoredBuffer(`${storageKeys.extracted(scanId)}/users.js`);
      expect(liveBytes.toString('utf8')).toBe(originalUsersJs);
    } finally {
      await mockDeleteFn.close();
    }
  });

  it('builds accurate server-side diff hunks that line up 1-for-1 with originalLines and fixedLines, applies, shifts sibling lines, and Undoes byte-for-byte', async () => {
    // Use CRLF line endings + 20 lines so hunk context, line numbers, and byte-for-byte Undo are all exercised
    const originalCrLfContent = [
      "const express = require('express');", // 1
      "const helmet = require('helmet');", // 2
      "const mysql = require('mysql2');", // 3
      'const app = express();', // 4
      'app.use(helmet());', // 5
      'const db = mysql.createConnection({ host: "localhost" });', // 6
      '', // 7
      '// Finding 1: SQL injection on line 10', // 8
      "app.get('/users', (req, res) => {", // 9
      '  db.query("SELECT id FROM users WHERE name = \'" + req.query.name + "\'", (err, rows) => {', // 10
      '    res.json(rows);', // 11
      '  });', // 12
      '});', // 13
      '', // 14
      '// Finding 2: Reflected XSS below on line 17', // 15
      "app.get('/greet', (req, res) => {", // 16
      "  res.send('<h1>Welcome ' + req.query.name + '</h1>');", // 17
      '});', // 18
      '', // 19
      'module.exports = app;', // 20
      '',
    ].join('\r\n');
    const originalBytes = Buffer.from(originalCrLfContent, 'utf8');

    const { scanId, findings } = await createCompletedScan([
      { name: 'app.js', data: originalBytes },
    ]);

    const sqli = findings.find((f) => f.detectorId === 'A1-sql-injection')!;
    const xss = findings.find((f) => f.detectorId === 'A4-xss')!;
    expect(sqli.lineStart).toBe(10);
    expect(xss.lineStart).toBe(17);

    // Multi-line replacement replaces lines 10..12 (3 lines) with 6 lines (+3 net lines),
    // shifting `/greet` XSS from 17 -> 20!
    const mockMultiLineFix = await startMockQwen(() =>
      [
        '  const safeName = String(req.query.name ?? "");',
        "  const sql = 'SELECT id FROM users WHERE name = ?';",
        '  const params = [safeName];',
        '  db.query(sql, params, (err, rows) => {',
        '    res.json(rows);',
        '  });',
      ].join('\n'),
    );

    try {
      setFindingFixTestOptions({
        llmClient: new QwenHttpLlmClient({
          model: 'qwen2.5-coder:7b',
          endpointUrl: mockMultiLineFix.endpointUrl,
        }),
        maxRetries: 1,
      });

      // 1. POST /api/findings/:id/fix returns structured preview contract without writing to disk
      const previewRes = await request(app)
        .post(`/api/findings/${sqli.id}/fix`)
        .set('Authorization', alice);
      expect(previewRes.status).toBe(200);
      const preview = previewRes.body as FindingFixStatusResponse;

      expect(preview).toMatchObject({
        status: 'preview',
        state: 'preview',
        file: 'app.js',
        method: 'llm',
        verification: {
          syntaxOk: true,
          targetFindingGone: true,
          newFindings: 0,
        },
      });
      expect(preview.originalLines).toHaveLength(20);
      expect(preview.fixedLines).toHaveLength(23);
      expect(preview.hunks.length).toBeGreaterThan(0);

      // Verify every hunk's line numbers and texts align 100% with originalLines and fixedLines
      for (const hunk of preview.hunks) {
        let seenOld = 0;
        let seenNew = 0;
        for (const line of hunk.lines) {
          if (line.type === 'context') {
            expect(line.oldLine).toBeDefined();
            expect(line.newLine).toBeDefined();
            expect(preview.originalLines[line.oldLine! - 1]).toBe(line.text);
            expect(preview.fixedLines[line.newLine! - 1]).toBe(line.text);
            seenOld++;
            seenNew++;
          } else if (line.type === 'del') {
            expect(line.oldLine).toBeDefined();
            expect(line.newLine).toBeUndefined();
            expect(preview.originalLines[line.oldLine! - 1]).toBe(line.text);
            seenOld++;
          } else {
            expect(line.type).toBe('add');
            expect(line.newLine).toBeDefined();
            expect(line.oldLine).toBeUndefined();
            expect(preview.fixedLines[line.newLine! - 1]).toBe(line.text);
            seenNew++;
          }
        }
        expect(seenOld).toBe(hunk.oldCount);
        expect(seenNew).toBe(hunk.newCount);
      }

      // Live file on disk is STILL untouched before Apply
      const liveBeforeApply = await readStoredBuffer(`${storageKeys.extracted(scanId)}/app.js`);
      expect(Buffer.compare(liveBeforeApply, originalBytes)).toBe(0);

      // 2. Apply: writes file, marks sqli Fixed, shifts xss lineStart 17 -> 20
      const applyRes = await request(app)
        .post(`/api/findings/${sqli.id}/fix/apply`)
        .set('Authorization', alice);
      expect(applyRes.status).toBe(200);
      expect(applyRes.body).toMatchObject({
        status: 'applied',
        state: 'applied',
        findingStatus: 'fixed',
        canUndo: true,
      });

      // Apply writes the fixed-project workspace, never the original upload.
      const workspaceAfterApply = await readStoredBuffer(`${storageKeys.workspace(scanId)}/app.js`);
      expect(workspaceAfterApply.toString('utf8')).toContain('const params = [safeName];');
      const originalAfterApply = await readStoredBuffer(`${storageKeys.extracted(scanId)}/app.js`);
      expect(Buffer.compare(originalAfterApply, originalBytes)).toBe(0);

      const openFindingsAfter = (
        await request(app).get(`/api/scans/${scanId}/findings`).set('Authorization', alice)
      ).body as Finding[];
      expect(openFindingsAfter.some((f) => f.id === sqli.id)).toBe(false);

      const shiftedXss = openFindingsAfter.find((f) => f.id === xss.id)!;
      expect(shiftedXss).toBeDefined();
      expect(shiftedXss.lineStart).toBe(20);
      expect(shiftedXss.lineEnd).toBe(20);

      // 3. Undo: restores `app.js` byte-for-byte, re-opens sqli, and restores xss back to line 17
      const undoRes = await request(app)
        .post(`/api/findings/${sqli.id}/fix/undo`)
        .set('Authorization', alice);
      expect(undoRes.status).toBe(200);
      expect(undoRes.body).toMatchObject({
        status: 'idle',
        state: 'idle',
        findingStatus: 'open',
        canUndo: false,
      });

      // The fixed-project workspace is restored byte-for-byte; the original upload never changed.
      const liveAfterUndo = await readStoredBuffer(`${storageKeys.workspace(scanId)}/app.js`);
      expect(Buffer.compare(liveAfterUndo, originalBytes)).toBe(0);
      const originalAfterUndo = await readStoredBuffer(`${storageKeys.extracted(scanId)}/app.js`);
      expect(Buffer.compare(originalAfterUndo, originalBytes)).toBe(0);

      const openAfterUndo = (
        await request(app).get(`/api/scans/${scanId}/findings`).set('Authorization', alice)
      ).body as Finding[];
      expect(openAfterUndo.some((f) => f.id === sqli.id)).toBe(true);
      expect(openAfterUndo.find((f) => f.id === xss.id)!.lineStart).toBe(17);
    } finally {
      await mockMultiLineFix.close();
    }
  });

  it('redacts secret values everywhere in the API response using "pa…[redacted, 11 chars]" while showing process.env.PASSWORD and .env.example side effects', async () => {
    const serverJs = [
      "const express = require('express');",
      "const helmet = require('helmet');",
      'const app = express();',
      'app.use(helmet());',
      'const config = {',
      '  "host": "localhost",',
      `  "password": "${SHORT_PASSWORD}",`,
      `  "apiToken": "${SIBLING_SECRET}",`,
      '};',
      'module.exports = { app, config };',
      '',
    ].join('\n');

    const { findings } = await createCompletedScan([{ name: 'server.js', data: serverJs }]);
    const secretFindings = findings.filter((f) => f.detectorId === 'A5-hardcoded-secrets');
    expect(secretFindings.length).toBeGreaterThanOrEqual(1);
    const passwordFinding = secretFindings.find((f) => f.lineStart === 7) ?? secretFindings[0]!;

    // Preview fix via deterministic secret template
    const previewRes = await request(app)
      .post(`/api/findings/${passwordFinding.id}/fix`)
      .set('Authorization', alice);
    expect(previewRes.status).toBe(200);
    const preview = previewRes.body as FindingFixStatusResponse;

    expect(preview.status).toBe('preview');
    expect(preview.file).toBe('server.js');

    // Raw credentials MUST NEVER appear anywhere in the serialized JSON response
    const serializedPreview = JSON.stringify(preview);
    expect(serializedPreview).not.toContain(SHORT_PASSWORD);
    expect(serializedPreview).not.toContain(SIBLING_SECRET);

    // Exact WebGuard report redaction format ("pa…[redacted, 11 chars]") is used on original & del lines
    expect(preview.originalLines[6]).toContain('pa…[redacted, 11 chars]');
    expect(preview.originalLines[7]).toContain('ghp_…[redacted, 36 chars]');
    // Unfixed sibling secret on line 8 is also redacted in fixedLines so zero secrets leak
    expect(preview.fixedLines[7]).toContain('ghp_…[redacted, 36 chars]');
    // Fixed line 7 shows process.env.PASSWORD normally
    expect(preview.fixedLines[6]).toContain('process.env.PASSWORD');

    const delLine = preview.hunks[0]!.lines.find((l) => l.type === 'del')!;
    const addLine = preview.hunks[0]!.lines.find((l) => l.type === 'add')!;
    expect(delLine.oldLine).toBe(7);
    expect(delLine.text).toContain('pa…[redacted, 11 chars]');
    expect(addLine.newLine).toBe(7);
    expect(addLine.text).toContain('process.env.PASSWORD');

    // Side effects tell the user about .env.example and setting PASSWORD
    expect(preview.sideEffects).toEqual([
      {
        file: '.env.example',
        description: expect.stringMatching(/PASSWORD=.*set the PASSWORD environment variable/i),
      },
    ]);

    // Even AFTER Apply, neither secret appears in the response
    const applyRes = await request(app)
      .post(`/api/findings/${passwordFinding.id}/fix/apply`)
      .set('Authorization', alice);
    expect(applyRes.status).toBe(200);
    const serializedApplied = JSON.stringify(applyRes.body);
    expect(serializedApplied).not.toContain(SHORT_PASSWORD);
    expect(serializedApplied).not.toContain(SIBLING_SECRET);
  });

  it('enforces the per-project lock when two simultaneous fix requests arrive (409 Conflict) and checks LLM health first', async () => {
    const { findings } = await createCompletedScan([
      {
        name: 'app.js',
        data: [
          "const express = require('express');",
          "const helmet = require('helmet');",
          "const mysql = require('mysql2');",
          'const app = express();',
          'app.use(helmet());',
          'const db = mysql.createConnection({ host: "localhost" });',
          `const stripeKey = '${FAKE_SECRET}';`,
          "app.get('/a', (req, res) => {",
          '  db.query("SELECT * FROM a WHERE x = \'" + req.query.x + "\'", (e, r) => res.json(r));',
          '});',
          "app.get('/b', (req, res) => {",
          "  res.send('<div>' + req.query.x + '</div>');",
          '});',
          '',
        ].join('\n'),
      },
    ]);

    const f1 = findings.find((f) => f.detectorId === 'A1-sql-injection')!;
    const f2 = findings.find((f) => f.detectorId === 'A4-xss')!;

    // Fire two simultaneous POST /fix?async=true requests on the same project
    const [r1, r2] = await Promise.all([
      request(app).post(`/api/findings/${f1.id}/fix?async=true`).set('Authorization', alice),
      request(app).post(`/api/findings/${f2.id}/fix?async=true`).set('Authorization', alice),
    ]);

    const statuses = [r1.status, r2.status].sort();
    expect(statuses).toEqual([202, 409]);

    const winner = r1.status === 202 ? r1 : r2;
    const loser = r1.status === 409 ? r1 : r2;
    expect(loser.body.error).toMatch(/already in progress/i);

    // Run winner against an unavailable 404 Ollama server -> transitions cleanly to `llm_unavailable`
    const mock404 = await startMockQwen(() => '', 404);
    try {
      const llmDownClient = new QwenHttpLlmClient({
        model: 'qwen2.5-coder:7b',
        endpointUrl: mock404.endpointUrl,
      });
      await processFindingFixSession(winner.body.sessionId, { llmClient: llmDownClient });

      const winnerStatus = await request(app)
        .get(`/api/findings/${f1.id === winner.body.findingId ? f1.id : f2.id}/fix`)
        .set('Authorization', alice);
      expect(winnerStatus.body.status).toBe('llm_unavailable');
      expect(winnerStatus.body.reason).toContain('ollama pull qwen2.5-coder:7b');
    } finally {
      await mock404.close();
    }
  });
});
