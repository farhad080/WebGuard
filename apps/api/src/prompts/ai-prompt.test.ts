import type { Prisma } from '@prisma/client';
import type { AiFixPrompt, Project, Scan } from '@webguard/core';
import { fileURLToPath } from 'node:url';
import request from 'supertest';
import { afterAll, afterEach, beforeEach, describe, expect, it } from 'vitest';
import { createUserWithToken, resetDatabase } from '../../test/helpers.js';
import { createApp } from '../app.js';
import { prisma } from '../db.js';
import { closeScanQueue, getScanQueue } from '../scans/queue.js';
import { getStorage, storageKeys } from '../scans/storage.js';

const app = createApp();
let alice: string;
let bob: string;

// Built by concatenation so secret scanners don't flag this fake test key.
const STRIPE_KEY = 'sk_' + 'live_51HxAbCdEfGhIjKlMnOpQrSt';
const DB_PASSWORD = 'Tr0ub4dor-and-3xyz';

const DB_JS = [
  "const db = require('./conn');",
  `const STRIPE_KEY = '${STRIPE_KEY}';`,
  `const dbPassword = '${DB_PASSWORD}';`,
  '',
  'function find(req) {',
  "  return db.query('SELECT * FROM u WHERE id = ' + req.params.id);",
  '}',
  'module.exports = { find };',
  '',
].join('\n');

const savedMax = process.env.MAX_PROMPT_FINDINGS;

beforeEach(async () => {
  await resetDatabase();
  await getStorage().deletePrefix('scans');
  alice = (await createUserWithToken('alice@example.com')).auth;
  bob = (await createUserWithToken('bob@example.com')).auth;
});

afterEach(() => {
  if (savedMax === undefined) delete process.env.MAX_PROMPT_FINDINGS;
  else process.env.MAX_PROMPT_FINDINGS = savedMax;
});

afterAll(async () => {
  await getScanQueue().obliterate({ force: true });
  await closeScanQueue();
  await prisma.$disconnect();
});

const validZip = fileURLToPath(new URL('../../test/fixtures/valid-site.zip', import.meta.url));

const sqliRemediation = {
  templateId: 'A1-sql-injection',
  title: 'Use a parameterized query',
  why: 'Request data is concatenated into the SQL text.',
  impact: 'Read or modify any row in the database.',
  steps: ['Replace the concatenation with a placeholder.', 'Pass the value separately.'],
  secureExample: {
    language: 'javascript',
    before: "db.query('SELECT * FROM u WHERE id = ' + req.params.id)",
    after: "db.query('SELECT * FROM u WHERE id = ?', [req.params.id])",
    contextualized: true,
    note: 'Keep the callback unchanged.',
  },
  references: [{ title: 'OWASP SQLi Cheat Sheet', url: 'https://cheatsheetseries.owasp.org/' }],
  generatedBy: 'template+context',
};

type Row = Partial<Prisma.FindingUncheckedCreateInput> &
  Pick<Prisma.FindingUncheckedCreateInput, 'detectorId' | 'filePath' | 'lineStart'>;

/** A completed scan of alice's with an extracted copy and the given findings. */
async function seed(auth = alice) {
  const project = (
    await request(app).post('/api/projects').set('Authorization', auth).send({ name: 'Shop' })
  ).body as Project;
  const scan = (
    await request(app)
      .post(`/api/projects/${project.id}/scans`)
      .set('Authorization', auth)
      .attach('file', validZip, { contentType: 'application/zip' })
  ).body as Scan;
  const base = storageKeys.extracted(scan.id);
  const storage = getStorage();
  await storage.put(`${base}/src/db.js`, Buffer.from(DB_JS));
  await storage.put(`${base}/src/view.js`, Buffer.from('a\nb\nel.innerHTML = q;\nd\n'));
  await prisma.artifact.create({ data: { scanId: scan.id, kind: 'extracted', storageKey: base } });
  await prisma.scan.update({
    where: { id: scan.id },
    data: { status: 'completed', finishedAt: new Date() },
  });

  const create = (r: Row) =>
    prisma.finding.create({
      data: {
        scanId: scan.id,
        owaspCategory: 'A05:2025-Injection',
        severity: 'high',
        confidence: 0.9,
        lineEnd: r.lineStart,
        snippet: 'x',
        explanation: 'Explanation.',
        fixSuggestion: 'Fix it.',
        evidence: [],
        ...r,
      },
    });
  const sqli = await create({
    detectorId: 'A1-sql-injection',
    severity: 'critical',
    filePath: 'src/db.js',
    lineStart: 6,
    cwe: 'CWE-89',
    snippet: "  return db.query('SELECT * FROM u WHERE id = ' + req.params.id);",
    explanation: 'User input is concatenated into a SQL query.',
    evidence: ['Request input `req.params.id` is concatenated into the SQL passed to db.query()'],
    remediationJson: sqliRemediation as unknown as Prisma.InputJsonObject,
  });
  const secret = await create({
    detectorId: 'A5-hardcoded-secrets',
    owaspCategory: 'A04:2025-Cryptographic Failures',
    filePath: 'src/db.js',
    lineStart: 2,
    cwe: 'CWE-798',
    snippet: "const STRIPE_KEY = 'sk_l…[redacted, 32 chars]';",
    explanation: 'A Stripe secret key is hard-coded.',
    evidence: ['Stripe secret key sk_l…[redacted, 32 chars]'],
  });
  const xss = await create({
    detectorId: 'A4-xss',
    filePath: 'src/view.js',
    lineStart: 3,
    cwe: null, // falls back to the detector's CWE
    explanation: 'Untrusted data is written with innerHTML.',
  });
  const medium = await create({
    detectorId: 'A12-security-misconfig',
    owaspCategory: 'A02:2025-Security Misconfiguration',
    severity: 'medium',
    filePath: 'server.js',
    lineStart: 1,
    explanation: 'Missing security headers.',
  });
  return { scan, sqli, secret, xss, medium };
}

const findingPrompt = (id: string, tool?: string, auth = alice) =>
  request(app)
    .get(`/api/findings/${id}/ai-prompt`)
    .query(tool ? { tool } : {})
    .set('Authorization', auth);
const scanPrompt = (id: string, query: Record<string, string>, auth = alice) =>
  request(app).get(`/api/scans/${id}/ai-prompt`).query(query).set('Authorization', auth);

describe('AI fix prompt for one finding', () => {
  it('contains the issue, OWASP/CWE, location with context, why, fix, rules and verify steps', async () => {
    const { sqli } = await seed();
    const res = await findingPrompt(sqli.id);
    expect(res.status).toBe(200);
    expect(res.headers['cache-control']).toBe('private, no-store');
    const body = res.body as AiFixPrompt;
    expect(body).toMatchObject({
      tool: 'generic',
      scope: 'finding',
      totalFindings: 1,
      includedFindings: 1,
      truncated: false,
      title: 'Fix SQL injection in src/db.js (line 6)',
    });
    const p = body.prompt;
    // Header.
    expect(p).toContain('# SQL injection in `src/db.js`');
    expect(p).toContain('- **Fix:** Use a parameterized query');
    expect(p).toContain('- **Severity:** Critical');
    expect(p).toContain('- **OWASP Top 10:** A05:2025 Injection');
    expect(p).toContain('- **CWE:** CWE-89 (https://cwe.mitre.org/data/definitions/89.html)');
    // Location with surrounding context, the flagged line marked.
    expect(p).toContain('`src/db.js`, line 6');
    expect(p).toContain("> 6 |   return db.query('SELECT * FROM u WHERE id = ' + req.params.id);");
    expect(p).toContain('  5 | function find(req) {');
    expect(p).toContain('  8 | module.exports = { find };');
    // Why it's dangerous: explanation, why, impact, the traced source → sink.
    expect(p).toContain('User input is concatenated into a SQL query.');
    expect(p).toContain('Request data is concatenated into the SQL text.');
    expect(p).toContain('**Impact:** Read or modify any row in the database.');
    expect(p).toContain('source → sink');
    expect(p).toContain('`req.params.id` is concatenated into the SQL passed to db.query()');
    // Secure fix approach: steps and the before/after example.
    expect(p).toContain('1. Replace the concatenation with a placeholder.');
    expect(p).toContain('2. Pass the value separately.');
    expect(p).toContain("db.query('SELECT * FROM u WHERE id = ?', [req.params.id])");
    expect(p).toContain('Note: Keep the callback unchanged.');
    // Agent rules.
    for (const rule of [
      'Fix only the issue(s) described here',
      'Keep the existing behaviour unchanged',
      'Change as little as possible',
      'Follow the project’s existing style, conventions, and libraries',
      'Add or update a test',
    ]) {
      expect(p).toContain(rule);
    }
    // Verify: tests, manual exploit check, WebGuard re-scan.
    expect(p).toContain('Run the project’s test suite');
    expect(p).toContain(
      'Manually confirm the exploit no longer works: send a SQL metacharacter payload',
    );
    expect(p).toContain('Re-scan with WebGuard');
    expect(p).toContain('the SQL injection finding at `src/db.js` (line 6) is gone');
    // It says plainly that WebGuard doesn't run it.
    expect(p).toContain('WebGuard does not run it');
  });

  it('falls back to the detector CWE when the finding has none', async () => {
    const { xss } = await seed();
    const p = (await findingPrompt(xss.id)).body.prompt as string;
    expect(p).toContain('- **CWE:** CWE-79');
    expect(p).toContain('# Cross-site scripting (XSS) in `src/view.js`');
    // Without a stored remediation the fix suggestion is used.
    expect(p).toContain('## Secure fix approach\n\nFix it.');
  });

  it('never includes a secret: not for the secret finding, not in another finding’s context', async () => {
    const { secret, sqli } = await seed();
    for (const id of [secret.id, sqli.id]) {
      for (const tool of ['generic', 'claude-code', 'copilot', 'cursor', 'chatgpt']) {
        const res = await findingPrompt(id, tool);
        expect(res.status).toBe(200);
        const raw = JSON.stringify(res.body);
        expect(raw, `${id} ${tool}`).not.toContain(STRIPE_KEY);
        expect(raw, `${id} ${tool}`).not.toContain(STRIPE_KEY.slice(8)); // the key body
        expect(raw, `${id} ${tool}`).not.toContain(DB_PASSWORD);
      }
    }
    const secretPrompt = (await findingPrompt(secret.id)).body.prompt as string;
    // The flagged line shows the detector's redacted form; the unflagged credential next to it
    // is scrubbed to a short prefix.
    expect(secretPrompt).toContain("> 2 | const STRIPE_KEY = 'sk_l…[redacted, 32 chars]';");
    expect(secretPrompt).toContain("const dbPassword = 'Tr0u…REDACTED';");
    const scanWide = await scanPrompt(secret.scanId, { severity: 'critical,high' });
    expect(JSON.stringify(scanWide.body)).not.toContain(STRIPE_KEY);
    expect(JSON.stringify(scanWide.body)).not.toContain(DB_PASSWORD);
  });
});

describe('combined AI fix prompts', () => {
  it('per file: every finding in that file, most severe first', async () => {
    const { scan } = await seed();
    const res = await scanPrompt(scan.id, { file: 'src/db.js' });
    expect(res.status).toBe(200);
    const body = res.body as AiFixPrompt;
    expect(body).toMatchObject({
      scope: 'file',
      title: 'Fix security issues in src/db.js',
      totalFindings: 2,
      includedFindings: 2,
      truncated: false,
    });
    expect(body.prompt).toContain('# Fix security issues in src/db.js');
    expect(body.prompt).toContain('### 1. SQL injection in `src/db.js`');
    expect(body.prompt).toContain('### 2. Hard-coded secret in `src/db.js`');
    expect(body.prompt).not.toContain('src/view.js');
    expect(body.prompt).not.toContain('server.js');
    // Rules and verification appear once, after the issues.
    expect(body.prompt.match(/## Rules for this change/g)).toHaveLength(1);
    expect(body.prompt.match(/Re-scan with WebGuard/g)).toHaveLength(1);
  });

  it('per severity: only those severities, across files', async () => {
    const { scan } = await seed();
    const body = (await scanPrompt(scan.id, { severity: 'critical,high' })).body as AiFixPrompt;
    expect(body).toMatchObject({
      scope: 'severity',
      title: 'Fix all Critical & High security issues',
      totalFindings: 3,
      includedFindings: 3,
    });
    expect(body.prompt).toContain('1. [Critical] SQL injection');
    expect(body.prompt).toContain('[High] Hard-coded secret');
    expect(body.prompt).toContain('[High] Cross-site scripting (XSS)');
    expect(body.prompt).not.toContain('Security misconfiguration');
    // One manual check per kind of issue.
    expect(body.prompt).toContain('send `<script>alert(1)</script>`');
  });

  it('caps the findings at MAX_PROMPT_FINDINGS and says so', async () => {
    const { scan } = await seed();
    process.env.MAX_PROMPT_FINDINGS = '2';
    const body = (await scanPrompt(scan.id, { severity: 'critical,high,medium' }))
      .body as AiFixPrompt;
    expect(body).toMatchObject({ totalFindings: 4, includedFindings: 2, truncated: true });
    expect(body.prompt).toContain('this prompt includes 2 of 4 matching findings');
    expect(body.prompt).toContain('MAX_PROMPT_FINDINGS = 2');
    expect(body.prompt).toContain('### 2.');
    expect(body.prompt).not.toContain('### 3.');
  });

  it('validates its parameters', async () => {
    const { scan } = await seed();
    expect((await scanPrompt(scan.id, {})).status).toBe(400);
    expect((await scanPrompt(scan.id, { severity: 'critical,bogus' })).status).toBe(400);
    expect((await scanPrompt(scan.id, { severity: 'high', tool: 'vim' })).status).toBe(400);
    expect((await scanPrompt(scan.id, { file: 'nope.js' })).status).toBe(404);
    expect((await scanPrompt(scan.id, { severity: 'low' })).status).toBe(404);
  });
});

describe('tool variants', () => {
  it('change only the wrapper, never the content', async () => {
    const { sqli } = await seed();
    const prompts = new Map<string, string>();
    for (const tool of ['generic', 'claude-code', 'copilot', 'cursor', 'chatgpt']) {
      const res = await findingPrompt(sqli.id, tool);
      expect(res.body.tool).toBe(tool);
      prompts.set(tool, res.body.prompt);
    }
    // The core: from the issue header through the verification steps.
    const core = (p: string) =>
      p.slice(p.indexOf('# SQL injection'), p.indexOf('and that no new findings appeared.'));
    const generic = core(prompts.get('generic')!);
    expect(generic.length).toBeGreaterThan(500);
    for (const [tool, p] of prompts) expect(core(p), tool).toBe(generic);

    const intros = [...prompts.values()].map((p) => p.slice(0, p.indexOf('# SQL injection')));
    expect(new Set(intros).size).toBe(5);
    expect(prompts.get('claude-code')).toMatch(/^Claude Code:/);
    expect(prompts.get('cursor')).toContain('Agent mode');
    expect(prompts.get('copilot')).toContain('#file');
    expect(prompts.get('chatgpt')).toContain(
      'Paste the full contents of `src/db.js` below this line',
    );
    // ChatGPT gets the raw file pasted in by hand: it warns to strip secrets first, and the
    // paste marker is the very last line.
    expect(prompts.get('chatgpt')).toContain('replace any real secrets in the file');
    expect(prompts.get('chatgpt')!.trimEnd()).toMatch(/below this line ---$/);
    expect(prompts.get('generic')).toMatch(/^You are an AI coding agent/);
  });
});

describe('AI fix prompt ownership', () => {
  it("returns 404 for another user's finding or scan, 401 without a token", async () => {
    const { scan, sqli } = await seed();
    expect((await findingPrompt(sqli.id, undefined, bob)).status).toBe(404);
    expect((await scanPrompt(scan.id, { severity: 'critical' }, bob)).status).toBe(404);
    expect((await scanPrompt(scan.id, { file: 'src/db.js' }, bob)).body).toEqual({
      error: 'Not found',
    });
    expect((await request(app).get(`/api/findings/${sqli.id}/ai-prompt`)).status).toBe(401);
    expect((await request(app).get(`/api/scans/${scan.id}/ai-prompt?severity=high`)).status).toBe(
      401,
    );
    expect((await findingPrompt('not-a-uuid')).status).toBe(404);
    expect((await findingPrompt(sqli.id, 'emacs')).status).toBe(400);
  });
});
