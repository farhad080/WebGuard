import { describe, expect, it } from 'vitest';
import { redactValue, replaceFlaggedLines, scrubSecrets } from './redaction.js';

// Built by concatenation so secret scanners don't flag this fake test key.
const FAKE_STRIPE = 'sk_' + 'live_51HxAbCdEfGhIjKlMnOpQrStUv';

describe('scrubSecrets', () => {
  it('redacts vendor key formats, credential assignments and URL passwords', () => {
    const cases: Array<[string, string]> = [
      [`const stripe = '${FAKE_STRIPE}';`, "const stripe = 'sk_l…REDACTED';"],
      ['const id = "AKIAIOSFODNN7EXAMPLF";', 'const id = "AKIA…REDACTED";'],
      ["const t = 'ghp_0123456789abcdefghijABCDEFGHIJ0123456789';", "const t = 'ghp_…REDACTED';"],
      ["{ password: 'hunter2hunter2' }", "{ password: 'hunt…REDACTED' }"],
      ['"client_secret": "9f8e7d6c5b4a3f2e1d0c",', '"client_secret": "9f8e…REDACTED",'],
      ['DB_PASSWORD=s3cr3tP4ss!', 'DB_PASSWORD=s3…REDACTED'],
      ['  apiKey: abcdef123456', '  apiKey: ab…REDACTED'],
      ['url = "postgres://app:SuperS3cret@db/app"', 'url = "postgres://app:Su…REDACTED@db/app"'],
    ];
    for (const [input, expected] of cases) expect(scrubSecrets(input), input).toBe(expected);
  });

  it('collapses private key blocks, even without an END line, without eating what follows', () => {
    const pem =
      '-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\nabcdefghij\n-----END RSA PRIVATE KEY-----';
    expect(scrubSecrets(`a\n${pem}\nb`)).toBe('a\n-----BEGIN RSA PRIVATE KEY-----…REDACTED\nb');
    const cut = '-----BEGIN PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n\nconst x = 1;';
    expect(scrubSecrets(cut)).toBe('-----BEGIN PRIVATE KEY-----…REDACTED\n\nconst x = 1;');
  });

  it('leaves code, placeholders, public values and already-redacted text alone', () => {
    const untouched = [
      'export const token = getToken();',
      'const password = process.env.DB_PASSWORD;',
      'password: string;',
      "password: 'changeme'",
      "apiKey: '${API_KEY}'",
      "publishableKey: 'pk_live_abcdefghijklmnop'",
      "const k = 'sk_l…[redacted, 32 chars]';",
      'const sessionId = req.params.id;',
      "db.query('SELECT * FROM u WHERE id = ?', [id])",
    ];
    for (const line of untouched) expect(scrubSecrets(line), line).toBe(line);
  });

  it('is idempotent', () => {
    const text =
      `const a = '${FAKE_STRIPE}';\n` +
      'DB_PASSWORD=s3cr3tP4ss!\n-----BEGIN PRIVATE KEY-----\nMIIEow';
    const once = scrubSecrets(text);
    expect(scrubSecrets(once)).toBe(once);
  });

  it('keeps only a short prefix', () => {
    expect(redactValue(FAKE_STRIPE)).toBe('sk_l…REDACTED');
    expect(redactValue('short')).toBe('sh…REDACTED');
  });
});

describe('replaceFlaggedLines', () => {
  it('swaps flagged lines for the stored redacted snippet, or a marker', () => {
    const lines = ['a', "  const k = 'sk_live_REAL';", "  const p = 'REAL';", 'd'];
    expect(
      replaceFlaggedLines(lines, 1, [
        { lineStart: 2, lineEnd: 3, snippet: "  const k = 'sk_l…[redacted, 12 chars]';" },
      ]),
    ).toEqual([
      'a',
      "  const k = 'sk_l…[redacted, 12 chars]';",
      '  …REDACTED (line flagged as a secret)',
      'd',
    ]);
    // Line numbers are relative to `firstLine`; ranges outside the slice are ignored.
    expect(
      replaceFlaggedLines(['x', 'y'], 10, [{ lineStart: 11, lineEnd: 40, snippet: 'nope' }]),
    ).toEqual(['x', '…REDACTED (line flagged as a secret)']);
  });
});
