import * as crypto from 'node:crypto';

type Argon2Algorithm = 'argon2d' | 'argon2i' | 'argon2id';

interface NodeArgon2Parameters {
  message: string | Buffer;
  nonce: Buffer;
  parallelism: number;
  tagLength: number;
  memory: number;
  passes: number;
}

type NodeArgon2Fn = (
  algorithm: Argon2Algorithm,
  parameters: NodeArgon2Parameters,
  callback: (err: Error | null, derivedKey: Buffer) => void,
) => void;

const nodeArgon2 = (crypto as unknown as { argon2?: NodeArgon2Fn }).argon2;

const DEFAULT_MEMORY = 65_536;
const DEFAULT_PASSES = 3;
const DEFAULT_PARALLELISM = 4;
const SALT_BYTES = 16;
const TAG_BYTES = 32;
const PHC_RE =
  /^\$(argon2(?:id|i|d))\$v=(\d+)\$m=(\d+),t=(\d+),p=(\d+)\$([A-Za-z0-9+/]+)\$([A-Za-z0-9+/]+)$/;

function deriveArgon2(
  algorithm: Argon2Algorithm,
  params: NodeArgon2Parameters,
): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    nodeArgon2!(algorithm, params, (err, key) => {
      if (err) reject(err);
      else resolve(key);
    });
  });
}

function toUnpaddedBase64(buf: Buffer): string {
  return buf.toString('base64').replace(/=+$/, '');
}

export async function hashPassword(password: string): Promise<string> {
  if (!nodeArgon2) {
    const argon2 = (await import('argon2')).default;
    return argon2.hash(password, { type: argon2.argon2id });
  }
  const nonce = crypto.randomBytes(SALT_BYTES);
  const tag = await deriveArgon2('argon2id', {
    message: password,
    nonce,
    parallelism: DEFAULT_PARALLELISM,
    tagLength: TAG_BYTES,
    memory: DEFAULT_MEMORY,
    passes: DEFAULT_PASSES,
  });
  return `$argon2id$v=19$m=${DEFAULT_MEMORY},t=${DEFAULT_PASSES},p=${DEFAULT_PARALLELISM}$${toUnpaddedBase64(nonce)}$${toUnpaddedBase64(tag)}`;
}

export async function verifyPassword(hash: string, password: string): Promise<boolean> {
  try {
    if (!nodeArgon2) {
      const argon2 = (await import('argon2')).default;
      return await argon2.verify(hash, password);
    }
    const match = PHC_RE.exec(hash);
    if (!match) return false;
    const [, alg, versionStr, memStr, passesStr, parStr, saltB64, tagB64] = match;
    if (Number(versionStr) !== 19) return false;
    const memory = Number(memStr);
    const passes = Number(passesStr);
    const parallelism = Number(parStr);
    const nonce = Buffer.from(saltB64!, 'base64');
    const expected = Buffer.from(tagB64!, 'base64');
    if (nonce.length < 8 || expected.length < 4) return false;

    const actual = await deriveArgon2(alg as Argon2Algorithm, {
      message: password,
      nonce,
      parallelism,
      tagLength: expected.length,
      memory,
      passes,
    });
    return actual.length === expected.length && crypto.timingSafeEqual(actual, expected);
  } catch {
    return false;
  }
}

// Used when the user doesn't exist so login timing doesn't reveal valid emails.
let dummyHash: Promise<string> | undefined;
export function getDummyHash(): Promise<string> {
  dummyHash ??= hashPassword('webguard-timing-equalizer');
  return dummyHash;
}
