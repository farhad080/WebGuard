import { createReadStream, createWriteStream } from 'node:fs';
import { lstat, mkdir, readdir, readFile } from 'node:fs/promises';
import path from 'node:path';
import { promisify } from 'node:util';
import { deflateRaw as deflateRawCb } from 'node:zlib';

const deflateRaw = promisify(deflateRawCb);

/** Files larger than 16 MiB or already-compressed media/archives are streamed (STORE) with O(1) RAM. */
const STREAM_STORE_THRESHOLD_BYTES = 16 * 1024 * 1024;
const PRECOMPRESSED_EXTENSIONS = new Set([
  '.png',
  '.jpg',
  '.jpeg',
  '.webp',
  '.gif',
  '.avif',
  '.mp4',
  '.webm',
  '.mov',
  '.mp3',
  '.ogg',
  '.woff',
  '.woff2',
  '.zip',
  '.gz',
  '.tgz',
  '.bz2',
  '.xz',
  '.7z',
  '.pdf',
]);

const CRC_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    table[n] = c >>> 0;
  }
  return table;
})();

function crc32Update(crc: number, buf: Buffer): number {
  let c = crc;
  for (const byte of buf) c = CRC_TABLE[(c ^ byte) & 0xff]! ^ (c >>> 8);
  return c;
}

function crc32(buf: Buffer): number {
  return (crc32Update(0xffffffff, buf) ^ 0xffffffff) >>> 0;
}

async function computeStreamCrc32AndSize(absPath: string): Promise<{ crc: number; size: number }> {
  return new Promise((resolve, reject) => {
    let crc = 0xffffffff;
    let size = 0;
    const rs = createReadStream(absPath);
    rs.on('data', (chunk: Buffer | string) => {
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      crc = crc32Update(crc, buf);
      size += buf.length;
    });
    rs.on('error', reject);
    rs.on('end', () => resolve({ crc: (crc ^ 0xffffffff) >>> 0, size }));
  });
}

interface ArchiveEntryFile {
  relPath: string;
  size: number;
}

async function collectRegularFiles(rootDir: string): Promise<ArchiveEntryFile[]> {
  const root = path.resolve(rootDir);
  const files: ArchiveEntryFile[] = [];

  const visit = async (dir: string): Promise<void> => {
    const entries = await readdir(dir, { withFileTypes: true });
    for (const entry of entries) {
      const full = path.join(dir, entry.name);
      // Never follow or archive symlinks.
      const st = await lstat(full);
      if (st.isSymbolicLink()) continue;
      if (st.isDirectory()) {
        await visit(full);
      } else if (st.isFile()) {
        const rel = path.relative(root, full).split(path.sep).join('/');
        if (rel && !rel.startsWith('..') && !path.isAbsolute(rel)) {
          files.push({ relPath: rel, size: st.size });
        }
      }
    }
  };

  await visit(root);
  return files.sort((a, b) => a.relPath.localeCompare(b.relPath));
}

function writeChunk(stream: NodeJS.WritableStream, chunk: Buffer): Promise<void> {
  return new Promise((resolve, reject) => {
    const onError = (err: Error) => {
      stream.off('error', onError);
      reject(err);
    };
    stream.once('error', onError);
    if (stream.write(chunk)) {
      stream.off('error', onError);
      resolve();
    } else {
      stream.once('drain', () => {
        stream.off('error', onError);
        resolve();
      });
    }
  });
}

async function streamFileInto(absPath: string, out: NodeJS.WritableStream): Promise<number> {
  let written = 0;
  for await (const chunk of createReadStream(absPath)) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    await writeChunk(out, buf);
    written += buf.length;
  }
  return written;
}

/**
 * Packages every regular file under `sourceDir` into a standard `.zip` file at `outZipPath`
 * (UTF-8 `/` entry paths, symlinks skipped). Small/compressible files use deflate; large files
 * (> 16 MiB) and pre-compressed binaries stream directly to disk with constant memory overhead
 * so 512 MB archives never spike heap usage.
 */
export async function archiveDirectoryToZip(
  sourceDir: string,
  outZipPath: string,
): Promise<number> {
  const root = path.resolve(sourceDir);
  const relFiles = await collectRegularFiles(root);
  await mkdir(path.dirname(outZipPath), { recursive: true });

  const out = createWriteStream(outZipPath);
  const centrals: Buffer[] = [];
  let offset = 0;

  try {
    for (const { relPath, size: statSize } of relFiles) {
      const absPath = path.join(root, ...relPath.split('/'));
      const ext = path.extname(relPath).toLowerCase();
      const shouldStreamStore =
        statSize > STREAM_STORE_THRESHOLD_BYTES ||
        (statSize > 64 * 1024 && PRECOMPRESSED_EXTENSIONS.has(ext));

      const name = Buffer.from(relPath, 'utf8');
      const flags = 0x0800; // UTF-8 file name
      let method: number;
      let crc: number;
      let rawLength: number;
      let bodyLength: number;
      let bufferedBody: Buffer | undefined;

      if (shouldStreamStore) {
        const meta = await computeStreamCrc32AndSize(absPath);
        method = 0;
        crc = meta.crc;
        rawLength = meta.size;
        bodyLength = meta.size;
      } else {
        const raw = await readFile(absPath);
        const compressed = raw.length > 0 ? await deflateRaw(raw) : raw;
        const useDeflate = raw.length > 0 && compressed.length < raw.length;
        bufferedBody = useDeflate ? compressed : raw;
        method = useDeflate ? 8 : 0;
        crc = crc32(raw);
        rawLength = raw.length;
        bodyLength = bufferedBody.length;
      }

      const local = Buffer.alloc(30);
      local.writeUInt32LE(0x04034b50, 0);
      local.writeUInt16LE(20, 4);
      local.writeUInt16LE(flags, 6);
      local.writeUInt16LE(method, 8);
      local.writeUInt16LE(0, 10);
      local.writeUInt16LE(0x21, 12);
      local.writeUInt32LE(crc, 14);
      local.writeUInt32LE(bodyLength, 18);
      local.writeUInt32LE(rawLength, 22);
      local.writeUInt16LE(name.length, 26);
      local.writeUInt16LE(0, 28);

      await writeChunk(out, local);
      await writeChunk(out, name);
      if (bufferedBody) {
        if (bufferedBody.length > 0) await writeChunk(out, bufferedBody);
      } else if (bodyLength > 0) {
        await streamFileInto(absPath, out);
      }

      const central = Buffer.alloc(46);
      central.writeUInt32LE(0x02014b50, 0);
      central.writeUInt16LE((3 << 8) | 20, 4);
      central.writeUInt16LE(20, 6);
      central.writeUInt16LE(flags, 8);
      central.writeUInt16LE(method, 10);
      central.writeUInt16LE(0, 12);
      central.writeUInt16LE(0x21, 14);
      central.writeUInt32LE(crc, 16);
      central.writeUInt32LE(bodyLength, 20);
      central.writeUInt32LE(rawLength, 24);
      central.writeUInt16LE(name.length, 28);
      central.writeUInt16LE(0, 30);
      central.writeUInt16LE(0, 32);
      central.writeUInt16LE(0, 34);
      central.writeUInt16LE(0, 36);
      central.writeUInt32LE((0o100644 << 16) >>> 0, 38);
      central.writeUInt32LE(offset, 42);
      centrals.push(central, name);

      offset += local.length + name.length + bodyLength;
    }

    const centralDir = Buffer.concat(centrals);
    if (centralDir.length > 0) await writeChunk(out, centralDir);

    const end = Buffer.alloc(22);
    end.writeUInt32LE(0x06054b50, 0);
    end.writeUInt16LE(relFiles.length, 8);
    end.writeUInt16LE(relFiles.length, 10);
    end.writeUInt32LE(centralDir.length, 12);
    end.writeUInt32LE(offset, 16);
    await writeChunk(out, end);

    await new Promise<void>((resolve, reject) => {
      out.end((err?: Error | null) => (err ? reject(err) : resolve()));
    });
    return relFiles.length;
  } catch (err) {
    out.destroy();
    throw err;
  }
}
