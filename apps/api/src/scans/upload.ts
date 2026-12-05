import { open, unlink } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import type { RequestHandler } from 'express';
import multer from 'multer';
import { config } from '../config.js';

const ALLOWED_MIME_TYPES = new Set([
  'application/zip',
  'application/x-zip-compressed', // what Windows browsers send for .zip
]);

const UPLOAD_TMP_DIR = path.join(os.tmpdir(), 'webguard-uploads');

class UploadRejected extends Error {}

async function hasZipSignature(filePath: string): Promise<boolean> {
  const handle = await open(filePath, 'r');
  try {
    const { buffer, bytesRead } = await handle.read(Buffer.alloc(4), 0, 4, 0);
    if (bytesRead < 4) return false;
    // PK\x03\x04 (local file header) or PK\x05\x06 (empty archive)
    return (
      buffer[0] === 0x50 &&
      buffer[1] === 0x4b &&
      ((buffer[2] === 0x03 && buffer[3] === 0x04) || (buffer[2] === 0x05 && buffer[3] === 0x06))
    );
  } finally {
    await handle.close();
  }
}

export interface ZipUploadOptions {
  /** Override max upload size in MB (defaults to MAX_UPLOAD_MB). */
  maxUploadMb?: number;
}

/**
 * Accepts exactly one `.zip` file in the multipart field `file`, streamed to a temp file.
 * Checks the extension, MIME type, size limit, and ZIP magic bytes. On success `req.file`
 * is set; the route must delete `req.file.path` when done.
 */
export function zipUpload(options: ZipUploadOptions = {}): RequestHandler {
  return (req, res, next) => {
    // A large upload on a slow link legitimately takes minutes. The server-wide
    // requestTimeout is raised to UPLOAD_TIMEOUT_MS (see configureServerTimeouts); this also
    // drops a connection that stalls (sends nothing) for that long.
    const timeoutMs = config.uploadTimeoutMs;
    const onIdle = () => {
      if (!res.headersSent) {
        res.status(408).json({
          error: `Upload timed out after ${Math.round(timeoutMs / 1000)} s (UPLOAD_TIMEOUT_MS)`,
        });
      }
      req.destroy();
    };
    req.setTimeout(timeoutMs, onIdle);
    // The timeout lives on the (possibly keep-alive) socket: remove it once this request ends.
    res.once('close', () => {
      req.socket?.removeListener('timeout', onIdle);
      req.socket?.setTimeout(0);
    });

    const limitMb = options.maxUploadMb ?? config.maxUploadMb;
    const limitBytes =
      options.maxUploadMb !== undefined
        ? Math.floor(options.maxUploadMb * 1024 * 1024)
        : config.maxUploadBytes;
    const upload = multer({
      dest: UPLOAD_TMP_DIR,
      // Multipart is streamed to disk by multer, never buffered by a body parser.
      limits: { fileSize: limitBytes, files: 1, fields: 5, parts: 6 },
      fileFilter: (_req, file, cb) => {
        const isZipName = path.extname(file.originalname).toLowerCase() === '.zip';
        if (!isZipName || !ALLOWED_MIME_TYPES.has(file.mimetype)) {
          cb(new UploadRejected('Only .zip files (application/zip) are accepted'));
          return;
        }
        cb(null, true);
      },
    }).single('file');

    upload(req, res, (err: unknown) => {
      if (err) {
        if (err instanceof multer.MulterError && err.code === 'LIMIT_FILE_SIZE') {
          res.status(413).json({
            error: `File exceeds the ${limitMb} MB upload limit`,
            limitMb,
            limitBytes,
          });
        } else if (err instanceof multer.MulterError || err instanceof UploadRejected) {
          res.status(400).json({
            error: err instanceof UploadRejected ? err.message : 'Invalid upload',
          });
        } else {
          next(err);
        }
        return;
      }

      const file = req.file;
      if (!file) {
        res.status(400).json({ error: 'A .zip file is required in the "file" field' });
        return;
      }
      hasZipSignature(file.path)
        .then(async (isZip) => {
          if (isZip) {
            next();
            return;
          }
          await unlink(file.path).catch(() => undefined);
          res.status(400).json({ error: 'Uploaded file is not a valid ZIP archive' });
        })
        .catch(next);
    });
  };
}
