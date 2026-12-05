import { execFile as execFileCb } from 'node:child_process';
import { existsSync } from 'node:fs';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import { createDefaultParserRegistry, detectLanguage } from '@webguard/analysis';

const execFile = promisify(execFileCb);
const SYNTAX_TIMEOUT_MS = 10_000;

export type SyntaxCheckResult = { ok: true } | { ok: false; reason: string };

let cachedPhpBin: string | null | undefined;
let cachedPythonBin: string | null | undefined;

async function resolvePhpBinary(): Promise<string | null> {
  if (cachedPhpBin !== undefined) return cachedPhpBin;
  const candidates =
    process.platform === 'win32' ? ['php', 'C:\\xampp\\php\\php.exe', 'C:\\php\\php.exe'] : ['php'];
  for (const bin of candidates) {
    if (bin.includes(path.sep) && !existsSync(bin)) continue;
    try {
      await execFile(bin, ['-v'], { timeout: 5_000, windowsHide: true });
      cachedPhpBin = bin;
      return bin;
    } catch {
      // try next candidate
    }
  }
  cachedPhpBin = null;
  return null;
}

async function resolvePythonBinary(): Promise<string | null> {
  if (cachedPythonBin !== undefined) return cachedPythonBin;
  const candidates = process.platform === 'win32' ? ['python', 'python3'] : ['python3', 'python'];
  for (const bin of candidates) {
    try {
      await execFile(bin, ['--version'], { timeout: 5_000, windowsHide: true });
      cachedPythonBin = bin;
      return bin;
    } catch {
      // try next candidate
    }
  }
  cachedPythonBin = null;
  return null;
}

/**
 * Lightweight fallback structural PHP check used ONLY if no `php` CLI binary is installed on
 * the host; checks balanced braces/parens/brackets outside strings/comments.
 */
function fallbackPhpSyntaxCheck(source: string): SyntaxCheckResult {
  const stack: string[] = [];
  const pairs: Record<string, string> = { '{': '}', '(': ')', '[': ']' };
  const closers = new Set(['}', ')', ']']);
  let i = 0;
  while (i < source.length) {
    const ch = source[i]!;
    const next = source[i + 1];
    if (ch === '/' && next === '/') {
      while (i < source.length && source[i] !== '\n') i++;
      continue;
    }
    if (ch === '#') {
      while (i < source.length && source[i] !== '\n') i++;
      continue;
    }
    if (ch === '/' && next === '*') {
      i += 2;
      while (i < source.length && !(source[i] === '*' && source[i + 1] === '/')) i++;
      i += 2;
      continue;
    }
    if (ch === "'" || ch === '"') {
      const quote = ch;
      i++;
      while (i < source.length && source[i] !== quote) {
        if (source[i] === '\\') i++;
        i++;
      }
      if (i >= source.length) return { ok: false, reason: `Unterminated ${quote} string literal` };
      i++;
      continue;
    }
    if (pairs[ch]) {
      stack.push(pairs[ch]!);
    } else if (closers.has(ch)) {
      const expected = stack.pop();
      if (expected !== ch) {
        return { ok: false, reason: `Unbalanced delimiter '${ch}' in PHP source` };
      }
    }
    i++;
  }
  if (stack.length > 0) {
    return {
      ok: false,
      reason: `Unclosed delimiter expecting '${stack.at(-1)}' in PHP source`,
    };
  }
  return { ok: true };
}

function summarizeCliError(err: unknown, fallback: string): string {
  if (err && typeof err === 'object') {
    const stderr = 'stderr' in err && typeof err.stderr === 'string' ? err.stderr.trim() : '';
    const stdout = 'stdout' in err && typeof err.stdout === 'string' ? err.stdout.trim() : '';
    const combined = (stderr || stdout).split(/\r?\n/).slice(0, 4).join(' ').trim();
    if (combined) return combined.slice(0, 300);
  }
  return err instanceof Error ? err.message.slice(0, 300) : fallback;
}

/**
 * Syntax-checks a patched source file WITHOUT ever executing any code from the uploaded project:
 * - `.js` / `.mjs` / `.cjs`: `node --check` + WebGuard's Babel AST parser
 * - `.jsx` / `.ts` / `.tsx`: WebGuard's Babel AST parser
 * - `.php`: `php -l` (lint-only mode; falls back to structural check if PHP CLI is absent)
 * - `.py`: `python -m py_compile` (with `PYTHONPYCACHEPREFIX` outside the project tree)
 * - `.json`: `JSON.parse`
 */
export async function checkFileSyntax(
  absFilePath: string,
  relativeFilePath: string,
): Promise<SyntaxCheckResult> {
  const ext = path.extname(relativeFilePath).toLowerCase();
  const content = await readFile(absFilePath, 'utf8');

  if (ext === '.json') {
    try {
      JSON.parse(content);
      return { ok: true };
    } catch (err) {
      return {
        ok: false,
        reason: `Invalid JSON syntax: ${err instanceof Error ? err.message : String(err)}`,
      };
    }
  }

  if (ext === '.js' || ext === '.cjs' || ext === '.mjs') {
    try {
      await execFile(process.execPath, ['--check', absFilePath], {
        cwd: os.tmpdir(),
        timeout: SYNTAX_TIMEOUT_MS,
        windowsHide: true,
      });
    } catch (err) {
      return {
        ok: false,
        reason: `node --check failed: ${summarizeCliError(err, 'JavaScript syntax error')}`,
      };
    }
  }

  const lang = detectLanguage(relativeFilePath);
  if (lang === 'javascript' || lang === 'typescript') {
    const registry = createDefaultParserRegistry();
    if (registry.supports(lang)) {
      const parsed = registry.parse({
        path: relativeFilePath,
        language: lang,
        sourceText: content,
      });
      if (parsed.parseError) {
        const loc = parsed.parseError.line ? ` (line ${parsed.parseError.line})` : '';
        return {
          ok: false,
          reason: `AST parse error${loc}: ${parsed.parseError.message}`,
        };
      }
    }
    return { ok: true };
  }

  if (ext === '.php') {
    const phpBin = await resolvePhpBinary();
    if (phpBin) {
      try {
        await execFile(
          phpBin,
          ['-l', '-d', 'display_errors=1', '-d', 'log_errors=0', absFilePath],
          {
            cwd: os.tmpdir(),
            timeout: SYNTAX_TIMEOUT_MS,
            windowsHide: true,
          },
        );
        return { ok: true };
      } catch (err) {
        return {
          ok: false,
          reason: `php -l failed: ${summarizeCliError(err, 'PHP syntax error')}`,
        };
      }
    }
    return fallbackPhpSyntaxCheck(content);
  }

  if (ext === '.py') {
    const pyBin = await resolvePythonBinary();
    if (pyBin) {
      const pyCacheDir = await mkdtemp(path.join(os.tmpdir(), 'webguard-pycache-'));
      try {
        await execFile(pyBin, ['-I', '-m', 'py_compile', absFilePath], {
          cwd: os.tmpdir(),
          env: { ...process.env, PYTHONPYCACHEPREFIX: pyCacheDir },
          timeout: SYNTAX_TIMEOUT_MS,
          windowsHide: true,
        });
        return { ok: true };
      } catch (err) {
        return {
          ok: false,
          reason: `python -m py_compile failed: ${summarizeCliError(err, 'Python syntax error')}`,
        };
      } finally {
        await rm(pyCacheDir, { recursive: true, force: true }).catch(() => undefined);
      }
    }
  }

  return { ok: true };
}
