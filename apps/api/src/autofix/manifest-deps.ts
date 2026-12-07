import { existsSync } from 'node:fs';
import { readFile, writeFile } from 'node:fs/promises';
import { builtinModules } from 'node:module';
import path from 'node:path';
import type { AutoFixAddedDependency } from '@webguard/core';

const NODE_BUILTINS = new Set(
  builtinModules.flatMap((m) => (m.startsWith('node:') ? [m, m.slice(5)] : [m, `node:${m}`])),
);

const PYTHON_STDLIB = new Set([
  'abc', 'argparse', 'ast', 'asyncio', 'base64', 'collections', 'contextlib', 'copy', 'csv',
  'ctypes', ' dataclasses', 'datetime', 'decimal', 'email', 'enum', ' functools', 'glob', 'gzip',
  'hashlib', 'hmac', 'html', 'http', 'importlib', 'inspect', 'io', 'itertools', 'json', 'logging',
  'math', 'multiprocessing', 'operator', 'os', 'pathlib', 'pickle', 'platform', 'pprint', 'queue',
  'random', 're', 'secrets', 'shlex', 'shutil', 'signal', 'socket', 'sqlite3', 'ssl', 'stat',
  'string', 'struct', 'subprocess', 'sys', 'tempfile', 'textwrap', 'threading', 'time', 'traceback',
  'typing', 'unittest', 'urllib', 'uuid', 'warnings', 'xml', 'zipfile', 'zlib',
]); // prettier-ignore

/**
 * Known vetted security packages and semver ranges that WebGuard Auto-Fix may safely add to a
 * project's manifest when an LLM patch introduces them. Unlisted/hallucinated packages are
 * NEVER added automatically; those findings are routed to "Needs manual fix" instead.
 */
const SAFE_NPM_VERSIONS: Record<string, string> = {
  helmet: '^8.0.0',
  'escape-html': '^1.0.3',
  dompurify: '^3.2.4',
  'isomorphic-dompurify': '^2.22.0',
  'sanitize-html': '^2.14.0',
  xss: '^1.0.15',
  argon2: '^0.41.1',
  bcrypt: '^5.1.1',
  bcryptjs: '^2.4.3',
  sqlstring: '^2.3.3',
  'express-rate-limit': '^7.5.0',
  cors: '^2.8.5',
  zod: '^3.24.0',
  validator: '^13.12.0',
};

const SAFE_PIP_PACKAGES: Record<string, { pipSpec: string }> = {
  argon2: { pipSpec: 'argon2-cffi>=23.1.0' },
  bcrypt: { pipSpec: 'bcrypt>=4.2.0' },
  bleach: { pipSpec: 'bleach>=6.1.0' },
  markupsafe: { pipSpec: 'MarkupSafe>=2.1.5' },
};

const SAFE_COMPOSER_PACKAGES: Record<string, { composerPkg: string; version: string }> = {
  HTMLPurifier: { composerPkg: 'ezyang/htmlpurifier', version: '^4.17' },
};

function normalizeNpmPackageName(specifier: string): string | null {
  const s = specifier.trim();
  if (!s || s.startsWith('.') || s.startsWith('/') || s.startsWith('#') || s.includes(':')) {
    return null;
  }
  if (NODE_BUILTINS.has(s)) return null;
  if (s.startsWith('@')) {
    const parts = s.split('/');
    if (parts.length < 2) return null;
    const pkg = `${parts[0]}/${parts[1]}`;
    return NODE_BUILTINS.has(pkg) ? null : pkg;
  }
  const base = s.split('/')[0]!;
  return NODE_BUILTINS.has(base) ? null : base;
}

export function extractJsExternalPackages(source: string): Set<string> {
  const pkgs = new Set<string>();
  const stripped = source.replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/.*$/gm, '');

  const requireRe = /\brequire\s*\(\s*(['"])([^'"\r\n]+)\1\s*\)/g;
  for (let m = requireRe.exec(stripped); m; m = requireRe.exec(stripped)) {
    const pkg = normalizeNpmPackageName(m[2]!);
    if (pkg) pkgs.add(pkg);
  }

  const importFromRe = /\b(?:import|export)\s+(?:[\s\S]*?\s+from\s+)?(['"])([^'"\r\n]+)\1/g;
  for (let m = importFromRe.exec(stripped); m; m = importFromRe.exec(stripped)) {
    const pkg = normalizeNpmPackageName(m[2]!);
    if (pkg) pkgs.add(pkg);
  }

  const dynImportRe = /\bimport\s*\(\s*(['"])([^'"\r\n]+)\1\s*\)/g;
  for (let m = dynImportRe.exec(stripped); m; m = dynImportRe.exec(stripped)) {
    const pkg = normalizeNpmPackageName(m[2]!);
    if (pkg) pkgs.add(pkg);
  }

  return pkgs;
}

function extractPythonExternalModules(source: string): Set<string> {
  const mods = new Set<string>();
  const lines = source.split(/\r?\n/);
  for (const raw of lines) {
    const line = raw.replace(/#.*$/, '').trim();
    const m1 = /^import\s+([A-Za-z_]\w*)/.exec(line);
    const m2 = /^from\s+([A-Za-z_]\w*)(?:\.[\w.]+)?\s+import\b/.exec(line);
    const mod = m1?.[1] ?? m2?.[1];
    if (mod && !PYTHON_STDLIB.has(mod)) mods.add(mod);
  }
  return mods;
}

function findNearestManifest(
  extractDir: string,
  relFile: string,
  manifestName: string,
): { absPath: string; relPath: string } | null {
  const root = path.resolve(extractDir);
  let current = path.dirname(path.resolve(root, ...relFile.split('/')));
  while (current.startsWith(root)) {
    const candidate = path.join(current, manifestName);
    if (existsSync(candidate)) {
      return {
        absPath: candidate,
        relPath: path.relative(root, candidate).split(path.sep).join('/'),
      };
    }
    if (current === root) break;
    current = path.dirname(current);
  }
  return null;
}

export type ManifestCheckResult =
  | {
      ok: true;
      added: AutoFixAddedDependency[];
      commit: () => Promise<void>;
    }
  | {
      ok: false;
      manualInstruction: string;
    };

/**
 * Problem 3a: Checks whether a candidate patch adds any new external dependency (`require` /
 * `import`). If so, prepares a safe manifest update (`package.json`, `requirements.txt`, or
 * `composer.json`) to be committed once verification succeeds. If the manifest is missing,
 * invalid, or the package is unvetted, returns `{ ok: false }` so the caller marks the finding
 * "Needs manual fix" instead of leaving the project crashing at startup.
 */
export async function prepareDependencyManifestUpdate(
  extractDir: string,
  relFile: string,
  beforeContent: string,
  afterContent: string,
): Promise<ManifestCheckResult> {
  const lower = relFile.toLowerCase();

  // 1. JavaScript / TypeScript -> package.json
  if (/\.(?:c|m)?[jt]sx?$/.test(lower)) {
    const beforePkgs = extractJsExternalPackages(beforeContent);
    const afterPkgs = extractJsExternalPackages(afterContent);
    const newlyAdded = [...afterPkgs].filter((p) => !beforePkgs.has(p));
    if (newlyAdded.length === 0) {
      return { ok: true, added: [], commit: async () => undefined };
    }

    const manifest = findNearestManifest(extractDir, relFile, 'package.json');
    if (!manifest) {
      const pkgList = newlyAdded.join(' ');
      return {
        ok: false,
        manualInstruction: `This fix requires external npm package(s) (${newlyAdded.join(', ')}), but no package.json was found in the archive. Initialize or update package.json, run \`npm install ${pkgList}\`, and then apply the fix manually.`,
      };
    }

    let pkgJson: Record<string, unknown>;
    try {
      pkgJson = JSON.parse(await readFile(manifest.absPath, 'utf8')) as Record<string, unknown>;
      if (!pkgJson || typeof pkgJson !== 'object' || Array.isArray(pkgJson)) {
        throw new Error('package.json root is not an object');
      }
    } catch {
      return {
        ok: false,
        manualInstruction: `This fix requires external npm package(s) (${newlyAdded.join(', ')}), but ${manifest.relPath} could not be parsed safely. Install the dependency manually (\`npm install ${newlyAdded.join(' ')}\`) and apply the fix.`,
      };
    }

    const deps =
      pkgJson.dependencies &&
      typeof pkgJson.dependencies === 'object' &&
      !Array.isArray(pkgJson.dependencies)
        ? { ...(pkgJson.dependencies as Record<string, string>) }
        : {};
    const devDeps =
      pkgJson.devDependencies &&
      typeof pkgJson.devDependencies === 'object' &&
      !Array.isArray(pkgJson.devDependencies)
        ? (pkgJson.devDependencies as Record<string, string>)
        : {};

    const toAdd: AutoFixAddedDependency[] = [];
    for (const pkg of newlyAdded) {
      if (deps[pkg] || devDeps[pkg]) continue;
      // Check if it is a local file inside the project without `./`? No, Node requires `./` for local files.
      const version = SAFE_NPM_VERSIONS[pkg];
      if (!version) {
        return {
          ok: false,
          manualInstruction: `Fix candidate introduced package "${pkg}", which is not in ${manifest.relPath}. Verify the package name, run \`npm install ${pkg}\`, and apply the remediation manually.`,
        };
      }
      deps[pkg] = version;
      toAdd.push({
        name: pkg,
        version,
        manifest: manifest.relPath,
        installCommand: 'npm install',
      });
    }

    if (toAdd.length === 0) {
      return { ok: true, added: [], commit: async () => undefined };
    }

    const sortedDeps = Object.fromEntries(
      Object.entries(deps).sort(([a], [b]) => a.localeCompare(b)),
    );
    const updatedJson = `${JSON.stringify({ ...pkgJson, dependencies: sortedDeps }, null, 2)}\n`;

    return {
      ok: true,
      added: toAdd,
      commit: async () => {
        await writeFile(manifest.absPath, updatedJson, 'utf8');
      },
    };
  }

  // 2. Python -> requirements.txt
  if (lower.endsWith('.py')) {
    const beforeMods = extractPythonExternalModules(beforeContent);
    const afterMods = extractPythonExternalModules(afterContent);
    const newlyAdded = [...afterMods].filter((m) => !beforeMods.has(m));
    if (newlyAdded.length === 0) {
      return { ok: true, added: [], commit: async () => undefined };
    }

    const manifest = findNearestManifest(extractDir, relFile, 'requirements.txt');
    if (!manifest) {
      return {
        ok: false,
        manualInstruction: `This fix requires Python package(s) (${newlyAdded.join(', ')}), but no requirements.txt was found. Add the dependency and run \`pip install ${newlyAdded.join(' ')}\`.`,
      };
    }

    const existingText = await readFile(manifest.absPath, 'utf8');
    const toAdd: AutoFixAddedDependency[] = [];
    const extraLines: string[] = [];

    for (const mod of newlyAdded) {
      const safe = SAFE_PIP_PACKAGES[mod.toLowerCase()];
      if (!safe) {
        return {
          ok: false,
          manualInstruction: `Fix candidate introduced Python module "${mod}", which is not in ${manifest.relPath}. Install it manually and apply the fix.`,
        };
      }
      const pkgBase = safe.pipSpec.split(/[><=~!]/)[0]!;
      if (new RegExp(`^\\s*${pkgBase}\\b`, 'im').test(existingText)) continue;
      extraLines.push(safe.pipSpec);
      toAdd.push({
        name: pkgBase,
        version: safe.pipSpec,
        manifest: manifest.relPath,
        installCommand: 'pip install -r requirements.txt',
      });
    }

    if (toAdd.length === 0) {
      return { ok: true, added: [], commit: async () => undefined };
    }

    const trimmed = existingText.replace(/\s*$/, '');
    const nextText = `${trimmed ? `${trimmed}\n` : ''}${extraLines.join('\n')}\n`;
    return {
      ok: true,
      added: toAdd,
      commit: async () => {
        await writeFile(manifest.absPath, nextText, 'utf8');
      },
    };
  }

  // 3. PHP -> composer.json
  if (lower.endsWith('.php')) {
    const newlyUsed = Object.keys(SAFE_COMPOSER_PACKAGES).filter(
      (cls) =>
        new RegExp(`\\b${cls}\\b`).test(afterContent) &&
        !new RegExp(`\\b${cls}\\b`).test(beforeContent),
    );
    if (newlyUsed.length === 0) {
      return { ok: true, added: [], commit: async () => undefined };
    }

    const manifest = findNearestManifest(extractDir, relFile, 'composer.json');
    if (!manifest) {
      return {
        ok: false,
        manualInstruction: `This fix requires Composer package(s) (${newlyUsed.map((k) => SAFE_COMPOSER_PACKAGES[k]!.composerPkg).join(', ')}), but no composer.json was found. Run \`composer require ...\` manually.`,
      };
    }

    let compJson: Record<string, unknown>;
    try {
      compJson = JSON.parse(await readFile(manifest.absPath, 'utf8')) as Record<string, unknown>;
    } catch {
      return {
        ok: false,
        manualInstruction: `Could not safely update ${manifest.relPath}; run \`composer install\` manually after adding the dependency.`,
      };
    }

    const req =
      compJson.require && typeof compJson.require === 'object' && !Array.isArray(compJson.require)
        ? { ...(compJson.require as Record<string, string>) }
        : {};
    const toAdd: AutoFixAddedDependency[] = [];
    for (const cls of newlyUsed) {
      const info = SAFE_COMPOSER_PACKAGES[cls]!;
      if (req[info.composerPkg]) continue;
      req[info.composerPkg] = info.version;
      toAdd.push({
        name: info.composerPkg,
        version: info.version,
        manifest: manifest.relPath,
        installCommand: 'composer install',
      });
    }

    if (toAdd.length === 0) {
      return { ok: true, added: [], commit: async () => undefined };
    }

    const updatedJson = `${JSON.stringify({ ...compJson, require: req }, null, 2)}\n`;
    return {
      ok: true,
      added: toAdd,
      commit: async () => {
        await writeFile(manifest.absPath, updatedJson, 'utf8');
      },
    };
  }

  return { ok: true, added: [], commit: async () => undefined };
}

/**
 * Extracts `process.env.VAR`, `getenv('VAR')`, or `os.environ.get('VAR')` names introduced on
 * `+` lines of a unified diff (so LLM secret patches also populate `.env.example`).
 */
export function extractEnvVarsFromDiff(diff: string): string[] {
  const vars = new Set<string>();
  for (const line of diff.split('\n')) {
    if (!line.startsWith('+') || line.startsWith('+++')) continue;
    const patterns = [
      /\bprocess\.env\.([A-Z][A-Z0-9_]*)\b/g,
      /\bgetenv\(\s*['"]([A-Z][A-Z0-9_]*)['"]\s*\)/g,
      /\benviron(?:\.get)?\(\s*['"]([A-Z][A-Z0-9_]*)['"]/g,
    ];
    for (const re of patterns) {
      for (let m = re.exec(line); m; m = re.exec(line)) {
        vars.add(m[1]!);
      }
    }
  }
  return [...vars];
}

/**
 * Problem 2: Creates or updates `<extractDir>/.env.example` with empty values (`VAR=`) for every
 * environment variable introduced by secret remediation — never writing any real secret value.
 */
export async function writeOrUpdateEnvExample(
  extractDir: string,
  envVars: Iterable<string>,
): Promise<string[]> {
  const unique = [...new Set([...envVars].map((v) => v.trim()).filter(Boolean))].sort();
  if (unique.length === 0) return [];

  const envExamplePath = path.join(extractDir, '.env.example');
  let existing = '';
  if (existsSync(envExamplePath)) {
    existing = await readFile(envExamplePath, 'utf8');
  }

  const next = mergeEnvExampleContent(existing, unique);
  if (next !== existing) await writeFile(envExamplePath, next, 'utf8');

  return unique;
}

/**
 * Returns `existing` with an empty `KEY=` line appended for every variable it does not define
 * yet (unchanged when all are defined). Pure, so callers can merge into the current file at
 * apply time instead of overwriting it with a stale copy.
 */
export function mergeEnvExampleContent(existing: string, envVars: Iterable<string>): string {
  const unique = [...new Set([...envVars].map((v) => v.trim()).filter(Boolean))].sort();
  const definedKeys = new Set<string>();
  for (const line of existing.split(/\r?\n/)) {
    const m = /^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=/.exec(line);
    if (m) definedKeys.add(m[1]!);
  }

  const missing = unique.filter((k) => !definedKeys.has(k));
  if (missing.length === 0) return existing;
  const header =
    '# Required environment variables added by WebGuard Auto-Fix (set real values at deploy time)';
  const block = [header, ...missing.map((k) => `${k}=`)].join('\n');
  const prefix = existing.trimEnd();
  return prefix ? `${prefix}\n\n${block}\n` : `${block}\n`;
}
