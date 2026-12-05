import {
  createDefaultParserRegistry,
  detectLanguage,
  textOf,
  walk,
  type AstNode,
  type ParsedFile,
} from '@webguard/analysis';

export type PatchGuardResult = { ok: true } | { ok: false; reason: string };

/**
 * Only specific misconfiguration/exposure patterns are legitimately fixed by deleting a line
 * (e.g. removing `serveIndex(...)` directory listing or clearing a `.env` secret value).
 * Business logic, routes, queries, and functions must NEVER "fix" a finding by deletion.
 */
function isLegitimateCodeRemoval(filePath: string, beforeBlock: string, vulnType: string): boolean {
  const base = filePath.split('/').at(-1)?.toLowerCase() ?? '';
  if (base === '.env' || base.startsWith('.env.')) return true;
  if (
    (vulnType === 'A7-sensitive-file-exposure' || vulnType === 'A12-security-misconfig') &&
    /\bserveIndex\s*\(/.test(beforeBlock)
  ) {
    return true;
  }
  return false;
}

function stripCommentsAndBlankLines(code: string): string[] {
  const withoutBlock = code.replace(/\/\*[\s\S]*?\*\//g, '');
  return withoutBlock
    .split(/\r?\n/)
    .map((l) =>
      l
        .replace(/\/\/.*$/, '')
        .replace(/^\s*#.*$/, '')
        .trim(),
    )
    .filter((l) => l.length > 0);
}

interface JsStructureSummary {
  namedFunctions: Map<string, boolean>; // name -> hasStatementsInBody
  routes: Map<string, boolean>; // `METHOD /path` -> hasStatementsInHandler
}

const HTTP_METHODS = new Set(['get', 'post', 'put', 'patch', 'delete', 'all']);

function hasNonEmptyAstBody(fnNode: AstNode): boolean {
  const block = fnNode.children.find((c) => c.type === 'Block');
  if (!block) {
    // Concise arrow `() => expr`: non-empty unless `() => undefined` / `() => null`
    return fnNode.children.length > 0;
  }
  return block.children.length > 0;
}

function summarizeJsStructure(parsed: ParsedFile): JsStructureSummary {
  const namedFunctions = new Map<string, boolean>();
  const routes = new Map<string, boolean>();

  for (const node of walk(parsed)) {
    if (node.type === 'Function') {
      let fnName = node.name;
      if (!fnName && node.parent?.type === 'Assignment' && node.parent.left?.name) {
        fnName = node.parent.left.name;
      }
      if (fnName) {
        namedFunctions.set(fnName, hasNonEmptyAstBody(node));
      }
    }

    if (
      node.type === 'Call' &&
      node.callee?.type === 'MemberAccess' &&
      node.callee.property &&
      HTTP_METHODS.has(node.callee.property.toLowerCase()) &&
      node.arguments &&
      node.arguments.length >= 2
    ) {
      const firstArg = node.arguments[0]!;
      const routePath =
        firstArg.type === 'StringLiteral' ? firstArg.value : textOf(parsed, firstArg).trim();
      const handler = [...node.arguments].reverse().find((a) => a.type === 'Function');
      if (routePath && handler) {
        const key = `${node.callee.property.toUpperCase()} ${routePath}`;
        routes.set(key, hasNonEmptyAstBody(handler));
      }
    }
  }

  return { namedFunctions, routes };
}

function extractRegexFunctionNames(code: string, ext: string): string[] {
  const names: string[] = [];
  if (ext === '.php') {
    const re = /\bfunction\s+([A-Za-z_]\w*)\s*\(/g;
    for (let m = re.exec(code); m; m = re.exec(code)) names.push(m[1]!);
  } else if (ext === '.py') {
    const re = /^\s*(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(/gm;
    for (let m = re.exec(code); m; m = re.exec(code)) names.push(m[1]!);
  }
  return names;
}

/**
 * Common security helper identifiers LLMs frequently invoke without remembering to `require` /
 * `import` them at the top of the file, which would crash the app with `ReferenceError`.
 */
const SECURITY_HELPERS = [
  'helmet',
  'escapeHtml',
  'DOMPurify',
  'sanitizeHtml',
  'filterXSS',
  'argon2',
  'bcrypt',
  'bcryptjs',
  'SqlString',
];

function checkUndeclaredSecurityHelpers(
  beforeFileContent: string,
  afterFileContent: string,
): string | null {
  for (const helper of SECURITY_HELPERS) {
    const callRe = new RegExp(`\\b${helper}\\s*(?:\\(|\\.)`);
    if (!callRe.test(afterFileContent) || callRe.test(beforeFileContent)) continue;

    // Must be declared (`const/let/var/function helmet`), imported (`import ... helmet`),
    // or passed as a parameter somewhere in `afterFileContent`.
    const declaredRe = new RegExp(
      `(?:\\b(?:const|let|var|function|class)\\s+(?:\\{[^}]*\\b${helper}\\b[^}]*\\}|${helper})\\b)|` +
        `(?:\\bimport\\s+[\\s\\S]{0,120}?\\b${helper}\\b)`,
    );
    if (!declaredRe.test(afterFileContent)) {
      return `Patch calls undeclared identifier "${helper}" without importing or defining it`;
    }
  }
  return null;
}

/**
 * Problem 3b: Rejects patches where a vulnerability "disappeared" only because the model deleted
 * the enclosing function, removed a route handler, emptied out a function body, shrunk the block
 * drastically, or called an undeclared security helper.
 */
export function verifyPatchPreservesStructure(params: {
  filePath: string;
  vulnType: string;
  beforeBlock: string;
  afterBlock: string;
  beforeFileContent: string;
  afterFileContent: string;
}): PatchGuardResult {
  const { filePath, vulnType, beforeBlock, afterBlock, beforeFileContent, afterFileContent } =
    params;

  if (isLegitimateCodeRemoval(filePath, beforeBlock, vulnType)) {
    return { ok: true };
  }

  const beforeLines = stripCommentsAndBlankLines(beforeBlock);
  const afterLines = stripCommentsAndBlankLines(afterBlock);

  if (beforeLines.length > 0 && afterLines.length === 0) {
    return {
      ok: false,
      reason: 'Patch deleted or commented out the entire code block instead of fixing it',
    };
  }

  // Drastic shrinkage guard on multi-line blocks.
  const beforeChars = beforeLines.join('').replace(/\s+/g, '').length;
  const afterChars = afterLines.join('').replace(/\s+/g, '').length;
  if (
    beforeLines.length >= 3 &&
    (afterLines.length < Math.ceil(beforeLines.length * 0.5) ||
      afterChars < Math.floor(beforeChars * 0.45))
  ) {
    return {
      ok: false,
      reason: `Patch drastically shrank the code block (${beforeLines.length} → ${afterLines.length} executable lines), indicating code deletion rather than a safe repair`,
    };
  }

  // AST structure check for JS / TS: preserve every named function and every HTTP route handler.
  const lang = detectLanguage(filePath);
  if (lang === 'javascript' || lang === 'typescript') {
    const registry = createDefaultParserRegistry();
    if (registry.supports(lang)) {
      const beforeParsed = registry.parse({
        path: filePath,
        language: lang,
        sourceText: beforeFileContent,
      });
      const afterParsed = registry.parse({
        path: filePath,
        language: lang,
        sourceText: afterFileContent,
      });
      if (beforeParsed.ast && afterParsed.ast) {
        const beforeSummary = summarizeJsStructure(beforeParsed);
        const afterSummary = summarizeJsStructure(afterParsed);

        for (const [fnName, hadBody] of beforeSummary.namedFunctions.entries()) {
          if (!afterSummary.namedFunctions.has(fnName)) {
            return {
              ok: false,
              reason: `Patch deleted function "${fnName}" instead of repairing the vulnerability`,
            };
          }
          if (hadBody && !afterSummary.namedFunctions.get(fnName)) {
            return {
              ok: false,
              reason: `Patch emptied the body of function "${fnName}" instead of repairing it`,
            };
          }
        }

        for (const [routeKey, hadBody] of beforeSummary.routes.entries()) {
          if (!afterSummary.routes.has(routeKey)) {
            return {
              ok: false,
              reason: `Patch deleted route handler "${routeKey}" instead of repairing the vulnerability`,
            };
          }
          if (hadBody && !afterSummary.routes.get(routeKey)) {
            return {
              ok: false,
              reason: `Patch emptied route handler "${routeKey}" instead of repairing it`,
            };
          }
        }
      }
    }

    const undeclaredErr = checkUndeclaredSecurityHelpers(beforeFileContent, afterFileContent);
    if (undeclaredErr) {
      return { ok: false, reason: undeclaredErr };
    }
  }

  // PHP / Python named-function deletion check.
  const dotIdx = filePath.lastIndexOf('.');
  const ext = dotIdx >= 0 ? filePath.slice(dotIdx).toLowerCase() : '';
  const beforeFnNames = extractRegexFunctionNames(beforeBlock, ext);
  if (beforeFnNames.length > 0) {
    const afterFnNames = new Set(extractRegexFunctionNames(afterBlock, ext));
    for (const fn of beforeFnNames) {
      if (!afterFnNames.has(fn)) {
        return {
          ok: false,
          reason: `Patch deleted function "${fn}" instead of repairing the vulnerability`,
        };
      }
    }
  }

  return { ok: true };
}
