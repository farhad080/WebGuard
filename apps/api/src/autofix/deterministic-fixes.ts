import type { NormalizedAutoFixFinding } from '@webguard/core';
import { createUnifiedDiff, redactSecretsInDiff } from './code-block.js';

export interface ManualClassification {
  isManualOnly: boolean;
  reason?: string;
  suggestedRemediation?: string;
}

export interface DeterministicPatchResult {
  patchedContent: string;
  description: string;
  /** Environment variable names introduced by this fix (e.g. `['PASSWORD', 'API_KEY']`). */
  introducedEnvVars?: string[];
  /** Number of lines added minus lines removed on the patched range. */
  lineDelta: number;
}

export interface AppliedDeterministicFix {
  finding: NormalizedAutoFixFinding;
  description: string;
  diff: string;
  introducedEnvVars: string[];
  origStart: number;
  origEnd: number;
  shiftedStart: number;
  shiftedEnd: number;
  lineDelta: number;
}

export interface FileDeterministicBatchResult {
  patchedContent: string;
  applied: AppliedDeterministicFix[];
  remaining: NormalizedAutoFixFinding[];
  introducedEnvVars: string[];
  totalLineDelta: number;
}

const MANUAL_ONLY_REASONS: Record<string, string> = {
  'A8-access-control':
    'Authorization, role checks, and record ownership rules depend on your application domain and authentication middleware.',
  'A9-mass-assignment':
    'Permitted request/response field allowlists depend on your data model and business rules.',
  'A10-missing-csrf':
    'CSRF protection requires coordinated token issuance and verification across server sessions and client forms/requests.',
  'A11-vulnerable-deps':
    'Dependency upgrades and typosquat replacements require updating manifests, regenerating lockfiles, and running regression tests.',
};

/**
 * Inspects a DOM XSS snippet (`innerHTML`, `outerHTML`, `document.write`, `insertAdjacentHTML`,
 * `dangerouslySetInnerHTML`) to decide whether it is a plain-text write (safe for `textContent`)
 * or genuinely renders HTML markup (do not guess — mark `Needs manual fix` with DOMPurify).
 */
function isHtmlRenderingDomXss(snippet: string): boolean {
  if (/\b(?:document\.writeln?|insertAdjacentHTML|dangerouslySetInnerHTML)\b/.test(snippet)) {
    return true;
  }
  if (/\.outerHTML\s*[+]?=/.test(snippet)) {
    return true;
  }
  if (/\.innerHTML\s*\+=/.test(snippet)) {
    return true;
  }
  const innerAssign = /\.innerHTML\s*=\s*([\s\S]+)$/.exec(snippet.trim());
  if (innerAssign) {
    const rhs = innerAssign[1]!;
    // Contains HTML tags (`<b>`, `<div`, `</...`) or comes from an HTML/markup/template variable.
    if (/<[a-zA-Z!/]/.test(rhs) || /\b(?:html|markup|richText|template|markdown)\b/i.test(rhs)) {
      return true;
    }
  }
  return false;
}

export function classifyManualOnly(
  finding: NormalizedAutoFixFinding,
  remediationSteps?: readonly string[],
): ManualClassification {
  const directReason = MANUAL_ONLY_REASONS[finding.vuln_type];
  if (directReason) {
    const steps =
      remediationSteps && remediationSteps.length > 0
        ? remediationSteps.map((s, i) => `${i + 1}. ${s}`).join('\n')
        : finding.fixSuggestion;
    return {
      isManualOnly: true,
      reason: directReason,
      suggestedRemediation: `${directReason}\n\nRecommended steps:\n${steps}`,
    };
  }

  if (
    finding.vuln_type === 'A7-sensitive-file-exposure' &&
    !/\.jsonp\(|serveIndex\(/.test(finding.snippet)
  ) {
    return {
      isManualOnly: true,
      reason:
        'Sensitive or backup files stored inside a publicly served path must be removed from deployment and any exposed credentials rotated.',
      suggestedRemediation: finding.fixSuggestion,
    };
  }

  if (
    finding.vuln_type === 'A12-security-misconfig' &&
    (finding.cwe === 'CWE-1059' || /security\.txt|deprecated or legacy/i.test(finding.explanation))
  ) {
    const steps =
      remediationSteps && remediationSteps.length > 0
        ? remediationSteps.map((s, i) => `${i + 1}. ${s}`).join('\n')
        : finding.fixSuggestion;
    return {
      isManualOnly: true,
      reason:
        'Security disclosure policies (/.well-known/security.txt) and deprecated endpoint retirement require organization-specific contact details and API lifecycle review.',
      suggestedRemediation: steps,
    };
  }

  // Problem 3c: If DOM XSS genuinely intends HTML rendering (`document.write`, `dangerouslySetInnerHTML`,
  // or `innerHTML` containing HTML tags/markup), do NOT guess — recommend DOMPurify manually.
  if (finding.vuln_type === 'A4-xss' && isHtmlRenderingDomXss(finding.snippet)) {
    return {
      isManualOnly: true,
      reason:
        'This sink appears to render HTML markup rather than plain text, so replacing it with textContent could break intended formatting.',
      suggestedRemediation: [
        '1. If only plain text is needed, assign to `element.textContent` (or build nodes with `document.createElement()`).',
        '2. If rich HTML rendering is genuinely required, install DOMPurify (`npm install dompurify`) and sanitize right before rendering:',
        '   `element.innerHTML = DOMPurify.sanitize(untrustedHtml);`',
        '3. Avoid `document.write()` entirely; append sanitized or text-bound DOM nodes instead.',
      ].join('\n'),
    };
  }

  return { isManualOnly: false };
}

export function toEnvVarName(identifier: string, prefix?: string): string {
  const cleaned = identifier
    .replace(/^\$+/, '')
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .replace(/[^A-Za-z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '')
    .toUpperCase();
  const base = cleaned || 'SECRET_KEY';
  if (!prefix) return base;
  const cleanPrefix = prefix
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .replace(/[^A-Za-z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '')
    .toUpperCase();
  if (!cleanPrefix || base.startsWith(`${cleanPrefix}_`)) return base;
  return `${cleanPrefix}_${base}`;
}

/**
 * Looks a few lines above `lineNumber` (1-based) to see if the secret sits inside a named config
 * object (e.g. `const dbConfig = {` or `smtp: {`), helping disambiguate generic keys like `"password"`.
 */
function inferEnclosingObjectPrefix(fullText: string, lineNumber: number): string | undefined {
  const lines = fullText.replace(/\r\n/g, '\n').split('\n');
  const start = Math.max(0, lineNumber - 12);
  for (let i = lineNumber - 2; i >= start; i--) {
    const line = lines[i] ?? '';
    if (/^\s*\}[,;]?/.test(line)) break;
    const objDecl =
      /(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*\{\s*$/.exec(line) ??
      /['"]?([A-Za-z_$][\w$-]*)['"]?\s*:\s*\{\s*$/.exec(line);
    if (objDecl) {
      const raw = objDecl[1]!;
      const stripped = raw.replace(/(?:Config|Settings|Options|Cfg|Env)$/i, '');
      return stripped || undefined;
    }
  }
  return undefined;
}

function replaceLineRange(
  fileContent: string,
  lineStart: number,
  lineEnd: number,
  replacer: (targetText: string, fullText: string) => string | null,
): { content: string; lineDelta: number } | null {
  const eol = fileContent.includes('\r\n') ? '\r\n' : '\n';
  const normalized = fileContent.replace(/\r\n/g, '\n');
  const trailingNewline = normalized.endsWith('\n');
  const lines = normalized.split('\n');
  if (trailingNewline) lines.pop();

  if (lineStart < 1 || lineStart > lines.length) return null;
  const end = Math.max(lineStart, Math.min(lines.length, lineEnd));
  const target = lines.slice(lineStart - 1, end).join('\n');
  const replaced = replacer(target, normalized);
  if (replaced === null || replaced === target) return null;

  const replacementLines = replaced.split('\n');
  const oldCount = end - lineStart + 1;
  const lineDelta = replacementLines.length - oldCount;

  const updated = [...lines.slice(0, lineStart - 1), ...replacementLines, ...lines.slice(end)];
  return {
    content: updated.join(eol) + (trailingNewline ? eol : ''),
    lineDelta,
  };
}

function fixPlainTextInnerHtml(
  filePath: string,
  fileContent: string,
  finding: NormalizedAutoFixFinding,
): DeterministicPatchResult | null {
  if (!/\.(?:c|m)?[jt]sx?$|\.html?$/i.test(filePath)) return null;
  if (isHtmlRenderingDomXss(finding.snippet)) return null;

  const res = replaceLineRange(fileContent, finding.line, finding.lineEnd, (segment) => {
    if (!/\.innerHTML\s*=(?!=)/.test(segment)) return null;
    const next = segment.replace(/\.innerHTML(\s*=(?!=))/, '.textContent$1');
    return next !== segment ? next : null;
  });
  if (!res) return null;
  return {
    patchedContent: res.content,
    description: 'Replaced plain-text innerHTML assignment with textContent',
    lineDelta: res.lineDelta,
  };
}

function fixWeakPasswordHashing(
  filePath: string,
  fileContent: string,
  finding: NormalizedAutoFixFinding,
): DeterministicPatchResult | null {
  const lowerPath = filePath.toLowerCase();

  if (lowerPath.endsWith('.php')) {
    const res = replaceLineRange(fileContent, finding.line, finding.lineEnd, (segment) => {
      const next = segment.replace(
        /\b(?:md5|sha1)\s*\(\s*(\$[A-Za-z_]\w*(?:\s*\[[^\]]+\]|\s*->\s*\w+)*)\s*\)/gi,
        'password_hash($1, PASSWORD_DEFAULT)',
      );
      return next !== segment ? next : null;
    });
    if (res) {
      return {
        patchedContent: res.content,
        description: 'Replaced fast unsalted PHP hash with password_hash(..., PASSWORD_DEFAULT)',
        lineDelta: res.lineDelta,
      };
    }
  }

  if (/\.(?:c|m)?[jt]sx?$/i.test(lowerPath)) {
    const res = replaceLineRange(
      fileContent,
      finding.line,
      finding.lineEnd,
      (segment, fullText) => {
        const memberHash =
          /([\w$]+)\.createHash\(\s*['"](?:md5|md4|sha1|sha-1|sha256|sha512)['"]\s*\)\.update\(\s*([^)]+?)\s*\)\.digest\([^)]*\)/i;
        if (memberHash.test(segment)) {
          return segment.replace(
            memberHash,
            (_m, cryptoIdent: string, pwExpr: string) =>
              `${cryptoIdent}.scryptSync(${pwExpr.trim()}, ${cryptoIdent}.randomBytes(16), 64).toString('hex')`,
          );
        }

        const usesEsm = /^\s*import\s+/m.test(fullText);
        if (!usesEsm) {
          const directCreateHash =
            /\bcreateHash\(\s*['"](?:md5|md4|sha1|sha-1|sha256|sha512)['"]\s*\)\.update\(\s*([^)]+?)\s*\)\.digest\([^)]*\)/i;
          if (directCreateHash.test(segment)) {
            return segment.replace(
              directCreateHash,
              (_m, pwExpr: string) =>
                `require('crypto').scryptSync(${pwExpr.trim()}, require('crypto').randomBytes(16), 64).toString('hex')`,
            );
          }
          const helperHash = /\b(?:md5|sha1)\(\s*([^)]+?)\s*\)/i;
          if (helperHash.test(segment)) {
            return segment.replace(
              helperHash,
              (_m, pwExpr: string) =>
                `require('crypto').scryptSync(${pwExpr.trim()}, require('crypto').randomBytes(16), 64).toString('hex')`,
            );
          }
        }
        return null;
      },
    );
    if (res) {
      return {
        patchedContent: res.content,
        description: 'Replaced fast unsalted hash with salted crypto.scryptSync KDF',
        lineDelta: res.lineDelta,
      };
    }
  }

  if (lowerPath.endsWith('.py')) {
    const res = replaceLineRange(fileContent, finding.line, finding.lineEnd, (segment) => {
      const pyHash = /hashlib\.(?:md5|sha1|sha256)\(\s*(.+?)\s*\)\.hexdigest\(\)/i;
      if (!pyHash.test(segment)) return null;
      return segment.replace(pyHash, (_m, argExpr: string) => {
        const bytesExpr = /\.encode\(/.test(argExpr) ? argExpr : `str(${argExpr}).encode('utf-8')`;
        return `hashlib.scrypt(${bytesExpr}, salt=__import__('os').urandom(16), n=16384, r=8, p=1).hex()`;
      });
    });
    if (res) {
      return {
        patchedContent: res.content,
        description: 'Replaced fast hashlib digest with salted hashlib.scrypt KDF',
        lineDelta: res.lineDelta,
      };
    }
  }

  return null;
}

function fixHardcodedSecret(
  filePath: string,
  fileContent: string,
  finding: NormalizedAutoFixFinding,
  usedEnvNames?: Set<string>,
): DeterministicPatchResult | null {
  const lowerPath = filePath.toLowerCase();
  const baseName = filePath.split('/').at(-1)?.toLowerCase() ?? '';
  const introduced: string[] = [];

  const allocateEnvName = (rawKey: string, fullText: string): string => {
    const objPrefix = inferEnclosingObjectPrefix(fullText, finding.line);
    const genericKey = /^(password|passwd|pwd|secret|key|token|api_?key)$/i.test(rawKey);
    let candidate = toEnvVarName(rawKey, genericKey ? objPrefix : undefined);
    if (usedEnvNames && usedEnvNames.has(candidate) && objPrefix) {
      candidate = toEnvVarName(rawKey, objPrefix);
    }
    if (usedEnvNames && usedEnvNames.has(candidate)) {
      let n = 2;
      while (usedEnvNames.has(`${candidate}_${n}`)) n++;
      candidate = `${candidate}_${n}`;
    }
    usedEnvNames?.add(candidate);
    introduced.push(candidate);
    return candidate;
  };

  // 1. `.env` files: strip committed secret value
  if (baseName === '.env' || (baseName.startsWith('.env.') && baseName !== '.env.example')) {
    const res = replaceLineRange(fileContent, finding.line, finding.lineEnd, (segment) => {
      const m = /^(\s*([A-Za-z_][A-Za-z0-9_]*)\s*=).+$/.exec(segment);
      if (!m) return null;
      introduced.push(m[2]!.toUpperCase());
      usedEnvNames?.add(m[2]!.toUpperCase());
      return `${m[1]}`;
    });
    if (res) {
      return {
        patchedContent: res.content,
        description: 'Cleared hardcoded secret value in environment file',
        introducedEnvVars: introduced,
        lineDelta: res.lineDelta,
      };
    }
  }

  // 2. JS / TS: quoted object keys (`"password": "..."`, `'apiKey': '...'`), unquoted properties
  //    (`password: "..."`), variable assignments (`const secret = "..."`), and JWT/crypto calls.
  if (/\.(?:c|m)?[jt]sx?$/i.test(lowerPath)) {
    const res = replaceLineRange(
      fileContent,
      finding.line,
      finding.lineEnd,
      (segment, fullText) => {
        // Case A: Quoted object property (`"password": "value"` or `'api-key': 'value'`)
        const quotedProp = /(['"])([A-Za-z_$][\w$.-]*)\1(\s*:\s*)(['"`])(?:\\.|(?!\4)[^\\\r\n])+\4/;
        const qm = quotedProp.exec(segment);
        if (qm) {
          const envName = allocateEnvName(qm[2]!, fullText);
          return segment.replace(quotedProp, `$1$2$1$3process.env.${envName}`);
        }

        // Case B: Unquoted property or assignment (`password: "value"`, `const apiKey = 'value'`)
        const unquotedAssign = /([A-Za-z_$][\w$]*)\s*([:=])\s*(['"`])(?:\\.|(?!\3)[^\\\r\n])+\3/;
        const um = unquotedAssign.exec(segment);
        if (um) {
          const envName = allocateEnvName(um[1]!, fullText);
          return segment.replace(
            /([A-Za-z_$][\w$]*\s*[:=]\s*)(['"`])(?:\\.|(?!\2)[^\\\r\n])+\2/,
            `$1process.env.${envName}`,
          );
        }

        // Case C: Literal secret passed directly to jwt.sign / jwt.verify / cookieParser / createHmac
        const callSecret =
          /(\b(?:jwt\.(?:sign|verify)|cookieParser|createHmac)\s*\((?:[^,()]+,\s*)?)(['"`])(?:\\.|(?!\2)[^\\\r\n])+\2/;
        const cm = callSecret.exec(segment);
        if (cm) {
          const defaultKey = /cookieParser/i.test(cm[1]!)
            ? 'COOKIE_SECRET'
            : /createHmac/i.test(cm[1]!)
              ? 'HMAC_SECRET'
              : 'JWT_SECRET';
          const envName = allocateEnvName(defaultKey, fullText);
          return segment.replace(callSecret, `$1process.env.${envName}`);
        }

        return null;
      },
    );
    if (res) {
      return {
        patchedContent: res.content,
        description: 'Replaced hardcoded secret literal with process.env lookup',
        introducedEnvVars: introduced,
        lineDelta: res.lineDelta,
      };
    }
  }

  // 3. PHP: `$api_key = '...'`, `'password' => '...'`, `define('API_KEY', '...')`
  if (lowerPath.endsWith('.php')) {
    const res = replaceLineRange(
      fileContent,
      finding.line,
      finding.lineEnd,
      (segment, fullText) => {
        const phpVar = /(\$([A-Za-z_]\w*)\s*=\s*)(['"])(?:\\.|(?!\3)[^\\\r\n])+\3/.exec(segment);
        if (phpVar) {
          const envName = allocateEnvName(phpVar[2]!, fullText);
          return segment.replace(
            /(\$[A-Za-z_]\w*\s*=\s*)(['"])(?:\\.|(?!\2)[^\\\r\n])+\2/,
            `$1getenv('${envName}')`,
          );
        }
        const phpArr = /(['"]([A-Za-z_][\w.-]*)['"]\s*=>\s*)(['"])(?:\\.|(?!\3)[^\\\r\n])+\3/.exec(
          segment,
        );
        if (phpArr) {
          const envName = allocateEnvName(phpArr[2]!, fullText);
          return segment.replace(
            /(['"][A-Za-z_][\w.-]*['"]\s*=>\s*)(['"])(?:\\.|(?!\2)[^\\\r\n])+\2/,
            `$1getenv('${envName}')`,
          );
        }
        return null;
      },
    );
    if (res) {
      return {
        patchedContent: res.content,
        description: 'Replaced hardcoded PHP secret literal with getenv() lookup',
        introducedEnvVars: introduced,
        lineDelta: res.lineDelta,
      };
    }
  }

  // 4. Python: `SECRET_KEY = '...'` or `{"password": "..."}`
  if (lowerPath.endsWith('.py')) {
    const res = replaceLineRange(
      fileContent,
      finding.line,
      finding.lineEnd,
      (segment, fullText) => {
        const pyDict = /(['"])([A-Za-z_][\w.-]*)\1(\s*:\s*)(['"])(?:\\.|(?!\4)[^\\\r\n])+\4/.exec(
          segment,
        );
        if (pyDict) {
          const envName = allocateEnvName(pyDict[2]!, fullText);
          return segment.replace(
            /(['"])([A-Za-z_][\w.-]*)\1(\s*:\s*)(['"])(?:\\.|(?!\4)[^\\\r\n])+\4/,
            `$1$2$1$3__import__('os').environ.get('${envName}', '')`,
          );
        }
        const pyVar = /^(\s*([A-Za-z_]\w*)\s*=\s*)(['"])(?:\\.|(?!\3)[^\\\r\n])+\3/.exec(segment);
        if (pyVar) {
          const envName = allocateEnvName(pyVar[2]!, fullText);
          return segment.replace(
            /^(\s*[A-Za-z_]\w*\s*=\s*)(['"])(?:\\.|(?!\2)[^\\\r\n])+\2/,
            `$1__import__('os').environ.get('${envName}', '')`,
          );
        }
        return null;
      },
    );
    if (res) {
      return {
        patchedContent: res.content,
        description: 'Replaced hardcoded Python secret literal with os.environ.get()',
        introducedEnvVars: introduced,
        lineDelta: res.lineDelta,
      };
    }
  }

  return null;
}

/**
 * Deterministic rule-based fix templates tried BEFORE calling the LLM.
 * Covers weak password hashing (MD5/SHA-1), hardcoded secrets (assignments & quoted object keys),
 * and plain-text `innerHTML` → `textContent` DOM XSS.
 */
export function tryDeterministicFix(
  filePath: string,
  fileContent: string,
  finding: NormalizedAutoFixFinding,
  usedEnvNames?: Set<string>,
): DeterministicPatchResult | null {
  if (
    finding.vuln_type === 'A6-weak-crypto' &&
    (finding.cwe === 'CWE-916' || /password|fast hash/i.test(finding.explanation))
  ) {
    return fixWeakPasswordHashing(filePath, fileContent, finding);
  }
  if (finding.vuln_type === 'A5-hardcoded-secrets') {
    return fixHardcodedSecret(filePath, fileContent, finding, usedEnvNames);
  }
  if (finding.vuln_type === 'A4-xss') {
    return fixPlainTextInnerHtml(filePath, fileContent, finding);
  }
  return null;
}

/**
 * Applies ALL deterministic templates for `filePath` in a single combined pass (Problem 2), so
 * adjacent sibling findings (e.g. `server.js` lines 17 and 18) are rewritten together before a
 * single syntax + WebGuard verification runs on the file.
 */
export function applyDeterministicFixesForFile(
  filePath: string,
  originalContent: string,
  findingsOnFile: readonly NormalizedAutoFixFinding[],
  globalEnvVars?: Set<string>,
): FileDeterministicBatchResult {
  const sorted = [...findingsOnFile].sort((a, b) => a.line - b.line);
  let workingContent = originalContent;
  let cumulativeDelta = 0;

  const applied: AppliedDeterministicFix[] = [];
  const remaining: NormalizedAutoFixFinding[] = [];
  const introducedEnvVars: string[] = [];
  const fileEnvNames = new Set<string>(globalEnvVars);

  for (const finding of sorted) {
    const shiftedStart = Math.max(1, finding.line + cumulativeDelta);
    const shiftedEnd = Math.max(shiftedStart, finding.lineEnd + cumulativeDelta);
    const shiftedFinding: NormalizedAutoFixFinding = {
      ...finding,
      line: shiftedStart,
      lineEnd: shiftedEnd,
    };

    const res = tryDeterministicFix(filePath, workingContent, shiftedFinding, fileEnvNames);
    if (!res) {
      remaining.push(finding);
      continue;
    }

    const rawDiff = createUnifiedDiff(filePath, workingContent, res.patchedContent);
    const diff =
      finding.vuln_type === 'A5-hardcoded-secrets' ? redactSecretsInDiff(rawDiff) : rawDiff;

    const newVars = res.introducedEnvVars ?? [];
    for (const v of newVars) {
      introducedEnvVars.push(v);
      globalEnvVars?.add(v);
    }

    applied.push({
      finding,
      description: res.description,
      diff,
      introducedEnvVars: newVars,
      origStart: finding.line,
      origEnd: finding.lineEnd,
      shiftedStart,
      shiftedEnd: Math.max(shiftedStart, shiftedEnd + res.lineDelta),
      lineDelta: res.lineDelta,
    });

    workingContent = res.patchedContent;
    cumulativeDelta += res.lineDelta;
  }

  return {
    patchedContent: workingContent,
    applied,
    remaining,
    introducedEnvVars,
    totalLineDelta: cumulativeDelta,
  };
}
