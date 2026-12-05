import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { createDefaultDetectorRegistry, DEFAULT_TAG_RULES } from '@webguard/analysis';

const REPO_ROOT = path.resolve(import.meta.dirname, '..');
const MD_PATH = path.join(REPO_ROOT, 'docs', 'DETECTION_METHODS.md');
const HTML_PATH = path.join(REPO_ROOT, 'docs', 'DETECTION_METHODS.html');

describe('Detection methods documentation completeness', () => {
  const md = existsSync(MD_PATH) ? readFileSync(MD_PATH, 'utf8') : '';
  const html = existsSync(HTML_PATH) ? readFileSync(HTML_PATH, 'utf8') : '';
  const registry = createDefaultDetectorRegistry();
  const registered = registry.list();
  const registeredIds = new Set(registered.map((d) => d.id));

  it('generates both docs/DETECTION_METHODS.md and docs/DETECTION_METHODS.html', () => {
    expect(existsSync(MD_PATH)).toBe(true);
    expect(existsSync(HTML_PATH)).toBe(true);
    expect(md.length).toBeGreaterThan(5000);
    expect(html.length).toBeGreaterThan(5000);
  });

  it('documents every registered detector in both Markdown and HTML', () => {
    for (const detector of registered) {
      expect(md, `Missing detector heading for ${detector.id} in MD`).toContain(
        `## ${detector.id} —`,
      );
      expect(md, `Missing summary table row for ${detector.id} in MD`).toContain(
        `[\`${detector.id}\`]`,
      );
      expect(html, `Missing detector ${detector.id} in HTML`).toContain(detector.id);
    }
  });

  it('does not mention any non-existent detector/rule ID in summary table or section headings', () => {
    const summaryRows = [...md.matchAll(/^\|\s*\[`([^`]+)`\]/gm)].map((m) => m[1]!);
    expect(summaryRows.length).toBe(registered.length);
    for (const id of summaryRows) {
      expect(registeredIds.has(id), `Unknown rule ID in summary table: ${id}`).toBe(true);
    }

    const sectionHeadings = [...md.matchAll(/^## ([A-Za-z0-9-]+) — /gm)].map((m) => m[1]!);
    expect(sectionHeadings.length).toBe(registered.length);
    for (const id of sectionHeadings) {
      expect(registeredIds.has(id), `Unknown rule ID in section heading: ${id}`).toBe(true);
    }
  });

  it('documents every AST tag rule and core pattern symbol from @webguard/analysis', () => {
    for (const rule of DEFAULT_TAG_RULES) {
      expect(md, `Missing AST tag ${rule.tag}`).toContain(rule.tag);
    }

    const requiredSymbols = [
      'TODO_SECURITY',
      'EXPLICIT_SINKS',
      'GENERIC_SINKS',
      'SQL_KEYWORDS',
      'NOSQL_METHODS',
      'COLLECTION_RECEIVER',
      'EVAL_SINKS',
      'SANDBOX_SINKS',
      'TEMPLATE_SINKS',
      'XSS_SANITIZERS',
      'TEMPLATE_PATTERNS',
      'KNOWN_FORMATS',
      'SECRET_NAME',
      'isPlaceholder',
      'shannonEntropy',
      'WEAK_HASHES',
      'WEAK_CIPHER',
      'ENCODING_CALLS',
      'SENSITIVE_FILES',
      'SUFFIX_FILTER',
      'KEY_LOOKUPS',
      'OWNERSHIP_CHECK',
      'WRITE_METHODS',
      'PRIVILEGED',
      'SESSION_IN_CHAIN',
      'ADVISORY_SNAPSHOT',
      'typosquatTarget',
      'ENV_GATE',
      'XML_PARSING',
      'DEPRECATED_TEXT',
    ];

    for (const sym of requiredSymbols) {
      expect(md, `Missing core pattern symbol ${sym} in MD`).toContain(sym);
      expect(html, `Missing core pattern symbol ${sym} in HTML`).toContain(sym);
    }
  });

  it('escapes HTML safely and contains no unredacted provider tokens', () => {
    expect(html.toLowerCase()).not.toContain('<script');

    expect(md).not.toMatch(/AKIA[0-9A-Z]{16}/);
    expect(md).not.toMatch(/ghp_[A-Za-z0-9]{36}/);
    expect(md).not.toMatch(/sk_live_[A-Za-z0-9]{20,}/);
    expect(md).not.toMatch(/AIza[0-9A-Za-z_-]{35}/);
    expect(md).not.toMatch(/sk-ant-[A-Za-z0-9_-]{20,}/);
  });
});
