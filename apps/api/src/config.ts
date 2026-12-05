import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { DEFAULT_IGNORED_DIRS } from '@webguard/analysis';

export interface AutoFixFileConfig {
  llm?: {
    enabled?: boolean;
    model?: string;
    endpointUrl?: string;
    apiKey?: string;
    temperature?: number;
    timeoutMs?: number;
    maxRetries?: number;
    contextLines?: number;
  };
  limits?: {
    maxUploadMb?: number;
    maxExtractedMb?: number;
    maxExtractedFiles?: number;
    maxDirectoryDepth?: number;
    maxCompressionRatio?: number;
    downloadTtlMs?: number;
  };
}

const DEFAULT_AUTOFIX_CONFIG_PATH = fileURLToPath(
  new URL('../../../config/autofix.json', import.meta.url),
);

function loadAutoFixFileConfig(): AutoFixFileConfig {
  const custom = process.env.AUTOFIX_CONFIG_PATH?.trim();
  const filePath = custom ? path.resolve(custom) : DEFAULT_AUTOFIX_CONFIG_PATH;
  if (!existsSync(filePath)) return {};
  try {
    return JSON.parse(readFileSync(filePath, 'utf8')) as AutoFixFileConfig;
  } catch (err) {
    throw new Error(
      `Failed to parse Auto-Fix config at ${filePath}: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
}

function nonNegativeNumber(name: string, fallback: number): number {
  const raw = process.env[name];
  if (raw === undefined || raw === '') return fallback;
  const value = Number(raw);
  if (!Number.isFinite(value) || value < 0) {
    throw new Error(`Environment variable ${name} must be a non-negative number`);
  }
  return value;
}

function required(name: string): string {
  const value = process.env[name];
  if (!value) {
    throw new Error(`Missing required environment variable: ${name}`);
  }
  return value;
}

function positiveNumber(name: string, fallback: number): number {
  const raw = process.env[name];
  if (raw === undefined || raw === '') return fallback;
  const value = Number(raw);
  if (!Number.isFinite(value) || value <= 0) {
    throw new Error(`Environment variable ${name} must be a positive number`);
  }
  return value;
}

const MiB = 1024 * 1024;

/**
 * Reads `name`, falling back to the deprecated `legacyName` (same meaning, different unit
 * via `legacyScale`) so older .env files keep working, then to `fallback`.
 */
function positiveNumberWithLegacy(
  name: string,
  legacyName: string,
  fallback: number,
  legacyScale = 1,
): number {
  const raw = process.env[name];
  if (raw !== undefined && raw !== '') return positiveNumber(name, fallback);
  const legacy = process.env[legacyName];
  if (legacy !== undefined && legacy !== '') return positiveNumber(legacyName, 0) / legacyScale;
  return fallback;
}

// Getters read the environment lazily so tests and entrypoints can set it first.
export const config = {
  get port(): number {
    return Number(process.env.PORT ?? 3000);
  },
  get jwtSecret(): string {
    return required('JWT_SECRET');
  },
  jwtExpiresIn: '1h' as const,
  /** Public URL of the web app (used in password-reset links). */
  get appBaseUrl(): string {
    return (process.env.APP_BASE_URL ?? 'http://localhost:5173').replace(/\/+$/, '');
  },

  get redisUrl(): string {
    return process.env.REDIS_URL ?? 'redis://localhost:6379';
  },
  get scanQueueName(): string {
    return process.env.SCAN_QUEUE_NAME ?? 'scans';
  },

  /** Root directory for the local-filesystem StorageService (relative paths resolve from cwd). */
  get storageDir(): string {
    return path.resolve(process.env.STORAGE_DIR ?? 'storage');
  },
  /** Upload size cap in MB (MAX_UPLOAD_MB, default 512; legacy MAX_UPLOAD_BYTES honored). */
  get maxUploadMb(): number {
    return positiveNumberWithLegacy('MAX_UPLOAD_MB', 'MAX_UPLOAD_BYTES', 512, MiB);
  },
  get maxUploadBytes(): number {
    return Math.floor(this.maxUploadMb * MiB);
  },
  /**
   * How long one HTTP request may take to arrive in full (UPLOAD_TIMEOUT_MS, default 10 min),
   * so a slow multi-hundred-MB upload is not cut off. Applied as the server's requestTimeout
   * and as the upload route's socket idle timeout.
   */
  get uploadTimeoutMs(): number {
    return positiveNumber('UPLOAD_TIMEOUT_MS', 10 * 60_000);
  },

  /** Origins allowed to call the API cross-origin (CORS_ORIGIN, comma-separated; default APP_BASE_URL). */
  get corsOrigins(): string[] {
    const raw = process.env.CORS_ORIGIN ?? this.appBaseUrl;
    return raw
      .split(',')
      .map((o) => o.trim().replace(/\/+$/, ''))
      .filter(Boolean);
  },
  /** Express `trust proxy` (set when behind a reverse proxy so rate limits see client IPs). */
  get trustProxy(): string | false {
    return process.env.TRUST_PROXY || false;
  },
  /** Per-IP limit on /api/auth/* requests per 15 minutes. */
  get authRateLimit(): number {
    return positiveNumber('AUTH_RATE_LIMIT', 30);
  },
  /** Per-user limit on ZIP uploads per hour. */
  get uploadRateLimit(): number {
    return positiveNumber('UPLOAD_RATE_LIMIT', 30);
  },

  /**
   * OFFLINE=true is a master switch: the scanner makes no outbound request at all, whatever
   * the per-feature flags say. Scans never *need* the network either way.
   */
  get offline(): boolean {
    return process.env.OFFLINE === 'true';
  },
  /** Opt-in live OSV.dev advisory lookups for dependencies (default off: bundled snapshot only). */
  get osvAdvisories(): boolean {
    return !this.offline && process.env.OSV_ADVISORIES === 'true';
  },

  /**
   * Optional LLM assist for remediation snippets. Off unless REMEDIATION_LLM=true AND an
   * Anthropic API key is set (and not OFFLINE); no code leaves the server otherwise.
   */
  get remediationLlm(): { enabled: boolean; apiKey?: string; model?: string } {
    const apiKey = process.env.ANTHROPIC_API_KEY || undefined;
    return {
      enabled: !this.offline && process.env.REMEDIATION_LLM === 'true' && apiKey !== undefined,
      apiKey,
      model: process.env.REMEDIATION_LLM_MODEL || undefined,
    };
  },

  /** Wall-clock budget for one scan job, extraction through detection (default 10 min). */
  get scanTimeoutMs(): number {
    return positiveNumber('SCAN_TIMEOUT_MS', 10 * 60_000);
  },
  /** Heap cap for the isolated analysis thread of one scan (default 1024 MB). */
  get scanMaxHeapMb(): number {
    return positiveNumber('SCAN_MAX_HEAP_MB', 1024);
  },

  /** Preinstalled Chromium for PDF reports (auto-detected when unset; never downloaded). */
  get chromiumPath(): string | undefined {
    return process.env.CHROMIUM_PATH || undefined;
  },
  /** How long GET report.pdf waits for the worker before answering 202 (default 60 s). */
  get reportPdfWaitMs(): number {
    return positiveNumber('REPORT_PDF_WAIT_MS', 60_000);
  },
  /** Pre-render the PDF report when a scan completes (default on). */
  get reportPdfOnComplete(): boolean {
    return process.env.REPORT_PDF_ON_COMPLETE !== 'false';
  },

  /**
   * Largest file the file viewer (GET /api/scans/:id/file) returns in full, in KB
   * (MAX_VIEW_FILE_KB, default 2048). A larger file comes back as its first MAX_VIEW_FILE_KB
   * with `truncated: true`.
   */
  get maxViewFileBytes(): number {
    return Math.floor(positiveNumber('MAX_VIEW_FILE_KB', 2048) * 1024);
  },

  /** Most findings one combined AI fix prompt includes (MAX_PROMPT_FINDINGS, default 25). */
  get maxPromptFindings(): number {
    return Math.floor(positiveNumber('MAX_PROMPT_FINDINGS', 25));
  },

  /** Source files larger than this are profiled but not parsed (minified/generated code). */
  get analysisMaxFileBytes(): number {
    return positiveNumber('ANALYSIS_MAX_FILE_BYTES', 1 * MiB);
  },

  /**
   * Dependency/build/VCS directory names that are skipped during extraction (never written,
   * never counted against the caps) and by profiling/parsing. EXTRACT_IGNORE_DIRS is a
   * comma-separated list that REPLACES the default; set it to "none" to extract everything.
   */
  get ignoredDirs(): readonly string[] {
    const raw = process.env.EXTRACT_IGNORE_DIRS?.trim();
    if (!raw) return DEFAULT_IGNORED_DIRS;
    if (raw.toLowerCase() === 'none') return [];
    const dirs = raw
      .split(',')
      .map((d) => d.trim())
      .filter(Boolean);
    for (const d of dirs) {
      if (/[/\\]/.test(d) || d === '.' || d === '..') {
        throw new Error(
          `EXTRACT_IGNORE_DIRS entries must be single directory names (got ${JSON.stringify(d)})`,
        );
      }
    }
    return [...new Set(dirs)];
  },

  get extraction() {
    return {
      // Zip-bomb guard. MAX_EXTRACTED_* / MAX_COMPRESSION_RATIO; the older EXTRACT_* names
      // are still honored when the new ones are unset.
      maxTotalBytes: Math.floor(
        positiveNumberWithLegacy('MAX_EXTRACTED_MB', 'EXTRACT_MAX_TOTAL_BYTES', 2048, MiB) * MiB,
      ),
      maxFiles: Math.floor(
        positiveNumberWithLegacy('MAX_EXTRACTED_FILES', 'EXTRACT_MAX_FILES', 100_000),
      ),
      maxCompressionRatio: positiveNumberWithLegacy(
        'MAX_COMPRESSION_RATIO',
        'EXTRACT_MAX_COMPRESSION_RATIO',
        200,
      ),
      maxDirectoryDepth: Math.floor(positiveNumber('MAX_DIR_DEPTH', 64)),
      ratioCheckMinBytes: positiveNumber('EXTRACT_RATIO_CHECK_MIN_BYTES', 1 * MiB),
      ignoredDirs: this.ignoredDirs,
    };
  },

  /**
   * Auto-Fix configuration: defaults from `config/autofix.json`, overridden by `AUTOFIX_*`
   * environment variables so swapping Qwen2.5-Coder sizes (3B / 7B / 14B / 32B) or endpoints
   * (Ollama vs vLLM) needs no code changes.
   */
  get autoFix() {
    const file = loadAutoFixFileConfig();
    const llm = file.llm ?? {};
    const limits = file.limits ?? {};
    const maxUploadMb = positiveNumber('AUTOFIX_MAX_UPLOAD_MB', limits.maxUploadMb ?? 512);
    const maxExtractedMb = positiveNumber(
      'AUTOFIX_MAX_EXTRACTED_MB',
      limits.maxExtractedMb ?? 2048,
    );
    const enabledEnv = process.env.AUTOFIX_LLM_ENABLED?.trim().toLowerCase();
    const enabled =
      enabledEnv === 'true' ? true : enabledEnv === 'false' ? false : (llm.enabled ?? true);

    return {
      llm: {
        enabled,
        model: process.env.AUTOFIX_LLM_MODEL?.trim() || llm.model || 'qwen2.5-coder:7b',
        endpointUrl:
          process.env.AUTOFIX_LLM_ENDPOINT?.trim() ||
          llm.endpointUrl ||
          'http://localhost:11434/v1/chat/completions',
        apiKey: process.env.AUTOFIX_LLM_API_KEY?.trim() || llm.apiKey || undefined,
        temperature: nonNegativeNumber('AUTOFIX_LLM_TEMPERATURE', llm.temperature ?? 0.2),
        timeoutMs: positiveNumber('AUTOFIX_LLM_TIMEOUT_MS', llm.timeoutMs ?? 60_000),
        maxRetries: Math.floor(nonNegativeNumber('AUTOFIX_MAX_RETRIES', llm.maxRetries ?? 2)),
        contextLines: Math.floor(positiveNumber('AUTOFIX_CONTEXT_LINES', llm.contextLines ?? 10)),
      },
      maxUploadMb,
      maxUploadBytes: Math.floor(maxUploadMb * MiB),
      downloadTtlMs: positiveNumber('AUTOFIX_DOWNLOAD_TTL_MS', limits.downloadTtlMs ?? 21_600_000),
      extraction: {
        maxTotalBytes: Math.floor(maxExtractedMb * MiB),
        maxFiles: Math.floor(
          positiveNumber('AUTOFIX_MAX_EXTRACTED_FILES', limits.maxExtractedFiles ?? 100_000),
        ),
        maxDirectoryDepth: Math.floor(
          positiveNumber('AUTOFIX_MAX_DIR_DEPTH', limits.maxDirectoryDepth ?? 64),
        ),
        maxCompressionRatio: positiveNumber(
          'AUTOFIX_MAX_COMPRESSION_RATIO',
          limits.maxCompressionRatio ?? 200,
        ),
        ratioCheckMinBytes: positiveNumber('EXTRACT_RATIO_CHECK_MIN_BYTES', 1 * MiB),
        ignoredDirs: this.ignoredDirs,
      },
    };
  },
};
