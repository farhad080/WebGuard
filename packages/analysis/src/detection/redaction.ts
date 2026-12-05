import {
  isPlaceholder,
  KNOWN_FORMATS,
  PUBLIC_NAME,
  SECRET_NAME,
} from './detectors/a5-hardcoded-secrets.js';

/**
 * Text-level secret scrubbing for anything WebGuard hands to a person to paste elsewhere (the
 * AI fix prompts). It reuses the secrets detector's own knowledge: its vendor key formats and
 * credential names. Values are cut to a short prefix plus `…REDACTED`.
 *
 * It is a second line of defense. Callers first replace every line a secrets finding flagged
 * with that finding's stored, already-redacted snippet. Detected secrets that only the entropy
 * heuristic recognizes are handled there; this function catches anything else that looks
 * like a credential.
 */

export const REDACTED = '…REDACTED';

/** `sk_live_51Hx…` → `sk_l…REDACTED`: a short prefix, never enough to use the value. */
export function redactValue(value: string): string {
  const keep = value.length > 12 ? 4 : Math.min(2, value.length);
  return `${value.slice(0, keep)}${REDACTED}`;
}

const ALREADY_REDACTED = /redacted/i;

/**
 * A PEM private key: through its END line, or, when the END line is missing (a cut-off
 * snippet), through the base64 lines that follow the header. Never past them.
 */
const PRIVATE_KEY_BLOCK =
  /(-----BEGIN (?:[A-Z]+ )*PRIVATE KEY(?: BLOCK)?-----)(?!…REDACTED)(?:[\s\S]*?-----END (?:[A-Z]+ )*PRIVATE KEY(?: BLOCK)?-----|(?:\r?\n[ \t]*[A-Za-z0-9+/=:,-]{8,}[ \t]*)*)/g;

/**
 * `password = "…"`, `apiKey: '…'`, `"client_secret": "…"`, `SECRET_KEY=…` (env/YAML), with a
 * credential-like name. Group 1 = the name, group 3 = the value.
 */
const QUOTED_ASSIGNMENT =
  /([A-Za-z_$][\w$.-]*)(["'`]?\s*(?:[:=]|=>)\s*["'`])([^"'`\n]{4,})(?=["'`])/g;
const BARE_ASSIGNMENT = /^(\s*(?:export\s+)?)([A-Za-z_][\w.-]*)(\s*[:=]\s*)([^\s"'`#][^\s#]{3,})/gm;

function isCredentialName(name: string): boolean {
  const last = name.split(/[.]/).pop() ?? name;
  return SECRET_NAME.test(last) && !PUBLIC_NAME.test(last);
}

function shouldRedact(value: string): boolean {
  return !ALREADY_REDACTED.test(value) && !isPlaceholder(value);
}

/** Redacts every credential-looking value in `text`. Idempotent. */
export function scrubSecrets(text: string): string {
  let out = text.replace(PRIVATE_KEY_BLOCK, (_m, begin: string) => `${begin}${REDACTED}`);

  for (const { re, label } of KNOWN_FORMATS) {
    if (label === 'private key') continue; // whole blocks handled above
    out = out.replace(new RegExp(re.source, re.flags), (match: string, value?: string) => {
      if (!value || !shouldRedact(value)) return match;
      return match.replace(value, redactValue(value));
    });
  }

  out = out.replace(QUOTED_ASSIGNMENT, (match: string, name: string, sep: string, value: string) =>
    isCredentialName(name) && shouldRedact(value) ? `${name}${sep}${redactValue(value)}` : match,
  );
  out = out.replace(
    BARE_ASSIGNMENT,
    (match: string, lead: string, name: string, sep: string, value: string) =>
      isCredentialName(name) &&
      shouldRedact(value) &&
      // `password = getPassword()`, `token: string`, `secret = config.x` are code, not values.
      !/[()[\]{};]|^(process|config|env|os|this|self)\b|^(string|number|boolean|any)$/.test(value)
        ? `${lead}${name}${sep}${redactValue(value)}`
        : match,
  );
  return out;
}

/** One line a secrets finding flagged, with the redacted text the finding stored for it. */
export interface FlaggedSecretLines {
  lineStart: number;
  lineEnd: number;
  /** The finding's stored snippet (already redacted by the detector). */
  snippet: string;
}

/**
 * Replaces each flagged line (1-based, in `lines`, numbered from `firstLine`) with the
 * finding's redacted snippet, or a bare `…REDACTED` marker when the snippet doesn't cover it.
 */
export function replaceFlaggedLines(
  lines: string[],
  firstLine: number,
  flagged: readonly FlaggedSecretLines[],
): string[] {
  const out = [...lines];
  for (const f of flagged) {
    const redacted = f.snippet.split('\n');
    for (let line = f.lineStart; line <= f.lineEnd; line++) {
      const i = line - firstLine;
      if (i < 0 || i >= out.length) continue;
      const replacement = redacted[line - f.lineStart];
      out[i] =
        replacement !== undefined && ALREADY_REDACTED.test(replacement)
          ? replacement
          : `${(out[i]!.match(/^\s*/) ?? [''])[0]}${REDACTED} (line flagged as a secret)`;
    }
  }
  return out;
}
