// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

export const REDACTED_VALUE = "[REDACTED]";
export const REDACTED_EMAIL_VALUE = "[REDACTED_EMAIL]";
export const REDACTED_API_KEY_VALUE = "[REDACTED_API_KEY]";
export const BINARY_REDACTED_VALUE = "[BINARY_REDACTED]";

export const PII_DENYLIST_KEYS = [
  "email",
  "phone",
  "name",
  "address",
  "body",
  "bodyText",
  "bodyHtml",
  "bodyPreview",
  "plaintext",
  "html",
  "text",
  "subject",
  "notes",
  "comment",
  "payload",
  "config",
  "url",
  "webhookUrl",
  "password",
  "otp",
  "token",
  "sessionId",
  "botToken",
  "chatId",
  "secret",
  "ssecKey",
  "dek",
  "key",
  "keyHash",
  "signature",
  "authorization",
  "cookie",
  "smtpResponse",
  "envelope",
  "rawMime",
] as const;

const EXACT_DENIED_NORMALIZED = new Set<string>([
  "email",
  "emails",
  "phone",
  "phones",
  "phonenumber",
  "name",
  "address",
  "addresses",
  "body",
  "bodytext",
  "bodyhtml",
  "bodypreview",
  "messagepreview",
  "lastmessagepreview",
  "plaintext",
  "html",
  "text",
  "subject",
  "notes",
  "note",
  "internalnotes",
  "internalnote",
  "comment",
  "comments",
  "payload",
  "config",
  "url",
  "webhookurl",
  "password",
  "passwd",
  "passwordhash",
  "otp",
  "totp",
  "token",
  "tokens",
  "sessionid",
  "bottoken",
  "chatid",
  "secret",
  "secrets",
  "sseckey",
  "dek",
  "key",
  "keys",
  "keyhash",
  "signature",
  "authorization",
  "cookie",
  "cookies",
  "setcookie",
  "smtpresponse",
  "envelope",
  "signedenvelope",
  "rawmime",
  "apikey",
  "encryptionkeys",
  "privatekey",
  "credential",
  "credentials",
  "xcsrftoken",
  "xrezolvsignature",
]);

const DENIED_CONTAINS_SUBSTRINGS = [
  "password",
  "passwd",
  "secret",
  "rawmime",
  "smtpresponse",
  "authorization",
  "privatekey",
  "encryptionkey",
  "sseckey",
  "setcookie",
  "signature",
  "bottoken",
  "webhookurl",
  "plaintext",
  "sessionid",
  "bodypreview",
] as const;

const DENIED_TRAILING_WORDS = new Set<string>([
  "email",
  "emails",
  "phone",
  "phonenumber",
  "name",
  "address",
  "addresses",
  "body",
  "bodytext",
  "bodyhtml",
  "bodypreview",
  "plaintext",
  "html",
  "text",
  "subject",
  "notes",
  "note",
  "comment",
  "comments",
  "payload",
  "config",
  "url",
  "otp",
  "totp",
  "token",
  "tokens",
  "sessionid",
  "chatid",
  "dek",
  "key",
  "keys",
  "keyhash",
  "cookie",
  "cookies",
  "envelope",
  "credential",
  "credentials",
  "apikey",
]);

const SAFE_TOKEN_METRICS_SUFFIXES = new Set<string>(["count", "id", "ids", "ttl", "expiresat"]);

// Strictly bounded linear regexes (zero catastrophic backtracking).
const EMAIL_PATTERN =
  /\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){1,10}\b/g;
const API_KEY_PATTERN = /\brzv_live_[A-Za-z0-9_-]{8,128}\b/g;
const BEARER_TOKEN_PATTERN = /\bBearer\s+[A-Za-z0-9._~+/=-]{8,256}\b/gi;
const FLE_ENVELOPE_PATTERN =
  /\benc:v\d+:[A-Za-z0-9_-]{1,32}:[A-Za-z0-9_-]{8,64}:[A-Za-z0-9_-]{16,4096}\b/g;

const MAX_SANITIZE_DEPTH = 10;
const MAX_LOG_STRING_LENGTH = 2_048;

function splitKeyWords(key: string): string[] {
  const spaced = key
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .replace(/[^A-Za-z0-9]+/g, " ")
    .trim()
    .toLowerCase();
  return spaced.length === 0 ? [] : spaced.split(/\s+/);
}

/**
 * Returns `true` when `key` matches Rezolv's PII / secret denylist
 * (case-, camelCase-, snake_case-, and kebab-case-insensitive).
 */
export function isDeniedPiiKey(key: string): boolean {
  const normalized = key.replace(/[^A-Za-z0-9]/g, "").toLowerCase();
  if (normalized.length === 0) {
    return false;
  }
  if (EXACT_DENIED_NORMALIZED.has(normalized)) {
    return true;
  }
  for (const sub of DENIED_CONTAINS_SUBSTRINGS) {
    if (normalized.includes(sub)) {
      return true;
    }
  }

  const words = splitKeyWords(key);
  if (words.length === 0) {
    return false;
  }
  const lastWord = words[words.length - 1] as string;
  const lastTwo = words.length >= 2 ? `${words[words.length - 2]}${lastWord}` : lastWord;

  if (DENIED_TRAILING_WORDS.has(lastWord) || DENIED_TRAILING_WORDS.has(lastTwo)) {
    return true;
  }

  // Catch `tokenHash`, `csrfTokenHash`, etc., while keeping benign metrics like `tokenCount`.
  if (words.includes("token") && !SAFE_TOKEN_METRICS_SUFFIXES.has(lastWord)) {
    return true;
  }

  return false;
}

/**
 * Redacts email addresses, `rzv_live_*` API keys, `Bearer` tokens, and FLE
 * ciphertext envelopes inside free-form string values.
 */
export function redactSensitiveText(text: string): string {
  const bounded =
    text.length > MAX_LOG_STRING_LENGTH
      ? `${text.slice(0, MAX_LOG_STRING_LENGTH)}...[truncated]`
      : text;

  return bounded
    .replace(API_KEY_PATTERN, REDACTED_API_KEY_VALUE)
    .replace(BEARER_TOKEN_PATTERN, `Bearer ${REDACTED_VALUE}`)
    .replace(FLE_ENVELOPE_PATTERN, REDACTED_VALUE)
    .replace(EMAIL_PATTERN, REDACTED_EMAIL_VALUE);
}

function isBinaryValue(value: object): boolean {
  return (
    value instanceof ArrayBuffer ||
    ArrayBuffer.isView(value) ||
    (typeof SharedArrayBuffer !== "undefined" && value instanceof SharedArrayBuffer)
  );
}

type SanitizeMode = "strip" | "redact";

function sanitizeValue(
  value: unknown,
  mode: SanitizeMode,
  depth: number,
  seen: WeakSet<object>,
): unknown {
  if (value === null || value === undefined) {
    return value;
  }
  if (typeof value === "string") {
    return redactSensitiveText(value);
  }
  if (typeof value === "number" || typeof value === "boolean") {
    return value;
  }
  if (typeof value === "bigint") {
    return value.toString();
  }
  if (value instanceof Date) {
    return value.toISOString();
  }
  if (typeof value !== "object") {
    return undefined;
  }

  if (isBinaryValue(value)) {
    return BINARY_REDACTED_VALUE;
  }

  if (seen.has(value)) {
    return "[Circular]";
  }
  if (depth >= MAX_SANITIZE_DEPTH) {
    return "[MaxDepth]";
  }
  seen.add(value);

  try {
    if (value instanceof Error) {
      const errOut: Record<string, unknown> = {
        name: value.name,
        message: redactSensitiveText(value.message),
      };
      const maybeCode = (value as { code?: unknown }).code;
      if (typeof maybeCode === "string" || typeof maybeCode === "number") {
        errOut.code = maybeCode;
      }
      return errOut;
    }

    if (Array.isArray(value)) {
      return value.map((item) => sanitizeValue(item, mode, depth + 1, seen));
    }

    if (value instanceof Set) {
      return Array.from(value, (item) => sanitizeValue(item, mode, depth + 1, seen));
    }

    if (value instanceof Map) {
      const out: Record<string, unknown> = {};
      for (const [k, v] of value.entries()) {
        const keyStr = String(k);
        if (isDeniedPiiKey(keyStr)) {
          if (mode === "redact") {
            out[keyStr] = REDACTED_VALUE;
          }
          continue;
        }
        const cleaned = sanitizeValue(v, mode, depth + 1, seen);
        if (cleaned !== undefined) {
          out[keyStr] = cleaned;
        }
      }
      return out;
    }

    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value)) {
      if (isDeniedPiiKey(k)) {
        if (mode === "redact") {
          out[k] = REDACTED_VALUE;
        }
        continue;
      }
      const cleaned = sanitizeValue(v, mode, depth + 1, seen);
      if (cleaned !== undefined) {
        out[k] = cleaned;
      }
    }
    return out;
  } finally {
    seen.delete(value);
  }
}

/**
 * Sanitizes audit metadata before persistence by **stripping** all PII/secret
 * denylisted keys recursively and redacting email/token patterns in surviving
 * free-form strings.
 */
export function sanitizeAuditMetadata(obj: unknown): Record<string, unknown> {
  if (typeof obj !== "object" || obj === null || Array.isArray(obj) || isBinaryValue(obj)) {
    return {};
  }
  const result = sanitizeValue(obj, "strip", 0, new WeakSet<object>());
  return typeof result === "object" && result !== null && !Array.isArray(result)
    ? (result as Record<string, unknown>)
    : {};
}

/**
 * Sanitizes structured log payloads by **redacting** all PII/secret denylisted
 * keys to `"[REDACTED]"` recursively and redacting email/token patterns in
 * surviving free-form strings.
 */
export function sanitizeLogPayload(obj: unknown): Record<string, unknown> {
  if (typeof obj !== "object" || obj === null || Array.isArray(obj) || isBinaryValue(obj)) {
    return {};
  }
  const result = sanitizeValue(obj, "redact", 0, new WeakSet<object>());
  return typeof result === "object" && result !== null && !Array.isArray(result)
    ? (result as Record<string, unknown>)
    : {};
}
