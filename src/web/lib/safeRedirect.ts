// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

const DEFAULT_FALLBACK = "/inbox";
const MAX_REDIRECT_PATH_LENGTH = 2_048;
const SYNTHETIC_ORIGIN = "https://rezolv.invalid";

const FORBIDDEN_ENCODED_PATTERN = /%(?:00|0a|0d|5c)/i;
const LEADING_ENCODED_SLASH_PATTERN = /^\/%(?:2f|5c)/i;
const UNICODE_LINE_BREAK_PATTERN = /[\u0085\u2028\u2029]/;

function hasAsciiControlOrBackslash(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code < 0x20 || code === 0x7f || code === 0x5c) {
      return true;
    }
  }
  return false;
}

/**
 * Validates that `raw` is a safe relative same-origin path (Spec 03 §2.1 & §4.1).
 * Accepts only paths beginning with a single `/`, rejecting `//`, `/\`, backslashes,
 * ASCII control characters, encoded traversal/control trickery, and scheme-prefixed URLs.
 */
export function isSafeRedirectPath(raw: unknown): raw is string {
  if (typeof raw !== "string" || raw.length === 0 || raw.length > MAX_REDIRECT_PATH_LENGTH) {
    return false;
  }

  if (!raw.startsWith("/") || raw.startsWith("//")) {
    return false;
  }

  if (
    hasAsciiControlOrBackslash(raw) ||
    FORBIDDEN_ENCODED_PATTERN.test(raw) ||
    LEADING_ENCODED_SLASH_PATTERN.test(raw) ||
    UNICODE_LINE_BREAK_PATTERN.test(raw)
  ) {
    return false;
  }

  try {
    const resolved = new URL(raw, SYNTHETIC_ORIGIN);
    if (resolved.origin !== SYNTHETIC_ORIGIN) {
      return false;
    }
    if (!resolved.pathname.startsWith("/") || resolved.pathname.startsWith("//")) {
      return false;
    }
  } catch {
    return false;
  }

  return true;
}

/**
 * Normalizes a post-auth `next` redirect target, falling back to `fallback` (`"/inbox"`).
 */
export function safeRedirectPath(raw: unknown, fallback: string = DEFAULT_FALLBACK): string {
  const safeFallback = isSafeRedirectPath(fallback) ? fallback : DEFAULT_FALLBACK;
  return isSafeRedirectPath(raw) ? raw : safeFallback;
}
