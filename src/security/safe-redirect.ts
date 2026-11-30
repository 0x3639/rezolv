// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { MAX_REDIRECT_PATH_LENGTH } from "../core/adapters/marshal";
import { classifyRedirectPath } from "../core/adapters/ssrf";

const DEFAULT_SAFE_REDIRECT_FALLBACK = "/inbox";
const SYNTHETIC_ORIGIN = "https://rezolv.invalid";

// Reject encoded control chars, backslashes, or leading encoded slash trickery.
const FORBIDDEN_ENCODED_PATTERN = /%(?:00|0a|0d|5c)/i;
const LEADING_ENCODED_SLASH_PATTERN = /^\/%(?:2f|5c)/i;
const UNICODE_LINE_BREAK_PATTERN = /[\u0085\u2028\u2029]/;

export function isSafeRedirectPath(raw: unknown): raw is string {
  if (typeof raw !== "string" || raw.length === 0 || raw.length > MAX_REDIRECT_PATH_LENGTH) {
    return false;
  }

  // Primary formally verified gate (Bend 2 Module 5A: starts with '/', not '//',
  // no backslashes, no ASCII control characters < 32 or DEL 127).
  if (classifyRedirectPath(raw) !== "safe") {
    return false;
  }

  // Defense-in-depth against encoded trickery, unicode line breaks, and URL parser quirks.
  if (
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
 * Returns `raw` if it is a verified safe relative same-origin redirect path;
 * otherwise returns `fallback` (default `"/inbox"`).
 */
export function safeRedirectPath(
  raw: unknown,
  fallback: string = DEFAULT_SAFE_REDIRECT_FALLBACK,
): string {
  const safeFallback = isSafeRedirectPath(fallback) ? fallback : DEFAULT_SAFE_REDIRECT_FALLBACK;

  return isSafeRedirectPath(raw) ? raw : safeFallback;
}
