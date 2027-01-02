// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

// Public barrel for verified Tier 1 boundary adapters and Tier 2 O(n) HTML sanitizer.
// Raw `src/core/generated/*.mjs` modules are intentionally NEVER re-exported here.
export * from "./adapters";
export {
  ALLOWED_HTML_TAGS,
  DEFAULT_MAX_OUTPUT_BYTES,
  DEFAULT_PLAIN_TEXT_MAX_INPUT_BYTES,
  DEFAULT_PLAIN_TEXT_MAX_OUTPUT_CHARS,
  escapePlainText,
  extractPlainText,
  MAX_NESTING_DEPTH,
  MAX_TAG_BYTES,
  RAW_SKIP_HTML_TAGS,
  sanitizeHtml,
  type ExtractPlainTextOptions,
} from "./html-sanitizer";
