// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

// Public barrel for verified Tier 1 boundary adapters and Tier 2 O(n) HTML sanitizer.
// Raw `src/core/generated/*.mjs` modules are intentionally NEVER re-exported here.
export * from "./adapters";
export {
  addExternalLinkAttrs,
  ALLOWED_HTML_TAGS,
  DEFAULT_MAX_OUTPUT_BYTES,
  DEFAULT_PLAIN_TEXT_MAX_INPUT_BYTES,
  DEFAULT_PLAIN_TEXT_MAX_OUTPUT_CHARS,
  escapePlainText,
  extractPlainText,
  isSafeHref,
  MAX_NESTING_DEPTH,
  MAX_TAG_BYTES,
  RAW_SKIP_HTML_TAGS,
  renderArticle,
  sanitizeHtml,
  type ArticleBodyFormat,
  type ExtractPlainTextOptions,
} from "./html-sanitizer";
