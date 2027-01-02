// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import DOMPurify from "dompurify";

const ALLOWED_HTML_TAGS = [
  "p",
  "br",
  "strong",
  "b",
  "em",
  "i",
  "u",
  "ul",
  "ol",
  "li",
  "code",
  "pre",
  "blockquote",
  "a",
] as const;

const ALLOWED_HTML_ATTRS = ["href"] as const;

const SAFE_HREF_SCHEME_RE = /^(?:https?:|mailto:)/i;

let hookRegistered = false;
let enforceSafeAnchors = false;

function ensureAnchorHook(): void {
  if (hookRegistered) {
    return;
  }
  DOMPurify.addHook("afterSanitizeAttributes", (node) => {
    if (!enforceSafeAnchors) {
      return;
    }
    if (node.tagName !== "A") {
      return;
    }
    const rawHref = node.getAttribute("href")?.trim() ?? "";
    if (rawHref.length === 0 || !SAFE_HREF_SCHEME_RE.test(rawHref)) {
      node.removeAttribute("href");
      node.removeAttribute("target");
      node.removeAttribute("rel");
      return;
    }
    node.setAttribute("href", rawHref);
    node.setAttribute("target", "_blank");
    node.setAttribute("rel", "noopener noreferrer");
  });
  hookRegistered = true;
}

/**
 * Defense-in-depth client HTML sanitizer matching the server allowlist identically
 * (Spec 03 §4.1): `p, br, strong, b, em, i, u, ul, ol, li, code, pre, blockquote, a[href]`,
 * allowing only `http:`, `https:`, and `mailto:` links and enforcing
 * `target="_blank" rel="noopener noreferrer"`.
 */
export function sanitizeHtml(dirtyHtml: string): string {
  if (dirtyHtml.length === 0) {
    return "";
  }
  ensureAnchorHook();
  enforceSafeAnchors = true;
  try {
    return DOMPurify.sanitize(dirtyHtml, {
      ALLOWED_TAGS: [...ALLOWED_HTML_TAGS],
      ALLOWED_ATTR: [...ALLOWED_HTML_ATTRS],
      ALLOWED_URI_REGEXP: SAFE_HREF_SCHEME_RE,
      ALLOW_DATA_ATTR: false,
      ALLOW_ARIA_ATTR: false,
      KEEP_CONTENT: true,
    });
  } finally {
    enforceSafeAnchors = false;
  }
}
