// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

/** Paragraphs of a `bodyFormat: "plain"` body, verbatim: it is never parsed as HTML. */
export function splitParagraphs(text: string): string[] {
  return text.length === 0 ? [] : text.replace(/\r\n?/g, "\n").split(/\n{2,}/);
}
