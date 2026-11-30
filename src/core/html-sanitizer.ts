// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { ValidationError } from "../shared/errors";

export const ALLOWED_HTML_TAGS = [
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
  "a",
  "code",
  "pre",
  "blockquote",
] as const;

export const RAW_SKIP_HTML_TAGS = [
  "script",
  "style",
  "noscript",
  "template",
  "iframe",
  "svg",
  "math",
] as const;

export type ArticleBodyFormat = "plain" | "html" | "PlainText" | "SanitizedHtml";

export const DEFAULT_MAX_OUTPUT_BYTES = 131_072;
export const MAX_TAG_BYTES = 4_096;
export const MAX_NESTING_DEPTH = 32;

export const DEFAULT_PLAIN_TEXT_MAX_INPUT_BYTES = 512 * 1024;
export const DEFAULT_PLAIN_TEXT_MAX_OUTPUT_CHARS = 100_000;

export interface ExtractPlainTextOptions {
  readonly maxInputBytes?: number;
  readonly maxOutputChars?: number;
}

const ALLOWED_TAG_SET = new Set<string>(ALLOWED_HTML_TAGS);
const RAW_SKIP_TAG_SET = new Set<string>(RAW_SKIP_HTML_TAGS);

const RAW_CLOSE_NAME_CAP = 24;
const ENTITY_BODY_CAP = 10;
const ANCHOR_ATTRS_SUFFIX = '" rel="noopener noreferrer" target="_blank">';
const CDATA_PREFIX = "cdata[";

const enum ScanMode {
  Text = 0,
  TextEntity = 1,
  TagStart = 2,
  TagBuf = 3,
  Bang1 = 4,
  BangDash1 = 5,
  Comment = 6,
  CdataCheck = 7,
  CdataBody = 8,
  Doctype = 9,
  ProcInstr = 10,
  RawText = 11,
  RawCloseStart = 12,
  RawCloseName = 13,
}

const enum AttrMode {
  Scan = 0,
  EqWait = 1,
  HrefVal = 2,
  SkipInit = 3,
  SkipVal = 4,
}

function utf8CharBytes(cp: number): number {
  if (cp < 0x80) return 1;
  if (cp < 0x800) return 2;
  if (cp < 0x10000) return 3;
  return 4;
}

function utf8StringBytes(s: string): number {
  let total = 0;
  const len = s.length;
  let i = 0;
  while (i < len) {
    const c = s.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff && i + 1 < len) {
      const next = s.charCodeAt(i + 1);
      if (next >= 0xdc00 && next <= 0xdfff) {
        total += 4;
        i += 2;
        continue;
      }
    }
    total += c < 0x80 ? 1 : c < 0x800 ? 2 : 3;
    i += 1;
  }
  return total;
}

function isAsciiSpaceOrCtrl(cp: number): boolean {
  return cp <= 32 || cp === 127;
}

function isAsciiCtrl(cp: number): boolean {
  return cp < 32 || cp === 127;
}

function isAsciiWhitespace(cp: number): boolean {
  return cp === 32 || cp === 9 || cp === 10 || cp === 12 || cp === 13;
}

function isAsciiAlpha(cp: number): boolean {
  return (cp >= 65 && cp <= 90) || (cp >= 97 && cp <= 122);
}

function isTagNameChar(cp: number): boolean {
  return (cp >= 97 && cp <= 122) || (cp >= 65 && cp <= 90) || (cp >= 48 && cp <= 57);
}

function isAttrNameChar(cp: number): boolean {
  return isTagNameChar(cp) || cp === 45 || cp === 95;
}

function isEntityBodyChar(cp: number): boolean {
  return isTagNameChar(cp) || cp === 35;
}

function toAsciiLowerChar(cp: number, ch: string): string {
  return cp >= 65 && cp <= 90 ? String.fromCharCode(cp + 32) : ch;
}

function escapeChar(cp: number, ch: string): string {
  switch (cp) {
    case 38:
      return "&amp;";
    case 60:
      return "&lt;";
    case 62:
      return "&gt;";
    case 34:
      return "&quot;";
    case 39:
      return "&#39;";
    default:
      return ch;
  }
}

function escapedCharBytes(cp: number): number {
  switch (cp) {
    case 38:
      return 5; // &amp;
    case 60:
      return 4; // &lt;
    case 62:
      return 4; // &gt;
    case 34:
      return 6; // &quot;
    case 39:
      return 5; // &#39;
    default:
      return utf8CharBytes(cp);
  }
}

function updateQuote(quote: number, cp: number): number {
  if (quote === 0) {
    if (cp === 34) return 34;
    if (cp === 39) return 39;
    return 0;
  }
  return cp === quote ? 0 : quote;
}

/**
 * Matches Bend 2.0.40 `decode_entity_body`: recognizes lowercase named entities
 * (`amp`, `lt`, `gt`, `quot`, `apos`, `nbsp`) and bounded numeric entities
 * (`#[0-9]{1,7}`, `#[xX][0-9a-fA-F]{1,6}`) yielding valid Unicode scalars
 * (`1..0x10FFFF` excluding surrogates `0xD800..0xDFFF`).
 */
function decodeStrictEntityBody(body: string): string | null {
  if (body.length === 0) {
    return null;
  }
  if (body.charCodeAt(0) === 35) {
    if (body.length < 2) {
      return null;
    }
    const c1 = body.charCodeAt(1);
    const isHex = c1 === 120 || c1 === 88;
    const start = isHex ? 2 : 1;
    const digitLen = body.length - start;
    if (isHex) {
      if (digitLen < 1 || digitLen > 6) return null;
      let acc = 0;
      for (let i = start; i < body.length; i++) {
        const x = body.charCodeAt(i);
        let v: number;
        if (x >= 48 && x <= 57) v = x - 48;
        else if (x >= 97 && x <= 102) v = x - 87;
        else if (x >= 65 && x <= 70) v = x - 55;
        else return null;
        acc = acc * 16 + v;
      }
      if (acc >= 1 && acc <= 0x10ffff && (acc < 0xd800 || acc > 0xdfff)) {
        return String.fromCodePoint(acc);
      }
      return null;
    }
    if (digitLen < 1 || digitLen > 7) return null;
    let acc = 0;
    for (let i = start; i < body.length; i++) {
      const x = body.charCodeAt(i);
      if (x < 48 || x > 57) return null;
      acc = acc * 10 + (x - 48);
    }
    if (acc >= 1 && acc <= 0x10ffff && (acc < 0xd800 || acc > 0xdfff)) {
      return String.fromCodePoint(acc);
    }
    return null;
  }

  switch (body) {
    case "amp":
      return "&";
    case "lt":
      return "<";
    case "gt":
      return ">";
    case "quot":
      return '"';
    case "apos":
      return "'";
    case "nbsp":
      return "\u00A0";
    default:
      return null;
  }
}

/**
 * Single-pass O(n) streaming HTML character-reference decoder matching
 * `Sanitizer.bend` `decode_entities_once` (including lone-surrogate U+FFFD normalization).
 */
function decodeEntitiesOnce(input: string): string {
  const len = input.length;
  const out: string[] = [];
  let inEnt = false;
  let entBuf = "";
  let entLen = 0;

  let i = 0;
  while (i < len) {
    const c = input.charCodeAt(i);
    let cp: number;
    let ch: string;
    if (c >= 0xd800 && c <= 0xdbff) {
      const next = i + 1 < len ? input.charCodeAt(i + 1) : 0;
      if (next >= 0xdc00 && next <= 0xdfff) {
        cp = ((c - 0xd800) << 10) + (next - 0xdc00) + 0x10000;
        ch = input.slice(i, i + 2);
        i += 2;
      } else {
        cp = 0xfffd;
        ch = "\uFFFD";
        i += 1;
      }
    } else if (c >= 0xdc00 && c <= 0xdfff) {
      cp = 0xfffd;
      ch = "\uFFFD";
      i += 1;
    } else {
      cp = c;
      ch = input.charAt(i);
      i += 1;
    }

    if (!inEnt) {
      if (cp === 38) {
        inEnt = true;
        entBuf = "";
        entLen = 0;
      } else {
        out.push(ch);
      }
    } else {
      if (cp === 59) {
        const decoded = decodeStrictEntityBody(entBuf);
        if (decoded !== null) {
          out.push(decoded);
        } else {
          out.push("&", entBuf, ";");
        }
        inEnt = false;
      } else if (cp === 38) {
        out.push("&", entBuf);
        entBuf = "";
        entLen = 0;
      } else if (isEntityBodyChar(cp) && entLen < ENTITY_BODY_CAP) {
        entBuf += ch;
        entLen += 1;
      } else {
        out.push("&", entBuf, ch);
        inEnt = false;
      }
    }
  }

  if (inEnt) {
    out.push("&", entBuf);
  }
  return out.join("");
}

/**
 * Matches `Sanitizer.bend` `normalize_href_uri`:
 * single-pass entity decode -> strip ASCII control chars (`< 32` or `127`)
 * anywhere -> strip leading ASCII whitespace/control chars (`<= 32` or `127`).
 */
function normalizeHrefUri(rawUri: string): string {
  const decoded = decodeEntitiesOnce(rawUri);
  const len = decoded.length;
  const out: string[] = [];
  let skippingLeading = true;

  let i = 0;
  while (i < len) {
    const c = decoded.charCodeAt(i);
    let cp: number;
    let ch: string;
    if (c >= 0xd800 && c <= 0xdbff && i + 1 < len) {
      const next = decoded.charCodeAt(i + 1);
      if (next >= 0xdc00 && next <= 0xdfff) {
        cp = ((c - 0xd800) << 10) + (next - 0xdc00) + 0x10000;
        ch = decoded.slice(i, i + 2);
        i += 2;
      } else {
        cp = c;
        ch = decoded.charAt(i);
        i += 1;
      }
    } else {
      cp = c;
      ch = decoded.charAt(i);
      i += 1;
    }

    if (isAsciiCtrl(cp)) {
      continue;
    }
    if (skippingLeading && isAsciiSpaceOrCtrl(cp)) {
      continue;
    }
    skippingLeading = false;
    out.push(ch);
  }

  return out.join("");
}

function startsWithAsciiCi(s: string, prefixLower: string): boolean {
  if (s.length < prefixLower.length) {
    return false;
  }
  for (let i = 0; i < prefixLower.length; i++) {
    let c = s.charCodeAt(i);
    if (c >= 65 && c <= 90) {
      c += 32;
    }
    if (c !== prefixLower.charCodeAt(i)) {
      return false;
    }
  }
  return true;
}

function hasSchemeAllowlist(trimmed: string): boolean {
  return (
    startsWithAsciiCi(trimmed, "http:") ||
    startsWithAsciiCi(trimmed, "https:") ||
    startsWithAsciiCi(trimmed, "mailto:")
  );
}

/**
 * Checks whether a URI starts with `http:`, `https:`, or `mailto:` (ASCII
 * case-insensitive) after single-pass entity decoding, ASCII control-char
 * stripping, and leading whitespace removal.
 * 100% isomorphic with `formal/net_html/Sanitizer.bend` `is_safe_href_str`.
 */
export function isSafeHref(href: string): boolean {
  if (typeof href !== "string") {
    return false;
  }
  return hasSchemeAllowlist(normalizeHrefUri(href));
}

/**
 * Escapes `&`, `<`, `>`, `"`, `'` into HTML entities and replaces lone UTF-16
 * surrogates with U+FFFD. 100% isomorphic with `Sanitizer.bend` `escape_plain_text`.
 */
export function escapePlainText(input: string): string {
  const len = input.length;
  const chunks: string[] = [];
  let sliceStart = 0;
  let i = 0;

  while (i < len) {
    const c = input.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff) {
      const next = i + 1 < len ? input.charCodeAt(i + 1) : 0;
      if (next >= 0xdc00 && next <= 0xdfff) {
        i += 2;
      } else {
        if (i > sliceStart) chunks.push(input.slice(sliceStart, i));
        chunks.push("\uFFFD");
        i += 1;
        sliceStart = i;
      }
      continue;
    }
    if (c >= 0xdc00 && c <= 0xdfff) {
      if (i > sliceStart) chunks.push(input.slice(sliceStart, i));
      chunks.push("\uFFFD");
      i += 1;
      sliceStart = i;
      continue;
    }
    if (c === 38 || c === 60 || c === 62 || c === 34 || c === 39) {
      if (i > sliceStart) chunks.push(input.slice(sliceStart, i));
      chunks.push(escapeChar(c, ""));
      i += 1;
      sliceStart = i;
      continue;
    }
    i += 1;
  }

  if (sliceStart === 0) {
    return input;
  }
  if (sliceStart < len) {
    chunks.push(input.slice(sliceStart));
  }
  return chunks.join("");
}

// Fixed ASCII wrapper bytes: `<a href="` (9) + `" rel="noopener noreferrer" target="_blank">` (44) = 53
const ANCHOR_WRAPPER_BYTES = 53;

function buildAnchorOpen(foundHref: string | null): string | null {
  if (foundHref === null) {
    return "<a>";
  }
  const norm = normalizeHrefUri(foundHref);
  if (!hasSchemeAllowlist(norm)) {
    return "<a>";
  }
  const escaped = escapePlainText(norm);
  if (ANCHOR_WRAPPER_BYTES + utf8StringBytes(escaped) > MAX_TAG_BYTES) {
    return null;
  }
  return `<a href="${escaped}${ANCHOR_ATTRS_SUFFIX}`;
}

function extractHrefFromAttrs(attrChars: string): string | null {
  let mode: AttrMode = AttrMode.Scan;
  let name = "";
  let foundHref: string | null = null;
  let quote = 0;
  let val = "";

  const len = attrChars.length;
  let i = 0;
  while (i < len) {
    const c = attrChars.charCodeAt(i);
    let cp: number;
    let ch: string;
    if (c >= 0xd800 && c <= 0xdbff && i + 1 < len) {
      const next = attrChars.charCodeAt(i + 1);
      if (next >= 0xdc00 && next <= 0xdfff) {
        cp = ((c - 0xd800) << 10) + (next - 0xdc00) + 0x10000;
        ch = attrChars.slice(i, i + 2);
        i += 2;
      } else {
        cp = c;
        ch = attrChars.charAt(i);
        i += 1;
      }
    } else {
      cp = c;
      ch = attrChars.charAt(i);
      i += 1;
    }

    switch (mode) {
      case AttrMode.Scan: {
        if (cp === 61) {
          mode = name === "href" ? AttrMode.EqWait : AttrMode.SkipInit;
        } else if (isAttrNameChar(cp)) {
          name += toAsciiLowerChar(cp, ch);
        } else {
          name = "";
        }
        break;
      }
      case AttrMode.EqWait: {
        if (isAsciiWhitespace(cp)) {
          // stay
        } else if (cp === 34) {
          quote = 34;
          val = "";
          mode = AttrMode.HrefVal;
        } else if (cp === 39) {
          quote = 39;
          val = "";
          mode = AttrMode.HrefVal;
        } else {
          quote = 0;
          val = ch;
          mode = AttrMode.HrefVal;
        }
        break;
      }
      case AttrMode.HrefVal: {
        if (quote === 0) {
          if (isAsciiWhitespace(cp)) {
            if (foundHref === null) foundHref = val;
            name = "";
            mode = AttrMode.Scan;
          } else {
            val += ch;
          }
        } else if (cp === quote) {
          if (foundHref === null) foundHref = val;
          name = "";
          mode = AttrMode.Scan;
        } else {
          val += ch;
        }
        break;
      }
      case AttrMode.SkipInit: {
        if (isAsciiWhitespace(cp)) {
          // stay
        } else if (cp === 34) {
          quote = 34;
          mode = AttrMode.SkipVal;
        } else if (cp === 39) {
          quote = 39;
          mode = AttrMode.SkipVal;
        } else {
          quote = 0;
          mode = AttrMode.SkipVal;
        }
        break;
      }
      case AttrMode.SkipVal: {
        if (quote === 0) {
          if (isAsciiWhitespace(cp)) {
            name = "";
            mode = AttrMode.Scan;
          }
        } else if (cp === quote) {
          name = "";
          mode = AttrMode.Scan;
        }
        break;
      }
    }
  }

  if (mode === AttrMode.HrefVal && quote === 0 && foundHref === null) {
    foundHref = val;
  }
  return foundHref;
}

/**
 * Single-pass O(n) finite-state HTML allow-list sanitizer strictly isomorphic
 * with `formal/net_html/Sanitizer.bend` (`sanitize_html_str` / `sanitize_html_str_with_cap`).
 *
 * Enforces:
 * - 14 allowed tags, 7 raw-text skip tags (`script/style/noscript/template/iframe/svg/math`),
 * - Open-tag LIFO stack (max depth 32, stray closing tags dropped, EOF LIFO auto-close),
 * - UTF-8 byte output cap (`maxOutput`, default 131,072 bytes) reserving exact closing-tag bytes,
 * - 4,096-char tag cap with `&lt;` + entity-preserving text fallback on unclosed/malformed `<`,
 * - Stripping of HTML comments (`<!-- ... -->`), `<!DOCTYPE ...>`, `<![CDATA[...]]>`, and `<? ... ?>`,
 * - Entity preservation in text and single-pass entity decoding in `a[href]` (idempotent).
 */
export function sanitizeHtml(input: string, maxOutput: number = DEFAULT_MAX_OUTPUT_BYTES): string {
  if (!Number.isInteger(maxOutput) || maxOutput < 0 || maxOutput > 0xffff_ffff) {
    throw new ValidationError("sanitizeHtml maxOutput must be an integer in 0..4294967295.");
  }

  const len = input.length;
  const out: string[] = [];
  const stack: string[] = [];
  let outBytes = 0;
  let reservedClose = 0;

  const fitsBudget = (emitBytes: number, addReserved: number): boolean => {
    const used = outBytes + reservedClose;
    if (used > maxOutput) return false;
    const avail = maxOutput - used;
    return emitBytes <= avail && addReserved <= avail - emitBytes;
  };

  const emitChunk = (chunk: string, chunkBytes: number): void => {
    if (fitsBudget(chunkBytes, 0)) {
      out.push(chunk);
      outBytes += chunkBytes;
    }
  };

  const emitEscapedCp = (cp: number, ch: string): void => {
    emitChunk(escapeChar(cp, ch), escapedCharBytes(cp));
  };

  const emitEscapedStr = (s: string): void => {
    const slen = s.length;
    let k = 0;
    while (k < slen) {
      const sc = s.charCodeAt(k);
      if (sc >= 0xd800 && sc <= 0xdbff && k + 1 < slen) {
        const next = s.charCodeAt(k + 1);
        if (next >= 0xdc00 && next <= 0xdfff) {
          const scp = ((sc - 0xd800) << 10) + (next - 0xdc00) + 0x10000;
          emitEscapedCp(scp, s.slice(k, k + 2));
          k += 2;
          continue;
        }
      }
      emitEscapedCp(sc, s.charAt(k));
      k += 1;
    }
  };

  const emitEntitySemi = (body: string): void => {
    if (decodeStrictEntityBody(body) !== null) {
      const entity = `&${body};`;
      emitChunk(entity, utf8StringBytes(entity));
    } else {
      emitChunk("&amp;", 5);
      emitEscapedStr(`${body};`);
    }
  };

  const flushAbortedTagBuf = (buf: string): void => {
    emitChunk("&lt;", 4);
    let inEnt = false;
    let entBuf = "";
    let entLen = 0;
    const blen = buf.length;
    let k = 0;
    while (k < blen) {
      const bc = buf.charCodeAt(k);
      let bcp: number;
      let bch: string;
      if (bc >= 0xd800 && bc <= 0xdbff && k + 1 < blen) {
        const next = buf.charCodeAt(k + 1);
        if (next >= 0xdc00 && next <= 0xdfff) {
          bcp = ((bc - 0xd800) << 10) + (next - 0xdc00) + 0x10000;
          bch = buf.slice(k, k + 2);
          k += 2;
        } else {
          bcp = bc;
          bch = buf.charAt(k);
          k += 1;
        }
      } else {
        bcp = bc;
        bch = buf.charAt(k);
        k += 1;
      }

      if (!inEnt) {
        if (bcp === 38) {
          inEnt = true;
          entBuf = "";
          entLen = 0;
        } else {
          emitEscapedCp(bcp, bch);
        }
      } else {
        if (bcp === 59) {
          emitEntitySemi(entBuf);
          inEnt = false;
        } else if (bcp === 38) {
          emitChunk("&amp;", 5);
          emitEscapedStr(entBuf);
          entBuf = "";
          entLen = 0;
        } else if (isEntityBodyChar(bcp) && entLen < ENTITY_BODY_CAP) {
          entBuf += bch;
          entLen += 1;
        } else {
          emitChunk("&amp;", 5);
          emitEscapedStr(entBuf);
          emitEscapedCp(bcp, bch);
          inEnt = false;
        }
      }
    }
    if (inEnt) {
      emitChunk("&amp;", 5);
      emitEscapedStr(entBuf);
    }
  };

  let mode: ScanMode = ScanMode.Text;
  let entBuf = "";
  let entLen = 0;

  let tagBuf = "";
  let tagLen = 0;
  let tagQuote = 0;

  let commentDashes = 0;
  let cdataMatched = 0;
  let cdataBrackets = 0;

  let rawTag = "";
  let rawCloseName = "";
  let rawCloseLen = 0;

  const processCompleteTag = (rawTagChars: string): void => {
    if (rawTagChars.length === 0) {
      mode = ScanMode.Text;
      return;
    }
    const isClose = rawTagChars.charCodeAt(0) === 47;
    const startIdx = isClose ? 1 : 0;
    let k = startIdx;
    let name = "";
    while (k < rawTagChars.length) {
      const tc = rawTagChars.charCodeAt(k);
      if (!isTagNameChar(tc)) break;
      name += toAsciiLowerChar(tc, rawTagChars.charAt(k));
      k += 1;
    }
    const rest = rawTagChars.slice(k);

    if (ALLOWED_TAG_SET.has(name)) {
      if (!isClose) {
        if (name === "br") {
          emitChunk("<br>", 4);
        } else {
          const openStr = name === "a" ? buildAnchorOpen(extractHrefFromAttrs(rest)) : `<${name}>`;
          if (openStr !== null) {
            const openBytes = utf8StringBytes(openStr);
            const closeBytes = name.length + 3;
            if (stack.length < MAX_NESTING_DEPTH && fitsBudget(openBytes, closeBytes)) {
              stack.push(name);
              out.push(openStr);
              outBytes += openBytes;
              reservedClose += closeBytes;
            }
          }
        }
      } else if (stack.length > 0 && stack[stack.length - 1] === name) {
        stack.pop();
        const closeBytes = name.length + 3;
        out.push("</", name, ">");
        outBytes += closeBytes;
        reservedClose -= closeBytes;
      }
      mode = ScanMode.Text;
    } else if (RAW_SKIP_TAG_SET.has(name)) {
      if (!isClose) {
        rawTag = name;
        mode = ScanMode.RawText;
      } else {
        mode = ScanMode.Text;
      }
    } else {
      mode = ScanMode.Text;
    }
  };

  let i = 0;
  while (i < len) {
    const c = input.charCodeAt(i);
    let cp: number;
    let ch: string;
    if (c >= 0xd800 && c <= 0xdbff) {
      const next = i + 1 < len ? input.charCodeAt(i + 1) : 0;
      if (next >= 0xdc00 && next <= 0xdfff) {
        cp = ((c - 0xd800) << 10) + (next - 0xdc00) + 0x10000;
        ch = input.slice(i, i + 2);
        i += 2;
      } else {
        cp = 0xfffd;
        ch = "\uFFFD";
        i += 1;
      }
    } else if (c >= 0xdc00 && c <= 0xdfff) {
      cp = 0xfffd;
      ch = "\uFFFD";
      i += 1;
    } else {
      cp = c;
      ch = input.charAt(i);
      i += 1;
    }

    switch (mode) {
      case ScanMode.Text: {
        if (cp === 60) {
          mode = ScanMode.TagStart;
        } else if (cp === 38) {
          entBuf = "";
          entLen = 0;
          mode = ScanMode.TextEntity;
        } else {
          emitEscapedCp(cp, ch);
        }
        break;
      }

      case ScanMode.TextEntity: {
        if (cp === 59) {
          emitEntitySemi(entBuf);
          mode = ScanMode.Text;
        } else if (cp === 60) {
          emitChunk("&amp;", 5);
          emitEscapedStr(entBuf);
          mode = ScanMode.TagStart;
        } else if (cp === 38) {
          emitChunk("&amp;", 5);
          emitEscapedStr(entBuf);
          entBuf = "";
          entLen = 0;
        } else if (isEntityBodyChar(cp) && entLen < ENTITY_BODY_CAP) {
          entBuf += ch;
          entLen += 1;
        } else {
          emitChunk("&amp;", 5);
          emitEscapedStr(entBuf);
          emitEscapedCp(cp, ch);
          mode = ScanMode.Text;
        }
        break;
      }

      case ScanMode.TagStart: {
        if (cp === 33) {
          mode = ScanMode.Bang1;
        } else if (cp === 63) {
          mode = ScanMode.ProcInstr;
        } else if (cp === 47) {
          tagBuf = "/";
          tagLen = 1;
          tagQuote = 0;
          mode = ScanMode.TagBuf;
        } else if (isAsciiAlpha(cp)) {
          tagBuf = ch;
          tagLen = 1;
          tagQuote = 0;
          mode = ScanMode.TagBuf;
        } else if (cp === 60) {
          emitChunk("&lt;", 4);
        } else if (cp === 38) {
          emitChunk("&lt;", 4);
          entBuf = "";
          entLen = 0;
          mode = ScanMode.TextEntity;
        } else {
          emitChunk("&lt;", 4);
          emitEscapedCp(cp, ch);
          mode = ScanMode.Text;
        }
        break;
      }

      case ScanMode.TagBuf: {
        const unq = tagQuote === 0;
        if (unq && cp === 62) {
          processCompleteTag(tagBuf);
        } else if (unq && cp === 60) {
          flushAbortedTagBuf(tagBuf);
          mode = ScanMode.TagStart;
        } else if (tagLen >= MAX_TAG_BYTES) {
          flushAbortedTagBuf(tagBuf);
          if (cp === 38) {
            entBuf = "";
            entLen = 0;
            mode = ScanMode.TextEntity;
          } else {
            emitEscapedCp(cp, ch);
            mode = ScanMode.Text;
          }
        } else {
          tagBuf += ch;
          tagLen += 1;
          tagQuote = updateQuote(tagQuote, cp);
        }
        break;
      }

      case ScanMode.Bang1: {
        if (cp === 45) {
          mode = ScanMode.BangDash1;
        } else if (cp === 91) {
          cdataMatched = 0;
          mode = ScanMode.CdataCheck;
        } else if (cp === 62) {
          mode = ScanMode.Text;
        } else {
          mode = ScanMode.Doctype;
        }
        break;
      }

      case ScanMode.BangDash1: {
        if (cp === 45) {
          commentDashes = 0;
          mode = ScanMode.Comment;
        } else if (cp === 62) {
          mode = ScanMode.Text;
        } else {
          mode = ScanMode.Doctype;
        }
        break;
      }

      case ScanMode.Comment: {
        if (cp === 45) {
          commentDashes = commentDashes < 2 ? commentDashes + 1 : 2;
        } else if (cp === 62) {
          if (commentDashes === 2) {
            mode = ScanMode.Text;
          } else {
            commentDashes = 0;
          }
        } else {
          commentDashes = 0;
        }
        break;
      }

      case ScanMode.CdataCheck: {
        const expected = CDATA_PREFIX.charCodeAt(cdataMatched);
        const lowerCp = cp >= 65 && cp <= 90 ? cp + 32 : cp;
        if (lowerCp === expected) {
          if (cdataMatched === 5) {
            cdataBrackets = 0;
            mode = ScanMode.CdataBody;
          } else {
            cdataMatched += 1;
          }
        } else if (cp === 62) {
          mode = ScanMode.Text;
        } else {
          mode = ScanMode.Doctype;
        }
        break;
      }

      case ScanMode.CdataBody: {
        if (cp === 93) {
          cdataBrackets = cdataBrackets < 2 ? cdataBrackets + 1 : 2;
        } else if (cp === 62) {
          if (cdataBrackets === 2) {
            mode = ScanMode.Text;
          } else {
            cdataBrackets = 0;
          }
        } else {
          cdataBrackets = 0;
        }
        break;
      }

      case ScanMode.Doctype:
      case ScanMode.ProcInstr: {
        if (cp === 62) {
          mode = ScanMode.Text;
        }
        break;
      }

      case ScanMode.RawText: {
        if (cp === 60) {
          mode = ScanMode.RawCloseStart;
        }
        break;
      }

      case ScanMode.RawCloseStart: {
        if (cp === 47) {
          rawCloseName = "";
          rawCloseLen = 0;
          mode = ScanMode.RawCloseName;
        } else if (cp === 60) {
          // stay
        } else {
          mode = ScanMode.RawText;
        }
        break;
      }

      case ScanMode.RawCloseName: {
        if (isTagNameChar(cp)) {
          if (rawCloseLen < RAW_CLOSE_NAME_CAP) {
            rawCloseName += toAsciiLowerChar(cp, ch);
            rawCloseLen += 1;
          }
        } else if (cp === 62) {
          mode = rawCloseName === rawTag ? ScanMode.Text : ScanMode.RawText;
        } else if (isAsciiWhitespace(cp)) {
          mode = rawCloseName === rawTag ? ScanMode.Doctype : ScanMode.RawText;
        } else if (cp === 60) {
          mode = ScanMode.RawCloseStart;
        } else {
          mode = ScanMode.RawText;
        }
        break;
      }
    }
  }

  // EOF flush for pending incomplete buffers
  if (mode === ScanMode.TagStart) {
    emitChunk("&lt;", 4);
  } else if (mode === ScanMode.TagBuf) {
    flushAbortedTagBuf(tagBuf);
  } else if (mode === ScanMode.TextEntity) {
    emitChunk("&amp;", 5);
    emitEscapedStr(entBuf);
  }

  // LIFO auto-close all remaining open tags (room strictly reserved in maxOutput)
  for (let s = stack.length - 1; s >= 0; s--) {
    out.push("</", stack[s] as string, ">");
  }

  return out.join("");
}

/**
 * Renders article/message content according to its explicit format, preventing
 * plain-text `<` double-encoding corruption.
 * 100% isomorphic with `Sanitizer.bend` `render_article_str`.
 */
export function renderArticle(bodyFormat: ArticleBodyFormat, input: string): string {
  switch (bodyFormat) {
    case "plain":
    case "PlainText":
      return escapePlainText(input);
    case "html":
    case "SanitizedHtml":
      return sanitizeHtml(input);
    default:
      throw new ValidationError("Unsupported article body format.");
  }
}

/**
 * Idempotent linear post-pass ensuring any `<a href="...">` tag carries
 * `rel="noopener noreferrer" target="_blank"`. Since `sanitizeHtml` already
 * emits these attributes on allowed anchors, `addExternalLinkAttrs(sanitizeHtml(x)) === sanitizeHtml(x)`.
 */
export function addExternalLinkAttrs(sanitizedHtml: string): string {
  const len = sanitizedHtml.length;
  const out: string[] = [];
  let i = 0;

  while (i < len) {
    const lt = sanitizedHtml.indexOf("<", i);
    if (lt === -1) {
      out.push(sanitizedHtml.slice(i));
      break;
    }
    if (lt > i) {
      out.push(sanitizedHtml.slice(i, lt));
    }

    let j = lt + 1;
    let quote = 0;
    while (j < len) {
      const c = sanitizedHtml.charCodeAt(j);
      if (quote === 0) {
        if (c === 62) break;
        if (c === 34 || c === 39) quote = c;
      } else if (c === quote) {
        quote = 0;
      }
      j += 1;
    }

    if (j >= len) {
      out.push(sanitizedHtml.slice(lt));
      break;
    }

    const tag = sanitizedHtml.slice(lt, j + 1);
    const isAnchorOpen =
      tag.length >= 4 &&
      (tag.charCodeAt(1) === 97 || tag.charCodeAt(1) === 65) &&
      isAsciiWhitespace(tag.charCodeAt(2));

    if (!isAnchorOpen) {
      out.push(tag);
      i = j + 1;
      continue;
    }

    const inner = tag.slice(2, -1);
    const hasHref = hasStandaloneAttr(inner, "href");
    if (!hasHref) {
      out.push(tag);
      i = j + 1;
      continue;
    }

    const hasRel = hasStandaloneAttr(inner, "rel");
    const hasTarget = hasStandaloneAttr(inner, "target");
    if (hasRel && hasTarget) {
      out.push(tag);
    } else {
      let patched = tag.slice(0, -1);
      if (!hasRel) patched += ' rel="noopener noreferrer"';
      if (!hasTarget) patched += ' target="_blank"';
      patched += ">";
      out.push(patched);
    }
    i = j + 1;
  }

  return out.join("");
}

function hasStandaloneAttr(attrs: string, targetLower: string): boolean {
  const len = attrs.length;
  let i = 0;
  while (i < len) {
    while (i < len && !isAttrNameChar(attrs.charCodeAt(i))) {
      i += 1;
    }
    const nameStart = i;
    while (i < len && isAttrNameChar(attrs.charCodeAt(i))) {
      i += 1;
    }
    const name = attrs.slice(nameStart, i).toLowerCase();
    while (i < len && isAsciiWhitespace(attrs.charCodeAt(i))) {
      i += 1;
    }
    if (i < len && attrs.charCodeAt(i) === 61) {
      i += 1;
      if (name === targetLower) {
        return true;
      }
      while (i < len && isAsciiWhitespace(attrs.charCodeAt(i))) {
        i += 1;
      }
      if (i < len) {
        const q = attrs.charCodeAt(i);
        if (q === 34 || q === 39) {
          i += 1;
          while (i < len && attrs.charCodeAt(i) !== q) {
            i += 1;
          }
          if (i < len) i += 1;
        } else {
          while (i < len && !isAsciiWhitespace(attrs.charCodeAt(i))) {
            i += 1;
          }
        }
      }
    }
  }
  return false;
}

const BLOCK_SEPARATOR_TAGS = new Set<string>([
  "p",
  "br",
  "div",
  "li",
  "ul",
  "ol",
  "tr",
  "td",
  "th",
  "table",
  "h1",
  "h2",
  "h3",
  "h4",
  "h5",
  "h6",
  "blockquote",
  "pre",
  "hr",
  "section",
  "article",
  "header",
  "footer",
  "dt",
  "dd",
]);

const NAMED_ENTITIES: Readonly<Record<string, string>> = {
  amp: "&",
  lt: "<",
  gt: ">",
  quot: '"',
  apos: "'",
  nbsp: " ",
  ndash: "\u2013",
  mdash: "\u2014",
  hellip: "\u2026",
  copy: "\u00A9",
  reg: "\u00AE",
  trade: "\u2122",
};

function sliceToUtf8ByteLimit(input: string, maxBytes: number): string {
  if (maxBytes <= 0) {
    return "";
  }
  if (input.length * 3 <= maxBytes) {
    return input;
  }
  let bytes = 0;
  let i = 0;
  const len = input.length;
  while (i < len) {
    const c = input.charCodeAt(i);
    let step = 1;
    let charBytes = 1;
    if (c >= 0xd800 && c <= 0xdbff && i + 1 < len) {
      const next = input.charCodeAt(i + 1);
      if (next >= 0xdc00 && next <= 0xdfff) {
        step = 2;
        charBytes = 4;
      } else {
        charBytes = 3;
      }
    } else if (c <= 0x7f) {
      charBytes = 1;
    } else if (c <= 0x7ff) {
      charBytes = 2;
    } else {
      charBytes = 3;
    }
    if (bytes + charBytes > maxBytes) {
      break;
    }
    bytes += charBytes;
    i += step;
  }
  return input.slice(0, i);
}

function decodeHtmlEntityAt(
  source: string,
  ampIndex: number,
): { decoded: string; nextIdx: number } {
  const maxEnd = Math.min(source.length, ampIndex + 12);
  let semi = -1;
  for (let k = ampIndex + 1; k < maxEnd; k++) {
    const c = source.charCodeAt(k);
    if (c === 59) {
      semi = k;
      break;
    }
    if (c === 38 || c === 60 || isAsciiWhitespace(c)) {
      break;
    }
  }
  if (semi === -1 || semi === ampIndex + 1) {
    return { decoded: "&", nextIdx: ampIndex + 1 };
  }

  const body = source.slice(ampIndex + 1, semi);
  if (body.charCodeAt(0) === 35) {
    const isHex = body.length > 1 && (body.charCodeAt(1) === 120 || body.charCodeAt(1) === 88);
    const digits = isHex ? body.slice(2) : body.slice(1);
    if (digits.length > 0 && digits.length <= 7) {
      let validDigits = true;
      for (let d = 0; d < digits.length; d++) {
        const dc = digits.charCodeAt(d);
        const ok = isHex
          ? (dc >= 48 && dc <= 57) || (dc >= 65 && dc <= 70) || (dc >= 97 && dc <= 102)
          : dc >= 48 && dc <= 57;
        if (!ok) {
          validDigits = false;
          break;
        }
      }
      if (validDigits) {
        const codePoint = Number.parseInt(digits, isHex ? 16 : 10);
        if (codePoint > 0 && codePoint <= 0x10ffff && (codePoint < 0xd800 || codePoint > 0xdfff)) {
          return { decoded: String.fromCodePoint(codePoint), nextIdx: semi + 1 };
        }
      }
    }
    return { decoded: source.slice(ampIndex, semi + 1), nextIdx: semi + 1 };
  }

  const mapped = NAMED_ENTITIES[body.toLowerCase()];
  if (mapped !== undefined) {
    return { decoded: mapped, nextIdx: semi + 1 };
  }
  return { decoded: source.slice(ampIndex, semi + 1), nextIdx: semi + 1 };
}

/**
 * Bounded O(n) single-pass plain-text extractor for inbound HTML email and search
 * indexing (Spec 02 §4.1). Caps input to 512 KiB before scanning, strips valid tags,
 * comments, DOCTYPE, CDATA, processing instructions, and raw-text blocks
 * (`script`, `style`, `noscript`, `template`, `iframe`, `svg`, `math`), preserves
 * non-tag `<` text (e.g. `Price is x<y and the rest`) without silent truncation,
 * decodes basic HTML entities, normalizes whitespace, and stops at `maxOutputChars`
 * (default 100,000).
 */
export function extractPlainText(html: string, options?: ExtractPlainTextOptions): string {
  if (typeof html !== "string" || html.length === 0) {
    return "";
  }
  const maxInputBytes = options?.maxInputBytes ?? DEFAULT_PLAIN_TEXT_MAX_INPUT_BYTES;
  const maxOutputChars = options?.maxOutputChars ?? DEFAULT_PLAIN_TEXT_MAX_OUTPUT_CHARS;
  if (maxInputBytes <= 0 || maxOutputChars <= 0) {
    return "";
  }

  const source = sliceToUtf8ByteLimit(html, maxInputBytes);
  const len = source.length;
  const out: string[] = [];
  let outLen = 0;
  let pendingSpace = false;

  const pushText = (text: string): boolean => {
    const tlen = text.length;
    let k = 0;
    while (k < tlen) {
      const cc = text.charCodeAt(k);
      if (isAsciiWhitespace(cc) || cc === 0x00a0) {
        if (outLen > 0) {
          pendingSpace = true;
        }
        k += 1;
        continue;
      }
      let unitLen = 1;
      if (cc >= 0xd800 && cc <= 0xdbff && k + 1 < tlen) {
        const next = text.charCodeAt(k + 1);
        if (next >= 0xdc00 && next <= 0xdfff) {
          unitLen = 2;
        }
      }
      const spaceLen = pendingSpace ? 1 : 0;
      if (outLen + spaceLen + unitLen > maxOutputChars) {
        return false;
      }
      if (pendingSpace) {
        out.push(" ");
        outLen += 1;
        pendingSpace = false;
      }
      out.push(unitLen === 2 ? text.slice(k, k + 2) : text.charAt(k));
      outLen += unitLen;
      k += unitLen;
    }
    return true;
  };

  const pushTextSpanWithEntities = (start: number, end: number): boolean => {
    let k = start;
    while (k < end && outLen < maxOutputChars) {
      const c = source.charCodeAt(k);
      if (c === 38) {
        const { decoded, nextIdx } = decodeHtmlEntityAt(source, k);
        if (nextIdx <= end) {
          if (!pushText(decoded)) return false;
          k = nextIdx;
          continue;
        }
      }
      if (c >= 0xd800 && c <= 0xdbff && k + 1 < end) {
        const next = source.charCodeAt(k + 1);
        if (next >= 0xdc00 && next <= 0xdfff) {
          if (!pushText(source.slice(k, k + 2))) return false;
          k += 2;
          continue;
        }
      }
      if (!pushText(source.charAt(k))) return false;
      k += 1;
    }
    return outLen < maxOutputChars;
  };

  let i = 0;
  let rawSkipTag: string | null = null;

  while (i < len && outLen < maxOutputChars) {
    if (rawSkipTag !== null) {
      const nextLt = source.indexOf("<", i);
      if (nextLt === -1) {
        break;
      }
      if (nextLt + 1 < len && source.charCodeAt(nextLt + 1) === 47) {
        let j = nextLt + 2;
        let closeName = "";
        while (
          j < len &&
          isTagNameChar(source.charCodeAt(j)) &&
          closeName.length < RAW_CLOSE_NAME_CAP
        ) {
          closeName += toAsciiLowerChar(source.charCodeAt(j), source.charAt(j));
          j += 1;
        }
        if (
          closeName === rawSkipTag &&
          j < len &&
          (source.charCodeAt(j) === 62 || isAsciiWhitespace(source.charCodeAt(j)))
        ) {
          while (j < len && source.charCodeAt(j) !== 62) {
            j += 1;
          }
          rawSkipTag = null;
          i = j < len ? j + 1 : len;
          continue;
        }
      }
      i = nextLt + 1;
      continue;
    }

    const c = source.charCodeAt(i);
    if (c === 60) {
      // HTML comment: <!-- ... -->
      if (source.startsWith("<!--", i)) {
        const endComment = source.indexOf("-->", i + 4);
        i = endComment === -1 ? len : endComment + 3;
        continue;
      }
      // CDATA: <![CDATA[ ... ]]>
      if (
        i + 9 <= len &&
        source.charCodeAt(i + 1) === 33 &&
        source.charCodeAt(i + 2) === 91 &&
        startsWithAsciiCi(source.slice(i + 3, i + 9), "cdata[")
      ) {
        const endCdata = source.indexOf("]]>", i + 9);
        i = endCdata === -1 ? len : endCdata + 3;
        continue;
      }
      // DOCTYPE / declaration (`<!...>`) or processing instruction (`<?...>`)
      const nextChar = i + 1 < len ? source.charCodeAt(i + 1) : 0;
      if (nextChar === 33 || nextChar === 63) {
        const endDecl = source.indexOf(">", i + 2);
        i = endDecl === -1 ? len : endDecl + 1;
        continue;
      }

      const isClose = nextChar === 47;
      const nameStart = isClose ? i + 2 : i + 1;
      const firstChar = nameStart < len ? source.charCodeAt(nameStart) : 0;

      if (!isAsciiAlpha(firstChar)) {
        if (!pushText("<")) break;
        i += 1;
        continue;
      }

      let j = nameStart;
      let tag = "";
      while (j < len && isTagNameChar(source.charCodeAt(j)) && tag.length < RAW_CLOSE_NAME_CAP) {
        tag += toAsciiLowerChar(source.charCodeAt(j), source.charAt(j));
        j += 1;
      }

      // Bounded linear scan (<= MAX_TAG_BYTES) to closing '>' respecting quotes.
      // Aborts cleanly on unquoted '<', tag-byte cap, or EOF without dropping text!
      const tagLimit = Math.min(len, i + 1 + MAX_TAG_BYTES);
      let quote = 0;
      let foundCloseGt = false;
      while (j < tagLimit) {
        const tc = source.charCodeAt(j);
        if (quote === 0) {
          if (tc === 62) {
            foundCloseGt = true;
            break;
          }
          if (tc === 60) {
            break;
          }
          if (tc === 34 || tc === 39) quote = tc;
        } else if (tc === quote) {
          quote = 0;
        }
        j += 1;
      }

      if (!foundCloseGt) {
        // Not a closed HTML tag (e.g., `Price is x<y and the rest`, unbalanced quotes, or tag > 4096 bytes):
        // emit literal `<` + buffered text linearly without backtracking or silent truncation!
        if (!pushText("<")) break;
        if (!pushTextSpanWithEntities(i + 1, j)) break;
        i = j;
        continue;
      }

      if (!isClose && RAW_SKIP_TAG_SET.has(tag)) {
        rawSkipTag = tag;
      } else if (BLOCK_SEPARATOR_TAGS.has(tag) && outLen > 0) {
        pendingSpace = true;
      }
      i = j + 1;
      continue;
    }

    if (c === 38) {
      const { decoded, nextIdx } = decodeHtmlEntityAt(source, i);
      if (!pushText(decoded)) break;
      i = nextIdx;
      continue;
    }

    if (c >= 0xd800 && c <= 0xdbff && i + 1 < len) {
      const next = source.charCodeAt(i + 1);
      if (next >= 0xdc00 && next <= 0xdfff) {
        if (!pushText(source.slice(i, i + 2))) break;
        i += 2;
        continue;
      }
    }

    if (!pushText(source.charAt(i))) break;
    i += 1;
  }

  return out.join("");
}
