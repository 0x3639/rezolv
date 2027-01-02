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

/** End of each raw-text element: its closing tag name directly followed by `>` or whitespace. */
const RAW_TEXT_END = new Map<string, RegExp>(
  RAW_SKIP_HTML_TAGS.map((tag) => [tag, new RegExp(`</${tag}[> \\t\\n\\f\\r]`, "gi")]),
);

const TABLE_CELL_TAGS = new Set(["td", "th"]);
const BLOCK_TAGS = new Set(
  (
    "p br div li ul ol tr td th table h1 h2 h3 h4 h5 h6 blockquote pre hr section article " +
    "header footer dt dd"
  ).split(" "),
);

const HTML_ESCAPES: Readonly<Record<string, string>> = {
  "&": "&amp;",
  "<": "&lt;",
  ">": "&gt;",
  '"': "&quot;",
  "'": "&#39;",
};

/** The only names the verified kernel knows; all but `nbsp` stand for markup characters. */
const KERNEL_ENTITIES = new Map([
  ["amp", "&"],
  ["lt", "<"],
  ["gt", ">"],
  ["quot", '"'],
  ["apos", "'"],
  ["nbsp", "\u00A0"],
]);

/**
 * The other HTML 4 named entities, as runs of consecutive code points. Every one is a non-ASCII
 * character, so decoding them can never produce markup, a URL scheme or another entity.
 */
const TEXT_ENTITIES = new Map(
  (
    [
      [161, "iexcl cent pound curren yen brvbar sect uml copy ordf laquo not shy reg macr deg"],
      [177, "plusmn sup2 sup3 acute micro para middot cedil sup1 ordm raquo frac14 frac12 frac34"],
      [191, "iquest Agrave Aacute Acirc Atilde Auml Aring AElig Ccedil Egrave Eacute Ecirc Euml"],
      [204, "Igrave Iacute Icirc Iuml ETH Ntilde Ograve Oacute Ocirc Otilde Ouml times Oslash"],
      [217, "Ugrave Uacute Ucirc Uuml Yacute THORN szlig agrave aacute acirc atilde auml aring"],
      [230, "aelig ccedil egrave eacute ecirc euml igrave iacute icirc iuml eth ntilde ograve"],
      [243, "oacute ocirc otilde ouml divide oslash ugrave uacute ucirc uuml yacute thorn yuml"],
      [338, "OElig oelig"],
      [352, "Scaron scaron"],
      [376, "Yuml"],
      [402, "fnof"],
      [710, "circ"],
      [732, "tilde"],
      [913, "Alpha Beta Gamma Delta Epsilon Zeta Eta Theta Iota Kappa Lambda Mu Nu Xi Omicron"],
      [928, "Pi Rho"],
      [931, "Sigma Tau Upsilon Phi Chi Psi Omega"],
      [945, "alpha beta gamma delta epsilon zeta eta theta iota kappa lambda mu nu xi omicron"],
      [960, "pi rho sigmaf sigma tau upsilon phi chi psi omega"],
      [977, "thetasym upsih"],
      [982, "piv"],
      [8194, "ensp emsp"],
      [8201, "thinsp"],
      [8204, "zwnj zwj lrm rlm"],
      [8211, "ndash mdash"],
      [8216, "lsquo rsquo sbquo"],
      [8220, "ldquo rdquo bdquo"],
      [8224, "dagger Dagger bull"],
      [8230, "hellip"],
      [8240, "permil"],
      [8242, "prime Prime"],
      [8249, "lsaquo rsaquo"],
      [8254, "oline"],
      [8260, "frasl"],
      [8364, "euro"],
      [8465, "image"],
      [8472, "weierp"],
      [8476, "real"],
      [8482, "trade"],
      [8501, "alefsym"],
      [8592, "larr uarr rarr darr harr"],
      [8629, "crarr"],
      [8656, "lArr uArr rArr dArr hArr"],
      [8704, "forall"],
      [8706, "part exist"],
      [8709, "empty"],
      [8711, "nabla isin notin"],
      [8715, "ni"],
      [8719, "prod"],
      [8721, "sum minus"],
      [8727, "lowast"],
      [8730, "radic"],
      [8733, "prop infin"],
      [8736, "ang"],
      [8743, "and or cap cup int"],
      [8756, "there4"],
      [8764, "sim"],
      [8773, "cong"],
      [8776, "asymp"],
      [8800, "ne equiv"],
      [8804, "le ge"],
      [8834, "sub sup nsub"],
      [8838, "sube supe"],
      [8853, "oplus"],
      [8855, "otimes"],
      [8869, "perp"],
      [8901, "sdot"],
      [8968, "lceil rceil lfloor rfloor"],
      [9674, "loz"],
      [9824, "spades"],
      [9827, "clubs"],
      [9829, "hearts diams"],
      [10216, "lang rang"],
    ] as const
  ).flatMap(([first, names]) =>
    names.split(" ").map((name, i) => [name, String.fromCodePoint(first + i)] as const),
  ),
);

/** A complete character reference; its body is capped at 10 characters like the verified kernel. */
const ENTITY = /&([A-Za-z0-9#]{1,10});/g;

/**
 * Matches Bend 2.0.40 `decode_entity_body`: the six kernel names (lowercase) and bounded numeric
 * references (`#[0-9]{1,7}`, `#[xX][0-9a-fA-F]{1,6}`) yielding a Unicode scalar other than NUL.
 */
function decodeKernelEntity(body: string): string | undefined {
  const numeric = /^#(?:([0-9]{1,7})|[xX]([0-9a-fA-F]{1,6}))$/.exec(body);
  if (numeric === null) {
    return KERNEL_ENTITIES.get(body);
  }
  const cp = numeric[1] === undefined ? Number.parseInt(numeric[2]!, 16) : Number(numeric[1]);
  const isScalar = cp >= 1 && cp <= 0x10ffff && (cp < 0xd800 || cp > 0xdfff);
  return isScalar ? String.fromCodePoint(cp) : undefined;
}

/** UTF-8 size of a well-formed string. */
function utf8ByteLength(text: string): number {
  let bytes = text.length;
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c >= 0x80) {
      // A surrogate pair is 4 bytes, so each half counts 2.
      bytes += c < 0x800 || (c >= 0xd800 && c <= 0xdfff) ? 1 : 2;
    }
  }
  return bytes;
}

/**
 * Matches `Sanitizer.bend` `normalize_href_uri`: single-pass entity decode, then removal of ASCII
 * control characters anywhere and of leading spaces (browsers ignore both in front of a scheme).
 */
function normalizeHrefUri(rawUri: string): string {
  return rawUri
    .toWellFormed()
    .replace(ENTITY, (entity, body: string) => decodeKernelEntity(body) ?? entity)
    .replace(/[^ -~\u0080-\uffff]/g, "")
    .replace(/^ +/, "");
}

const SAFE_SCHEME = /^(?:https?|mailto):/i;

/** Scheme allow-list after normalization, isomorphic with `Sanitizer.bend` `is_safe_href_str`. */
export function isSafeHref(href: string): boolean {
  return SAFE_SCHEME.test(normalizeHrefUri(href));
}

/**
 * Escapes `&`, `<`, `>`, `"`, `'` into HTML entities and replaces lone UTF-16
 * surrogates with U+FFFD. 100% isomorphic with `Sanitizer.bend` `escape_plain_text`.
 */
export function escapePlainText(input: string): string {
  return input.toWellFormed().replace(/[&<>"']/g, (ch) => HTML_ESCAPES[ch]!);
}

/** Escapes text that is already HTML: references the kernel can decode are kept verbatim. */
function escapeTextKeepingEntities(text: string): string {
  return text.replace(/&(?:([A-Za-z0-9#]{1,10});)?|[<>"']/g, (token, body?: string) => {
    if (body === undefined) {
      return HTML_ESCAPES[token]!;
    }
    return decodeKernelEntity(body) === undefined ? `&amp;${body};` : token;
  });
}

/** Value of the first `href` attribute; like the kernel, a name only counts right before `=`. */
function extractHref(attrs: string): string | null {
  let i = 0;
  while (i < attrs.length) {
    const nameStart = i;
    while (/[\w-]/.test(attrs.charAt(i))) i += 1;
    const name = attrs.slice(nameStart, i).toLowerCase();
    if (attrs.charAt(i) !== "=") {
      i += 1;
      continue;
    }
    i += 1;
    while (/[ \t\n\f\r]/.test(attrs.charAt(i))) i += 1;
    const quote = /["']/.test(attrs.charAt(i)) ? attrs.charAt(i) : "";
    const valueStart = i + quote.length;
    const length = attrs.slice(valueStart).search(quote || /[ \t\n\f\r]/);
    if (length === -1 && quote) {
      return null;
    }
    const valueEnd = length === -1 ? attrs.length : valueStart + length;
    if (name === "href") {
      return attrs.slice(valueStart, valueEnd);
    }
    i = valueEnd + 1;
  }
  return null;
}

/** `null` when the rebuilt tag would exceed the tag cap and so not survive a second pass. */
function buildAnchorOpen(attrs: string): string | null {
  const uri = normalizeHrefUri(extractHref(attrs) ?? "");
  if (!SAFE_SCHEME.test(uri)) {
    return "<a>";
  }
  const open = `<a href="${escapePlainText(uri)}" rel="noopener noreferrer" target="_blank">`;
  return utf8ByteLength(open) > MAX_TAG_BYTES ? null : open;
}

type HtmlToken =
  | { readonly text: string }
  | {
      readonly text?: undefined;
      readonly name: string;
      readonly isClose: boolean;
      readonly attrs: string;
    };

/** Index after the comment, CDATA section, DOCTYPE or processing instruction opening at `lt`. */
function skipDeclaration(html: string, lt: number): number {
  let closer = ">";
  let bodyStart = lt + 2;
  if (html.startsWith("<!--", lt)) {
    closer = "-->";
    bodyStart = lt + 4;
  } else if (html.slice(lt, lt + 9).toLowerCase() === "<![cdata[") {
    closer = "]]>";
    bodyStart = lt + 9;
  }
  const end = html.indexOf(closer, bodyStart);
  return end === -1 ? html.length : end + closer.length;
}

/** Index after the closing tag of the raw-text element whose content starts at `from`. */
function skipRawText(html: string, from: number, closing: RegExp): number {
  closing.lastIndex = from;
  const end = closing.test(html) ? html.indexOf(">", closing.lastIndex - 1) : -1;
  return end === -1 ? html.length : end + 1;
}

/**
 * Splits HTML into text and complete tags in one linear pass (never rescans, so no ReDoS).
 * Comments, declarations and raw-text elements are swallowed. A `<` that opens no tag, and a tag
 * that is unclosed or longer than `MAX_TAG_BYTES` characters, come back as text, so that
 * `Price is x<y and the rest` loses nothing.
 */
function* tokenizeHtml(input: string): Generator<HtmlToken> {
  const html = input.toWellFormed();
  let i = 0;
  while (i < html.length) {
    const lt = html.indexOf("<", i);
    if (lt !== i) {
      yield { text: html.slice(i, lt === -1 ? html.length : lt) };
      if (lt === -1) {
        return;
      }
    }

    const next = html.charAt(lt + 1);
    if (next === "!" || next === "?") {
      i = skipDeclaration(html, lt);
      continue;
    }
    if (!/[A-Za-z/]/.test(next)) {
      yield { text: "<" };
      i = lt + 1;
      continue;
    }

    let end = lt + 1;
    let quote = 0;
    for (let chars = 0; end < html.length; chars++) {
      const c = html.charCodeAt(end);
      if ((quote === 0 && (c === 60 || c === 62)) || chars === MAX_TAG_BYTES) {
        break;
      }
      if (quote !== 0) {
        if (c === quote) quote = 0;
      } else if (c === 34 || c === 39) {
        quote = c;
      }
      end += c >= 0xd800 && c <= 0xdbff ? 2 : 1;
    }

    if (quote !== 0 || html.charAt(end) !== ">") {
      // A "<" where the cap cut a quoted value is still part of that value, not a new tag.
      i = quote !== 0 && html.charAt(end) === "<" ? end + 1 : end;
      yield { text: html.slice(lt, i) };
      continue;
    }

    const body = html.slice(lt + 1, end);
    const isClose = next === "/";
    const head = /^\/?[A-Za-z0-9]*/.exec(body)![0];
    const name = head.slice(isClose ? 1 : 0).toLowerCase();
    const rawTextEnd = isClose ? undefined : RAW_TEXT_END.get(name);
    if (rawTextEnd !== undefined) {
      i = skipRawText(html, end + 1, rawTextEnd);
      continue;
    }
    yield { name, isClose, attrs: body.slice(head.length) };
    i = end + 1;
  }
}

/**
 * O(n) HTML allow-list sanitizer, byte-for-byte isomorphic with `formal/net_html/Sanitizer.bend`
 * (`sanitize_html_str` / `sanitize_html_str_with_cap`) while `separateBlocks` is off. Exported
 * for `tests/formal-differential`; everything else uses `sanitizeHtml`.
 *
 * Enforces:
 * - 14 allowed tags, 7 raw-text skip tags (`script/style/noscript/template/iframe/svg/math`),
 * - Open-tag LIFO stack (max depth 32, stray closing tags dropped, EOF LIFO auto-close),
 * - UTF-8 byte output cap (`maxOutput`, default 131,072 bytes) reserving exact closing-tag bytes,
 * - 4,096-char tag cap with `&lt;` + entity-preserving text fallback on unclosed/malformed `<`,
 * - Stripping of HTML comments (`<!-- ... -->`), `<!DOCTYPE ...>`, `<![CDATA[...]]>`, and `<? ... ?>`,
 * - Entity preservation in text and single-pass entity decoding in `a[href]` (idempotent).
 *
 * `separateBlocks` only ever adds a literal `<br>` or space where a dropped block tag stood
 * between two pieces of content, so it cannot let anything else through.
 */
export function scanAllowedHtml(
  input: string,
  maxOutput: number = DEFAULT_MAX_OUTPUT_BYTES,
  separateBlocks = false,
): string {
  if (!Number.isInteger(maxOutput) || maxOutput < 0 || maxOutput > 0xffff_ffff) {
    throw new ValidationError("sanitizeHtml maxOutput must be an integer in 0..4294967295.");
  }

  const out: string[] = [];
  const openTags: string[] = [];
  /** Bytes emitted plus bytes reserved for closing every open tag. */
  let usedBytes = 0;
  let separator = "";
  let lineHasContent = false;

  const emit = (chunk: string, reservedBytes = 0): boolean => {
    const total = usedBytes + utf8ByteLength(chunk) + reservedBytes;
    if (total > maxOutput) {
      return false;
    }
    out.push(chunk);
    usedBytes = total;
    return true;
  };

  const emitText = (text: string): void => {
    const escaped = escapeTextKeepingEntities(text);
    if (usedBytes === maxOutput || emit(escaped)) {
      return;
    }
    // The budget ends inside this text: fill it character by character, like the kernel does.
    for (const [unit] of escaped.matchAll(/&[^;]+;|[^]/gu)) {
      emit(unit);
    }
  };

  const emitSeparator = (): void => {
    if (separator !== "") {
      emit(separator);
      separator = "";
    }
  };

  for (const token of tokenizeHtml(input)) {
    if (token.text !== undefined) {
      if (/[^ \t\n\f\r]/.test(token.text)) {
        emitSeparator();
        lineHasContent = true;
      }
      emitText(token.text);
      continue;
    }

    const { name, isClose, attrs } = token;
    const isBlock = BLOCK_TAGS.has(name);
    if (!ALLOWED_TAG_SET.has(name)) {
      if (separateBlocks && isBlock && lineHasContent) {
        separator = TABLE_CELL_TAGS.has(name) ? separator || " " : "<br>";
      }
      continue;
    }
    if (name === "br" || !(isBlock || isClose)) {
      emitSeparator();
    }
    if (isBlock) {
      separator = "";
      lineHasContent = false;
    }

    if (isClose) {
      if (openTags.at(-1) === name) {
        openTags.pop();
        out.push(`</${name}>`);
      }
    } else if (name === "br") {
      emit("<br>");
    } else {
      const open = name === "a" ? buildAnchorOpen(attrs) : `<${name}>`;
      const closeBytes = name.length + 3;
      if (open !== null && openTags.length < MAX_NESTING_DEPTH && emit(open, closeBytes)) {
        openTags.push(name);
      }
    }
  }

  for (const name of openTags.reverse()) {
    out.push(`</${name}>`);
  }
  return out.join("");
}

/**
 * Sanitizes rich text to the allow-list. Named entities the verified scanner does not know
 * (`&eacute;`, `&rsquo;`, `&euro;`, ...) are decoded to their character before it runs: it would
 * escape their `&` and show them literally. `&amp;eacute;` stays double-encoded, because the
 * single left-to-right pass consumes `&amp;` first.
 */
export function sanitizeHtml(input: string, maxOutput: number = DEFAULT_MAX_OUTPUT_BYTES): string {
  const decoded = input.replace(
    ENTITY,
    (entity, name: string) => TEXT_ENTITIES.get(name) ?? entity,
  );
  return scanAllowedHtml(decoded, maxOutput, true);
}

/**
 * Bounded O(n) plain-text extractor for inbound HTML email and search indexing (Spec 02 §4.1).
 * Caps input to 512 KiB before scanning, drops everything `tokenizeHtml` treats as markup, puts a
 * space where a block element starts or ends, decodes entities once, collapses whitespace, and
 * stops at `maxOutputChars` (default 100,000) without splitting a surrogate pair.
 */
export function extractPlainText(html: string, options?: ExtractPlainTextOptions): string {
  const maxInputBytes = options?.maxInputBytes ?? DEFAULT_PLAIN_TEXT_MAX_INPUT_BYTES;
  const maxOutputChars = options?.maxOutputChars ?? DEFAULT_PLAIN_TEXT_MAX_OUTPUT_CHARS;
  if (typeof html !== "string" || maxInputBytes <= 0 || maxOutputChars <= 0) {
    return "";
  }

  // `encodeInto` stops before the first character that no longer fits.
  const source =
    html.length * 3 <= maxInputBytes
      ? html
      : html.slice(0, new TextEncoder().encodeInto(html, new Uint8Array(maxInputBytes)).read);

  let text = "";
  for (const token of tokenizeHtml(source)) {
    if (token.text === undefined) {
      text += BLOCK_TAGS.has(token.name) ? " " : "";
      continue;
    }
    text += token.text.replace(ENTITY, (entity, body: string) => {
      const lower = body.toLowerCase();
      return (
        TEXT_ENTITIES.get(body) ??
        decodeKernelEntity(lower) ??
        // Mail generators also write `&COPY;` or `&NDASH;`.
        TEXT_ENTITIES.get(lower) ??
        entity
      );
    });
  }

  const collapsed = text.replace(/[ \t\n\f\r\u00A0]+/g, " ").replace(/^ /, "");
  return collapsed
    .slice(0, maxOutputChars)
    .replace(/[\uD800-\uDBFF]$/, "")
    .replace(/ $/, "");
}
