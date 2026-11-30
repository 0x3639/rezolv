// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import fc from "fast-check";
import { describe, expect, it } from "vitest";
import sanitizerOracle from "../../.bend-oracle/sanitizer.mjs";
import {
  addExternalLinkAttrs,
  ALLOWED_HTML_TAGS,
  DEFAULT_MAX_OUTPUT_BYTES,
  escapePlainText,
  extractPlainText,
  isSafeHref,
  MAX_NESTING_DEPTH,
  MAX_TAG_BYTES,
  RAW_SKIP_HTML_TAGS,
  renderArticle,
  sanitizeHtml,
} from "../../src/core/html-sanitizer";
import { ValidationError } from "../../src/shared/errors";

const UNKNOWN_TAGS = [
  "div",
  "span",
  "img",
  "form",
  "input",
  "object",
  "embed",
  "link",
  "meta",
  "base",
  "video",
  "audio",
  "table",
  "tr",
  "td",
  "h1",
  "marquee",
  "details",
] as const;

const ALL_SAMPLE_TAGS = [...ALLOWED_HTML_TAGS, ...RAW_SKIP_HTML_TAGS, ...UNKNOWN_TAGS] as const;

const ATTR_NAMES = [
  "href",
  "HREF",
  "Href",
  "data-href",
  "my_href",
  "href2",
  "onclick",
  "onerror",
  "onload",
  "style",
  "class",
  "id",
  "title",
  "rel",
  "target",
  "src",
  "srcdoc",
] as const;

const URI_SCHEMES = [
  "https://",
  "HTTPS://",
  "http://",
  "HtTp://",
  "mailto:",
  "MAILTO:",
  "javascript:",
  "JaVaScRiPt:",
  "vbscript:",
  "VbScRiPt:",
  "data:",
  "DATA:",
  "file://",
  "ftp://",
  "blob:",
  "//",
  "/",
  "#",
  "",
] as const;

const CONTROL_AND_WS_PREFIXES = [
  "",
  " ",
  "  ",
  "\t",
  "\n",
  "\r",
  "\f",
  "\x00",
  "\x01",
  "\x07",
  "\x0b",
  "\x1f",
  "\x7f",
  "\x00\t\n\r\x1f ",
  " \t\x00\x7f\x0c",
] as const;

const HTML_ENTITIES = [
  "&amp;",
  "&lt;",
  "&gt;",
  "&quot;",
  "&apos;",
  "&#39;",
  "&#x6a;",
  "&#106;",
  "&#x00006A;",
  "&nbsp;",
  "&invalid;",
  "&",
] as const;

const UNICODE_SAMPLES = [
  "a",
  "Z",
  "0",
  " ",
  "<",
  ">",
  '"',
  "'",
  "&",
  "/",
  "=",
  "\t",
  "\n",
  "\r",
  "\x00",
  "\x1f",
  "\x7f",
  "é",
  "É",
  "ß",
  "İ",
  "ü",
  "中",
  "文",
  "🔥",
  "🧪",
  "א",
  "\uD800",
  "\uDC00",
] as const;

const FC_SEED = process.env.FC_SEED ? Number.parseInt(process.env.FC_SEED, 10) : undefined;

function fcParams(numRuns: number): fc.Parameters<unknown> {
  return FC_SEED !== undefined && Number.isFinite(FC_SEED)
    ? { numRuns, seed: FC_SEED }
    : { numRuns };
}

/**
 * Independent tag-balance verifier for sanitized HTML output: asserts that every
 * emitted non-void tag is strictly LIFO-balanced with depth <= MAX_NESTING_DEPTH
 * and zero stray or mismatched closing tags.
 */
function assertBalancedSafeTags(html: string): void {
  const openStack: string[] = [];
  const tagRegex = /<(\/?)([a-z0-9]+)(?:\s[^>]*)?>/g;
  let match: RegExpExecArray | null;
  while ((match = tagRegex.exec(html)) !== null) {
    const isClose = match[1] === "/";
    const name = match[2] as string;
    if (name === "br") {
      expect(isClose).toBe(false);
      continue;
    }
    if (!isClose) {
      openStack.push(name);
      expect(openStack.length).toBeLessThanOrEqual(MAX_NESTING_DEPTH);
    } else {
      expect(openStack.pop()).toBe(name);
    }
  }
  expect(openStack).toEqual([]);
}

function randomCase(tag: string, upperFlags: number): string {
  let out = "";
  for (let i = 0; i < tag.length; i++) {
    const ch = tag.charAt(i);
    out += (upperFlags >>> (i % 16)) & 1 ? ch.toUpperCase() : ch;
  }
  return out;
}

const uriArb = fc
  .tuple(
    fc.constantFrom(...CONTROL_AND_WS_PREFIXES),
    fc.constantFrom(...URI_SCHEMES),
    fc.array(
      fc.constantFrom(
        "rezolv.help/tickets/1?a=1&b=2#top",
        "rezolv.help/tickets/1?a=1&amp;b=2",
        "alert(1)",
        "msgbox(1)",
        "text/html,<script>alert(1)</script>",
        "support@rezolv.help",
        "example.com/a'b\"c<d>e",
        "path/with/🔥/ü",
        "evil.test",
        "",
      ),
      { minLength: 0, maxLength: 2 },
    ),
  )
  .map(([prefix, scheme, tail]) => `${prefix}${scheme}${tail.join("")}`);

const attrArb = fc
  .tuple(
    fc.constantFrom(" ", "  ", "\t", "\n", "/"),
    fc.constantFrom(...ATTR_NAMES),
    fc.constantFrom("", " ", "\t"),
    fc.constantFrom("=", " = ", ""),
    fc.constantFrom('"', "'", ""),
    fc.oneof(
      uriArb,
      fc.constantFrom(
        "alert(1)",
        "1>2",
        'a"b',
        "a'b",
        "foo bar",
        "https://rezolv.help",
        "javascript:void(0)",
        "",
      ),
    ),
  )
  .map(([lead, name, preEq, eq, quote, val]) => {
    if (eq === "") {
      return `${lead}${name}`;
    }
    if (quote === "") {
      return `${lead}${name}${preEq}${eq}${val.replace(/[\s>]/g, "")}`;
    }
    return `${lead}${name}${preEq}${eq}${quote}${val}${quote}`;
  });

const htmlFragmentArb: fc.Arbitrary<string> = fc.oneof(
  fc
    .tuple(
      fc.constantFrom(...ALL_SAMPLE_TAGS),
      fc.integer({ min: 0, max: 0xffff }),
      fc.array(attrArb, { minLength: 0, maxLength: 3 }),
      fc.constantFrom(">", "/>", " >", ""),
    )
    .map(([tag, mask, attrs, end]) => `<${randomCase(tag, mask)}${attrs.join("")}${end}`),

  fc
    .tuple(
      fc.constantFrom(...ALL_SAMPLE_TAGS),
      fc.integer({ min: 0, max: 0xffff }),
      fc.constantFrom("", " ", "   foo='bar'"),
      fc.constantFrom(">", ""),
    )
    .map(([tag, mask, extra, end]) => `</${randomCase(tag, mask)}${extra}${end}`),

  fc
    .tuple(
      fc.constantFrom(...RAW_SKIP_HTML_TAGS),
      fc.integer({ min: 0, max: 0xffff }),
      fc.constantFrom("", ' type="text/javascript"', ' data-gt="a>b"'),
      fc.constantFrom(
        "alert(1)",
        "<b>not emitted</b>",
        "</style>still raw",
        "<<</scrip>x",
        "body{color:red}",
      ),
      fc.boolean(),
      fc.constantFrom("", "  "),
    )
    .map(([raw, mask, attrs, body, closed, closeWs]) =>
      closed
        ? `<${randomCase(raw, mask)}${attrs}>${body}</${randomCase(raw, mask ^ 0x55)}${closeWs}>`
        : `<${randomCase(raw, mask)}${attrs}>${body}`,
    ),

  fc.constantFrom(
    "<",
    "<<",
    "<<<",
    "<>",
    "</>",
    "<123>",
    "< p>",
    "Price is x<y and the rest",
    "<!DOCTYPE html>",
    "<!-- hidden comment -->",
    "<![CDATA[raw cdata]]>",
    "<?xml version='1.0'?>",
    "<a href>",
    "<a href=>",
    '<a href="https://rezolv.help?a=1&amp;b=2">',
    '<a href="https://rezolv.help" href="javascript:alert(1)">',
    '<a href="javascript:alert(1)" href="https://rezolv.help">',
    '<a data-href="https://rezolv.help">',
    "</blockquote></li></ul>",
    "1 < 2 && 3 > 2",
    "\"quoted\" & 'single'",
    "héllo 世界 🔥",
    "\uD800lone\uDC00",
  ),

  fc.constantFrom(...HTML_ENTITIES),

  fc
    .array(fc.constantFrom(...UNICODE_SAMPLES), { minLength: 1, maxLength: 8 })
    .map((cs) => cs.join("")),
);

const structuredHtmlArb = fc
  .array(htmlFragmentArb, { minLength: 0, maxLength: 8 })
  .map((parts) => parts.join(""));

describe("Tier 2 Formal Differential Verification — HTML Sanitizer vs Bend 2 Oracle", () => {
  it("matches .bend-oracle/sanitizer.mjs byte-for-byte on curated OWASP, XSS, stack/budget, entity & comment corpus", () => {
    expect(DEFAULT_MAX_OUTPUT_BYTES).toBe(131_072);
    expect(MAX_TAG_BYTES).toBe(4_096);
    expect(MAX_NESTING_DEPTH).toBe(32);

    // Explicit Review Gate #2 blocking invariants (G2-B1 & G2-B2)
    expect(sanitizeHtml("Price is x<y and the rest")).toBe("Price is x&lt;y and the rest");
    expect(sanitizeHtml("<p>Tom &amp; Jerry&nbsp;</p>")).toBe("<p>Tom &amp; Jerry&nbsp;</p>");
    expect(sanitizeHtml("<p>a &lt; b</p>")).toBe("<p>a &lt; b</p>");
    expect(sanitizeHtml('<a href="https://example.com?a=1&amp;b=2">ok</a>')).toBe(
      '<a href="https://example.com?a=1&amp;b=2" rel="noopener noreferrer" target="_blank">ok</a>',
    );
    expect(sanitizeHtml("</blockquote></li></ul>")).toBe("");
    expect(sanitizeHtml("<p><b>unclosed")).toBe("<p><b>unclosed</b></p>");
    expect(sanitizeHtml("<!-- secret --><!DOCTYPE html><![CDATA[hidden]]><?pi x?><p>ok</p>")).toBe(
      "<p>ok</p>",
    );
    expect(sanitizeHtml(`${"<b>".repeat(40)}deep`)).toBe(
      `${"<b>".repeat(32)}deep${"</b>".repeat(32)}`,
    );

    // Tag buffer > 4,096 bytes aborts cleanly with &lt; fallback instead of truncating remaining text
    const overCapTag = `<p data-x="${"z".repeat(4_100)}">tail</p>`;
    const overCapOut = sanitizeHtml(overCapTag);
    expect(overCapOut).toBe(sanitizerOracle.sanitize_html_str(overCapTag));
    expect(overCapOut.startsWith("&lt;p data-x=")).toBe(true);
    expect(overCapOut).toContain("tail");

    // G2-B2 Re-Check: near-4,096B anchor idempotency (href expansion must never exceed MAX_TAG_BYTES on re-parse)
    const longAnchorCases: readonly string[] = [
      `<a href="https://e.test/${"a".repeat(4_028)}">keep-exact</a>`,
      `<a href="https://e.test/${"a".repeat(4_029)}">drop-exact</a>`,
      `<a href="https://e.test/${"a".repeat(4_040)}">link</a>`,
      `<a href="https://e.test/${"'".repeat(900)}">apos</a>`,
      `<a href="https://e.test/${"&".repeat(800)}">amp-800</a>`,
      `<a href="https://e.test/${"&".repeat(810)}">amp-810</a>`,
      `<a href="https://e.test/${'"'.repeat(700)}">quot</a>`,
      `<a href="https://e.test/${"🔥".repeat(1_005)}">emoji-keep</a>`,
      `<a href="https://e.test/${"🔥".repeat(1_010)}">emoji-drop</a>`,
      `<a href="${" ".repeat(4_000)}https://e.test/ok">leading-spaces</a>`,
    ];
    for (const anchorHtml of longAnchorCases) {
      const actual = sanitizeHtml(anchorHtml);
      const expected = sanitizerOracle.sanitize_html_str(anchorHtml);
      expect(actual).toBe(expected);
      expect(sanitizeHtml(actual)).toBe(actual);
      assertBalancedSafeTags(actual);
    }
    expect(sanitizeHtml(`<a href="https://e.test/${"a".repeat(4_040)}">link</a>`)).toBe("link");

    // G2 Re-Check: extractPlainText never splits a UTF-16 surrogate pair at maxOutputChars
    expect(extractPlainText("a🔥", { maxOutputChars: 2 })).toBe("a");
    expect(extractPlainText("a🔥", { maxOutputChars: 3 })).toBe("a🔥");

    // Invalid maxOutput fails closed
    expect(() => sanitizeHtml("<p>ok</p>", -1)).toThrow(ValidationError);
    expect(() => sanitizeHtml("<p>ok</p>", 1.5)).toThrow(ValidationError);
    expect(() => sanitizeHtml("<p>ok</p>", Number.NaN)).toThrow(ValidationError);

    const corpus: readonly string[] = [
      "",
      "hello world",
      "1 < 2 & 3 > 1 \"quoted\" 'apos'",
      "Price is x<y and the rest",
      "<",
      "<<",
      "<<<p>hi</p>",
      "a < b < c",
      "<>",
      "</>",
      "<123>num</123>",
      "<br>",
      "<BR>",
      "<br/>",
      "<br class='x'>",
      "</br>",
      "</br extra>",
      "</blockquote></li></ul>",
      "<!-- comment -->text<!-- unclosed",
      "<!DOCTYPE html><p>body</p>",
      "<![CDATA[raw]]><p>after</p>",
      '<?xml version="1.0"?><p>pi</p>',
      ...ALLOWED_HTML_TAGS.map((t) => `<${t} onclick="alert(1)" class="x">text</${t}>`),
      ...RAW_SKIP_HTML_TAGS.map((t) => `before<${t} x="1>2"><b>secret</b>alert(1)</${t}>after`),
      ...RAW_SKIP_HTML_TAGS.map((t) => `before<${t}>unclosed payload`),
      "<SCRIPT>var x = '</style>'; <<</scrip> alert(1)</script   attr='x'>safe",
      '<a href="https://rezolv.help/tickets?id=1&v=2">link</a>',
      '<a href="https://rezolv.help/tickets?id=1&amp;v=2">idempotent-link</a>',
      "<a href='http://rezolv.help'>single</a>",
      "<a href=mailto:support@rezolv.help>mail</a>",
      '<a href="  \t\n\r\x00\x1fHtTpS://rezolv.help">ctrl-ws-ok</a>',
      '<a href="javascript:alert(1)">xss</a>',
      '<a href="  \x00\t\n\x0b\x1fJaVaScRiPt:alert(1)">ctrl-js</a>',
      '<a href="vbscript:msgbox(1)">vbs</a>',
      '<a href="data:text/html,<script>alert(1)</script>">data</a>',
      '<a href="&#x6A;avascript:alert(1)">entity-js</a>',
      '<a href="&#106;&#97;vascript:alert(1)">dec-entity-js</a>',
      '<a data-href="https://rezolv.help">not-href</a>',
      '<a href="https://first.test" href="https://second.test">first-wins</a>',
      '<a href="javascript:evil()" href="https://second.test">first-unsafe-wins</a>',
      '<a title="x>y" href = "https://rezolv.help">gt-in-attr</a>',
      '<a href="https://rezolv.help',
      "<a href=>empty</a>",
      `<a href="https://rezolv.help/${"a".repeat(2500)}">under-4096-tag-cap</a>`,
      `<${"a".repeat(30)}>over-24-tag-cap</${"a".repeat(30)}>`,
      `<a ${"x".repeat(30)}="1" href="https://rezolv.help">over-24-attr-cap</a>`,
      `${"<b>".repeat(64)}deep${"</b>".repeat(64)}`,
      "Unicode: café É ß İ 日本語 🔥 👨‍👩‍👧‍👦",
      "Lone surrogates: \uD800 mid \uDC00 pair \uDC00\uD800 end \uD800",
      '<p title="a>b">kept</p><img src=x onerror=alert(1)>',
    ];

    for (const input of corpus) {
      const actual = sanitizeHtml(input);
      const expected = sanitizerOracle.sanitize_html_str(input);
      expect(actual, `sanitizeHtml mismatch for ${JSON.stringify(input)}`).toBe(expected);

      // Idempotence: sanitizeHtml(sanitizeHtml(x)) === sanitizeHtml(x)
      expect(sanitizeHtml(actual), `idempotence mismatch for ${JSON.stringify(input)}`).toBe(
        actual,
      );
      expect(addExternalLinkAttrs(actual)).toBe(actual);

      // Output must never emit raw-text skip tags or dangerous protocols inside anchor href
      expect(actual.toLowerCase()).not.toMatch(
        /<(?:script|style|noscript|template|iframe|svg|math)\b/,
      );
      expect(actual.toLowerCase()).not.toContain('href="javascript:');
      expect(actual.toLowerCase()).not.toContain('href="vbscript:');
      expect(actual.toLowerCase()).not.toContain('href="data:');
    }
  });

  it("matches .bend-oracle/sanitizer.mjs across 5,000 structured HTML/XSS/attribute/entity/raw-text fast-check inputs and is idempotent", () => {
    fc.assert(
      fc.property(structuredHtmlArb, (html) => {
        const actual = sanitizeHtml(html);
        const expected = sanitizerOracle.sanitize_html_str(html);
        expect(actual).toBe(expected);
        expect(sanitizeHtml(actual)).toBe(actual);
        expect(addExternalLinkAttrs(actual)).toBe(actual);
        assertBalancedSafeTags(actual);
      }),
      fcParams(5_000),
    );
  });

  it("matches .bend-oracle/sanitizer.mjs and stays idempotent on near-4,096B anchor fast-check fuzz inputs", () => {
    const nearCapAnchorArb = fc
      .tuple(
        fc.integer({ min: 0, max: 30 }),
        fc.constantFrom("a", "'", "&", '"', "🔥"),
        fc.integer({ min: 650, max: 4_060 }),
      )
      .map(([leadSpaces, ch, count]) => {
        const cappedCount =
          ch === "🔥" ? Math.min(count, 1_050) : ch === "a" ? count : Math.min(count, 950);
        return `<a href="${" ".repeat(leadSpaces)}https://e.test/${ch.repeat(cappedCount)}">link</a>`;
      });

    fc.assert(
      fc.property(nearCapAnchorArb, (anchorHtml) => {
        const actual = sanitizeHtml(anchorHtml);
        const expected = sanitizerOracle.sanitize_html_str(anchorHtml);
        expect(actual).toBe(expected);
        expect(sanitizeHtml(actual)).toBe(actual);
        assertBalancedSafeTags(actual);
      }),
      fcParams(150),
    );
  });

  it("matches .bend-oracle/sanitizer.mjs sanitize_html_str_with_cap across 500 tight UTF-8 output budgets (0..128 bytes)", () => {
    fc.assert(
      fc.property(structuredHtmlArb, fc.integer({ min: 0, max: 128 }), (html, cap) => {
        const actual = sanitizeHtml(html, cap);
        const expected = sanitizerOracle.sanitize_html_str_with_cap(html, cap);
        expect(actual).toBe(expected);
        expect(Buffer.byteLength(actual, "utf8")).toBeLessThanOrEqual(cap);
        assertBalancedSafeTags(actual);
      }),
      fcParams(500),
    );
  });

  it("matches .bend-oracle/sanitizer.mjs across 2,500 unconstrained ASCII, Unicode & surrogate fast-check strings", () => {
    const mixedStringArb = fc.oneof(
      fc.string({ minLength: 0, maxLength: 64 }),
      fc.string({ unit: "binary", minLength: 0, maxLength: 48 }),
      fc.string({ unit: "grapheme", minLength: 0, maxLength: 32 }),
      fc
        .array(fc.constantFrom(...UNICODE_SAMPLES), { minLength: 0, maxLength: 48 })
        .map((xs) => xs.join("")),
    );

    fc.assert(
      fc.property(mixedStringArb, (input) => {
        const sanitized = sanitizeHtml(input);
        expect(sanitized).toBe(sanitizerOracle.sanitize_html_str(input));
        expect(sanitizeHtml(sanitized)).toBe(sanitized);
        assertBalancedSafeTags(sanitized);
        expect(escapePlainText(input)).toBe(
          sanitizerOracle.render_article_str({ $: "PlainText" }, input),
        );
      }),
      fcParams(2_500),
    );
  });

  it("matches .bend-oracle/sanitizer.mjs is_safe_href_str across 2,500 adversarial URI fast-check inputs", () => {
    const hrefTestArb = fc.oneof(
      uriArb,
      fc.string({ unit: "binary", minLength: 0, maxLength: 48 }),
      fc
        .tuple(
          fc.constantFrom(...CONTROL_AND_WS_PREFIXES),
          fc.constantFrom("javascript:", "vbscript:", "data:", "file:", "blob:", "ftp:"),
          fc.string({ minLength: 0, maxLength: 32 }),
        )
        .map(([p, s, r]) => `${p}${s}${r}`),
    );

    fc.assert(
      fc.property(hrefTestArb, (uri) => {
        expect(isSafeHref(uri)).toBe(sanitizerOracle.is_safe_href_str(uri));
      }),
      fcParams(2_500),
    );

    fc.assert(
      fc.property(
        fc.array(
          fc.integer({ min: 0, max: 32 }).map((c) => String.fromCharCode(c)),
          {
            minLength: 0,
            maxLength: 8,
          },
        ),
        fc.constantFrom(
          "javascript:",
          "JAVASCRIPT:",
          "&#x6a;avascript:",
          "&#106;avascript:",
          "vbscript:",
          "VBSCRIPT:",
          "data:",
          "DATA:",
        ),
        fc.string({ minLength: 0, maxLength: 24 }),
        (prefixChars, scheme, tail) => {
          const uri = `${prefixChars.join("")}${scheme}${tail}`;
          expect(isSafeHref(uri)).toBe(false);
          expect(sanitizerOracle.is_safe_href_str(uri)).toBe(false);
        },
      ),
      fcParams(500),
    );
  });

  it("matches .bend-oracle/sanitizer.mjs render_article_str across 2,000 PlainText vs SanitizedHtml fast-check inputs and prevents double-encoding", () => {
    expect(renderArticle("plain", "a < b & c > d")).toBe("a &lt; b &amp; c &gt; d");
    expect(renderArticle("PlainText", "a < b & c > d")).toBe("a &lt; b &amp; c &gt; d");
    expect(renderArticle("PlainText", "a < b & c > d")).not.toContain("&amp;lt;");
    expect(renderArticle("html", "<p>a &amp; b</p>")).toBe("<p>a &amp; b</p>");
    expect(() => renderArticle("markdown" as unknown as "plain", "x")).toThrow(ValidationError);

    fc.assert(
      fc.property(
        fc.constantFrom("plain", "PlainText", "html", "SanitizedHtml") as fc.Arbitrary<
          "plain" | "PlainText" | "html" | "SanitizedHtml"
        >,
        fc.oneof(structuredHtmlArb, fc.string({ unit: "binary", minLength: 0, maxLength: 48 })),
        (fmt, input) => {
          const bendFmt =
            fmt === "plain" || fmt === "PlainText"
              ? ({ $: "PlainText" } as const)
              : ({ $: "SanitizedHtml" } as const);
          const actual = renderArticle(fmt, input);
          const expected = sanitizerOracle.render_article_str(bendFmt, input);
          expect(actual).toBe(expected);

          if (bendFmt.$ === "PlainText") {
            expect(actual).not.toContain("<");
            expect(actual).not.toContain(">");
          }
        },
      ),
      fcParams(2_000),
    );
  });
});
