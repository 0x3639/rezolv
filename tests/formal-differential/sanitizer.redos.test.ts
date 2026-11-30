// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { performance } from "node:perf_hooks";
import { describe, expect, it } from "vitest";
import {
  addExternalLinkAttrs,
  DEFAULT_MAX_OUTPUT_BYTES,
  DEFAULT_PLAIN_TEXT_MAX_INPUT_BYTES,
  DEFAULT_PLAIN_TEXT_MAX_OUTPUT_CHARS,
  extractPlainText,
  MAX_NESTING_DEPTH,
  MAX_TAG_BYTES,
  sanitizeHtml,
} from "../../src/core/html-sanitizer";

function measureMedianMs(fn: () => void, iterations = 5): number {
  fn();
  const samples: number[] = [];
  for (let i = 0; i < iterations; i++) {
    const t0 = performance.now();
    fn();
    samples.push(performance.now() - t0);
  }
  samples.sort((a, b) => a - b);
  return samples[Math.floor(samples.length / 2)] as number;
}

describe("Tier 2 HTML Sanitizer & Plain-Text Extractor — ReDoS Resistance & O(n) Scaling", () => {
  it("handles 200 KiB pathological ReDoS payloads in Workers-safe latency (< 150 ms)", () => {
    const payloads: ReadonlyArray<{ readonly name: string; readonly input: string }> = [
      { name: "repeated '<a ' (66,667x = 200 KiB)", input: "<a ".repeat(66_667) },
      { name: "repeated '<' (200,000x)", input: "<".repeat(200_000) },
      { name: "unclosed tags with attrs (200 KiB)", input: '<div class="x" data-y='.repeat(9_100) },
      {
        name: "huge href attribute value (200 KiB)",
        input: `<a href="https://rezolv.help/${"a".repeat(200_000)}">click</a>`,
      },
      {
        name: "huge non-href attribute value (200 KiB)",
        input: `<p data-payload="${"z".repeat(200_000)}">safe</p>`,
      },
      {
        name: "deeply nested <b> tags (20,000 levels)",
        input: `${"<b>".repeat(20_000)}core${"</b>".repeat(20_000)}`,
      },
      {
        name: "huge malformed & valid entity runs (200 KiB)",
        input: `${"&amp;".repeat(20_000)}&${"a".repeat(100_000)};`,
      },
      {
        name: "unclosed <script> with fake close prefixes (200 KiB)",
        input: `<script>${"</scrip ".repeat(25_000)}`,
      },
      {
        name: "unclosed HTML comment with '--' noise (200 KiB)",
        input: `<!--${"-- ".repeat(66_000)}`,
      },
    ];

    for (const { name, input } of payloads) {
      let sanitized = "";
      const sanMs = measureMedianMs(() => {
        sanitized = sanitizeHtml(input);
      }, 3);
      expect(sanMs, `sanitizeHtml(${name}) took ${sanMs.toFixed(2)} ms`).toBeLessThan(150);
      expect(Buffer.byteLength(sanitized, "utf8")).toBeLessThanOrEqual(DEFAULT_MAX_OUTPUT_BYTES);

      let plain = "";
      const extMs = measureMedianMs(() => {
        plain = extractPlainText(input);
      }, 3);
      expect(extMs, `extractPlainText(${name}) took ${extMs.toFixed(2)} ms`).toBeLessThan(150);

      const linkMs = measureMedianMs(() => {
        addExternalLinkAttrs(sanitized);
      }, 3);
      expect(linkMs, `addExternalLinkAttrs(${name}) took ${linkMs.toFixed(2)} ms`).toBeLessThan(
        150,
      );

      expect(typeof sanitized).toBe("string");
      expect(typeof plain).toBe("string");
    }

    // 4,096-byte tag cap aborts oversized tags into escaped literal text (never drops tail text)
    expect(MAX_TAG_BYTES).toBe(4_096);
    const overTagCap = sanitizeHtml(
      `<a href="https://rezolv.help/${"a".repeat(10_000)}">click</a>`,
    );
    expect(overTagCap.startsWith("&lt;a href=")).toBe(true);
    expect(overTagCap).toContain("click");
    expect(Buffer.byteLength(overTagCap, "utf8")).toBeLessThanOrEqual(DEFAULT_MAX_OUTPUT_BYTES);

    // Valid anchor under the 4,096-byte tag cap emits sanitized anchor with rel + target
    const validAnchor = sanitizeHtml(`<a href="https://rezolv.help/${"a".repeat(2_000)}">x</a>`);
    expect(validAnchor).toContain('rel="noopener noreferrer" target="_blank"');

    // G2-M11 explicit cap assertions:
    // 1. 5,000 nested <blockquote> caps at <= 32 opens with exact matching LIFO closes
    const deepBlockquote = `${"<blockquote>".repeat(5_000)}inner${"</blockquote>".repeat(5_000)}`;
    const deepOut = sanitizeHtml(deepBlockquote);
    const opens = deepOut.match(/<blockquote>/g)?.length ?? 0;
    const closes = deepOut.match(/<\/blockquote>/g)?.length ?? 0;
    expect(opens).toBeLessThanOrEqual(MAX_NESTING_DEPTH);
    expect(opens).toBe(MAX_NESTING_DEPTH);
    expect(closes).toBe(opens);
    expect(deepOut).toContain("inner");

    // 2. 6x expansion input ('"' -> '&quot;') strictly respects DEFAULT_MAX_OUTPUT_BYTES & custom maxOutput
    const sixXInput = '"'.repeat(40_000); // 240,000 bytes expanded > 131,072
    const sixXOut = sanitizeHtml(sixXInput);
    expect(Buffer.byteLength(sixXOut, "utf8")).toBeLessThanOrEqual(DEFAULT_MAX_OUTPUT_BYTES);
    const tightSixX = sanitizeHtml(`<p>${'"'.repeat(200)}</p>`, 64);
    expect(Buffer.byteLength(tightSixX, "utf8")).toBeLessThanOrEqual(64);
    expect(tightSixX.startsWith("<p>")).toBe(true);
    expect(tightSixX.endsWith("</p>")).toBe(true);
  });

  it("exhibits linear O(n) scaling (not quadratic O(n^2)) across 4x growth on pathological inputs", () => {
    const smallN = 15_000;
    const largeN = 60_000; // 4x input: O(n) -> ~4x time, O(n^2) -> ~16x time

    const vectors = [
      (n: number) => "<a ".repeat(n),
      (n: number) => `<p title="${"x".repeat(n)}">ok</p>`,
      (n: number) => `${"<b>".repeat(n)}x${"</b>".repeat(n)}`,
    ];

    for (const makeInput of vectors) {
      const small = makeInput(smallN);
      const large = makeInput(largeN);

      const tSmallSan = measureMedianMs(() => {
        sanitizeHtml(small);
      }, 5);
      const tLargeSan = measureMedianMs(() => {
        sanitizeHtml(large);
      }, 5);
      expect(tLargeSan).toBeLessThan(Math.max(tSmallSan, 1.5) * 9);
      expect(tLargeSan).toBeLessThan(150);

      const tSmallExt = measureMedianMs(() => {
        extractPlainText(small);
      }, 5);
      const tLargeExt = measureMedianMs(() => {
        extractPlainText(large);
      }, 5);
      expect(tLargeExt).toBeLessThan(Math.max(tSmallExt, 1.5) * 9);
      expect(tLargeExt).toBeLessThan(150);
    }
  });

  it("enforces extractPlainText 512 KiB input cap, 100,000 char output cap, non-tag '<' preservation & entity decoding", () => {
    expect(DEFAULT_PLAIN_TEXT_MAX_INPUT_BYTES).toBe(512 * 1024);
    expect(DEFAULT_PLAIN_TEXT_MAX_OUTPUT_CHARS).toBe(100_000);

    // Review Gate #2 G2-B1: non-tag '<' MUST NOT silently swallow the rest of the input
    expect(extractPlainText("Price is x<y and the rest")).toBe("Price is x<y and the rest");

    // 1. 512 KiB input cap drops content beyond byte 524,288 and stays fast on 2 MiB input
    const filler = "<p>hello</p>".repeat(50_000);
    const overCapHtml = `<p>BEFORE_CAP</p>${filler}<p>AFTER_512K_MARKER</p>`;
    const extracted = extractPlainText(overCapHtml);
    expect(extracted).toContain("BEFORE_CAP");
    expect(extracted).not.toContain("AFTER_512K_MARKER");

    const multiMbHtml = `<p>START</p>${"<div>x</div>".repeat(200_000)}<p>END_MARKER</p>`;
    const multiMbMs = measureMedianMs(() => {
      const res = extractPlainText(multiMbHtml);
      expect(res).toContain("START");
      expect(res).not.toContain("END_MARKER");
    }, 3);
    expect(multiMbMs).toBeLessThan(150);

    // 2. Multi-byte UTF-8 boundary slicing (4-byte emoji straddling maxInputBytes) & atomic UTF-16 surrogate pair truncation
    const emojiCap = extractPlainText("a🔥b", { maxInputBytes: 3 });
    expect(emojiCap).toBe("a");
    const emojiFits = extractPlainText("a🔥b", { maxInputBytes: 5 });
    expect(emojiFits).toBe("a🔥");
    expect(extractPlainText("a🔥", { maxOutputChars: 2 })).toBe("a");
    expect(extractPlainText("a🔥", { maxOutputChars: 3 })).toBe("a🔥");

    // 3. 100,000 character output cap (contiguous text hits exact 100k; word-spaced text drops dangling trailing space)
    const contiguousHuge = `<p>${"a".repeat(200_000)}</p>`;
    expect(extractPlainText(contiguousHuge).length).toBe(DEFAULT_PLAIN_TEXT_MAX_OUTPUT_CHARS);
    const hugeText = `<p>${"word ".repeat(60_000)}</p>`;
    const cappedOut = extractPlainText(hugeText);
    expect(cappedOut.length).toBeLessThanOrEqual(DEFAULT_PLAIN_TEXT_MAX_OUTPUT_CHARS);
    expect(cappedOut.length).toBeGreaterThanOrEqual(DEFAULT_PLAIN_TEXT_MAX_OUTPUT_CHARS - 1);
    expect(cappedOut.endsWith(" ")).toBe(false);

    // 4. Custom bounds & non-positive caps fail closed to empty string
    expect(extractPlainText("<p>hello world</p>", { maxOutputChars: 5 })).toBe("hello");
    expect(extractPlainText("<p>hello</p>", { maxInputBytes: 0 })).toBe("");
    expect(extractPlainText("<p>hello</p>", { maxOutputChars: 0 })).toBe("");
    expect(extractPlainText("")).toBe("");

    // 5. Raw-text skip tags, comments, block separators, and entities
    const rich = [
      "<!-- hidden comment -->",
      "<style>.a{color:red}</style>",
      "<script>evil()</script>",
      "<svg><text>ignored</text></svg>",
      "<math><mi>x</mi></math>",
      "<noscript>ns</noscript>",
      "<template>tpl</template>",
      "<iframe>frame</iframe>",
      "<p>Hello&nbsp;&amp;&nbsp;&lt;world&gt; &#65; &#x42; &mdash; &copy;</p>",
      "<div>Next&apos;s &quot;line&quot; &#xD800; &unknown;</div>",
    ].join("");
    expect(extractPlainText(rich)).toBe(
      `Hello & <world> A B \u2014 \u00A9 Next's "line" &#xD800; &unknown;`,
    );
  });
});
