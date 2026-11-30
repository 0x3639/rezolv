// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

declare module "*/.bend-oracle/sanitizer.mjs" {
  interface BendOracleList<T> {
    readonly $: "Nil" | "Con";
    readonly head?: T;
    readonly tail?: BendOracleList<T>;
  }

  type BendOracleContentFormat = { readonly $: "PlainText" } | { readonly $: "SanitizedHtml" };

  interface BendSanitizerOracle {
    is_safe_href(uri: BendOracleList<string>): boolean;
    is_safe_href_str(s: string): boolean;
    sanitize_html(xs: BendOracleList<string>): BendOracleList<string>;
    sanitize_html_with_cap(xs: BendOracleList<string>, max_output: number): BendOracleList<string>;
    sanitize_html_str(s: string): string;
    sanitize_html_str_with_cap(s: string, max_output: number): string;
    render_article(
      fmt: BendOracleContentFormat,
      raw: BendOracleList<string>,
    ): BendOracleList<string>;
    render_article_str(fmt: BendOracleContentFormat, raw: string): string;
  }

  const oracle: BendSanitizerOracle;
  export default oracle;
}
