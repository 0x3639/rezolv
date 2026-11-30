# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026 Rezolv Contributors

# Module 5 Laws: SSRF Destination Classifier, safeRedirectPath (M7) & Linear HTML Sanitizer
import Base
import ./Ssrf.bend as S
import ./Sanitizer.bend as H

# --- Quantified IPv4 RFC 6890 SSRF Laws (G2-M1) ---

law private_10_always_blocked:
  for b: U32
  for c: U32
  for d: U32
  for allow_local: Bool
  {S.check_destination(S.SchemeHttps{}, S.HostV4{S.V4{10, b, c, d}}, allow_local)
    == S.UrlRejected{} : S.SsrfVerdict}

law loopback_127_blocked_in_prod:
  for b: U32
  for c: U32
  for d: U32
  {S.check_destination(S.SchemeHttps{}, S.HostV4{S.V4{127, b, c, d}}, False{})
    == S.UrlRejected{} : S.SsrfVerdict}

law link_local_169_254_http_always_blocked:
  for c: U32
  for d: U32
  for allow_local: Bool
  {S.check_destination(S.SchemeHttp{}, S.HostV4{S.V4{169, 254, c, d}}, allow_local)
    == S.UrlRejected{} : S.SsrfVerdict}

law link_local_169_254_https_always_blocked:
  for c: U32
  for d: U32
  for allow_local: Bool
  {S.check_destination(S.SchemeHttps{}, S.HostV4{S.V4{169, 254, c, d}}, allow_local)
    == S.UrlRejected{} : S.SsrfVerdict}

law relay_192_88_99_always_blocked:
  for d: U32
  for allow_local: Bool
  {S.check_destination(S.SchemeHttps{}, S.HostV4{S.V4{192, 88, 99, d}}, allow_local)
    == S.UrlRejected{} : S.SsrfVerdict}

law private_172_16_always_blocked:
  for c: U32
  for d: U32
  for allow_local: Bool
  {S.check_destination(S.SchemeHttps{}, S.HostV4{S.V4{172, 16, c, d}}, allow_local)
    == S.UrlRejected{} : S.SsrfVerdict}

law private_172_31_always_blocked:
  for c: U32
  for d: U32
  for allow_local: Bool
  {S.check_destination(S.SchemeHttps{}, S.HostV4{S.V4{172, 31, c, d}}, allow_local)
    == S.UrlRejected{} : S.SsrfVerdict}

law private_192_168_always_blocked:
  for c: U32
  for d: U32
  for allow_local: Bool
  {S.check_destination(S.SchemeHttps{}, S.HostV4{S.V4{192, 168, c, d}}, allow_local)
    == S.UrlRejected{} : S.SsrfVerdict}

law unspecified_0_always_blocked:
  for b: U32
  for c: U32
  for d: U32
  for allow_local: Bool
  {S.check_destination(S.SchemeHttps{}, S.HostV4{S.V4{0, b, c, d}}, allow_local)
    == S.UrlRejected{} : S.SsrfVerdict}

law cgnat_100_64_always_blocked:
  for c: U32
  for d: U32
  for allow_local: Bool
  {S.check_destination(S.SchemeHttps{}, S.HostV4{S.V4{100, 64, c, d}}, allow_local)
    == S.UrlRejected{} : S.SsrfVerdict}

law cgnat_100_127_always_blocked:
  for c: U32
  for d: U32
  for allow_local: Bool
  {S.check_destination(S.SchemeHttps{}, S.HostV4{S.V4{100, 127, c, d}}, allow_local)
    == S.UrlRejected{} : S.SsrfVerdict}

# --- Quantified IPv6 RFC 6890 / RFC 9637 SSRF Laws ---

# Any IPv6 outside 2000::/3 (covers fc00::/7, fe80::/10, ff00::/8, ::/96, ::ffff:/96, etc.) blocked in prod
law v6_outside_global_unicast_blocked_in_prod:
  for +h0: U32
  for h1: U32
  for h2: U32
  for h3: U32
  for h4: U32
  for h5: U32
  for h6: U32
  for h7: U32
  for outside: {Bool.or(U32.is_lt(h0, 8192), U32.is_ge(h0, 16384)) == True{} : Bool}
  {S.check_destination(S.SchemeHttps{}, S.HostV6{S.V6{h0, h1, h2, h3, h4, h5, h6, h7}}, False{})
    == S.UrlRejected{} : S.SsrfVerdict}

# All fe80::/10 (0xfe80..0xfebf) unconditionally blocked EVEN with allow_local=True{}
law v6_fe80_range_always_blocked:
  for +h0: U32
  for h1: U32
  for h2: U32
  for h3: U32
  for h4: U32
  for h5: U32
  for h6: U32
  for h7: U32
  for allow_local: Bool
  for is_ll: {U32.is_eq(U32.and(h0, 65472), 65152) == True{} : Bool}
  for not_zero: {U32.is_eq(h0, 0) == False{} : Bool}
  {S.check_destination(S.SchemeHttps{}, S.HostV6{S.V6{h0, h1, h2, h3, h4, h5, h6, h7}}, allow_local)
    == S.UrlRejected{} : S.SsrfVerdict}

law metadata_mapped_v6_always_rejected:
  for allow_local: Bool
  {S.check_destination(S.SchemeHttp{}, S.HostV6{S.V6{0, 0, 0, 0, 0, 65535, 43518, 43518}}, allow_local)
    == S.UrlRejected{} : S.SsrfVerdict}

law nat64_always_rejected:
  for allow_local: Bool
  for h2: U32
  for h3: U32
  for h4: U32
  for h5: U32
  for h6: U32
  for h7: U32
  {S.check_destination(S.SchemeHttps{}, S.HostV6{S.V6{100, 65435, h2, h3, h4, h5, h6, h7}}, allow_local)
    == S.UrlRejected{} : S.SsrfVerdict}

law sixtofour_always_rejected:
  for allow_local: Bool
  for h1: U32
  for h2: U32
  for h3: U32
  for h4: U32
  for h5: U32
  for h6: U32
  for h7: U32
  {S.check_destination(S.SchemeHttps{}, S.HostV6{S.V6{8194, h1, h2, h3, h4, h5, h6, h7}}, allow_local)
    == S.UrlRejected{} : S.SsrfVerdict}

law v6_benchmark_2001_2_always_rejected:
  for allow_local: Bool
  for h3: U32
  for h4: U32
  for h5: U32
  for h6: U32
  for h7: U32
  {S.check_destination(S.SchemeHttps{}, S.HostV6{S.V6{8193, 2, 0, h3, h4, h5, h6, h7}}, allow_local)
    == S.UrlRejected{} : S.SsrfVerdict}

law v6_orchid_2001_10_always_rejected:
  for allow_local: Bool
  for h2: U32
  for h3: U32
  for h4: U32
  for h5: U32
  for h6: U32
  for h7: U32
  {S.check_destination(S.SchemeHttps{}, S.HostV6{S.V6{8193, 16, h2, h3, h4, h5, h6, h7}}, allow_local)
    == S.UrlRejected{} : S.SsrfVerdict}

law v6_doc_3fff_always_rejected:
  for allow_local: Bool
  for h2: U32
  for h3: U32
  for h4: U32
  for h5: U32
  for h6: U32
  for h7: U32
  {S.check_destination(S.SchemeHttps{}, S.HostV6{S.V6{16383, 0, h2, h3, h4, h5, h6, h7}}, allow_local)
    == S.UrlRejected{} : S.SsrfVerdict}

law ipv4_compat_loopback_always_rejected:
  for allow_local: Bool
  {S.check_destination(S.SchemeHttps{}, S.HostV6{S.V6{0, 0, 0, 0, 0, 0, 32512, 1}}, allow_local)
    == S.UrlRejected{} : S.SsrfVerdict}

law exact_loopback_v6_allowed_only_when_local:
  {S.check_destination(S.SchemeHttps{}, S.HostV6{S.V6{0, 0, 0, 0, 0, 0, 0, 1}}, True{})
    == S.UrlAllowed{} : S.SsrfVerdict}

law exact_loopback_v6_rejected_in_prod:
  {S.check_destination(S.SchemeHttps{}, S.HostV6{S.V6{0, 0, 0, 0, 0, 0, 0, 1}}, False{})
    == S.UrlRejected{} : S.SsrfVerdict}

# --- Scheme, Domain & Trailing-Dot SSRF Laws ---

law non_http_scheme_always_rejected:
  for host: S.Host
  for allow_local: Bool
  {S.check_destination(S.SchemeOther{}, host, allow_local) == S.UrlRejected{} : S.SsrfVerdict}

law http_blocked_in_prod:
  for host: S.Host
  {S.check_destination(S.SchemeHttp{}, host, False{}) == S.UrlRejected{} : S.SsrfVerdict}

law self_host_always_rejected:
  for is_local: Bool
  for is_meta: Bool
  for allow_local: Bool
  {S.check_destination(S.SchemeHttps{}, S.HostDomain{is_local, is_meta, True{}}, allow_local)
    == S.UrlRejected{} : S.SsrfVerdict}

law cloud_metadata_host_always_rejected:
  for is_local: Bool
  for is_self: Bool
  for allow_local: Bool
  {S.check_destination(S.SchemeHttps{}, S.HostDomain{is_local, True{}, is_self}, allow_local)
    == S.UrlRejected{} : S.SsrfVerdict}

law localhost_domain_blocked_in_prod:
  for is_meta: Bool
  for is_self: Bool
  {S.check_destination(S.SchemeHttps{}, S.HostDomain{True{}, is_meta, is_self}, False{})
    == S.UrlRejected{} : S.SsrfVerdict}

law trailing_dot_stripping_idempotent:
  for xs: +List<Char>
  {S.strip_leading_dots(Con{Chr{46}, xs}, True{}) == S.strip_leading_dots(xs, True{}) : +List<Char>}

# --- M7: safeRedirectPath Laws ---

law redirect_empty_unsafe:
  {S.classify_redirect_path(Nil{}) == S.RedirectUnsafe{} : S.RedirectVerdict}

law redirect_protocol_relative_unsafe:
  for rest: +List<Char>
  {S.classify_redirect_path(Con{Chr{47}, Con{Chr{47}, rest}}) == S.RedirectUnsafe{} : S.RedirectVerdict}

law redirect_backslash_prefix_unsafe:
  for rest: +List<Char>
  {S.classify_redirect_path(Con{Chr{47}, Con{Chr{92}, rest}}) == S.RedirectUnsafe{} : S.RedirectVerdict}

law redirect_non_slash_unsafe:
  for first: Char
  for rest: +List<Char>
  for not_slash: {Char.is_eq(first, Chr{47}) == False{} : Bool}
  {S.classify_redirect_path(Con{first, rest}) == S.RedirectUnsafe{} : S.RedirectVerdict}

law redirect_control_char_anywhere_unsafe:
  for first: Char
  for +second: Char
  for tail: +List<Char>
  for has_bad: {S.has_forbidden_redirect_char(tail) == True{} : Bool}
  {S.classify_redirect_path(Con{first, Con{second, tail}}) == S.RedirectUnsafe{} : S.RedirectVerdict}

law redirect_nul_unsafe:
  for tail: +List<Char>
  {S.classify_redirect_path(Con{Chr{47}, Con{Chr{120}, Con{Chr{0}, tail}}})
    == S.RedirectUnsafe{} : S.RedirectVerdict}

law redirect_lf_unsafe:
  for tail: +List<Char>
  {S.classify_redirect_path(Con{Chr{47}, Con{Chr{120}, Con{Chr{10}, tail}}})
    == S.RedirectUnsafe{} : S.RedirectVerdict}

law redirect_cr_unsafe:
  for tail: +List<Char>
  {S.classify_redirect_path(Con{Chr{47}, Con{Chr{120}, Con{Chr{13}, tail}}})
    == S.RedirectUnsafe{} : S.RedirectVerdict}

law redirect_us_unsafe:
  for tail: +List<Char>
  {S.classify_redirect_path(Con{Chr{47}, Con{Chr{120}, Con{Chr{31}, tail}}})
    == S.RedirectUnsafe{} : S.RedirectVerdict}

law redirect_del_unsafe:
  for tail: +List<Char>
  {S.classify_redirect_path(Con{Chr{47}, Con{Chr{120}, Con{Chr{127}, tail}}})
    == S.RedirectUnsafe{} : S.RedirectVerdict}

law redirect_backslash_anywhere_unsafe:
  for tail: +List<Char>
  {S.classify_redirect_path(Con{Chr{47}, Con{Chr{120}, Con{Chr{92}, tail}}})
    == S.RedirectUnsafe{} : S.RedirectVerdict}

law redirect_clean_path_safe:
  {S.classify_redirect_path(['/', 't', 'i', 'c', 'k', 'e', 't', 's']) == S.RedirectSafe{} : S.RedirectVerdict}

# --- Tier 2 Sanitizer Laws (G2-B1, G2-B2, Mutant-Killing) ---

law html_scanner_exact_linear_steps:
  for xs: +List<Char>
  for st: H.HtmlScanState
  {H.step_count(xs, st) == List.length(&2, Char, xs) : Nat}

law uri_javascript_rejected:
  for rest: +List<Char>
  {H.is_safe_href(
    List.append(&2, Char, ['j', 'a', 'v', 'a', 's', 'c', 'r', 'i', 'p', 't', ':'], rest)
  ) == False{} : Bool}

law uri_javascript_with_leading_space_rejected:
  for rest: +List<Char>
  {H.is_safe_href(
    Con{Chr{9}, Con{Chr{32}, List.append(&2, Char, ['J', 'a', 'V', 'a', 'S', 'c', 'R', 'i', 'P', 't', ':'], rest)}}
  ) == False{} : Bool}

law uri_vbscript_rejected:
  for rest: +List<Char>
  {H.is_safe_href(
    List.append(&2, Char, ['v', 'b', 's', 'c', 'r', 'i', 'p', 't', ':'], rest)
  ) == False{} : Bool}

law uri_data_rejected:
  for rest: +List<Char>
  {H.is_safe_href(
    List.append(&2, Char, ['d', 'a', 't', 'a', ':'], rest)
  ) == False{} : Bool}

law uri_https_allowed:
  for rest: +List<Char>
  {H.is_safe_href(
    List.append(&2, Char, ['h', 't', 't', 'p', 's', ':'], rest)
  ) == True{} : Bool}

law plain_text_contract_no_entity_corruption:
  for raw: +List<Char>
  {H.render_article(H.PlainText{}, raw) == H.escape_plain_text(raw) : +List<Char>}

law plain_text_lt_single_encoded:
  for rest: +List<Char>
  {H.render_article(H.PlainText{}, Con{Chr{60}, rest})
    == List.append(&2, Char, ['&', 'l', 't', ';'], H.escape_plain_text(rest)) : +List<Char>}

# Mutant-killing behavioral proofs on sanitize_html_str (G2-B1 & G2-B2)
law sanitize_script_drops_body:
  {H.sanitize_html_str("<script>alert(1)</script>ok") == "ok" : String}

law sanitize_href_rejects_javascript:
  {H.sanitize_html_str("<a href=\"javascript:alert(1)\">x</a>") == "<a>x</a>" : String}

law sanitize_href_rejects_entity_javascript:
  {H.sanitize_html_str("<a href=\"&#106;avascript:alert(1)\">x</a>") == "<a>x</a>" : String}

law sanitize_non_tag_lt_fallback_no_truncation:
  {H.sanitize_html_str("x<y ok") == "x&lt;y ok" : String}

law sanitize_text_entity_no_double_encode:
  {H.sanitize_html_str("<p>a &amp; b&nbsp;&lt;</p>") == "<p>a &amp; b&nbsp;&lt;</p>" : String}

law sanitize_href_entity_idempotent:
  {H.sanitize_html_str("<a href=\"https://a.test?x=1&amp;y=2\">k</a>")
    == "<a href=\"https://a.test?x=1&amp;y=2\" rel=\"noopener noreferrer\" target=\"_blank\">k</a>" : String}

law sanitize_autoclose_and_drop_stray:
  {H.sanitize_html_str("</blockquote><p><b>hi") == "<p><b>hi</b></p>" : String}

law sanitize_strips_comment_and_doctype:
  {H.sanitize_html_str("<!DOCTYPE html><!-- hide -->ok") == "ok" : String}

law sanitize_respects_output_budget_with_close_reserve:
  {H.sanitize_html_str_with_cap("<p>hello world</p>", 10) == "<p>hel</p>" : String}

law sanitize_escapes_text_quotes_gt_amp:
  {H.sanitize_html_str("a\"b'c>d&e") == "a&quot;b&#39;c&gt;d&amp;e" : String}

law sanitize_escapes_text_lt_and_specials:
  {H.sanitize_html_str("a< b\"c'd>e&f") == "a&lt; b&quot;c&#39;d&gt;e&amp;f" : String}

law sanitize_escapes_href_double_quote:
  {H.sanitize_html_str("<a href='https://a.test/\"x'>k</a>")
    == "<a href=\"https://a.test/&quot;x\" rel=\"noopener noreferrer\" target=\"_blank\">k</a>" : String}

law sanitize_escapes_href_single_quote_lt_gt:
  {H.sanitize_html_str("<a href=\"https://a.test/'<>\">k</a>")
    == "<a href=\"https://a.test/&#39;&lt;&gt;\" rel=\"noopener noreferrer\" target=\"_blank\">k</a>" : String}

law anchor_tag_cap_allows_exact_4096:
  {H.fits_anchor_tag_cap(4043) == True{} : Bool}

law anchor_tag_cap_rejects_4097:
  {H.fits_anchor_tag_cap(4044) == False{} : Bool}

law anchor_tag_cap_drop_returns_none:
  for esc_rev: +List<Char>
  {H.build_anchor_tag_if_fits(False{}, esc_rev) == None{} : +Maybe<+List<Char>>}
