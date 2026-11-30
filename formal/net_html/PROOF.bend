# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026 Rezolv Contributors

# Module 5 Proofs
import Base
import ../ProofLemmas.bend as Lem
import ./Ssrf.bend as S
import ./Sanitizer.bend as H
import ./LAWS.bend as L

# --- SSRF IPv4 Proofs ---

def L.private_10_always_blocked(b, c, d, allow_local):
  match allow_local:
    case True{}:
      {==}
    case False{}:
      {==}

def L.loopback_127_blocked_in_prod(b, c, d):
  {==}

def L.link_local_169_254_http_always_blocked(c, d, allow_local):
  match allow_local:
    case True{}:
      {==}
    case False{}:
      {==}

def L.link_local_169_254_https_always_blocked(c, d, allow_local):
  match allow_local:
    case True{}:
      {==}
    case False{}:
      {==}

def L.relay_192_88_99_always_blocked(d, allow_local):
  match allow_local:
    case True{}:
      {==}
    case False{}:
      {==}

def L.private_172_16_always_blocked(c, d, allow_local):
  match allow_local:
    case True{}:
      {==}
    case False{}:
      {==}

def L.private_172_31_always_blocked(c, d, allow_local):
  match allow_local:
    case True{}:
      {==}
    case False{}:
      {==}

def L.private_192_168_always_blocked(c, d, allow_local):
  match allow_local:
    case True{}:
      {==}
    case False{}:
      {==}

def L.unspecified_0_always_blocked(b, c, d, allow_local):
  match allow_local:
    case True{}:
      {==}
    case False{}:
      {==}

def L.cgnat_100_64_always_blocked(c, d, allow_local):
  match allow_local:
    case True{}:
      {==}
    case False{}:
      {==}

def L.cgnat_100_127_always_blocked(c, d, allow_local):
  match allow_local:
    case True{}:
      {==}
    case False{}:
      {==}

# --- SSRF IPv6 Proofs ---

def or4_true_4(a: Bool, b: Bool, c: Bool, d: Bool) -> {
  Bool.or(a, Bool.or(b, Bool.or(c, Bool.or(True{}, d)))) == True{} : Bool
}:
  match a b c:
    case True{} _ _:
      {==}
    case False{} True{} _:
      {==}
    case False{} False{} True{}:
      {==}
    case False{} False{} False{}:
      {==}

def L.v6_outside_global_unicast_blocked_in_prod(h0, h1, h2, h3, h4, h5, h6, h7, outside):
  %Equal.sym(Bool, Bool.or(U32.is_lt(h0, 8192), U32.is_ge(h0, 16384)), True{}, outside) : {
    S.verdict_from_blocked(
      Bool.or(U32.is_eq(U32.and(h0, 65472), 65152),
      Bool.or(U32.is_eq(U32.and(h0, 65472), 65216),
      Bool.or(U32.is_ge(h0, 65280),
      Bool.or(_, S.v6_special_tail(h0, h1, h2, h3, h4, h5)))))
    ) == S.UrlRejected{} : S.SsrfVerdict
  }
  Equal.cong(
    Bool,
    S.SsrfVerdict,
    S.verdict_from_blocked,
    Bool.or(U32.is_eq(U32.and(h0, 65472), 65152),
    Bool.or(U32.is_eq(U32.and(h0, 65472), 65216),
    Bool.or(U32.is_ge(h0, 65280),
    Bool.or(True{}, S.v6_special_tail(h0, h1, h2, h3, h4, h5))))),
    True{},
    or4_true_4(
      U32.is_eq(U32.and(h0, 65472), 65152),
      U32.is_eq(U32.and(h0, 65472), 65216),
      U32.is_ge(h0, 65280),
      S.v6_special_tail(h0, h1, h2, h3, h4, h5)
    )
  )

def L.v6_fe80_range_always_blocked(h0, h1, h2, h3, h4, h5, h6, h7, allow_local, is_ll, not_zero):
  match allow_local:
    case True{}:
      %Equal.sym(Bool, U32.is_eq(U32.and(h0, 65472), 65152), True{}, is_ll) : {
        S.verdict_from_blocked(
          S.allow_if_exact_loopback(
            Bool.and(U32.is_eq(h0, 0), Bool.and(U32.is_eq(h1, 0), Bool.and(U32.is_eq(h2, 0), Bool.and(U32.is_eq(h3, 0), Bool.and(U32.is_eq(h4, 0), Bool.and(U32.is_eq(h5, 0), Bool.and(U32.is_eq(h6, 0), U32.is_eq(h7, 1)))))))),
            Bool.or(_,
            Bool.or(U32.is_eq(U32.and(h0, 65472), 65216),
            Bool.or(U32.is_ge(h0, 65280),
            Bool.or(Bool.or(U32.is_lt(h0, 8192), U32.is_ge(h0, 16384)),
                    S.v6_special_tail(h0, h1, h2, h3, h4, h5)))))
          )
        ) == S.UrlRejected{} : S.SsrfVerdict
      }
      %Equal.sym(Bool, U32.is_eq(h0, 0), False{}, not_zero) : {
        S.verdict_from_blocked(
          S.allow_if_exact_loopback(
            Bool.and(_, Bool.and(U32.is_eq(h1, 0), Bool.and(U32.is_eq(h2, 0), Bool.and(U32.is_eq(h3, 0), Bool.and(U32.is_eq(h4, 0), Bool.and(U32.is_eq(h5, 0), Bool.and(U32.is_eq(h6, 0), U32.is_eq(h7, 1)))))))),
            True{}
          )
        ) == S.UrlRejected{} : S.SsrfVerdict
      }
      {==}
    case False{}:
      %Equal.sym(Bool, U32.is_eq(U32.and(h0, 65472), 65152), True{}, is_ll) : {
        S.verdict_from_blocked(
          Bool.or(_,
          Bool.or(U32.is_eq(U32.and(h0, 65472), 65216),
          Bool.or(U32.is_ge(h0, 65280),
          Bool.or(Bool.or(U32.is_lt(h0, 8192), U32.is_ge(h0, 16384)),
                  S.v6_special_tail(h0, h1, h2, h3, h4, h5)))))
        ) == S.UrlRejected{} : S.SsrfVerdict
      }
      {==}

def L.metadata_mapped_v6_always_rejected(allow_local):
  match allow_local:
    case True{}:
      {==}
    case False{}:
      {==}

def L.nat64_always_rejected(allow_local, h2, h3, h4, h5, h6, h7):
  match allow_local:
    case True{}:
      {==}
    case False{}:
      {==}

def L.sixtofour_always_rejected(allow_local, h1, h2, h3, h4, h5, h6, h7):
  match allow_local:
    case True{}:
      {==}
    case False{}:
      {==}

def L.v6_benchmark_2001_2_always_rejected(allow_local, h3, h4, h5, h6, h7):
  match allow_local:
    case True{}:
      {==}
    case False{}:
      {==}

def L.v6_orchid_2001_10_always_rejected(allow_local, h2, h3, h4, h5, h6, h7):
  match allow_local:
    case True{}:
      {==}
    case False{}:
      {==}

def L.v6_doc_3fff_always_rejected(allow_local, h2, h3, h4, h5, h6, h7):
  match allow_local:
    case True{}:
      {==}
    case False{}:
      {==}

def L.ipv4_compat_loopback_always_rejected(allow_local):
  match allow_local:
    case True{}:
      {==}
    case False{}:
      {==}

def L.exact_loopback_v6_allowed_only_when_local():
  {==}

def L.exact_loopback_v6_rejected_in_prod():
  {==}

# --- Scheme, Domain & Trailing-Dot Proofs ---

def L.non_http_scheme_always_rejected(host, allow_local):
  {==}

def L.http_blocked_in_prod(host):
  {==}

def L.self_host_always_rejected(is_local, is_meta, allow_local):
  match is_meta allow_local:
    case True{} True{}:
      {==}
    case True{} False{}:
      {==}
    case False{} True{}:
      {==}
    case False{} False{}:
      {==}

def L.cloud_metadata_host_always_rejected(is_local, is_self, allow_local):
  match allow_local:
    case True{}:
      {==}
    case False{}:
      {==}

def L.localhost_domain_blocked_in_prod(is_meta, is_self):
  match is_meta is_self:
    case True{} _:
      {==}
    case False{} True{}:
      {==}
    case False{} False{}:
      {==}

def L.trailing_dot_stripping_idempotent(xs):
  {==}

# --- M7 safeRedirectPath Proofs ---

def L.redirect_empty_unsafe():
  {==}

def L.redirect_protocol_relative_unsafe(rest):
  {==}

def L.redirect_backslash_prefix_unsafe(rest):
  {==}

def L.redirect_non_slash_unsafe(first, rest, not_slash):
  %Equal.sym(Bool, Char.is_eq(first, Chr{47}), False{}, not_slash) : {
    S.check_redirect_head(_, rest) == S.RedirectUnsafe{} : S.RedirectVerdict
  }
  {==}

def check_redirect_head_true_tail_bad(
  starts: Bool,
  +second: Char,
  tail: +List<Char>,
  has_bad: {S.has_forbidden_redirect_char(tail) == True{} : Bool}
) -> {S.check_redirect_head(starts, Con{second, tail}) == S.RedirectUnsafe{} : S.RedirectVerdict}:
  match starts:
    case False{}:
      {==}
    case True{}:
      +sb = Bool.or(Char.is_eq(second, Chr{47}), Bool.or(Char.is_eq(second, Chr{92}), S.is_forbidden_redirect_char(second)))
      %Equal.sym(Bool, S.has_forbidden_redirect_char(tail), True{}, has_bad) : {
        S.redirect_verdict_if(Bool.not(Bool.or(sb, _))) == S.RedirectUnsafe{} : S.RedirectVerdict
      }
      %Equal.sym(Bool, Bool.or(sb, True{}), True{}, Lem.bool_or_true_r(sb)) : {
        S.redirect_verdict_if(Bool.not(_)) == S.RedirectUnsafe{} : S.RedirectVerdict
      }
      {==}

def L.redirect_control_char_anywhere_unsafe(first, second, tail, has_bad):
  check_redirect_head_true_tail_bad(Char.is_eq(first, Chr{47}), second, tail, has_bad)

def L.redirect_nul_unsafe(tail):
  {==}

def L.redirect_lf_unsafe(tail):
  {==}

def L.redirect_cr_unsafe(tail):
  {==}

def L.redirect_us_unsafe(tail):
  {==}

def L.redirect_del_unsafe(tail):
  {==}

def L.redirect_backslash_anywhere_unsafe(tail):
  {==}

def L.redirect_clean_path_safe():
  {==}

# --- Tier 2 Sanitizer Proofs ---

def L.html_scanner_exact_linear_steps(xs, st):
  match xs:
    case Nil{}:
      {==}
    case Con{ch, tail}:
      %L.html_scanner_exact_linear_steps(tail, H.scan_step(st, ch)) : {
        1n+H.step_count(tail, H.scan_step(st, ch)) == 1n+_ : Nat
      }
      {==}

def list_append_assoc(
  xs: +List<Char>,
  ys: +List<Char>,
  zs: +List<Char>
) -> {List.append(&2, Char, List.append(&2, Char, xs, ys), zs)
  == List.append(&2, Char, xs, List.append(&2, Char, ys, zs)) : +List<Char>}:
  match xs:
    case Nil{}:
      {==}
    case Con{h, t}:
      Equal.cong(
        +List<Char>,
        +List<Char>,
        x => Con{h, x},
        List.append(&2, Char, List.append(&2, Char, t, ys), zs),
        List.append(&2, Char, t, List.append(&2, Char, ys, zs)),
        list_append_assoc(t, ys, zs)
      )

def rev_go_append(
  xs: +List<Char>,
  ys: +List<Char>,
  acc: +List<Char>
) -> {List.reverse.go(&2, Char, List.append(&2, Char, xs, ys), acc)
  == List.reverse.go(&2, Char, ys, List.reverse.go(&2, Char, xs, acc)) : +List<Char>}:
  match xs:
    case Nil{}:
      {==}
    case Con{h, t}:
      rev_go_append(t, ys, Con{h, acc})

def norm_push_char_if_append(
  drop: Bool,
  ch: Char,
  a: +List<Char>,
  b: +List<Char>
) -> {H.norm_push_char_if(drop, ch, List.append(&2, Char, a, b))
  == List.append(&2, Char, H.norm_push_char_if(drop, ch, a), b) : +List<Char>}:
  match drop:
    case True{}:
      {==}
    case False{}:
      {==}

def norm_step_plain_acc_false_append(
  is_amp: Bool,
  +ch: Char,
  a: +List<Char>,
  b: +List<Char>
) -> {H.norm_step_plain_acc(is_amp, False{}, ch, List.append(&2, Char, a, b))
  == List.append(&2, Char, H.norm_step_plain_acc(is_amp, False{}, ch, a), b) : +List<Char>}:
  match is_amp:
    case True{}:
      {==}
    case False{}:
      norm_push_char_if_append(H.is_ascii_ctrl_only(ch), ch, a, b)

def norm_ent_semi_acc_false_append(
  dec: +Maybe<Char>,
  +buf_rev: +List<Char>,
  +a: +List<Char>,
  +b: +List<Char>
) -> {H.norm_ent_semi_acc(dec, False{}, buf_rev, List.append(&2, Char, a, b))
  == List.append(&2, Char, H.norm_ent_semi_acc(dec, False{}, buf_rev, a), b) : +List<Char>}:
  match dec:
    case Some{+dch}:
      norm_push_char_if_append(H.is_ascii_ctrl_only(dch), dch, a, b)
    case None{}:
      Equal.cong(
        +List<Char>,
        +List<Char>,
        x => Con{';', x},
        List.append(&2, Char, buf_rev, Con{'&', List.append(&2, Char, a, b)}),
        List.append(&2, Char, List.append(&2, Char, buf_rev, Con{'&', a}), b),
        Equal.sym(
          +List<Char>,
          List.append(&2, Char, List.append(&2, Char, buf_rev, Con{'&', a}), b),
          List.append(&2, Char, buf_rev, Con{'&', List.append(&2, Char, a, b)}),
          list_append_assoc(buf_rev, Con{'&', a}, b)
        )
      )

def norm_step_ent_acc_false_append(
  is_semi: Bool,
  is_amp: Bool,
  is_body: Bool,
  +ch: Char,
  +buf_rev: +List<Char>,
  +a: +List<Char>,
  +b: +List<Char>
) -> {H.norm_step_ent_acc(is_semi, is_amp, is_body, False{}, ch, buf_rev, List.append(&2, Char, a, b))
  == List.append(&2, Char, H.norm_step_ent_acc(is_semi, is_amp, is_body, False{}, ch, buf_rev, a), b) : +List<Char>}:
  match is_semi is_amp is_body:
    case True{} _ _:
      norm_ent_semi_acc_false_append(H.decode_entity_body(List.reverse(&2, Char, buf_rev)), buf_rev, a, b)
    case False{} True{} _:
      Equal.sym(
        +List<Char>,
        List.append(&2, Char, List.append(&2, Char, buf_rev, Con{'&', a}), b),
        List.append(&2, Char, buf_rev, Con{'&', List.append(&2, Char, a, b)}),
        list_append_assoc(buf_rev, Con{'&', a}, b)
      )
    case False{} False{} True{}:
      {==}
    case False{} False{} False{}:
      %list_append_assoc(buf_rev, Con{'&', a}, b) : {
        H.norm_push_char_if(H.is_ascii_ctrl_only(ch), ch, _)
          == List.append(&2, Char, H.norm_push_char_if(H.is_ascii_ctrl_only(ch), ch, List.append(&2, Char, buf_rev, Con{'&', a})), b) : +List<Char>
      }
      norm_push_char_if_append(H.is_ascii_ctrl_only(ch), ch, List.append(&2, Char, buf_rev, Con{'&', a}), b)

def norm_step_acc_false_append(
  mode: H.DecodeEntMode,
  +ch: Char,
  a: +List<Char>,
  b: +List<Char>
) -> {H.norm_step_acc(mode, False{}, ch, List.append(&2, Char, a, b))
  == List.append(&2, Char, H.norm_step_acc(mode, False{}, ch, a), b) : +List<Char>}:
  match mode:
    case H.DecPlain{}:
      norm_step_plain_acc_false_append(Char.is_eq(ch, '&'), ch, a, b)
    case H.DecEnt{buf_rev, +len}:
      norm_step_ent_acc_false_append(
        Char.is_eq(ch, ';'),
        Char.is_eq(ch, '&'),
        Bool.and(H.is_entity_body_char(ch), U32.is_lt(len, 10)),
        ch,
        buf_rev,
        a,
        b
      )

def norm_step_skip_false_plain(is_amp: Bool, ch: Char) -> {
  H.norm_step_plain_skip(is_amp, False{}, ch) == False{} : Bool
}:
  match is_amp:
    case True{}:
      {==}
    case False{}:
      {==}

def norm_ent_semi_skip_false(dec: +Maybe<Char>) -> {
  H.norm_ent_semi_skip(dec, False{}) == False{} : Bool
}:
  match dec:
    case Some{_}:
      {==}
    case None{}:
      {==}

def norm_step_skip_false_ent(
  is_semi: Bool,
  is_amp: Bool,
  is_body: Bool,
  buf_rev: +List<Char>
) -> {H.norm_step_ent_skip(is_semi, is_amp, is_body, False{}, buf_rev) == False{} : Bool}:
  match is_semi is_amp is_body:
    case True{} _ _:
      norm_ent_semi_skip_false(H.decode_entity_body(List.reverse(&2, Char, buf_rev)))
    case False{} True{} _:
      {==}
    case False{} False{} True{}:
      {==}
    case False{} False{} False{}:
      {==}

def norm_step_skip_false(mode: H.DecodeEntMode, +ch: Char) -> {
  H.norm_step_skip(mode, False{}, ch) == False{} : Bool
}:
  match mode:
    case H.DecPlain{}:
      norm_step_skip_false_plain(Char.is_eq(ch, '&'), ch)
    case H.DecEnt{buf_rev, +len}:
      norm_step_skip_false_ent(
        Char.is_eq(ch, ';'),
        Char.is_eq(ch, '&'),
        Bool.and(H.is_entity_body_char(ch), U32.is_lt(len, 10)),
        buf_rev
      )

def norm_href_rev_false_append(
  xs: +List<Char>,
  +mode: H.DecodeEntMode,
  +a: +List<Char>,
  +b: +List<Char>
) -> {H.norm_href_rev(xs, mode, False{}, List.append(&2, Char, a, b))
  == List.append(&2, Char, H.norm_href_rev(xs, mode, False{}, a), b) : +List<Char>}:
  match xs:
    case Nil{}:
      match mode:
        case H.DecPlain{}:
          {==}
        case H.DecEnt{buf_rev, _}:
          Equal.sym(
            +List<Char>,
            List.append(&2, Char, List.append(&2, Char, buf_rev, Con{'&', a}), b),
            List.append(&2, Char, buf_rev, Con{'&', List.append(&2, Char, a, b)}),
            list_append_assoc(buf_rev, Con{'&', a}, b)
          )
    case Con{+ch, +tail}:
      +nm = H.norm_step_mode(mode, ch)
      %Equal.sym(Bool, H.norm_step_skip(mode, False{}, ch), False{}, norm_step_skip_false(mode, ch)) : {
        H.norm_href_rev(tail, nm, _, H.norm_step_acc(mode, False{}, ch, List.append(&2, Char, a, b)))
          == List.append(&2, Char, H.norm_href_rev(tail, nm, _, H.norm_step_acc(mode, False{}, ch, a)), b) : +List<Char>
      }
      %Equal.sym(
        +List<Char>,
        H.norm_step_acc(mode, False{}, ch, List.append(&2, Char, a, b)),
        List.append(&2, Char, H.norm_step_acc(mode, False{}, ch, a), b),
        norm_step_acc_false_append(mode, ch, a, b)
      ) : {
        H.norm_href_rev(tail, nm, False{}, _)
          == List.append(&2, Char, H.norm_href_rev(tail, nm, False{}, H.norm_step_acc(mode, False{}, ch, a)), b) : +List<Char>
      }
      norm_href_rev_false_append(tail, nm, H.norm_step_acc(mode, False{}, ch, a), b)

def norm_href_prefix_rev_eq(
  +rest: +List<Char>,
  +pref_rev: +List<Char>
) -> {List.reverse(&2, Char, H.norm_href_rev(rest, H.DecPlain{}, False{}, pref_rev))
  == List.reverse.go(&2, Char, pref_rev, List.reverse(&2, Char, H.norm_href_rev(rest, H.DecPlain{}, False{}, Nil{}))) : +List<Char>}:
  %Equal.sym(
    +List<Char>,
    H.norm_href_rev(rest, H.DecPlain{}, False{}, pref_rev),
    List.append(&2, Char, H.norm_href_rev(rest, H.DecPlain{}, False{}, Nil{}), pref_rev),
    norm_href_rev_false_append(rest, H.DecPlain{}, Nil{}, pref_rev)
  ) : {
    List.reverse(&2, Char, _)
      == List.reverse.go(&2, Char, pref_rev, List.reverse(&2, Char, H.norm_href_rev(rest, H.DecPlain{}, False{}, Nil{}))) : +List<Char>
  }
  rev_go_append(H.norm_href_rev(rest, H.DecPlain{}, False{}, Nil{}), pref_rev, Nil{})

def L.uri_javascript_rejected(rest):
  %Equal.sym(
    +List<Char>,
    List.reverse(&2, Char, H.norm_href_rev(rest, H.DecPlain{}, False{}, [':', 't', 'p', 'i', 'r', 'c', 's', 'a', 'v', 'a', 'j'])),
    List.reverse.go(&2, Char, [':', 't', 'p', 'i', 'r', 'c', 's', 'a', 'v', 'a', 'j'], List.reverse(&2, Char, H.norm_href_rev(rest, H.DecPlain{}, False{}, Nil{}))),
    norm_href_prefix_rev_eq(rest, [':', 't', 'p', 'i', 'r', 'c', 's', 'a', 'v', 'a', 'j'])
  ) : {
    H.has_scheme_allowlist(_) == False{} : Bool
  }
  {==}

def L.uri_javascript_with_leading_space_rejected(rest):
  %Equal.sym(
    +List<Char>,
    List.reverse(&2, Char, H.norm_href_rev(rest, H.DecPlain{}, False{}, [':', 't', 'P', 'i', 'R', 'c', 'S', 'a', 'V', 'a', 'J'])),
    List.reverse.go(&2, Char, [':', 't', 'P', 'i', 'R', 'c', 'S', 'a', 'V', 'a', 'J'], List.reverse(&2, Char, H.norm_href_rev(rest, H.DecPlain{}, False{}, Nil{}))),
    norm_href_prefix_rev_eq(rest, [':', 't', 'P', 'i', 'R', 'c', 'S', 'a', 'V', 'a', 'J'])
  ) : {
    H.has_scheme_allowlist(_) == False{} : Bool
  }
  {==}

def L.uri_vbscript_rejected(rest):
  %Equal.sym(
    +List<Char>,
    List.reverse(&2, Char, H.norm_href_rev(rest, H.DecPlain{}, False{}, [':', 't', 'p', 'i', 'r', 'c', 's', 'b', 'v'])),
    List.reverse.go(&2, Char, [':', 't', 'p', 'i', 'r', 'c', 's', 'b', 'v'], List.reverse(&2, Char, H.norm_href_rev(rest, H.DecPlain{}, False{}, Nil{}))),
    norm_href_prefix_rev_eq(rest, [':', 't', 'p', 'i', 'r', 'c', 's', 'b', 'v'])
  ) : {
    H.has_scheme_allowlist(_) == False{} : Bool
  }
  {==}

def L.uri_data_rejected(rest):
  %Equal.sym(
    +List<Char>,
    List.reverse(&2, Char, H.norm_href_rev(rest, H.DecPlain{}, False{}, [':', 'a', 't', 'a', 'd'])),
    List.reverse.go(&2, Char, [':', 'a', 't', 'a', 'd'], List.reverse(&2, Char, H.norm_href_rev(rest, H.DecPlain{}, False{}, Nil{}))),
    norm_href_prefix_rev_eq(rest, [':', 'a', 't', 'a', 'd'])
  ) : {
    H.has_scheme_allowlist(_) == False{} : Bool
  }
  {==}

def L.uri_https_allowed(rest):
  %Equal.sym(
    +List<Char>,
    List.reverse(&2, Char, H.norm_href_rev(rest, H.DecPlain{}, False{}, [':', 's', 'p', 't', 't', 'h'])),
    List.reverse.go(&2, Char, [':', 's', 'p', 't', 't', 'h'], List.reverse(&2, Char, H.norm_href_rev(rest, H.DecPlain{}, False{}, Nil{}))),
    norm_href_prefix_rev_eq(rest, [':', 's', 'p', 't', 't', 'h'])
  ) : {
    H.has_scheme_allowlist(_) == True{} : Bool
  }
  {==}

def L.plain_text_contract_no_entity_corruption(raw):
  {==}

def L.plain_text_lt_single_encoded(rest):
  {==}

def L.sanitize_script_drops_body():
  {==}

def L.sanitize_href_rejects_javascript():
  {==}

def L.sanitize_href_rejects_entity_javascript():
  {==}

def L.sanitize_non_tag_lt_fallback_no_truncation():
  {==}

def L.sanitize_text_entity_no_double_encode():
  {==}

def L.sanitize_href_entity_idempotent():
  {==}

def L.sanitize_autoclose_and_drop_stray():
  {==}

def L.sanitize_strips_comment_and_doctype():
  {==}

def L.sanitize_respects_output_budget_with_close_reserve():
  {==}

def L.sanitize_escapes_text_quotes_gt_amp():
  {==}

def L.sanitize_escapes_text_lt_and_specials():
  {==}

def L.sanitize_escapes_href_double_quote():
  {==}

def L.sanitize_escapes_href_single_quote_lt_gt():
  {==}

def L.anchor_tag_cap_allows_exact_4096():
  {==}

def L.anchor_tag_cap_rejects_4097():
  {==}

def L.anchor_tag_cap_drop_returns_none(esc_rev):
  {==}
