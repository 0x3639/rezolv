# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026 Rezolv Contributors

# Module 5A: SSRF Destination Classifier & safeRedirectPath (Tier 1)
import Base
import ../Prelude.bend as P

type Scheme is Data:
  SchemeHttps{}
  SchemeHttp{}
  SchemeOther{}

type IPv4 is Data:
  V4{a: U32, b: U32, c: U32, d: U32}

type IPv6 is Data:
  V6{h0: U32, h1: U32, h2: U32, h3: U32, h4: U32, h5: U32, h6: U32, h7: U32}

type Host is Data:
  HostV4{ip: IPv4}
  HostV6{ip: IPv6}
  HostDomain{
    is_localhost_or_local: Bool,
    is_cloud_metadata_host: Bool,
    matches_self_host: Bool
  }

type SsrfVerdict is Data:
  UrlAllowed{}
  UrlRejected{}

type RedirectVerdict is Data:
  RedirectSafe{}
  RedirectUnsafe{}

# --- IPv4 RFC 6890 Classifier ---

# 169.254.0.0/16 (cloud metadata 169.254.169.254 & link-local) — ALWAYS blocked even with allow_local
def is_link_local_v4(ip: IPv4) -> Bool:
  match ip:
    case V4{a, b, _, _}:
      Bool.and(P.u32_eq(a, 169), P.u32_eq(b, 254))

def is_loopback_v4(ip: IPv4) -> Bool:
  match ip:
    case V4{a, _, _, _}:
      P.u32_eq(a, 127)

def is_non_public_v4(ip: IPv4) -> Bool:
  match ip:
    case V4{+a, +b, +c, _}:
      Bool.or(P.u32_eq(a, 0),                                                             # 0.0.0.0/8
      Bool.or(P.u32_eq(a, 10),                                                            # 10.0.0.0/8
      Bool.or(Bool.and(P.u32_eq(a, 100), Bool.and(P.u32_ge(b, 64), P.u32_le(b, 127))),   # 100.64.0.0/10
      Bool.or(P.u32_eq(a, 127),                                                           # 127.0.0.0/8
      Bool.or(Bool.and(P.u32_eq(a, 169), P.u32_eq(b, 254)),                               # 169.254.0.0/16
      Bool.or(Bool.and(P.u32_eq(a, 172), Bool.and(P.u32_ge(b, 16), P.u32_le(b, 31))),    # 172.16.0.0/12
      Bool.or(Bool.and(P.u32_eq(a, 192), Bool.and(P.u32_eq(b, 0), P.u32_eq(c, 0))),      # 192.0.0.0/24
      Bool.or(Bool.and(P.u32_eq(a, 192), Bool.and(P.u32_eq(b, 0), P.u32_eq(c, 2))),      # 192.0.2.0/24
      Bool.or(Bool.and(P.u32_eq(a, 192), Bool.and(P.u32_eq(b, 88), P.u32_eq(c, 99))),    # 192.88.99.0/24 (6to4 relay)
      Bool.or(Bool.and(P.u32_eq(a, 192), P.u32_eq(b, 168)),                               # 192.168.0.0/16
      Bool.or(Bool.and(P.u32_eq(a, 198), Bool.and(P.u32_ge(b, 18), P.u32_le(b, 19))),    # 198.18.0.0/15
      Bool.or(Bool.and(P.u32_eq(a, 198), Bool.and(P.u32_eq(b, 51), P.u32_eq(c, 100))),   # 198.51.100.0/24
      Bool.or(Bool.and(P.u32_eq(a, 203), Bool.and(P.u32_eq(b, 0), P.u32_eq(c, 113))),    # 203.0.113.0/24
              P.u32_ge(a, 224))))))))))))))                                               # 224.0.0.0/4 + 240.0.0.0/4

def ipv4_from_hextets(+hi: U32, +lo: U32) -> IPv4:
  V4{
    P.u32_shrn(hi, 8n),
    U32.and(hi, 255),
    P.u32_shrn(lo, 8n),
    U32.and(lo, 255)
  }

def allow_if_exact_loopback(is_loopback: Bool, blocked_other: Bool) -> Bool:
  match is_loopback:
    case True{}:
      False{}
    case False{}:
      blocked_other

def is_blocked_v4(+ip: IPv4, allow_local: Bool) -> Bool:
  match allow_local:
    case False{}:
      is_non_public_v4(ip)
    case True{}:
      # Link-local 169.254.0.0/16 is UNCONDITIONALLY blocked even when allow_local == True{}
      Bool.or(
        is_link_local_v4(ip),
        allow_if_exact_loopback(is_loopback_v4(ip), is_non_public_v4(ip))
      )

# --- IPv6 Exhaustive RFC 6890 + RFC 9637 + Transitional Range Classifier ---

# fe80::/10 (0xfe80..0xfebf) — ALWAYS blocked even with allow_local
def is_link_local_v6(ip: IPv6) -> Bool:
  match ip:
    case V6{h0, _, _, _, _, _, _, _}:
      P.u32_eq(U32.and(h0, 65472), 65152)

def finalize_v6_block(
  allow_local: Bool,
  is_loopback_exact: Bool,
  blocked_non_loopback: Bool
) -> Bool:
  match allow_local:
    case True{}:
      # Even under allow_local=True{}, ONLY exact ::1 is permitted
      allow_if_exact_loopback(is_loopback_exact, blocked_non_loopback)
    case False{}:
      blocked_non_loopback

def v6_special_tail(+h0: U32, +h1: U32, +h2: U32, +h3: U32, +h4: U32, +h5: U32) -> Bool:
  prefix_zero_96 = Bool.and(P.u32_eq(h0, 0), Bool.and(P.u32_eq(h1, 0),
                   Bool.and(P.u32_eq(h2, 0), Bool.and(P.u32_eq(h3, 0),
                   Bool.and(P.u32_eq(h4, 0), P.u32_eq(h5, 0))))))
  is_v4_mapped = Bool.and(P.u32_eq(h0, 0), Bool.and(P.u32_eq(h1, 0),
                 Bool.and(P.u32_eq(h2, 0), Bool.and(P.u32_eq(h3, 0),
                 Bool.and(P.u32_eq(h4, 0), P.u32_eq(h5, 65535))))))
  is_v4_translated = Bool.and(P.u32_eq(h0, 0), Bool.and(P.u32_eq(h1, 0),
                     Bool.and(P.u32_eq(h2, 0), Bool.and(P.u32_eq(h3, 0),
                     Bool.and(P.u32_eq(h4, 65535), P.u32_eq(h5, 0))))))
  is_nat64 = Bool.and(P.u32_eq(h0, 100), P.u32_eq(h1, 65435))
  is_special_2000 = Bool.or(P.u32_eq(h0, 256),
                    Bool.or(Bool.and(P.u32_eq(h0, 8193), P.u32_eq(h1, 0)),
                    Bool.or(Bool.and(P.u32_eq(h0, 8193), Bool.and(P.u32_eq(h1, 2), P.u32_eq(h2, 0))),
                    Bool.or(Bool.and(P.u32_eq(h0, 8193), P.u32_eq(U32.and(h1, 65520), 16)),
                    Bool.or(Bool.and(P.u32_eq(h0, 8193), P.u32_eq(h1, 3512)),
                    Bool.or(P.u32_eq(h0, 8194),
                            Bool.and(P.u32_eq(h0, 16383), P.u32_le(h1, 4095))))))))
  Bool.or(prefix_zero_96,
  Bool.or(is_v4_mapped,
  Bool.or(is_v4_translated,
  Bool.or(is_nat64, is_special_2000))))

def is_blocked_v6(ip: IPv6, allow_local: Bool) -> Bool:
  match ip:
    case V6{+h0, +h1, +h2, +h3, +h4, +h5, +h6, +h7}:
      is_loopback_exact = Bool.and(P.u32_eq(h0, 0), Bool.and(P.u32_eq(h1, 0),
                          Bool.and(P.u32_eq(h2, 0), Bool.and(P.u32_eq(h3, 0),
                          Bool.and(P.u32_eq(h4, 0), Bool.and(P.u32_eq(h5, 0),
                          Bool.and(P.u32_eq(h6, 0), P.u32_eq(h7, 1))))))))
      is_link_local = P.u32_eq(U32.and(h0, 65472), 65152)
      is_site_local = P.u32_eq(U32.and(h0, 65472), 65216)
      is_multicast = P.u32_ge(h0, 65280)
      outside_global_unicast = Bool.or(P.u32_lt(h0, 8192), P.u32_ge(h0, 16384))
      blocked_non_loopback = Bool.or(is_link_local,
                             Bool.or(is_site_local,
                             Bool.or(is_multicast,
                             Bool.or(outside_global_unicast,
                                     v6_special_tail(h0, h1, h2, h3, h4, h5)))))
      finalize_v6_block(allow_local, is_loopback_exact, blocked_non_loopback)

def verdict_from_blocked(blocked: Bool) -> SsrfVerdict:
  match blocked:
    case True{}:
      UrlRejected{}
    case False{}:
      UrlAllowed{}

def is_blocked_domain(
  is_local: Bool,
  is_meta: Bool,
  is_self: Bool,
  allow_local: Bool
) -> Bool:
  match allow_local:
    case True{}:
      Bool.or(is_meta, is_self)
    case False{}:
      Bool.or(is_meta, Bool.or(is_self, is_local))

def check_host(host: Host, allow_local: Bool) -> SsrfVerdict:
  match host:
    case HostV4{ip}:
      verdict_from_blocked(is_blocked_v4(ip, allow_local))
    case HostV6{ip}:
      verdict_from_blocked(is_blocked_v6(ip, allow_local))
    case HostDomain{is_local, is_meta, is_self}:
      verdict_from_blocked(is_blocked_domain(is_local, is_meta, is_self, allow_local))

def check_destination(scheme: Scheme, host: Host, +allow_local: Bool) -> SsrfVerdict:
  match scheme:
    case SchemeOther{}:
      UrlRejected{}
    case SchemeHttp{}:
      match allow_local:
        case False{}:
          UrlRejected{}
        case True{}:
          check_host(host, True{})
    case SchemeHttps{}:
      check_host(host, allow_local)

# --- Idempotent Trailing-Dot Canonicalization ---

def keep_or_drop_char(drop: Bool, head: Char, rest: +List<Char>) -> +List<Char>:
  match drop:
    case True{}:
      rest
    case False{}:
      Con{head, rest}

def strip_leading_dots(xs: +List<Char>, +trimming: Bool) -> +List<Char>:
  match xs:
    case Nil{}:
      Nil{}
    case Con{+head, tail}:
      +still_trim = Bool.and(trimming, Char.is_eq(head, Chr{46}))
      keep_or_drop_char(still_trim, head, strip_leading_dots(tail, still_trim))

def strip_trailing_dots(xs: +List<Char>) -> +List<Char>:
  List.reverse(&2, Char, strip_leading_dots(List.reverse(&2, Char, xs), True{}))

def strip_trailing_dots_str(s: String) -> String:
  String.from_list(strip_trailing_dots(String.to_list(s)))

# --- M7: safeRedirectPath Classifier ---

def is_forbidden_redirect_char(c: Char) -> Bool:
  match c:
    case Chr{+code}:
      # Reject ASCII control chars (< 32), DEL (127), and backslash (92)
      Bool.or(P.u32_lt(code, 32), Bool.or(P.u32_eq(code, 127), P.u32_eq(code, 92)))

def has_forbidden_redirect_char(xs: +List<Char>) -> Bool:
  match xs:
    case Nil{}:
      False{}
    case Con{h, t}:
      Bool.or(is_forbidden_redirect_char(h), has_forbidden_redirect_char(t))

def redirect_verdict_if(ok: Bool) -> RedirectVerdict:
  match ok:
    case True{}:
      RedirectSafe{}
    case False{}:
      RedirectUnsafe{}

def check_redirect_after_slash(rest: +List<Char>) -> RedirectVerdict:
  match rest:
    case Nil{}:
      RedirectSafe{}
    case Con{+second, tail}:
      # Reject protocol-relative //, /\ , or any forbidden char anywhere in path
      second_bad = Bool.or(
        Char.is_eq(second, Chr{47}),
        Bool.or(Char.is_eq(second, Chr{92}), is_forbidden_redirect_char(second))
      )
      redirect_verdict_if(Bool.not(Bool.or(second_bad, has_forbidden_redirect_char(tail))))

def check_redirect_head(starts_slash: Bool, rest: +List<Char>) -> RedirectVerdict:
  match starts_slash:
    case False{}:
      RedirectUnsafe{}
    case True{}:
      check_redirect_after_slash(rest)

def classify_redirect_path(path: +List<Char>) -> RedirectVerdict:
  match path:
    case Nil{}:
      RedirectUnsafe{}
    case Con{first, rest}:
      check_redirect_head(Char.is_eq(first, Chr{47}), rest)

def classify_redirect_path_str(s: String) -> RedirectVerdict:
  classify_redirect_path(String.to_list(s))
