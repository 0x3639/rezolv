# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026 Rezolv Contributors

# Module 5B: Single-Pass O(n) HTML Allow-List Sanitizer & Content-Format Contract (Tier 2 Oracle)
#
# Invariants enforced (aligned with Spec 02 §4.1 & Review Gate #2 G2-B1 / G2-B2):
# - Structural single-pass O(n) character scanner (step_count(xs, st) == List.length(xs)).
# - 14 allowed tags: p, br, strong, b, em, i, u, ul, ol, li, a, code, pre, blockquote.
# - 7 raw-text skip tags: script, style, noscript, template, iframe, svg, math (contents dropped).
# - Open-tag LIFO stack (max depth 32): drops stray/mismatched closing tags, auto-closes at EOF.
# - Output UTF-8 byte budget (default 131,072 bytes) reserving exact closing-tag bytes so output
#   NEVER exceeds max_output and emitted HTML is always balanced.
# - 4,096-byte tag cap with `&lt;` + entity-preserving text fallback on unclosed `<`, non-tag `<`
#   (e.g. `Price is x<y and the rest`), unbalanced quotes, or EOF inside tag (zero truncation!).
# - Strips HTML comments (`<!-- ... -->`), `<!DOCTYPE ...>`, `<![CDATA[...]]>`, and `<? ... ?>`.
# - Entity-aware text emission & single-pass entity decoding on `a[href]` before allow-list check
#   (`http:`, `https:`, `mailto:`), guaranteeing zero double-encoding (`sanitize(sanitize(x)) == sanitize(x)`).
import Base
import ../Prelude.bend as P

# --- Core Types ---

type AllowedTag is Data:
  TagP{}
  TagBr{}
  TagStrong{}
  TagB{}
  TagEm{}
  TagI{}
  TagU{}
  TagUl{}
  TagOl{}
  TagLi{}
  TagA{}
  TagCode{}
  TagPre{}
  TagBlockquote{}

type RawSkipTag is Data:
  RawScript{}
  RawStyle{}
  RawNoscript{}
  RawTemplate{}
  RawIframe{}
  RawSvg{}
  RawMath{}

type TagClass is Data:
  ClassAllowed{tag: AllowedTag}
  ClassRawSkip{tag: RawSkipTag}
  ClassUnknown{}

type ContentFormat is Data:
  PlainText{}
  SanitizedHtml{}

type HtmlScanMode is Data:
  ModeText{}
  ModeTextEntity{buf_rev: +List<Char>, len: U32}
  ModeTagStart{}
  ModeTagBuf{buf_rev: +List<Char>, len: U32, quote: U32}
  ModeBang1{}
  ModeBangDash1{}
  ModeComment{dashes: U32}
  ModeCdataCheck{matched: U32}
  ModeCdataBody{brackets: U32}
  ModeDoctype{}
  ModeProcInstr{}
  ModeRawText{raw: RawSkipTag}
  ModeRawCloseStart{raw: RawSkipTag}
  ModeRawCloseName{raw: RawSkipTag, name_rev: +List<Char>, len: U32}

type HtmlScanState is Data:
  ScanSt{
    mode: HtmlScanMode,
    stack: +List<AllowedTag>,
    stack_depth: U32,
    out_rev: +List<Char>,
    out_bytes: U32,
    reserved_close: U32,
    max_output: U32
  }

# --- Character & UTF-8 Byte Helpers ---

def default_max_output() -> U32:
  131072

def max_tag_bytes() -> U32:
  4096

def max_nesting_depth() -> U32:
  32

def utf8_char_bytes(c: Char) -> U32:
  match c:
    case Chr{+x}:
      Bool.pick(U32, P.u32_lt(x, 128), 1,
      Bool.pick(U32, P.u32_lt(x, 2048), 2,
      Bool.pick(U32, P.u32_lt(x, 65536), 3, 4)))

def utf8_list_bytes_tr(xs: +List<Char>, acc: U32) -> U32:
  match xs:
    case Nil{}:
      acc
    case Con{h, t}:
      utf8_list_bytes_tr(t, U32.add(acc, utf8_char_bytes(h)))

def utf8_list_bytes(xs: +List<Char>) -> U32:
  utf8_list_bytes_tr(xs, 0)

def is_ascii_space_or_ctrl(c: Char) -> Bool:
  match c:
    case Chr{+x}:
      Bool.or(P.u32_le(x, 32), P.u32_eq(x, 127))

def is_ascii_whitespace(c: Char) -> Bool:
  match c:
    case Chr{+x}:
      Bool.or(P.u32_eq(x, 32),
      Bool.or(P.u32_eq(x, 9),
      Bool.or(P.u32_eq(x, 10),
      Bool.or(P.u32_eq(x, 12), P.u32_eq(x, 13)))))

def is_tag_name_char(c: Char) -> Bool:
  match c:
    case Chr{+x}:
      Bool.or(Bool.and(P.u32_ge(x, 97), P.u32_le(x, 122)),
      Bool.or(Bool.and(P.u32_ge(x, 65), P.u32_le(x, 90)),
              Bool.and(P.u32_ge(x, 48), P.u32_le(x, 57))))

def is_attr_name_char(c: Char) -> Bool:
  match c:
    case Chr{+x}:
      Bool.or(is_tag_name_char(Chr{x}),
      Bool.or(P.u32_eq(x, 45), P.u32_eq(x, 95)))

def is_entity_body_char(c: Char) -> Bool:
  match c:
    case Chr{+x}:
      Bool.or(is_tag_name_char(Chr{x}), P.u32_eq(x, 35))

def prepend_rev(src: +List<Char>, acc: +List<Char>) -> +List<Char>:
  match src:
    case Nil{}:
      acc
    case Con{h, t}:
      prepend_rev(t, Con{h, acc})

def list_char_eq(a: +List<Char>, b: +List<Char>) -> Bool:
  match a b:
    case Nil{} Nil{}:
      True{}
    case Con{ah, at} Con{bh, bt}:
      Bool.and(Char.is_eq(ah, bh), list_char_eq(at, bt))
    case _ _:
      False{}

def list_char_starts_with_ci(prefix_lc: +List<Char>, xs: +List<Char>) -> Bool:
  match prefix_lc xs:
    case Nil{} _:
      True{}
    case Con{ph, pt} Con{xh, xt}:
      Bool.and(Char.is_eq(ph, Char.to_lower(xh)), list_char_starts_with_ci(pt, xt))
    case _ _:
      False{}

# --- Bounded HTML Character Reference Parser & Decoder (G2-B2) ---

def hex_digit_val(x: U32, is_dec: Bool, is_lo: Bool, is_hi: Bool) -> +Maybe<U32>:
  match is_dec is_lo is_hi:
    case True{} _ _:
      Some{U32.sub(x, 48)}
    case False{} True{} _:
      Some{U32.sub(x, 87)}
    case False{} False{} True{}:
      Some{U32.sub(x, 55)}
    case False{} False{} False{}:
      None{}

def parse_hex_digit(c: Char) -> +Maybe<U32>:
  match c:
    case Chr{+x}:
      hex_digit_val(
        x,
        Bool.and(P.u32_ge(x, 48), P.u32_le(x, 57)),
        Bool.and(P.u32_ge(x, 97), P.u32_le(x, 102)),
        Bool.and(P.u32_ge(x, 65), P.u32_le(x, 70))
      )

def parse_dec_digit(c: Char) -> +Maybe<U32>:
  match c:
    case Chr{+x}:
      Bool.pick(+Maybe<U32>, Bool.and(P.u32_ge(x, 48), P.u32_le(x, 57)), Some{U32.sub(x, 48)}, None{})

def parse_dec_step_if(ok: Bool, next: +Maybe<U32>) -> +Maybe<U32>:
  match ok:
    case True{}:
      next
    case False{}:
      None{}

def parse_dec_go(xs: +List<Char>, +acc: U32, +count: U32) -> +Maybe<U32>:
  match xs:
    case Nil{}:
      Bool.pick(+Maybe<U32>, Bool.and(P.u32_ge(count, 1), P.u32_le(count, 7)), Some{acc}, None{})
    case Con{Chr{+x}, t}:
      is_d = Bool.and(P.u32_ge(x, 48), P.u32_le(x, 57))
      under = P.u32_lt(count, 7)
      v = U32.sub(x, 48)
      parse_dec_step_if(Bool.and(is_d, under), parse_dec_go(t, U32.add(U32.mul(acc, 10), v), U32.inc(count)))

def hex_val_u32(+x: U32) -> U32:
  Bool.pick(U32, Bool.and(P.u32_ge(x, 48), P.u32_le(x, 57)), U32.sub(x, 48),
  Bool.pick(U32, Bool.and(P.u32_ge(x, 97), P.u32_le(x, 102)), U32.sub(x, 87), U32.sub(x, 55)))

def is_hex_u32(+x: U32) -> Bool:
  Bool.or(Bool.and(P.u32_ge(x, 48), P.u32_le(x, 57)),
  Bool.or(Bool.and(P.u32_ge(x, 97), P.u32_le(x, 102)),
          Bool.and(P.u32_ge(x, 65), P.u32_le(x, 70))))

def parse_hex_go(xs: +List<Char>, +acc: U32, +count: U32) -> +Maybe<U32>:
  match xs:
    case Nil{}:
      Bool.pick(+Maybe<U32>, Bool.and(P.u32_ge(count, 1), P.u32_le(count, 6)), Some{acc}, None{})
    case Con{Chr{+x}, t}:
      parse_dec_step_if(
        Bool.and(is_hex_u32(x), P.u32_lt(count, 6)),
        parse_hex_go(t, U32.add(U32.mul(acc, 16), hex_val_u32(x)), U32.inc(count))
      )

def valid_unicode_scalar(+cp: U32) -> Bool:
  Bool.and(
    P.u32_ge(cp, 1),
    Bool.and(
      P.u32_le(cp, 1114111),
      Bool.not(Bool.and(P.u32_ge(cp, 55296), P.u32_le(cp, 57343)))
    )
  )

def validate_scalar_maybe(m: +Maybe<U32>) -> +Maybe<Char>:
  match m:
    case None{}:
      None{}
    case Some{+cp}:
      Bool.pick(+Maybe<Char>, valid_unicode_scalar(cp), Some{Chr{cp}}, None{})

def parse_numeric_dispatch(is_hex: Bool, h: Char, t: +List<Char>) -> +Maybe<Char>:
  match is_hex:
    case True{}:
      validate_scalar_maybe(parse_hex_go(t, 0, 0))
    case False{}:
      validate_scalar_maybe(parse_dec_go(Con{h, t}, 0, 0))

def parse_numeric_entity_after_hash(xs: +List<Char>) -> +Maybe<Char>:
  match xs:
    case Nil{}:
      None{}
    case Con{+h, t}:
      parse_numeric_dispatch(Bool.or(Char.is_eq(h, 'x'), Char.is_eq(h, 'X')), h, t)

def decode_named_entity(+body: +List<Char>) -> +Maybe<Char>:
  Bool.pick(+Maybe<Char>, list_char_eq(body, ['a', 'm', 'p']), Some{'&'},
  Bool.pick(+Maybe<Char>, list_char_eq(body, ['l', 't']), Some{'<'},
  Bool.pick(+Maybe<Char>, list_char_eq(body, ['g', 't']), Some{'>'},
  Bool.pick(+Maybe<Char>, list_char_eq(body, ['q', 'u', 'o', 't']), Some{'"'},
  Bool.pick(+Maybe<Char>, list_char_eq(body, ['a', 'p', 'o', 's']), Some{'\''},
  Bool.pick(+Maybe<Char>, list_char_eq(body, ['n', 'b', 's', 'p']), Some{Chr{160}},
            None{}))))))

def decode_entity_dispatch(is_hash: Bool, body: +List<Char>, after_hash: +List<Char>) -> +Maybe<Char>:
  match is_hash:
    case True{}:
      parse_numeric_entity_after_hash(after_hash)
    case False{}:
      decode_named_entity(body)

def decode_entity_body(+body: +List<Char>) -> +Maybe<Char>:
  match body:
    case Nil{}:
      None{}
    case Con{+h, +t}:
      decode_entity_dispatch(Char.is_eq(h, '#'), Con{h, t}, t)

def is_recognized_entity(body: +List<Char>) -> Bool:
  Maybe.is_some(&2, Char, decode_entity_body(body))

# Single-pass O(n) self-tail-recursive HTML character-reference decoder + ctrl/leading-space normalizer
type DecodeEntMode is Data:
  DecPlain{}
  DecEnt{buf_rev: +List<Char>, len: U32}

def is_ascii_ctrl_only(c: Char) -> Bool:
  match c:
    case Chr{+x}:
      Bool.or(P.u32_lt(x, 32), P.u32_eq(x, 127))

def should_drop_norm_char(skipping: Bool, ch: Char) -> Bool:
  match skipping:
    case True{}:
      is_ascii_space_or_ctrl(ch)
    case False{}:
      is_ascii_ctrl_only(ch)

def norm_push_char_if(drop: Bool, ch: Char, acc_rev: +List<Char>) -> +List<Char>:
  match drop:
    case True{}:
      acc_rev
    case False{}:
      Con{ch, acc_rev}

def norm_push_char(skipping: Bool, +ch: Char, acc_rev: +List<Char>) -> +List<Char>:
  norm_push_char_if(should_drop_norm_char(skipping, ch), ch, acc_rev)

def norm_next_skip(skipping: Bool, ch: Char) -> Bool:
  match skipping:
    case False{}:
      False{}
    case True{}:
      is_ascii_space_or_ctrl(ch)

def norm_ent_semi_skip(decoded: +Maybe<Char>, skipping: Bool) -> Bool:
  match decoded:
    case Some{dch}:
      norm_next_skip(skipping, dch)
    case None{}:
      False{}

def norm_ent_semi_acc(
  decoded: +Maybe<Char>,
  skipping: Bool,
  buf_rev: +List<Char>,
  acc_rev: +List<Char>
) -> +List<Char>:
  match decoded:
    case Some{dch}:
      norm_push_char(skipping, dch, acc_rev)
    case None{}:
      Con{';', List.append(&2, Char, buf_rev, Con{'&', acc_rev})}

def norm_step_plain_mode(is_amp: Bool) -> DecodeEntMode:
  match is_amp:
    case True{}:
      DecEnt{Nil{}, 0}
    case False{}:
      DecPlain{}

def norm_step_plain_skip(is_amp: Bool, skipping: Bool, ch: Char) -> Bool:
  match is_amp:
    case True{}:
      skipping
    case False{}:
      norm_next_skip(skipping, ch)

def norm_step_plain_acc(is_amp: Bool, skipping: Bool, ch: Char, acc_rev: +List<Char>) -> +List<Char>:
  match is_amp:
    case True{}:
      acc_rev
    case False{}:
      norm_push_char(skipping, ch, acc_rev)

def norm_step_ent_mode(
  is_semi: Bool,
  is_amp: Bool,
  is_body: Bool,
  ch: Char,
  buf_rev: +List<Char>,
  len: U32
) -> DecodeEntMode:
  match is_semi is_amp is_body:
    case True{} _ _:
      DecPlain{}
    case False{} True{} _:
      DecEnt{Nil{}, 0}
    case False{} False{} True{}:
      DecEnt{Con{ch, buf_rev}, U32.inc(len)}
    case False{} False{} False{}:
      DecPlain{}

def norm_step_ent_skip(
  is_semi: Bool,
  is_amp: Bool,
  is_body: Bool,
  skipping: Bool,
  buf_rev: +List<Char>
) -> Bool:
  match is_semi is_amp is_body:
    case True{} _ _:
      norm_ent_semi_skip(decode_entity_body(List.reverse(&2, Char, buf_rev)), skipping)
    case False{} True{} _:
      False{}
    case False{} False{} True{}:
      skipping
    case False{} False{} False{}:
      False{}

def norm_step_ent_acc(
  is_semi: Bool,
  is_amp: Bool,
  is_body: Bool,
  skipping: Bool,
  ch: Char,
  +buf_rev: +List<Char>,
  acc_rev: +List<Char>
) -> +List<Char>:
  match is_semi is_amp is_body:
    case True{} _ _:
      norm_ent_semi_acc(decode_entity_body(List.reverse(&2, Char, buf_rev)), skipping, buf_rev, acc_rev)
    case False{} True{} _:
      List.append(&2, Char, buf_rev, Con{'&', acc_rev})
    case False{} False{} True{}:
      acc_rev
    case False{} False{} False{}:
      norm_push_char(False{}, ch, List.append(&2, Char, buf_rev, Con{'&', acc_rev}))

def norm_step_mode(mode: DecodeEntMode, +ch: Char) -> DecodeEntMode:
  match mode:
    case DecPlain{}:
      norm_step_plain_mode(Char.is_eq(ch, '&'))
    case DecEnt{buf_rev, +len}:
      norm_step_ent_mode(
        Char.is_eq(ch, ';'),
        Char.is_eq(ch, '&'),
        Bool.and(is_entity_body_char(ch), P.u32_lt(len, 10)),
        ch,
        buf_rev,
        len
      )

def norm_step_skip(mode: DecodeEntMode, skipping: Bool, +ch: Char) -> Bool:
  match mode:
    case DecPlain{}:
      norm_step_plain_skip(Char.is_eq(ch, '&'), skipping, ch)
    case DecEnt{buf_rev, +len}:
      norm_step_ent_skip(
        Char.is_eq(ch, ';'),
        Char.is_eq(ch, '&'),
        Bool.and(is_entity_body_char(ch), P.u32_lt(len, 10)),
        skipping,
        buf_rev
      )

def norm_step_acc(mode: DecodeEntMode, skipping: Bool, +ch: Char, acc_rev: +List<Char>) -> +List<Char>:
  match mode:
    case DecPlain{}:
      norm_step_plain_acc(Char.is_eq(ch, '&'), skipping, ch, acc_rev)
    case DecEnt{buf_rev, +len}:
      norm_step_ent_acc(
        Char.is_eq(ch, ';'),
        Char.is_eq(ch, '&'),
        Bool.and(is_entity_body_char(ch), P.u32_lt(len, 10)),
        skipping,
        ch,
        buf_rev,
        acc_rev
      )

def norm_href_rev(
  xs: +List<Char>,
  +mode: DecodeEntMode,
  +skipping: Bool,
  acc_rev: +List<Char>
) -> +List<Char>:
  match xs:
    case Nil{}:
      match mode:
        case DecPlain{}:
          acc_rev
        case DecEnt{buf_rev, _}:
          List.append(&2, Char, buf_rev, Con{'&', acc_rev})
    case Con{+ch, tail}:
      norm_href_rev(
        tail,
        norm_step_mode(mode, ch),
        norm_step_skip(mode, skipping, ch),
        norm_step_acc(mode, skipping, ch, acc_rev)
      )

# --- URI Allow-List (http:, https:, mailto:) ---

def has_scheme_allowlist(+trimmed: +List<Char>) -> Bool:
  Bool.or(
    list_char_starts_with_ci(['h', 't', 't', 'p', ':'], trimmed),
    Bool.or(
      list_char_starts_with_ci(['h', 't', 't', 'p', 's', ':'], trimmed),
      list_char_starts_with_ci(['m', 'a', 'i', 'l', 't', 'o', ':'], trimmed)
    )
  )

def normalize_href_uri(raw_uri: +List<Char>) -> +List<Char>:
  List.reverse(&2, Char, norm_href_rev(raw_uri, DecPlain{}, True{}, Nil{}))

def is_safe_href(uri: +List<Char>) -> Bool:
  has_scheme_allowlist(normalize_href_uri(uri))

def str_to_list_rev(s: String, acc: +List<Char>) -> +List<Char>:
  match s:
    case SNil{}:
      acc
    case SCon{h, t}:
      str_to_list_rev(t, Con{h, acc})

def str_to_list_tr(s: String) -> +List<Char>:
  List.reverse(&2, Char, str_to_list_rev(s, Nil{}))

def list_to_str_rev(xs: +List<Char>, acc: String) -> String:
  match xs:
    case Nil{}:
      acc
    case Con{h, t}:
      list_to_str_rev(t, SCon{h, acc})

def list_to_str_tr(xs: +List<Char>) -> String:
  list_to_str_rev(List.reverse(&2, Char, xs), SNil{})

def is_safe_href_str(s: String) -> Bool:
  is_safe_href(str_to_list_tr(s))

# --- HTML Escaping (PlainText & Text Nodes & Attribute Values) ---

def escape_code(
  x: U32,
  is_amp: Bool,
  is_lt: Bool,
  is_gt: Bool,
  is_quot: Bool,
  is_apos: Bool
) -> +List<Char>:
  match is_amp is_lt is_gt is_quot is_apos:
    case True{} _ _ _ _:
      ['&', 'a', 'm', 'p', ';']
    case False{} True{} _ _ _:
      ['&', 'l', 't', ';']
    case False{} False{} True{} _ _:
      ['&', 'g', 't', ';']
    case False{} False{} False{} True{} _:
      ['&', 'q', 'u', 'o', 't', ';']
    case False{} False{} False{} False{} True{}:
      ['&', '#', '3', '9', ';']
    case False{} False{} False{} False{} False{}:
      [Chr{x}]

def escape_char_list(c: Char) -> +List<Char>:
  match c:
    case Chr{+x}:
      escape_code(
        x,
        P.u32_eq(x, 38),
        P.u32_eq(x, 60),
        P.u32_eq(x, 62),
        P.u32_eq(x, 34),
        P.u32_eq(x, 39)
      )

def escape_plain_text(xs: +List<Char>) -> +List<Char>:
  match xs:
    case Nil{}:
      Nil{}
    case Con{h, t}:
      List.append(&2, Char, escape_char_list(h), escape_plain_text(t))

def push_escaped_list(xs: +List<Char>, out_rev: +List<Char>) -> +List<Char>:
  match xs:
    case Nil{}:
      out_rev
    case Con{h, t}:
      push_escaped_list(t, prepend_rev(escape_char_list(h), out_rev))

# --- Tag Metadata & Classification ---

def allowed_tag_eq(a: AllowedTag, b: AllowedTag) -> Bool:
  match a b:
    case TagP{} TagP{}:
      True{}
    case TagBr{} TagBr{}:
      True{}
    case TagStrong{} TagStrong{}:
      True{}
    case TagB{} TagB{}:
      True{}
    case TagEm{} TagEm{}:
      True{}
    case TagI{} TagI{}:
      True{}
    case TagU{} TagU{}:
      True{}
    case TagUl{} TagUl{}:
      True{}
    case TagOl{} TagOl{}:
      True{}
    case TagLi{} TagLi{}:
      True{}
    case TagA{} TagA{}:
      True{}
    case TagCode{} TagCode{}:
      True{}
    case TagPre{} TagPre{}:
      True{}
    case TagBlockquote{} TagBlockquote{}:
      True{}
    case _ _:
      False{}

def raw_tag_eq(a: RawSkipTag, b: RawSkipTag) -> Bool:
  match a b:
    case RawScript{} RawScript{}:
      True{}
    case RawStyle{} RawStyle{}:
      True{}
    case RawNoscript{} RawNoscript{}:
      True{}
    case RawTemplate{} RawTemplate{}:
      True{}
    case RawIframe{} RawIframe{}:
      True{}
    case RawSvg{} RawSvg{}:
      True{}
    case RawMath{} RawMath{}:
      True{}
    case _ _:
      False{}

def tag_name_chars(t: AllowedTag) -> +List<Char>:
  match t:
    case TagP{}:
      ['p']
    case TagBr{}:
      ['b', 'r']
    case TagStrong{}:
      ['s', 't', 'r', 'o', 'n', 'g']
    case TagB{}:
      ['b']
    case TagEm{}:
      ['e', 'm']
    case TagI{}:
      ['i']
    case TagU{}:
      ['u']
    case TagUl{}:
      ['u', 'l']
    case TagOl{}:
      ['o', 'l']
    case TagLi{}:
      ['l', 'i']
    case TagA{}:
      ['a']
    case TagCode{}:
      ['c', 'o', 'd', 'e']
    case TagPre{}:
      ['p', 'r', 'e']
    case TagBlockquote{}:
      ['b', 'l', 'o', 'c', 'k', 'q', 'u', 'o', 't', 'e']

# Exact byte length of `</tag>`
def close_tag_byte_len(t: AllowedTag) -> U32:
  match t:
    case TagP{}:
      4
    case TagBr{}:
      0
    case TagStrong{}:
      9
    case TagB{}:
      4
    case TagEm{}:
      5
    case TagI{}:
      4
    case TagU{}:
      4
    case TagUl{}:
      5
    case TagOl{}:
      5
    case TagLi{}:
      5
    case TagA{}:
      4
    case TagCode{}:
      7
    case TagPre{}:
      6
    case TagBlockquote{}:
      13

def pick_class(cond: Bool, hit: TagClass, fallback: TagClass) -> TagClass:
  match cond:
    case True{}:
      hit
    case False{}:
      fallback

def classify_tag_name(+name: +List<Char>) -> TagClass:
  pick_class(list_char_eq(name, ['p']), ClassAllowed{TagP{}},
  pick_class(list_char_eq(name, ['b', 'r']), ClassAllowed{TagBr{}},
  pick_class(list_char_eq(name, ['s', 't', 'r', 'o', 'n', 'g']), ClassAllowed{TagStrong{}},
  pick_class(list_char_eq(name, ['b']), ClassAllowed{TagB{}},
  pick_class(list_char_eq(name, ['e', 'm']), ClassAllowed{TagEm{}},
  pick_class(list_char_eq(name, ['i']), ClassAllowed{TagI{}},
  pick_class(list_char_eq(name, ['u']), ClassAllowed{TagU{}},
  pick_class(list_char_eq(name, ['u', 'l']), ClassAllowed{TagUl{}},
  pick_class(list_char_eq(name, ['o', 'l']), ClassAllowed{TagOl{}},
  pick_class(list_char_eq(name, ['l', 'i']), ClassAllowed{TagLi{}},
  pick_class(list_char_eq(name, ['a']), ClassAllowed{TagA{}},
  pick_class(list_char_eq(name, ['c', 'o', 'd', 'e']), ClassAllowed{TagCode{}},
  pick_class(list_char_eq(name, ['p', 'r', 'e']), ClassAllowed{TagPre{}},
  pick_class(list_char_eq(name, ['b', 'l', 'o', 'c', 'k', 'q', 'u', 'o', 't', 'e']), ClassAllowed{TagBlockquote{}},
  pick_class(list_char_eq(name, ['s', 'c', 'r', 'i', 'p', 't']), ClassRawSkip{RawScript{}},
  pick_class(list_char_eq(name, ['s', 't', 'y', 'l', 'e']), ClassRawSkip{RawStyle{}},
  pick_class(list_char_eq(name, ['n', 'o', 's', 'c', 'r', 'i', 'p', 't']), ClassRawSkip{RawNoscript{}},
  pick_class(list_char_eq(name, ['t', 'e', 'm', 'p', 'l', 'a', 't', 'e']), ClassRawSkip{RawTemplate{}},
  pick_class(list_char_eq(name, ['i', 'f', 'r', 'a', 'm', 'e']), ClassRawSkip{RawIframe{}},
  pick_class(list_char_eq(name, ['s', 'v', 'g']), ClassRawSkip{RawSvg{}},
  pick_class(list_char_eq(name, ['m', 'a', 't', 'h']), ClassRawSkip{RawMath{}},
             ClassUnknown{})))))))))))))))))))))

def build_open_tag_chars(t: AllowedTag) -> +List<Char>:
  List.append(&2, Char, ['<'], List.append(&2, Char, tag_name_chars(t), ['>']))

def build_close_tag_chars(t: AllowedTag) -> +List<Char>:
  List.append(&2, Char, ['<', '/'], List.append(&2, Char, tag_name_chars(t), ['>']))

# Fixed ASCII wrapper bytes: `<a href="` (9) + `" rel="noopener noreferrer" target="_blank">` (44) = 53
def anchor_wrapper_bytes() -> U32:
  53

def fits_anchor_tag_cap(esc_bytes: U32) -> Bool:
  P.u32_le(U32.add(anchor_wrapper_bytes(), esc_bytes), max_tag_bytes())

def build_anchor_tag_if_fits(fits: Bool, esc_rev: +List<Char>) -> +Maybe<+List<Char>>:
  match fits:
    case False{}:
      None{}
    case True{}:
      with_uri_rev = prepend_rev(
        List.reverse(&2, Char, esc_rev),
        ['"', '=', 'f', 'e', 'r', 'h', ' ', 'a', '<']
      )
      Some{List.reverse(
        &2,
        Char,
        prepend_rev(
          ['"', ' ', 'r', 'e', 'l', '=', '"', 'n', 'o', 'o', 'p', 'e', 'n', 'e', 'r', ' ',
           'n', 'o', 'r', 'e', 'f', 'e', 'r', 'r', 'e', 'r', '"', ' ', 't', 'a', 'r', 'g',
           'e', 't', '=', '"', '_', 'b', 'l', 'a', 'n', 'k', '"', '>'],
          with_uri_rev
        )
      )}

def build_anchor_open_if(safe: Bool, uri: +List<Char>) -> +Maybe<+List<Char>>:
  match safe:
    case False{}:
      Some{['<', 'a', '>']}
    case True{}:
      +esc_rev = push_escaped_list(uri, Nil{})
      build_anchor_tag_if_fits(fits_anchor_tag_cap(utf8_list_bytes(esc_rev)), esc_rev)

def build_anchor_open(found_href: +Maybe<+List<Char>>) -> +Maybe<+List<Char>>:
  match found_href:
    case None{}:
      Some{['<', 'a', '>']}
    case Some{raw_uri}:
      +norm = normalize_href_uri(raw_uri)
      build_anchor_open_if(has_scheme_allowlist(norm), norm)

# --- Bounded Attribute Extractor for Buffered `<a ...>` Tag (<= 4,096 chars) ---

type AttrParseMode is Data:
  ApScan{name_rev: +List<Char>}
  ApEqWait{}
  ApHrefVal{quote: U32, val_rev: +List<Char>}
  ApSkipInit{}
  ApSkipVal{quote: U32}

type AttrParseState is Data:
  ApSt{mode: AttrParseMode, found_href: +Maybe<+List<Char>>}

def keep_first_href(prev: +Maybe<+List<Char>>, candidate: +List<Char>) -> +Maybe<+List<Char>>:
  match prev:
    case Some{existing}:
      Some{existing}
    case None{}:
      Some{candidate}

def ap_step_scan(
  is_eq: Bool,
  is_attr_ch: Bool,
  name_rev: +List<Char>,
  ch: Char,
  +found_href: +Maybe<+List<Char>>
) -> AttrParseState:
  match is_eq is_attr_ch:
    case True{} _:
      Bool.pick(
        AttrParseState,
        list_char_eq(name_rev, ['f', 'e', 'r', 'h']),
        ApSt{ApEqWait{}, found_href},
        ApSt{ApSkipInit{}, found_href}
      )
    case False{} True{}:
      ApSt{ApScan{Con{Char.to_lower(ch), name_rev}}, found_href}
    case False{} False{}:
      ApSt{ApScan{Nil{}}, found_href}

def ap_step_eq_wait(
  is_ws: Bool,
  is_dq: Bool,
  is_sq: Bool,
  ch: Char,
  found_href: +Maybe<+List<Char>>
) -> AttrParseState:
  match is_ws is_dq is_sq:
    case True{} _ _:
      ApSt{ApEqWait{}, found_href}
    case False{} True{} _:
      ApSt{ApHrefVal{34, Nil{}}, found_href}
    case False{} False{} True{}:
      ApSt{ApHrefVal{39, Nil{}}, found_href}
    case False{} False{} False{}:
      ApSt{ApHrefVal{0, Con{ch, Nil{}}}, found_href}

def ap_step_href_val(
  unquoted: Bool,
  quote_match: Bool,
  is_ws: Bool,
  quote: U32,
  val_rev: +List<Char>,
  ch: Char,
  found_href: +Maybe<+List<Char>>
) -> AttrParseState:
  match unquoted quote_match is_ws:
    case True{} _ True{}:
      ApSt{ApScan{Nil{}}, keep_first_href(found_href, List.reverse(&2, Char, val_rev))}
    case True{} _ False{}:
      ApSt{ApHrefVal{0, Con{ch, val_rev}}, found_href}
    case False{} True{} _:
      ApSt{ApScan{Nil{}}, keep_first_href(found_href, List.reverse(&2, Char, val_rev))}
    case False{} False{} _:
      ApSt{ApHrefVal{quote, Con{ch, val_rev}}, found_href}

def ap_step_skip_init(
  is_ws: Bool,
  is_dq: Bool,
  is_sq: Bool,
  found_href: +Maybe<+List<Char>>
) -> AttrParseState:
  match is_ws is_dq is_sq:
    case True{} _ _:
      ApSt{ApSkipInit{}, found_href}
    case False{} True{} _:
      ApSt{ApSkipVal{34}, found_href}
    case False{} False{} True{}:
      ApSt{ApSkipVal{39}, found_href}
    case False{} False{} False{}:
      ApSt{ApSkipVal{0}, found_href}

def ap_step_skip_val(
  unquoted: Bool,
  quote_match: Bool,
  is_ws: Bool,
  quote: U32,
  found_href: +Maybe<+List<Char>>
) -> AttrParseState:
  match unquoted quote_match is_ws:
    case True{} _ True{}:
      ApSt{ApScan{Nil{}}, found_href}
    case True{} _ False{}:
      ApSt{ApSkipVal{0}, found_href}
    case False{} True{} _:
      ApSt{ApScan{Nil{}}, found_href}
    case False{} False{} _:
      ApSt{ApSkipVal{quote}, found_href}

def ap_step_dispatch(
  mode: AttrParseMode,
  found_href: +Maybe<+List<Char>>,
  +ch: Char,
  +code: U32
) -> AttrParseState:
  match mode:
    case ApScan{name_rev}:
      ap_step_scan(P.u32_eq(code, 61), is_attr_name_char(ch), name_rev, ch, found_href)
    case ApEqWait{}:
      ap_step_eq_wait(is_ascii_whitespace(ch), P.u32_eq(code, 34), P.u32_eq(code, 39), ch, found_href)
    case ApHrefVal{+quote, val_rev}:
      ap_step_href_val(
        P.u32_eq(quote, 0),
        P.u32_eq(quote, code),
        is_ascii_whitespace(ch),
        quote,
        val_rev,
        ch,
        found_href
      )
    case ApSkipInit{}:
      ap_step_skip_init(is_ascii_whitespace(ch), P.u32_eq(code, 34), P.u32_eq(code, 39), found_href)
    case ApSkipVal{+quote}:
      ap_step_skip_val(
        P.u32_eq(quote, 0),
        P.u32_eq(quote, code),
        is_ascii_whitespace(ch),
        quote,
        found_href
      )

def ap_step(st: AttrParseState, +ch: Char) -> AttrParseState:
  match st:
    case ApSt{mode, found_href}:
      ap_step_dispatch(mode, found_href, ch, Char.to_u32(ch))

def ap_finish(st: AttrParseState) -> +Maybe<+List<Char>>:
  match st:
    case ApSt{mode, +found_href}:
      match mode:
        case ApHrefVal{+quote, val_rev}:
          Bool.pick(
            +Maybe<+List<Char>>,
            P.u32_eq(quote, 0),
            keep_first_href(found_href, List.reverse(&2, Char, val_rev)),
            found_href
          )
        case _:
          found_href

def extract_href_go(xs: +List<Char>, st: AttrParseState) -> +Maybe<+List<Char>>:
  match xs:
    case Nil{}:
      ap_finish(st)
    case Con{ch, tail}:
      extract_href_go(tail, ap_step(st, ch))

def extract_href(attr_chars: +List<Char>) -> +Maybe<+List<Char>>:
  extract_href_go(attr_chars, ApSt{ApScan{Nil{}}, None{}})

# Split buffered tag content into (lowercase_name, rest_after_name) in a tail-recursive single pass
type SplitTagName is Data:
  TagNameSplit{name: +List<Char>, rest: +List<Char>}

def split_tag_name_tr(xs: +List<Char>, +in_name: Bool, +name_rev: +List<Char>, +rest_rev: +List<Char>) -> SplitTagName:
  match xs:
    case Nil{}:
      TagNameSplit{List.reverse(&2, Char, name_rev), List.reverse(&2, Char, rest_rev)}
    case Con{+h, t}:
      +still = Bool.and(in_name, is_tag_name_char(h))
      split_tag_name_tr(
        t,
        still,
        Bool.pick(+List<Char>, still, Con{Char.to_lower(h), name_rev}, name_rev),
        Bool.pick(+List<Char>, still, rest_rev, Con{h, rest_rev})
      )

def split_tag_name_go(xs: +List<Char>, in_name: Bool) -> SplitTagName:
  split_tag_name_tr(xs, in_name, Nil{}, Nil{})

# --- Budget-Safe Emission & Open-Tag LIFO Stack Helpers ---

def fits_budget(+out_bytes: U32, +reserved_close: U32, +max_output: U32, +emit_len: U32, +add_res: U32) -> Bool:
  +used = U32.add(out_bytes, reserved_close)
  +has_room = P.u32_le(used, max_output)
  +avail = U32.sub(max_output, used)
  +fits_emit = P.u32_le(emit_len, avail)
  +fits_res = P.u32_le(add_res, U32.sub(avail, emit_len))
  Bool.and(has_room, Bool.and(fits_emit, fits_res))

def emit_if_fits(
  fits: Bool,
  mode: HtmlScanMode,
  stack: +List<AllowedTag>,
  depth: U32,
  out_rev: +List<Char>,
  out_bytes: U32,
  reserved_close: U32,
  max_output: U32,
  chars: +List<Char>,
  char_bytes: U32
) -> HtmlScanState:
  match fits:
    case True{}:
      ScanSt{mode, stack, depth, prepend_rev(chars, out_rev), U32.add(out_bytes, char_bytes), reserved_close, max_output}
    case False{}:
      ScanSt{mode, stack, depth, out_rev, out_bytes, reserved_close, max_output}

def emit_text_chunk(st: HtmlScanState, +chars: +List<Char>, next_mode: HtmlScanMode) -> HtmlScanState:
  match st:
    case ScanSt{_, stack, depth, out_rev, +out_bytes, +reserved_close, +max_output}:
      +n = utf8_list_bytes(chars)
      emit_if_fits(
        fits_budget(out_bytes, reserved_close, max_output, n, 0),
        next_mode,
        stack,
        depth,
        out_rev,
        out_bytes,
        reserved_close,
        max_output,
        chars,
        n
      )

def emit_escaped_char_to_state(st: HtmlScanState, ch: Char, next_mode: HtmlScanMode) -> HtmlScanState:
  emit_text_chunk(st, escape_char_list(ch), next_mode)

def emit_escaped_list_to_state(xs: +List<Char>, st: HtmlScanState, +next_mode: HtmlScanMode) -> HtmlScanState:
  match xs:
    case Nil{}:
      match st:
        case ScanSt{_, stack, depth, out_rev, out_bytes, reserved, max_out}:
          ScanSt{next_mode, stack, depth, out_rev, out_bytes, reserved, max_out}
    case Con{h, t}:
      emit_escaped_list_to_state(t, emit_escaped_char_to_state(st, h, next_mode), next_mode)

# Entity-preserving fallback emitter (flushes aborted `<...` tag buffers as safe text without double-encoding)
def flush_text_entity_semi(
  recognized: Bool,
  body: +List<Char>,
  st: HtmlScanState
) -> HtmlScanState:
  match recognized:
    case True{}:
      emit_text_chunk(st, List.append(&2, Char, ['&'], List.append(&2, Char, body, [';'])), ModeText{})
    case False{}:
      st1 = emit_text_chunk(st, ['&', 'a', 'm', 'p', ';'], ModeText{})
      emit_escaped_list_to_state(List.append(&2, Char, body, [';']), st1, ModeText{})

def flush_fallback_text_ent_step(
  is_semi: Bool,
  is_amp: Bool,
  is_body: Bool,
  under_cap: Bool,
  buf_rev: +List<Char>,
  len: U32,
  ch: Char,
  st: HtmlScanState
) -> HtmlScanState:
  match is_semi is_amp is_body under_cap:
    case True{} _ _ _:
      +body = List.reverse(&2, Char, buf_rev)
      flush_text_entity_semi(is_recognized_entity(body), body, st)
    case False{} True{} _ _:
      st1 = emit_text_chunk(st, ['&', 'a', 'm', 'p', ';'], ModeText{})
      emit_escaped_list_to_state(List.reverse(&2, Char, buf_rev), st1, ModeTextEntity{Nil{}, 0})
    case False{} False{} True{} True{}:
      match st:
        case ScanSt{_, stack, depth, out_rev, out_bytes, reserved, max_out}:
          ScanSt{ModeTextEntity{Con{ch, buf_rev}, U32.inc(len)}, stack, depth, out_rev, out_bytes, reserved, max_out}
    case _ _ _ _:
      st1 = emit_text_chunk(st, ['&', 'a', 'm', 'p', ';'], ModeText{})
      st2 = emit_escaped_list_to_state(List.reverse(&2, Char, buf_rev), st1, ModeText{})
      emit_escaped_char_to_state(st2, ch, ModeText{})

def set_mode(st: HtmlScanState, next_mode: HtmlScanMode) -> HtmlScanState:
  match st:
    case ScanSt{_, stack, depth, out_rev, out_bytes, reserved, max_out}:
      ScanSt{next_mode, stack, depth, out_rev, out_bytes, reserved, max_out}

def flush_fallback_plain_char(is_amp: Bool, ch: Char, st: HtmlScanState) -> HtmlScanState:
  match is_amp:
    case True{}:
      set_mode(st, ModeTextEntity{Nil{}, 0})
    case False{}:
      emit_escaped_char_to_state(st, ch, ModeText{})

def flush_fallback_text_char(st: HtmlScanState, +ch: Char) -> HtmlScanState:
  match st:
    case ScanSt{mode, stack, depth, out_rev, out_bytes, reserved, max_out}:
      match mode:
        case ModeTextEntity{buf_rev, +len}:
          flush_fallback_text_ent_step(
            Char.is_eq(ch, ';'),
            Char.is_eq(ch, '&'),
            is_entity_body_char(ch),
            P.u32_lt(len, 10),
            buf_rev,
            len,
            ch,
            ScanSt{ModeText{}, stack, depth, out_rev, out_bytes, reserved, max_out}
          )
        case _:
          flush_fallback_plain_char(
            Char.is_eq(ch, '&'),
            ch,
            ScanSt{ModeText{}, stack, depth, out_rev, out_bytes, reserved, max_out}
          )

def flush_fallback_text_go(xs: +List<Char>, st: HtmlScanState) -> HtmlScanState:
  match xs:
    case Nil{}:
      match st:
        case ScanSt{mode, stack, depth, out_rev, out_bytes, reserved, max_out}:
          match mode:
            case ModeTextEntity{buf_rev, _}:
              st1 = emit_text_chunk(
                ScanSt{ModeText{}, stack, depth, out_rev, out_bytes, reserved, max_out},
                ['&', 'a', 'm', 'p', ';'],
                ModeText{}
              )
              emit_escaped_list_to_state(List.reverse(&2, Char, buf_rev), st1, ModeText{})
            case _:
              ScanSt{ModeText{}, stack, depth, out_rev, out_bytes, reserved, max_out}
    case Con{h, t}:
      flush_fallback_text_go(t, flush_fallback_text_char(st, h))

def flush_aborted_tag_buf(st: HtmlScanState, buf_rev: +List<Char>, next_mode: HtmlScanMode) -> HtmlScanState:
  st1 = emit_text_chunk(st, ['&', 'l', 't', ';'], ModeText{})
  st2 = flush_fallback_text_go(List.reverse(&2, Char, buf_rev), st1)
  set_mode(st2, next_mode)

def open_allowed_tag_if(
  can_open: Bool,
  t: AllowedTag,
  tag_chars: +List<Char>,
  tag_bytes: U32,
  close_bytes: U32,
  st: HtmlScanState
) -> HtmlScanState:
  match can_open st:
    case True{} ScanSt{_, stack, depth, out_rev, out_bytes, reserved, max_out}:
      ScanSt{
        ModeText{},
        Con{t, stack},
        U32.inc(depth),
        prepend_rev(tag_chars, out_rev),
        U32.add(out_bytes, tag_bytes),
        U32.add(reserved, close_bytes),
        max_out
      }
    case False{} ScanSt{_, stack, depth, out_rev, out_bytes, reserved, max_out}:
      ScanSt{ModeText{}, stack, depth, out_rev, out_bytes, reserved, max_out}

def open_allowed_tag_with_chars(
  st: HtmlScanState,
  t: AllowedTag,
  +tag_chars: +List<Char>,
  +close_bytes: U32
) -> HtmlScanState:
  match st:
    case ScanSt{_, stack, +depth, out_rev, +out_bytes, +reserved, +max_out}:
      +tag_bytes = utf8_list_bytes(tag_chars)
      can_open = Bool.and(
        P.u32_lt(depth, max_nesting_depth()),
        fits_budget(out_bytes, reserved, max_out, tag_bytes, close_bytes)
      )
      open_allowed_tag_if(
        can_open,
        t,
        tag_chars,
        tag_bytes,
        close_bytes,
        ScanSt{ModeText{}, stack, depth, out_rev, out_bytes, reserved, max_out}
      )

def open_allowed_tag_maybe(
  st: HtmlScanState,
  t: AllowedTag,
  maybe_tag: +Maybe<+List<Char>>,
  close_bytes: U32
) -> HtmlScanState:
  match maybe_tag:
    case None{}:
      set_mode(st, ModeText{})
    case Some{tag_chars}:
      open_allowed_tag_with_chars(st, t, tag_chars, close_bytes)

def open_allowed_tag(st: HtmlScanState, +t: AllowedTag, attr_rest: +List<Char>) -> HtmlScanState:
  match t:
    case TagBr{}:
      emit_text_chunk(st, ['<', 'b', 'r', '>'], ModeText{})
    case TagA{}:
      open_allowed_tag_maybe(st, TagA{}, build_anchor_open(extract_href(attr_rest)), close_tag_byte_len(TagA{}))
    case other:
      open_allowed_tag_with_chars(st, other, build_open_tag_chars(other), close_tag_byte_len(other))

def close_allowed_tag_if(
  matched: Bool,
  +top: AllowedTag,
  rest_stack: +List<AllowedTag>,
  depth: U32,
  out_rev: +List<Char>,
  out_bytes: U32,
  reserved: U32,
  max_out: U32
) -> HtmlScanState:
  match matched:
    case True{}:
      close_chars = build_close_tag_chars(top)
      +close_bytes = close_tag_byte_len(top)
      ScanSt{
        ModeText{},
        rest_stack,
        U32.sub(depth, 1),
        prepend_rev(close_chars, out_rev),
        U32.add(out_bytes, close_bytes),
        U32.sub(reserved, close_bytes),
        max_out
      }
    case False{}:
      # Drop stray / mismatched closing tag
      ScanSt{ModeText{}, Con{top, rest_stack}, depth, out_rev, out_bytes, reserved, max_out}

def close_allowed_tag(st: HtmlScanState, t: AllowedTag) -> HtmlScanState:
  match st:
    case ScanSt{_, stack, depth, out_rev, out_bytes, reserved, max_out}:
      match stack:
        case Nil{}:
          ScanSt{ModeText{}, Nil{}, depth, out_rev, out_bytes, reserved, max_out}
        case Con{+top, rest}:
          close_allowed_tag_if(
            allowed_tag_eq(top, t),
            top,
            rest,
            depth,
            out_rev,
            out_bytes,
            reserved,
            max_out
          )

def apply_complete_tag(st: HtmlScanState, is_close: Bool, cls: TagClass, attr_rest: +List<Char>) -> HtmlScanState:
  match is_close cls:
    case False{} ClassAllowed{t}:
      open_allowed_tag(st, t, attr_rest)
    case True{} ClassAllowed{t}:
      close_allowed_tag(st, t)
    case False{} ClassRawSkip{rt}:
      set_mode(st, ModeRawText{rt})
    case _ _:
      set_mode(st, ModeText{})

def process_split_tag(st: HtmlScanState, is_close: Bool, sp: SplitTagName) -> HtmlScanState:
  match sp:
    case TagNameSplit{name, rest}:
      apply_complete_tag(st, is_close, classify_tag_name(name), rest)

def process_complete_tag_dispatch(
  st: HtmlScanState,
  is_close: Bool,
  full: +List<Char>,
  after_slash: +List<Char>
) -> HtmlScanState:
  match is_close:
    case True{}:
      process_split_tag(st, True{}, split_tag_name_go(after_slash, True{}))
    case False{}:
      process_split_tag(st, False{}, split_tag_name_go(full, True{}))

def process_complete_tag(st: HtmlScanState, raw_tag_chars: +List<Char>) -> HtmlScanState:
  match raw_tag_chars:
    case Nil{}:
      set_mode(st, ModeText{})
    case Con{+h, +t}:
      process_complete_tag_dispatch(st, Char.is_eq(h, '/'), Con{h, t}, t)

# --- Single-Character Finite-State Scanner Step ---

def step_mode_text(is_lt: Bool, is_amp: Bool, ch: Char, st: HtmlScanState) -> HtmlScanState:
  match is_lt is_amp:
    case True{} _:
      set_mode(st, ModeTagStart{})
    case False{} True{}:
      set_mode(st, ModeTextEntity{Nil{}, 0})
    case False{} False{}:
      emit_escaped_char_to_state(st, ch, ModeText{})

def step_mode_text_entity(
  is_semi: Bool,
  is_lt: Bool,
  is_amp: Bool,
  is_body: Bool,
  under_cap: Bool,
  buf_rev: +List<Char>,
  len: U32,
  ch: Char,
  st: HtmlScanState
) -> HtmlScanState:
  match is_semi is_lt is_amp is_body under_cap:
    case True{} _ _ _ _:
      +body = List.reverse(&2, Char, buf_rev)
      flush_text_entity_semi(is_recognized_entity(body), body, st)
    case False{} True{} _ _ _:
      st1 = emit_text_chunk(st, ['&', 'a', 'm', 'p', ';'], ModeText{})
      emit_escaped_list_to_state(List.reverse(&2, Char, buf_rev), st1, ModeTagStart{})
    case False{} False{} True{} _ _:
      st1 = emit_text_chunk(st, ['&', 'a', 'm', 'p', ';'], ModeText{})
      emit_escaped_list_to_state(List.reverse(&2, Char, buf_rev), st1, ModeTextEntity{Nil{}, 0})
    case False{} False{} False{} True{} True{}:
      set_mode(st, ModeTextEntity{Con{ch, buf_rev}, U32.inc(len)})
    case _ _ _ _ _:
      st1 = emit_text_chunk(st, ['&', 'a', 'm', 'p', ';'], ModeText{})
      st2 = emit_escaped_list_to_state(List.reverse(&2, Char, buf_rev), st1, ModeText{})
      emit_escaped_char_to_state(st2, ch, ModeText{})

def step_mode_tag_start(
  is_bang: Bool,
  is_qmark: Bool,
  is_slash: Bool,
  is_alpha: Bool,
  is_lt: Bool,
  is_amp: Bool,
  ch: Char,
  st: HtmlScanState
) -> HtmlScanState:
  match is_bang is_qmark is_slash is_alpha is_lt is_amp:
    case True{} _ _ _ _ _:
      set_mode(st, ModeBang1{})
    case False{} True{} _ _ _ _:
      set_mode(st, ModeProcInstr{})
    case False{} False{} True{} _ _ _:
      set_mode(st, ModeTagBuf{Con{'/', Nil{}}, 1, 0})
    case False{} False{} False{} True{} _ _:
      set_mode(st, ModeTagBuf{Con{ch, Nil{}}, 1, 0})
    case False{} False{} False{} False{} True{} _:
      emit_text_chunk(st, ['&', 'l', 't', ';'], ModeTagStart{})
    case False{} False{} False{} False{} False{} True{}:
      emit_text_chunk(st, ['&', 'l', 't', ';'], ModeTextEntity{Nil{}, 0})
    case False{} False{} False{} False{} False{} False{}:
      st1 = emit_text_chunk(st, ['&', 'l', 't', ';'], ModeText{})
      emit_escaped_char_to_state(st1, ch, ModeText{})

def update_tag_quote(unquoted: Bool, quote_match: Bool, is_dq: Bool, is_sq: Bool, quote: U32) -> U32:
  match unquoted quote_match is_dq is_sq:
    case True{} _ True{} _:
      34
    case True{} _ False{} True{}:
      39
    case True{} _ False{} False{}:
      0
    case False{} True{} _ _:
      0
    case False{} False{} _ _:
      quote

def step_mode_tag_buf(
  unquoted: Bool,
  is_gt: Bool,
  is_lt: Bool,
  at_cap: Bool,
  is_amp: Bool,
  next_q: U32,
  buf_rev: +List<Char>,
  len: U32,
  ch: Char,
  st: HtmlScanState
) -> HtmlScanState:
  match unquoted is_gt is_lt at_cap is_amp:
    case True{} True{} _ _ _:
      process_complete_tag(st, List.reverse(&2, Char, buf_rev))
    case True{} False{} True{} _ _:
      flush_aborted_tag_buf(st, buf_rev, ModeTagStart{})
    case _ _ _ True{} True{}:
      flush_aborted_tag_buf(st, buf_rev, ModeTextEntity{Nil{}, 0})
    case _ _ _ True{} False{}:
      st1 = flush_aborted_tag_buf(st, buf_rev, ModeText{})
      emit_escaped_char_to_state(st1, ch, ModeText{})
    case _ _ _ False{} _:
      set_mode(st, ModeTagBuf{Con{ch, buf_rev}, U32.inc(len), next_q})

def step_mode_bang1(is_dash: Bool, is_lbrack: Bool, is_gt: Bool, st: HtmlScanState) -> HtmlScanState:
  match is_dash is_lbrack is_gt:
    case True{} _ _:
      set_mode(st, ModeBangDash1{})
    case False{} True{} _:
      set_mode(st, ModeCdataCheck{0})
    case False{} False{} True{}:
      set_mode(st, ModeText{})
    case False{} False{} False{}:
      set_mode(st, ModeDoctype{})

def step_mode_bang_dash1(is_dash: Bool, is_gt: Bool, st: HtmlScanState) -> HtmlScanState:
  match is_dash is_gt:
    case True{} _:
      set_mode(st, ModeComment{0})
    case False{} True{}:
      set_mode(st, ModeText{})
    case False{} False{}:
      set_mode(st, ModeDoctype{})

def step_mode_comment(is_dash: Bool, is_gt: Bool, +dashes: U32, st: HtmlScanState) -> HtmlScanState:
  match is_dash is_gt:
    case True{} _:
      next_d = Bool.pick(U32, P.u32_lt(dashes, 2), U32.inc(dashes), 2)
      set_mode(st, ModeComment{next_d})
    case False{} True{}:
      set_mode(st, Bool.pick(HtmlScanMode, P.u32_eq(dashes, 2), ModeText{}, ModeComment{0}))
    case False{} False{}:
      set_mode(st, ModeComment{0})

def cdata_expected_char(+idx: U32) -> Char:
  Bool.pick(Char, P.u32_eq(idx, 0), 'c',
  Bool.pick(Char, P.u32_eq(idx, 1), 'd',
  Bool.pick(Char, P.u32_eq(idx, 2), 'a',
  Bool.pick(Char, P.u32_eq(idx, 3), 't',
  Bool.pick(Char, P.u32_eq(idx, 4), 'a', '[')))))

def step_mode_cdata_check(
  matched_ch: Bool,
  is_final: Bool,
  is_gt: Bool,
  matched: U32,
  st: HtmlScanState
) -> HtmlScanState:
  match matched_ch is_final is_gt:
    case True{} True{} _:
      set_mode(st, ModeCdataBody{0})
    case True{} False{} _:
      set_mode(st, ModeCdataCheck{U32.inc(matched)})
    case False{} _ True{}:
      set_mode(st, ModeText{})
    case False{} _ False{}:
      set_mode(st, ModeDoctype{})

def step_mode_cdata_body(is_rbrack: Bool, is_gt: Bool, +brackets: U32, st: HtmlScanState) -> HtmlScanState:
  match is_rbrack is_gt:
    case True{} _:
      next_b = Bool.pick(U32, P.u32_lt(brackets, 2), U32.inc(brackets), 2)
      set_mode(st, ModeCdataBody{next_b})
    case False{} True{}:
      set_mode(st, Bool.pick(HtmlScanMode, P.u32_eq(brackets, 2), ModeText{}, ModeCdataBody{0}))
    case False{} False{}:
      set_mode(st, ModeCdataBody{0})

def step_mode_skip_to_gt(is_gt: Bool, stay_mode: HtmlScanMode, st: HtmlScanState) -> HtmlScanState:
  match is_gt:
    case True{}:
      set_mode(st, ModeText{})
    case False{}:
      set_mode(st, stay_mode)

def step_mode_raw_text(is_lt: Bool, raw: RawSkipTag, st: HtmlScanState) -> HtmlScanState:
  match is_lt:
    case True{}:
      set_mode(st, ModeRawCloseStart{raw})
    case False{}:
      set_mode(st, ModeRawText{raw})

def step_mode_raw_close_start(is_slash: Bool, is_lt: Bool, raw: RawSkipTag, st: HtmlScanState) -> HtmlScanState:
  match is_slash is_lt:
    case True{} _:
      set_mode(st, ModeRawCloseName{raw, Nil{}, 0})
    case False{} True{}:
      set_mode(st, ModeRawCloseStart{raw})
    case False{} False{}:
      set_mode(st, ModeRawText{raw})

def check_raw_close_match(expected: RawSkipTag, cls: TagClass) -> Bool:
  match cls:
    case ClassRawSkip{found}:
      raw_tag_eq(expected, found)
    case _:
      False{}

def finish_raw_close(matched: Bool, is_gt: Bool, raw: RawSkipTag, st: HtmlScanState) -> HtmlScanState:
  match matched is_gt:
    case True{} True{}:
      set_mode(st, ModeText{})
    case True{} False{}:
      set_mode(st, ModeDoctype{})
    case False{} _:
      set_mode(st, ModeRawText{raw})

def step_mode_raw_close_name(
  is_name: Bool,
  is_gt: Bool,
  is_ws: Bool,
  is_lt: Bool,
  under_cap: Bool,
  +raw: RawSkipTag,
  name_rev: +List<Char>,
  len: U32,
  ch: Char,
  st: HtmlScanState
) -> HtmlScanState:
  match is_name is_gt is_ws is_lt under_cap:
    case True{} _ _ _ True{}:
      set_mode(st, ModeRawCloseName{raw, Con{Char.to_lower(ch), name_rev}, U32.inc(len)})
    case True{} _ _ _ False{}:
      set_mode(st, ModeRawCloseName{raw, name_rev, len})
    case False{} True{} _ _ _:
      finish_raw_close(check_raw_close_match(raw, classify_tag_name(List.reverse(&2, Char, name_rev))), True{}, raw, st)
    case False{} False{} True{} _ _:
      finish_raw_close(check_raw_close_match(raw, classify_tag_name(List.reverse(&2, Char, name_rev))), False{}, raw, st)
    case False{} False{} False{} True{} _:
      set_mode(st, ModeRawCloseStart{raw})
    case False{} False{} False{} False{} _:
      set_mode(st, ModeRawText{raw})

def scan_step_dispatch(
  mode: HtmlScanMode,
  st_base: HtmlScanState,
  +ch: Char,
  +code: U32
) -> HtmlScanState:
  match mode:
    case ModeText{}:
      step_mode_text(P.u32_eq(code, 60), P.u32_eq(code, 38), ch, st_base)
    case ModeTextEntity{buf_rev, +len}:
      step_mode_text_entity(
        P.u32_eq(code, 59),
        P.u32_eq(code, 60),
        P.u32_eq(code, 38),
        is_entity_body_char(ch),
        P.u32_lt(len, 10),
        buf_rev,
        len,
        ch,
        st_base
      )
    case ModeTagStart{}:
      step_mode_tag_start(
        P.u32_eq(code, 33),
        P.u32_eq(code, 63),
        P.u32_eq(code, 47),
        Char.is_alpha(ch),
        P.u32_eq(code, 60),
        P.u32_eq(code, 38),
        ch,
        st_base
      )
    case ModeTagBuf{buf_rev, +len, +quote}:
      +unq = P.u32_eq(quote, 0)
      next_q = update_tag_quote(unq, P.u32_eq(quote, code), P.u32_eq(code, 34), P.u32_eq(code, 39), quote)
      step_mode_tag_buf(
        unq,
        P.u32_eq(code, 62),
        P.u32_eq(code, 60),
        P.u32_ge(len, max_tag_bytes()),
        P.u32_eq(code, 38),
        next_q,
        buf_rev,
        len,
        ch,
        st_base
      )
    case ModeBang1{}:
      step_mode_bang1(P.u32_eq(code, 45), P.u32_eq(code, 91), P.u32_eq(code, 62), st_base)
    case ModeBangDash1{}:
      step_mode_bang_dash1(P.u32_eq(code, 45), P.u32_eq(code, 62), st_base)
    case ModeComment{dashes}:
      step_mode_comment(P.u32_eq(code, 45), P.u32_eq(code, 62), dashes, st_base)
    case ModeCdataCheck{+matched}:
      step_mode_cdata_check(
        Char.is_eq(Char.to_lower(ch), cdata_expected_char(matched)),
        P.u32_eq(matched, 5),
        P.u32_eq(code, 62),
        matched,
        st_base
      )
    case ModeCdataBody{brackets}:
      step_mode_cdata_body(P.u32_eq(code, 93), P.u32_eq(code, 62), brackets, st_base)
    case ModeDoctype{}:
      step_mode_skip_to_gt(P.u32_eq(code, 62), ModeDoctype{}, st_base)
    case ModeProcInstr{}:
      step_mode_skip_to_gt(P.u32_eq(code, 62), ModeProcInstr{}, st_base)
    case ModeRawText{raw}:
      step_mode_raw_text(P.u32_eq(code, 60), raw, st_base)
    case ModeRawCloseStart{raw}:
      step_mode_raw_close_start(P.u32_eq(code, 47), P.u32_eq(code, 60), raw, st_base)
    case ModeRawCloseName{raw, name_rev, +len}:
      step_mode_raw_close_name(
        is_tag_name_char(ch),
        P.u32_eq(code, 62),
        is_ascii_whitespace(ch),
        P.u32_eq(code, 60),
        P.u32_lt(len, 24),
        raw,
        name_rev,
        len,
        ch,
        st_base
      )

def scan_step(st: HtmlScanState, +ch: Char) -> HtmlScanState:
  match st:
    case ScanSt{mode, stack, depth, out_rev, out_bytes, reserved, max_out}:
      scan_step_dispatch(
        mode,
        ScanSt{ModeText{}, stack, depth, out_rev, out_bytes, reserved, max_out},
        ch,
        Char.to_u32(ch)
      )

# --- EOF Flush: Fallback Pending Buffers + LIFO Auto-Close Open Stack ---

def close_all_open_tags(stack: +List<AllowedTag>, out_rev: +List<Char>) -> +List<Char>:
  match stack:
    case Nil{}:
      out_rev
    case Con{top, rest}:
      close_all_open_tags(rest, prepend_rev(build_close_tag_chars(top), out_rev))

def flush_mode_eof(mode: HtmlScanMode, st_base: HtmlScanState) -> HtmlScanState:
  match mode:
    case ModeTagStart{}:
      emit_text_chunk(st_base, ['&', 'l', 't', ';'], ModeText{})
    case ModeTagBuf{buf_rev, _, _}:
      flush_aborted_tag_buf(st_base, buf_rev, ModeText{})
    case ModeTextEntity{buf_rev, _}:
      st1 = emit_text_chunk(st_base, ['&', 'a', 'm', 'p', ';'], ModeText{})
      emit_escaped_list_to_state(List.reverse(&2, Char, buf_rev), st1, ModeText{})
    case _:
      st_base

def finish_eof_close(st_flushed: HtmlScanState) -> +List<Char>:
  match st_flushed:
    case ScanSt{_, rem_stack, _, final_rev, _, _, _}:
      List.reverse(&2, Char, close_all_open_tags(rem_stack, final_rev))

def finish_eof(st: HtmlScanState) -> +List<Char>:
  match st:
    case ScanSt{mode, stack, depth, out_rev, out_bytes, reserved, max_out}:
      finish_eof_close(flush_mode_eof(mode, ScanSt{ModeText{}, stack, depth, out_rev, out_bytes, reserved, max_out}))

def init_scan_state(max_output: U32) -> HtmlScanState:
  ScanSt{ModeText{}, Nil{}, 0, Nil{}, 0, 0, max_output}

# Structural single-pass O(n) scan: consumes EXACTLY one Char per recursive call on parameter 1
def scan_html_go(xs: +List<Char>, st: HtmlScanState) -> +List<Char>:
  match xs:
    case Nil{}:
      finish_eof(st)
    case Con{ch, tail}:
      scan_html_go(tail, scan_step(st, ch))

def sanitize_html_with_cap(xs: +List<Char>, max_output: U32) -> +List<Char>:
  scan_html_go(xs, init_scan_state(max_output))

def sanitize_html(xs: +List<Char>) -> +List<Char>:
  sanitize_html_with_cap(xs, default_max_output())

def sanitize_html_str_with_cap(s: String, max_output: U32) -> String:
  list_to_str_tr(sanitize_html_with_cap(str_to_list_tr(s), max_output))

def sanitize_html_str(s: String) -> String:
  sanitize_html_str_with_cap(s, default_max_output())

def step_count(xs: +List<Char>, st: HtmlScanState) -> Nat:
  match xs:
    case Nil{}:
      0n
    case Con{ch, tail}:
      1n+step_count(tail, scan_step(st, ch))

# --- Content-Format Contract (Anti-Double-Encoding) ---

def render_article(fmt: ContentFormat, raw: +List<Char>) -> +List<Char>:
  match fmt:
    case PlainText{}:
      escape_plain_text(raw)
    case SanitizedHtml{}:
      sanitize_html(raw)

def render_article_str(fmt: ContentFormat, raw: String) -> String:
  list_to_str_tr(render_article(fmt, str_to_list_tr(raw)))
