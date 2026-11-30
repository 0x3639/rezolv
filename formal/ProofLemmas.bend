# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026 Rezolv Contributors

# Shared proof lemmas imported ONLY by PROOF.bend files (zero runtime codegen footprint).
import Base

def bool_disc(b: Bool) -> Type:
  match b:
    case False{}:
      Empty
    case True{}:
      Unit

def false_eq_true_absurd(e: {False{} == True{} : Bool}) -> Empty:
  %Equal.sym(Bool, False{}, True{}, e) : bool_disc(_)
  Unit{}

def true_eq_false_absurd(e: {True{} == False{} : Bool}) -> Empty:
  %e : bool_disc(_)
  Unit{}

def bool_and_false_r(a: Bool) -> {Bool.and(a, False{}) == False{} : Bool}:
  match a:
    case False{}:
      {==}
    case True{}:
      {==}

def bool_or_true_r(a: Bool) -> {Bool.or(a, True{}) == True{} : Bool}:
  match a:
    case False{}:
      {==}
    case True{}:
      {==}

def nat_le_refl(a: Nat) -> {Nat.is_le(a, a) == True{} : Bool}:
  match a:
    case 0n:
      {==}
    case 1n+p:
      nat_le_refl(p)

def nat_le_zero_l(a: Nat) -> {Nat.is_le(0n, a) == True{} : Bool}:
  match a:
    case 0n:
      {==}
    case 1n+p:
      {==}

def nat_le_succ_r(a: Nat, b: Nat, h: {Nat.is_le(a, b) == True{} : Bool}) -> {Nat.is_le(a, 1n+b) == True{} : Bool}:
  match a b:
    case 0n 0n:
      {==}
    case 0n 1n+bp:
      {==}
    case 1n+ap 0n:
      Empty.absurd({Nat.is_le(1n+ap, 1n) == True{} : Bool}, false_eq_true_absurd(h))
    case 1n+ap 1n+bp:
      nat_le_succ_r(ap, bp, h)

def nat_le_trans(
  a: Nat,
  b: Nat,
  c: Nat,
  hab: {Nat.is_le(a, b) == True{} : Bool},
  hbc: {Nat.is_le(b, c) == True{} : Bool}
) -> {Nat.is_le(a, c) == True{} : Bool}:
  match a b c:
    case 0n _ _:
      nat_le_zero_l(c)
    case 1n+ap 0n _:
      Empty.absurd({Nat.is_le(1n+ap, c) == True{} : Bool}, false_eq_true_absurd(hab))
    case 1n+ap 1n+bp 0n:
      Empty.absurd({Nat.is_le(1n+ap, 0n) == True{} : Bool}, false_eq_true_absurd(hbc))
    case 1n+ap 1n+bp 1n+cp:
      nat_le_trans(ap, bp, cp, hab, hbc)

def nat_lt_implies_succ_le(
  a: Nat,
  b: Nat,
  h: {Nat.is_lt(a, b) == True{} : Bool}
) -> {Nat.is_le(1n+a, b) == True{} : Bool}:
  match a b:
    case 0n 0n:
      h
    case 0n 1n+bp:
      nat_le_zero_l(bp)
    case 1n+ap 0n:
      h
    case 1n+ap 1n+bp:
      nat_lt_implies_succ_le(ap, bp, h)

def nat_add_zero_r(a: Nat) -> {Nat.add(a, 0n) == a : Nat}:
  match a:
    case 0n:
      {==}
    case 1n+p:
      %nat_add_zero_r(p) : {1n+Nat.add(p, 0n) == 1n+_ : Nat}
      {==}

def nat_ge_add_r(a: Nat, b: Nat) -> {Nat.is_ge(Nat.add(a, b), a) == True{} : Bool}:
  match a:
    case 0n:
      match b:
        case 0n:
          {==}
        case 1n+bp:
          {==}
    case 1n+ap:
      nat_ge_add_r(ap, b)

def bool_cmp_eq_true(a: Bool, b: Bool, h: {Cmp.is_eq(Bool.cmp(a, b)) == True{} : Bool}) -> {a == b : Bool}:
  match a b:
    case False{} False{}:
      {==}
    case False{} True{}:
      Empty.absurd({False{} == True{} : Bool}, false_eq_true_absurd(h))
    case True{} False{}:
      Empty.absurd({True{} == False{} : Bool}, false_eq_true_absurd(h))
    case True{} True{}:
      {==}

def word_cmp_fin_eq_elim_t(
  -ab: Bool,
  -bb: Bool,
  t: Cmp,
  h: {Cmp.is_eq(Word.cmp.fin(ab, bb, t)) == True{} : Bool}
) -> {Cmp.is_eq(t) == True{} : Bool}:
  match t:
    case LT{}:
      Empty.absurd({False{} == True{} : Bool}, false_eq_true_absurd(h))
    case GT{}:
      Empty.absurd({False{} == True{} : Bool}, false_eq_true_absurd(h))
    case EQ{}:
      {==}

def word_cmp_fin_eq_elim_b(
  ab: Bool,
  bb: Bool,
  t: Cmp,
  h: {Cmp.is_eq(Word.cmp.fin(ab, bb, t)) == True{} : Bool}
) -> {ab == bb : Bool}:
  match t:
    case LT{}:
      Empty.absurd({ab == bb : Bool}, false_eq_true_absurd(h))
    case GT{}:
      Empty.absurd({ab == bb : Bool}, false_eq_true_absurd(h))
    case EQ{}:
      bool_cmp_eq_true(ab, bb, h)

def word_cmp_eq_implies_equal(
  +n: Nat,
  wa: Word(n),
  wb: Word(n),
  +h: {Cmp.is_eq(Word.cmp(n, wa, wb)) == True{} : Bool}
) -> {wa == wb : Word(n)}:
  match n:
    case 0n:
      match wa wb:
        case WNil{} WNil{}:
          {==}
    case 1n+p:
      match wa wb:
        case WCon{+ab, +at} WCon{+bb, +bt}:
          ht = word_cmp_fin_eq_elim_t(ab, bb, Word.cmp(p, at, bt), h)
          hb = word_cmp_fin_eq_elim_b(ab, bb, Word.cmp(p, at, bt), h)
          %word_cmp_eq_implies_equal(p, at, bt, ht) : {WCon{ab, at} == WCon{bb, _} : Word(1n+p)}
          %hb : {WCon{ab, at} == WCon{_, at} : Word(1n+p)}
          {==}

def u32_eq_implies_equal(a: U32, b: U32, h: {U32.is_eq(a, b) == True{} : Bool}) -> {a == b : U32}:
  match a b:
    case U32{wa} U32{wb}:
      Equal.cong(Word(32n), U32, w => U32{w}, wa, wb, word_cmp_eq_implies_equal(32n, wa, wb, h))
