# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026 Rezolv Contributors

# Thin Bend 2.0.40 compatibility aliases over Base.
import Base

def u32_eq(a: U32, b: U32) -> Bool:
  U32.is_eq(a, b)

def u32_lt(a: U32, b: U32) -> Bool:
  U32.is_lt(a, b)

def u32_le(a: U32, b: U32) -> Bool:
  U32.is_le(a, b)

def u32_gt(a: U32, b: U32) -> Bool:
  U32.is_gt(a, b)

def u32_ge(a: U32, b: U32) -> Bool:
  U32.is_ge(a, b)

def u32_shrn(a: U32, n: Nat) -> U32:
  U32.shrn(a, n)

def bool_or(a: Bool, b: Bool) -> Bool:
  Bool.or(a, b)

def bool_and(a: Bool, b: Bool) -> Bool:
  Bool.and(a, b)

def list_concat(a, -A: Kind(a), xss: List<a, List<a, A>>) -> List<a, A>:
  List.concat(a, A, xss)

def u32_mem(xs: +List<U32>, +target: U32) -> Bool:
  match xs:
    case Nil{}:
      False{}
    case Con{head, tail}:
      Bool.or(U32.is_eq(target, head), u32_mem(tail, target))
