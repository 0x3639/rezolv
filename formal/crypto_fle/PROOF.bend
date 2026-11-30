# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026 Rezolv Contributors

# Module 7 Proofs
import Base
import ../Prelude.bend as P
import ../ProofLemmas.bend as Lem
import ./CryptoFle.bend as F
import ./LAWS.bend as L

def L.no_plaintext_at_rest_d1(primary, active, vis, ver, org, tbl, row, col):
  {==}

def L.no_plaintext_at_rest_backup(primary, active, vis, ver, org, tbl, row, col):
  {==}

def and6_false_2(b1: Bool, b3: Bool, b4: Bool, b5: Bool, b6: Bool) -> {
  Bool.and(b1, Bool.and(False{}, Bool.and(b3, Bool.and(b4, Bool.and(b5, b6))))) == False{} : Bool
}:
  match b1:
    case False{}:
      {==}
    case True{}:
      {==}

def and6_false_3(b1: Bool, b2: Bool, b4: Bool, b5: Bool, b6: Bool) -> {
  Bool.and(b1, Bool.and(b2, Bool.and(False{}, Bool.and(b4, Bool.and(b5, b6))))) == False{} : Bool
}:
  match b1 b2:
    case False{} _:
      {==}
    case True{} False{}:
      {==}
    case True{} True{}:
      {==}

def and6_false_4(b1: Bool, b2: Bool, b3: Bool, b5: Bool, b6: Bool) -> {
  Bool.and(b1, Bool.and(b2, Bool.and(b3, Bool.and(False{}, Bool.and(b5, b6))))) == False{} : Bool
}:
  match b1 b2 b3:
    case False{} _ _:
      {==}
    case True{} False{} _:
      {==}
    case True{} True{} False{}:
      {==}
    case True{} True{} True{}:
      {==}

def and6_false_5(b1: Bool, b2: Bool, b3: Bool, b4: Bool, b6: Bool) -> {
  Bool.and(b1, Bool.and(b2, Bool.and(b3, Bool.and(b4, Bool.and(False{}, b6))))) == False{} : Bool
}:
  match b1 b2 b3 b4:
    case False{} _ _ _:
      {==}
    case True{} False{} _ _:
      {==}
    case True{} True{} False{} _:
      {==}
    case True{} True{} True{} False{}:
      {==}
    case True{} True{} True{} True{}:
      {==}

def and6_false_6(b1: Bool, b2: Bool, b3: Bool, b4: Bool, b5: Bool) -> {
  Bool.and(b1, Bool.and(b2, Bool.and(b3, Bool.and(b4, Bool.and(b5, False{}))))) == False{} : Bool
}:
  match b1 b2 b3 b4 b5:
    case False{} _ _ _ _:
      {==}
    case True{} False{} _ _ _:
      {==}
    case True{} True{} False{} _ _:
      {==}
    case True{} True{} True{} False{} _:
      {==}
    case True{} True{} True{} True{} False{}:
      {==}
    case True{} True{} True{} True{} True{}:
      {==}

def L.aad_ver_injective(v1, k1, o1, t1, r1, c1, v2, k2, o2, t2, r2, c2, neq):
  %Equal.sym(Bool, P.u32_eq(v1, v2), False{}, neq) : {
    Bool.and(_,
    Bool.and(P.u32_eq(k1, k2),
    Bool.and(P.u32_eq(o1, o2),
    Bool.and(P.u32_eq(t1, t2),
    Bool.and(P.u32_eq(r1, r2), P.u32_eq(c1, c2)))))) == False{} : Bool
  }
  {==}

def L.aad_key_injective(v1, k1, o1, t1, r1, c1, v2, k2, o2, t2, r2, c2, neq):
  %Equal.sym(Bool, P.u32_eq(k1, k2), False{}, neq) : {
    Bool.and(P.u32_eq(v1, v2),
    Bool.and(_,
    Bool.and(P.u32_eq(o1, o2),
    Bool.and(P.u32_eq(t1, t2),
    Bool.and(P.u32_eq(r1, r2), P.u32_eq(c1, c2)))))) == False{} : Bool
  }
  and6_false_2(P.u32_eq(v1, v2), P.u32_eq(o1, o2), P.u32_eq(t1, t2), P.u32_eq(r1, r2), P.u32_eq(c1, c2))

def L.aad_org_injective(v1, k1, o1, t1, r1, c1, v2, k2, o2, t2, r2, c2, neq):
  %Equal.sym(Bool, P.u32_eq(o1, o2), False{}, neq) : {
    Bool.and(P.u32_eq(v1, v2),
    Bool.and(P.u32_eq(k1, k2),
    Bool.and(_,
    Bool.and(P.u32_eq(t1, t2),
    Bool.and(P.u32_eq(r1, r2), P.u32_eq(c1, c2)))))) == False{} : Bool
  }
  and6_false_3(P.u32_eq(v1, v2), P.u32_eq(k1, k2), P.u32_eq(t1, t2), P.u32_eq(r1, r2), P.u32_eq(c1, c2))

def L.aad_table_injective(v1, k1, o1, t1, r1, c1, v2, k2, o2, t2, r2, c2, neq):
  %Equal.sym(Bool, P.u32_eq(t1, t2), False{}, neq) : {
    Bool.and(P.u32_eq(v1, v2),
    Bool.and(P.u32_eq(k1, k2),
    Bool.and(P.u32_eq(o1, o2),
    Bool.and(_,
    Bool.and(P.u32_eq(r1, r2), P.u32_eq(c1, c2)))))) == False{} : Bool
  }
  and6_false_4(P.u32_eq(v1, v2), P.u32_eq(k1, k2), P.u32_eq(o1, o2), P.u32_eq(r1, r2), P.u32_eq(c1, c2))

def L.aad_row_injective(v1, k1, o1, t1, r1, c1, v2, k2, o2, t2, r2, c2, neq):
  %Equal.sym(Bool, P.u32_eq(r1, r2), False{}, neq) : {
    Bool.and(P.u32_eq(v1, v2),
    Bool.and(P.u32_eq(k1, k2),
    Bool.and(P.u32_eq(o1, o2),
    Bool.and(P.u32_eq(t1, t2),
    Bool.and(_, P.u32_eq(c1, c2)))))) == False{} : Bool
  }
  and6_false_5(P.u32_eq(v1, v2), P.u32_eq(k1, k2), P.u32_eq(o1, o2), P.u32_eq(t1, t2), P.u32_eq(c1, c2))

def L.aad_col_injective(v1, k1, o1, t1, r1, c1, v2, k2, o2, t2, r2, c2, neq):
  %Equal.sym(Bool, P.u32_eq(c1, c2), False{}, neq) : {
    Bool.and(P.u32_eq(v1, v2),
    Bool.and(P.u32_eq(k1, k2),
    Bool.and(P.u32_eq(o1, o2),
    Bool.and(P.u32_eq(t1, t2),
    Bool.and(P.u32_eq(r1, r2), _))))) == False{} : Bool
  }
  and6_false_6(P.u32_eq(v1, v2), P.u32_eq(k1, k2), P.u32_eq(o1, o2), P.u32_eq(t1, t2), P.u32_eq(r1, r2))

def L.aad_mismatch_rejected(primary, active, k, aad, ver, org, tbl, row, col, diff):
  %Equal.sym(Bool, F.aad_eq(aad, F.Aad{ver, k, org, tbl, row, col}), False{}, diff) : {
    F.permit_if(Bool.and(P.u32_eq(k, primary), _)) == F.Reject{} : F.PolicyDecision
  }
  %Equal.sym(Bool, Bool.and(P.u32_eq(k, primary), False{}), False{}, Lem.bool_and_false_r(P.u32_eq(k, primary))) : {
    F.permit_if(_) == F.Reject{} : F.PolicyDecision
  }
  {==}

def L.search_blind_tokens_no_plaintext(cfg, vis, org):
  {==}

def L.search_metadata_only_no_plaintext(cfg, vis, org):
  {==}

def L.search_blind_token_tenant_isolated(cfg, tok_org, kind, sink_org, mode, diff):
  match kind mode:
    case _ F.SearchBlindTokens{}:
      %Equal.sym(Bool, P.u32_eq(tok_org, sink_org), False{}, diff) : {
        F.permit_if(_) == F.Reject{} : F.PolicyDecision
      }
      {==}
    case F.EmailExactIdx{} F.SearchMetadataOnly{}:
      %Equal.sym(Bool, P.u32_eq(tok_org, sink_org), False{}, diff) : {
        F.permit_if(_) == F.Reject{} : F.PolicyDecision
      }
      {==}
    case F.SearchWordToken{} F.SearchMetadataOnly{}:
      {==}
    case _ F.SearchPlaintextFts{}:
      %Equal.sym(Bool, P.u32_eq(tok_org, sink_org), False{}, diff) : {
        F.permit_if(_) == F.Reject{} : F.PolicyDecision
      }
      {==}

def L.ai_egress_requires_consent(cfg, vis):
  match vis:
    case F.InternalNoteMsg{}:
      {==}
    case F.ExternalMessage{}:
      {==}

def L.ai_egress_blocks_internal_notes(cfg, consent):
  {==}

def L.write_uses_primary_key_only(primary, active, k, aad, ver, org, tbl, row, col, stale):
  %Equal.sym(Bool, P.u32_eq(k, primary), False{}, stale) : {
    F.permit_if(Bool.and(_, F.aad_eq(aad, F.Aad{ver, k, org, tbl, row, col}))) == F.Reject{} : F.PolicyDecision
  }
  {==}

def L.decrypt_accepts_active_keyring(primary, active, k, present):
  %Equal.sym(Bool, F.key_in_ring(active, k), True{}, present) : {
    F.permit_if(_) == F.Permit{} : F.PolicyDecision
  }
  {==}

def L.log_sink_rejects_sensitive(cfg, vis):
  {==}

def L.log_sink_rejects_ciphertext(cfg, k, aad):
  {==}

def L.log_sink_rejects_blind_token(cfg, org, kind):
  {==}

def L.no_plaintext_in_unencrypted_col_d1(cfg, vis, ver, org, tbl, row, col):
  match cfg:
    case F.FleEnabled{_, _}:
      {==}
    case F.FleDisabled{}:
      {==}

def L.no_blind_token_in_encrypted_col_d1(primary, active, tok_org, kind, ver, org, tbl, row, col):
  {==}

def L.no_ciphertext_in_unencrypted_col_d1(cfg, k, aad, ver, org, tbl, row, col):
  match cfg:
    case F.FleEnabled{_, _}:
      {==}
    case F.FleDisabled{}:
      {==}

def L.no_public_metadata_in_encrypted_col_d1(primary, active, ver, org, tbl, row, col):
  {==}

def L.cross_tenant_blind_token_rejected_d1(cfg, tok_org, kind, is_enc, ver, sink_org, tbl, row, col, diff):
  match cfg is_enc:
    case F.FleEnabled{_, _} False{}:
      %Equal.sym(Bool, P.u32_eq(tok_org, sink_org), False{}, diff) : {
        F.permit_if(_) == F.Reject{} : F.PolicyDecision
      }
      {==}
    case F.FleDisabled{} False{}:
      %Equal.sym(Bool, P.u32_eq(tok_org, sink_org), False{}, diff) : {
        F.permit_if(_) == F.Reject{} : F.PolicyDecision
      }
      {==}
    case F.FleEnabled{_, _} True{}:
      {==}
    case F.FleDisabled{} True{}:
      {==}
