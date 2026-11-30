# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026 Rezolv Contributors

# Module 7 Laws: Field-Level Encryption (FLE) & Non-Leakage Policy
import Base
import ./CryptoFle.bend as F

# Law 7a: No plaintext at rest in D1 encrypted columns or backups under FleEnabled
law no_plaintext_at_rest_d1:
  for primary: U32
  for active: +List<U32>
  for vis: F.MsgVisibility
  for ver: U32
  for org: U32
  for tbl: U32
  for row: U32
  for col: U32
  {F.check_write(
    F.FleEnabled{primary, active},
    F.PlaintextSensitive{vis},
    F.D1RowSink{True{}, ver, org, tbl, row, col}
  ) == F.Reject{} : F.PolicyDecision}

law no_plaintext_at_rest_backup:
  for primary: U32
  for active: +List<U32>
  for vis: F.MsgVisibility
  for ver: U32
  for org: U32
  for tbl: U32
  for row: U32
  for col: U32
  {F.check_write(
    F.FleEnabled{primary, active},
    F.PlaintextSensitive{vis},
    F.BackupSink{ver, org, tbl, row, col}
  ) == F.Reject{} : F.PolicyDecision}

# Law 7b: Canonical 6-field AAD injectivity across EVERY coordinate & mismatch rejection
law aad_ver_injective:
  for v1: U32
  for k1: U32
  for o1: U32
  for t1: U32
  for r1: U32
  for c1: U32
  for v2: U32
  for k2: U32
  for o2: U32
  for t2: U32
  for r2: U32
  for c2: U32
  for neq: {U32.is_eq(v1, v2) == False{} : Bool}
  {F.aad_eq(F.Aad{v1, k1, o1, t1, r1, c1}, F.Aad{v2, k2, o2, t2, r2, c2}) == False{} : Bool}

law aad_key_injective:
  for v1: U32
  for k1: U32
  for o1: U32
  for t1: U32
  for r1: U32
  for c1: U32
  for v2: U32
  for k2: U32
  for o2: U32
  for t2: U32
  for r2: U32
  for c2: U32
  for neq: {U32.is_eq(k1, k2) == False{} : Bool}
  {F.aad_eq(F.Aad{v1, k1, o1, t1, r1, c1}, F.Aad{v2, k2, o2, t2, r2, c2}) == False{} : Bool}

law aad_org_injective:
  for v1: U32
  for k1: U32
  for o1: U32
  for t1: U32
  for r1: U32
  for c1: U32
  for v2: U32
  for k2: U32
  for o2: U32
  for t2: U32
  for r2: U32
  for c2: U32
  for neq: {U32.is_eq(o1, o2) == False{} : Bool}
  {F.aad_eq(F.Aad{v1, k1, o1, t1, r1, c1}, F.Aad{v2, k2, o2, t2, r2, c2}) == False{} : Bool}

law aad_table_injective:
  for v1: U32
  for k1: U32
  for o1: U32
  for t1: U32
  for r1: U32
  for c1: U32
  for v2: U32
  for k2: U32
  for o2: U32
  for t2: U32
  for r2: U32
  for c2: U32
  for neq: {U32.is_eq(t1, t2) == False{} : Bool}
  {F.aad_eq(F.Aad{v1, k1, o1, t1, r1, c1}, F.Aad{v2, k2, o2, t2, r2, c2}) == False{} : Bool}

law aad_row_injective:
  for v1: U32
  for k1: U32
  for o1: U32
  for t1: U32
  for r1: U32
  for c1: U32
  for v2: U32
  for k2: U32
  for o2: U32
  for t2: U32
  for r2: U32
  for c2: U32
  for neq: {U32.is_eq(r1, r2) == False{} : Bool}
  {F.aad_eq(F.Aad{v1, k1, o1, t1, r1, c1}, F.Aad{v2, k2, o2, t2, r2, c2}) == False{} : Bool}

law aad_col_injective:
  for v1: U32
  for k1: U32
  for o1: U32
  for t1: U32
  for r1: U32
  for c1: U32
  for v2: U32
  for k2: U32
  for o2: U32
  for t2: U32
  for r2: U32
  for c2: U32
  for neq: {U32.is_eq(c1, c2) == False{} : Bool}
  {F.aad_eq(F.Aad{v1, k1, o1, t1, r1, c1}, F.Aad{v2, k2, o2, t2, r2, c2}) == False{} : Bool}

law aad_mismatch_rejected:
  for +primary: U32
  for active: +List<U32>
  for +k: U32
  for aad: F.AadTuple
  for ver: U32
  for org: U32
  for tbl: U32
  for row: U32
  for col: U32
  for diff: {F.aad_eq(aad, F.Aad{ver, k, org, tbl, row, col}) == False{} : Bool}
  {F.check_write(
    F.FleEnabled{primary, active},
    F.Ciphertext{k, aad},
    F.D1RowSink{True{}, ver, org, tbl, row, col}
  ) == F.Reject{} : F.PolicyDecision}

# Law 7c: Fail-closed SEARCH_ENCRYPTION_MODE & cross-tenant blind token isolation
law search_blind_tokens_no_plaintext:
  for cfg: F.FleConfig
  for vis: F.MsgVisibility
  for org: U32
  {F.check_write(cfg, F.PlaintextSensitive{vis}, F.SearchIndexSink{org, F.SearchBlindTokens{}})
    == F.Reject{} : F.PolicyDecision}

law search_metadata_only_no_plaintext:
  for cfg: F.FleConfig
  for vis: F.MsgVisibility
  for org: U32
  {F.check_write(cfg, F.PlaintextSensitive{vis}, F.SearchIndexSink{org, F.SearchMetadataOnly{}})
    == F.Reject{} : F.PolicyDecision}

law search_blind_token_tenant_isolated:
  for cfg: F.FleConfig
  for tok_org: U32
  for kind: F.BlindKind
  for sink_org: U32
  for mode: F.SearchMode
  for diff: {U32.is_eq(tok_org, sink_org) == False{} : Bool}
  {F.check_write(cfg, F.BlindToken{tok_org, kind}, F.SearchIndexSink{sink_org, mode})
    == F.Reject{} : F.PolicyDecision}

# Law 7d: AI egress consent gate & unconditional internal-note block
law ai_egress_requires_consent:
  for cfg: F.FleConfig
  for vis: F.MsgVisibility
  {F.check_write(cfg, F.PlaintextSensitive{vis}, F.AiPromptSink{False{}})
    == F.Reject{} : F.PolicyDecision}

law ai_egress_blocks_internal_notes:
  for cfg: F.FleConfig
  for consent: Bool
  {F.check_write(cfg, F.PlaintextSensitive{F.InternalNoteMsg{}}, F.AiPromptSink{consent})
    == F.Reject{} : F.PolicyDecision}

# Law 7e: Key-rotation monotonicity (writes strictly use primary_key_id; reads accept any active key)
law write_uses_primary_key_only:
  for primary: U32
  for active: +List<U32>
  for k: U32
  for aad: F.AadTuple
  for ver: U32
  for org: U32
  for tbl: U32
  for row: U32
  for col: U32
  for stale: {U32.is_eq(k, primary) == False{} : Bool}
  {F.check_write(
    F.FleEnabled{primary, active},
    F.Ciphertext{k, aad},
    F.D1RowSink{True{}, ver, org, tbl, row, col}
  ) == F.Reject{} : F.PolicyDecision}

law decrypt_accepts_active_keyring:
  for primary: U32
  for active: +List<U32>
  for k: U32
  for present: {F.key_in_ring(active, k) == True{} : Bool}
  {F.can_decrypt(F.FleEnabled{primary, active}, k) == F.Permit{} : F.PolicyDecision}

# Law 7f: LogSink rejects sensitive plaintext, ciphertext, and blind tokens;
# D1 encrypted columns reject BlindToken & PublicMetadata; unencrypted columns reject PlaintextSensitive
law log_sink_rejects_sensitive:
  for cfg: F.FleConfig
  for vis: F.MsgVisibility
  {F.check_write(cfg, F.PlaintextSensitive{vis}, F.LogSink{}) == F.Reject{} : F.PolicyDecision}

law log_sink_rejects_ciphertext:
  for cfg: F.FleConfig
  for k: U32
  for aad: F.AadTuple
  {F.check_write(cfg, F.Ciphertext{k, aad}, F.LogSink{}) == F.Reject{} : F.PolicyDecision}

law log_sink_rejects_blind_token:
  for cfg: F.FleConfig
  for org: U32
  for kind: F.BlindKind
  {F.check_write(cfg, F.BlindToken{org, kind}, F.LogSink{}) == F.Reject{} : F.PolicyDecision}

law no_plaintext_in_unencrypted_col_d1:
  for cfg: F.FleConfig
  for vis: F.MsgVisibility
  for ver: U32
  for org: U32
  for tbl: U32
  for row: U32
  for col: U32
  {F.check_write(cfg, F.PlaintextSensitive{vis}, F.D1RowSink{False{}, ver, org, tbl, row, col})
    == F.Reject{} : F.PolicyDecision}

law no_blind_token_in_encrypted_col_d1:
  for primary: U32
  for active: +List<U32>
  for tok_org: U32
  for kind: F.BlindKind
  for ver: U32
  for org: U32
  for tbl: U32
  for row: U32
  for col: U32
  {F.check_write(
    F.FleEnabled{primary, active},
    F.BlindToken{tok_org, kind},
    F.D1RowSink{True{}, ver, org, tbl, row, col}
  ) == F.Reject{} : F.PolicyDecision}

law no_ciphertext_in_unencrypted_col_d1:
  for cfg: F.FleConfig
  for k: U32
  for aad: F.AadTuple
  for ver: U32
  for org: U32
  for tbl: U32
  for row: U32
  for col: U32
  {F.check_write(
    cfg,
    F.Ciphertext{k, aad},
    F.D1RowSink{False{}, ver, org, tbl, row, col}
  ) == F.Reject{} : F.PolicyDecision}

law no_public_metadata_in_encrypted_col_d1:
  for primary: U32
  for active: +List<U32>
  for ver: U32
  for org: U32
  for tbl: U32
  for row: U32
  for col: U32
  {F.check_write(
    F.FleEnabled{primary, active},
    F.PublicMetadata{},
    F.D1RowSink{True{}, ver, org, tbl, row, col}
  ) == F.Reject{} : F.PolicyDecision}

law cross_tenant_blind_token_rejected_d1:
  for cfg: F.FleConfig
  for tok_org: U32
  for kind: F.BlindKind
  for is_enc: Bool
  for ver: U32
  for sink_org: U32
  for tbl: U32
  for row: U32
  for col: U32
  for diff: {U32.is_eq(tok_org, sink_org) == False{} : Bool}
  {F.check_write(
    cfg,
    F.BlindToken{tok_org, kind},
    F.D1RowSink{is_enc, ver, sink_org, tbl, row, col}
  ) == F.Reject{} : F.PolicyDecision}
