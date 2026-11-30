# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026 Rezolv Contributors

# Module 7: Field-Level Encryption (FLE) & Non-Leakage Policy Kernel (Tier 1)
import Base
import ../Prelude.bend as P

# Canonical 6-field AAD tuple: (ver, key_id, org_id, table_id, row_id, col_id)
type AadTuple is Data:
  Aad{
    ver: U32,
    key_id: U32,
    org_id: U32,
    table_id: U32,
    row_id: U32,
    col_id: U32
  }

type BlindKind is Data:
  EmailExactIdx{}
  SearchWordToken{}

type MsgVisibility is Data:
  ExternalMessage{}
  InternalNoteMsg{}

type PayloadValue is Data:
  PlaintextSensitive{msg_vis: MsgVisibility}
  Ciphertext{key_id: U32, aad: AadTuple}
  BlindToken{org_id: U32, kind: BlindKind}
  PublicMetadata{}

type FleConfig is Data:
  FleEnabled{primary_key_id: U32, active_keys: +List<U32>}
  FleDisabled{}

type SearchMode is Data:
  SearchBlindTokens{}
  SearchMetadataOnly{}
  SearchPlaintextFts{}

type Sink is Data:
  D1RowSink{
    is_encrypted_col: Bool,
    expected_ver: U32,
    org_id: U32,
    table_id: U32,
    row_id: U32,
    col_id: U32
  }
  SearchIndexSink{org_id: U32, mode: SearchMode}
  BackupSink{
    expected_ver: U32,
    org_id: U32,
    table_id: U32,
    row_id: U32,
    col_id: U32
  }
  AiPromptSink{ai_consent: Bool}
  LogSink{}

type PolicyDecision is Data:
  Permit{}
  Reject{}

# --- Pure Policy Functions ---

def permit_if(cond: Bool) -> PolicyDecision:
  match cond:
    case True{}:
      Permit{}
    case False{}:
      Reject{}

def key_in_ring(xs: +List<U32>, +target: U32) -> Bool:
  P.u32_mem(xs, target)

def aad_eq(a: AadTuple, b: AadTuple) -> Bool:
  match a b:
    case Aad{v1, k1, o1, t1, r1, c1} Aad{v2, k2, o2, t2, r2, c2}:
      Bool.and(P.u32_eq(v1, v2),
      Bool.and(P.u32_eq(k1, k2),
      Bool.and(P.u32_eq(o1, o2),
      Bool.and(P.u32_eq(t1, t2),
      Bool.and(P.u32_eq(r1, r2), P.u32_eq(c1, c2))))))

def can_decrypt(cfg: FleConfig, +key_id: U32) -> PolicyDecision:
  match cfg:
    case FleDisabled{}:
      Reject{}
    case FleEnabled{_, active}:
      permit_if(key_in_ring(active, key_id))

def check_d1_write(
  cfg: FleConfig,
  val: PayloadValue,
  is_enc_col: Bool,
  exp_ver: U32,
  org_id: U32,
  table_id: U32,
  row_id: U32,
  col_id: U32
) -> PolicyDecision:
  match cfg val is_enc_col:
    case _ PublicMetadata{} False{}:
      Permit{}
    case _ BlindToken{tok_org, _} False{}:
      permit_if(P.u32_eq(tok_org, org_id))
    case _ PlaintextSensitive{_} False{}:
      Reject{}
    case _ Ciphertext{_, _} False{}:
      Reject{}
    case FleDisabled{} PlaintextSensitive{_} True{}:
      Permit{}
    case FleDisabled{} PublicMetadata{} True{}:
      Permit{}
    case FleDisabled{} Ciphertext{_, _} True{}:
      Reject{}
    case FleDisabled{} BlindToken{_, _} True{}:
      Reject{}
    case FleEnabled{primary, _} Ciphertext{+k, aad} True{}:
      permit_if(Bool.and(P.u32_eq(k, primary), aad_eq(aad, Aad{exp_ver, k, org_id, table_id, row_id, col_id})))
    case FleEnabled{_, _} PlaintextSensitive{_} True{}:
      Reject{}
    case FleEnabled{_, _} BlindToken{_, _} True{}:
      Reject{}
    case FleEnabled{_, _} PublicMetadata{} True{}:
      Reject{}

def check_backup_write(
  cfg: FleConfig,
  val: PayloadValue,
  exp_ver: U32,
  org_id: U32,
  table_id: U32,
  row_id: U32,
  col_id: U32
) -> PolicyDecision:
  match cfg val:
    case FleDisabled{} PlaintextSensitive{_}:
      Permit{}
    case FleDisabled{} PublicMetadata{}:
      Permit{}
    case FleDisabled{} Ciphertext{_, _}:
      Reject{}
    case FleDisabled{} BlindToken{_, _}:
      Reject{}
    case FleEnabled{_, _} PublicMetadata{}:
      Permit{}
    case FleEnabled{_, active} Ciphertext{+k, aad}:
      permit_if(Bool.and(key_in_ring(active, k), aad_eq(aad, Aad{exp_ver, k, org_id, table_id, row_id, col_id})))
    case FleEnabled{_, _} PlaintextSensitive{_}:
      Reject{}
    case FleEnabled{_, _} BlindToken{_, _}:
      Reject{}

def check_search_write(sink_org: U32, mode: SearchMode, val: PayloadValue) -> PolicyDecision:
  match mode val:
    case SearchBlindTokens{} BlindToken{tok_org, _}:
      permit_if(P.u32_eq(tok_org, sink_org))
    case SearchBlindTokens{} PublicMetadata{}:
      Permit{}
    case SearchBlindTokens{} PlaintextSensitive{_}:
      Reject{}
    case SearchBlindTokens{} Ciphertext{_, _}:
      Reject{}
    case SearchMetadataOnly{} PublicMetadata{}:
      Permit{}
    case SearchMetadataOnly{} BlindToken{tok_org, kind}:
      match kind:
        case EmailExactIdx{}:
          permit_if(P.u32_eq(tok_org, sink_org))
        case SearchWordToken{}:
          Reject{}
    case SearchMetadataOnly{} PlaintextSensitive{_}:
      Reject{}
    case SearchMetadataOnly{} Ciphertext{_, _}:
      Reject{}
    case SearchPlaintextFts{} PublicMetadata{}:
      Permit{}
    case SearchPlaintextFts{} BlindToken{tok_org, _}:
      permit_if(P.u32_eq(tok_org, sink_org))
    case SearchPlaintextFts{} PlaintextSensitive{_}:
      Permit{}
    case SearchPlaintextFts{} Ciphertext{_, _}:
      Reject{}

def check_ai_egress(ai_consent: Bool, val: PayloadValue) -> PolicyDecision:
  match val:
    case PlaintextSensitive{vis}:
      match vis:
        case InternalNoteMsg{}:
          Reject{}
        case ExternalMessage{}:
          permit_if(ai_consent)
    case PublicMetadata{}:
      permit_if(ai_consent)
    case Ciphertext{_, _}:
      Reject{}
    case BlindToken{_, _}:
      Reject{}

def check_log_sink(val: PayloadValue) -> PolicyDecision:
  match val:
    case PublicMetadata{}:
      Permit{}
    case PlaintextSensitive{_}:
      Reject{}
    case Ciphertext{_, _}:
      Reject{}
    case BlindToken{_, _}:
      Reject{}

def check_write(cfg: FleConfig, val: PayloadValue, sink: Sink) -> PolicyDecision:
  match sink:
    case D1RowSink{is_enc, ver, org, tbl, row, col}:
      check_d1_write(cfg, val, is_enc, ver, org, tbl, row, col)
    case BackupSink{ver, org, tbl, row, col}:
      check_backup_write(cfg, val, ver, org, tbl, row, col)
    case SearchIndexSink{org, mode}:
      check_search_write(org, mode, val)
    case AiPromptSink{consent}:
      check_ai_egress(consent, val)
    case LogSink{}:
      check_log_sink(val)
