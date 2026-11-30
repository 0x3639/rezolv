# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026 Rezolv Contributors

# Module 4 Proofs
import Base
import ./MailInbound.bend as I
import ./LAWS.bend as L

def L.self_inbox_always_drops(auto_sub, prec, null_rp, mrep, daemon, xauto, list_id, closed):
  {==}

def disp_automated_no_auto_reply(own: Bool, closed: Bool) -> {
  I.allows_auto_reply(I.choose_disposition(own, True{}, closed)) == False{} : Bool
}:
  match own:
    case True{}:
      {==}
    case False{}:
      {==}

def disp_automated_no_reopen(own: Bool, closed: Bool) -> {
  I.triggers_reopen(I.choose_disposition(own, True{}, closed)) == False{} : Bool
}:
  match own:
    case True{}:
      {==}
    case False{}:
      {==}

def L.rfc3834_zero_auto_reply(sig, is_auto):
  match sig:
    case I.Signals{auto_sub, prec, null_rp, mrep, daemon, +own, xauto, list_id, closed}:
      %Equal.sym(
        Bool,
        I.compute_automated(auto_sub, prec, null_rp, mrep, daemon, own, xauto, list_id),
        True{},
        is_auto
      ) : {
        I.allows_auto_reply(I.choose_disposition(own, _, closed)) == False{} : Bool
      }
      disp_automated_no_auto_reply(own, closed)

def L.automated_never_reopens(sig, is_auto):
  match sig:
    case I.Signals{auto_sub, prec, null_rp, mrep, daemon, +own, xauto, list_id, closed}:
      %Equal.sym(
        Bool,
        I.compute_automated(auto_sub, prec, null_rp, mrep, daemon, own, xauto, list_id),
        True{},
        is_auto
      ) : {
        I.triggers_reopen(I.choose_disposition(own, _, closed)) == False{} : Bool
      }
      disp_automated_no_reopen(own, closed)

def L.chunk_ingestion_streaming_silent(k):
  match k:
    case 0n:
      {==}
    case 1n+rem:
      L.chunk_ingestion_streaming_silent(rem)

def L.chunk_ingestion_emits_once_on_chunk_one(k, is_new):
  match is_new:
    case True{}:
      %Equal.sym(Nat, I.count_emitted_chunks(k, I.StreamingRemainingChunks{}), 0n, L.chunk_ingestion_streaming_silent(k)) : {
        1n+_ == 1n : Nat
      }
      {==}
    case False{}:
      %Equal.sym(Nat, I.count_emitted_chunks(k, I.StreamingRemainingChunks{}), 0n, L.chunk_ingestion_streaming_silent(k)) : {
        1n+_ == 1n : Nat
      }
      {==}

def L.chunk_one_new_ticket_emits_created():
  {==}

def L.outbound_threading_sets_in_reply_to(prev_refs, last_msg_id):
  {==}

def last_go_append_singleton(
  xs: +List<U32>,
  cur: U32,
  +last_id: U32
) -> {List.last.go(&2, U32, List.append(&2, U32, xs, Con{last_id, Nil{}}), cur) == last_id : U32}:
  match xs:
    case Nil{}:
      {==}
    case Con{h, t}:
      last_go_append_singleton(t, h, last_id)

def L.outbound_threading_tail_is_latest_msg_id(prev_refs, last_msg_id):
  match prev_refs:
    case Nil{}:
      {==}
    case Con{h, t}:
      Equal.cong(
        U32,
        +Maybe<U32>,
        x => Some{x},
        List.last.go(&2, U32, List.append(&2, U32, t, Con{last_msg_id, Nil{}}), h),
        last_msg_id,
        last_go_append_singleton(t, h, last_msg_id)
      )

def L.signal_return_path_null_automated(closed):
  {==}

def L.signal_auto_submitted_generated_automated(closed):
  {==}

def L.signal_auto_submitted_replied_automated(closed):
  {==}

def L.signal_auto_submitted_notified_automated(closed):
  {==}

def L.signal_precedence_bulk_automated(closed):
  {==}

def L.signal_precedence_junk_automated(closed):
  {==}

def L.signal_precedence_list_automated(closed):
  {==}

def L.signal_precedence_auto_reply_automated(closed):
  {==}

def L.signal_x_auto_response_suppress_automated(closed):
  {==}

def L.signal_list_id_automated(closed):
  {==}

def L.signal_multipart_report_automated(closed):
  {==}

def L.signal_mailer_daemon_automated(closed):
  {==}

def L.human_email_closed_ticket_delivers_and_reopens():
  {==}
