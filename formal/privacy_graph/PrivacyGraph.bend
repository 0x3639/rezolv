# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026 Rezolv Contributors

# Module 6: Customer Merge, GDPR Erasure, DSAR Redaction, Backup Redaction,
# Bounded D1 SQL Chunker & Primary Identity Rotation (M7) (Tier 1)
import Base
import ../Prelude.bend as P

type CustomerRow is Data:
  Cust{id: U32, email: U32, internal_notes: +Maybe<U32>}

type IdentityRow is Data:
  Ident{id: U32, customer_id: U32, address_idx: U32, is_primary: Bool}

type TicketRow is Data:
  Tkt{id: U32, customer_id: U32}

type MessageRow is Data:
  Msg{id: U32, ticket_id: U32, is_internal_note: Bool, body: U32}

type CsatRow is Data:
  Csat{id: U32, ticket_id: U32, customer_id: U32, score: U32}

type AutoRunRow is Data:
  AutoRun{id: U32, ticket_id: U32}

type AttachmentRow is Data:
  Attach{id: U32, message_id: U32, ticket_id: U32, r2_object_key: U32}

type OutboundJobRow is Data:
  OutJob{id: U32, signed_envelope: +Maybe<U32>}

type WorkspaceDb is Data:
  Db{
    customers: +List<CustomerRow>,
    identities: +List<IdentityRow>,
    tickets: +List<TicketRow>,
    messages: +List<MessageRow>,
    csat_surveys: +List<CsatRow>,
    automation_runs: +List<AutoRunRow>,
    attachments: +List<AttachmentRow>,
    outbound_jobs: +List<OutboundJobRow>
  }

# Structural DSAR projections (omit internal_notes and r2_object_key by construction)
type DsarCustomer is Data:
  DsarCust{id: U32, email: U32}

type DsarMessage is Data:
  DsarMsg{id: U32, ticket_id: U32, body: U32}

type DsarAttachment is Data:
  DsarAttach{id: U32, message_id: U32, ticket_id: U32}

# --- Customer Merge (reparents tickets, identities & csat_surveys before removing source) ---

def choose_csat_cid(eq: Bool, id: U32, tid: U32, cid: U32, dst: U32, score: U32) -> CsatRow:
  match eq:
    case True{}:
      Csat{id, tid, dst, score}
    case False{}:
      Csat{id, tid, cid, score}

def reparent_csat_row(+src: U32, dst: U32, row: CsatRow) -> CsatRow:
  match row:
    case Csat{id, tid, +cid, score}:
      choose_csat_cid(P.u32_eq(cid, src), id, tid, cid, dst, score)

def reparent_csat(xs: +List<CsatRow>, +src: U32, +dst: U32) -> +List<CsatRow>:
  match xs:
    case Nil{}:
      Nil{}
    case Con{h, t}:
      Con{reparent_csat_row(src, dst, h), reparent_csat(t, src, dst)}

def choose_ticket_cid(eq: Bool, id: U32, cid: U32, dst: U32) -> TicketRow:
  match eq:
    case True{}:
      Tkt{id, dst}
    case False{}:
      Tkt{id, cid}

def reparent_ticket_row(+src: U32, dst: U32, row: TicketRow) -> TicketRow:
  match row:
    case Tkt{id, +cid}:
      choose_ticket_cid(P.u32_eq(cid, src), id, cid, dst)

def reparent_tickets(xs: +List<TicketRow>, +src: U32, +dst: U32) -> +List<TicketRow>:
  match xs:
    case Nil{}:
      Nil{}
    case Con{h, t}:
      Con{reparent_ticket_row(src, dst, h), reparent_tickets(t, src, dst)}

# Reparented source identities are demoted to is_primary = False{} so dst keeps single primary
def choose_ident_cid(eq: Bool, id: U32, cid: U32, dst: U32, addr: U32, prim: Bool) -> IdentityRow:
  match eq:
    case True{}:
      Ident{id, dst, addr, False{}}
    case False{}:
      Ident{id, cid, addr, prim}

def reparent_identity_row(+src: U32, dst: U32, row: IdentityRow) -> IdentityRow:
  match row:
    case Ident{id, +cid, addr, prim}:
      choose_ident_cid(P.u32_eq(cid, src), id, cid, dst, addr, prim)

def reparent_identities(xs: +List<IdentityRow>, +src: U32, +dst: U32) -> +List<IdentityRow>:
  match xs:
    case Nil{}:
      Nil{}
    case Con{h, t}:
      Con{reparent_identity_row(src, dst, h), reparent_identities(t, src, dst)}

def keep_if_not_customer(is_src: Bool, row: CustomerRow, rest: +List<CustomerRow>) -> +List<CustomerRow>:
  match is_src:
    case True{}:
      rest
    case False{}:
      Con{row, rest}

def remove_customer(xs: +List<CustomerRow>, +src: U32) -> +List<CustomerRow>:
  match xs:
    case Nil{}:
      Nil{}
    case Con{h, t}:
      match h:
        case Cust{+id, email, notes}:
          keep_if_not_customer(P.u32_eq(id, src), Cust{id, email, notes}, remove_customer(t, src))

def merge_customers_if(
  same: Bool,
  db: WorkspaceDb,
  +src: U32,
  +dst: U32
) -> WorkspaceDb:
  match same:
    case True{}:
      db
    case False{}:
      match db:
        case Db{custs, idents, tkts, msgs, csats, runs, atts, jobs}:
          Db{
            remove_customer(custs, src),
            reparent_identities(idents, src, dst),
            reparent_tickets(tkts, src, dst),
            msgs,
            reparent_csat(csats, src, dst),
            runs,
            atts,
            jobs
          }

def merge_customers(db: WorkspaceDb, +src: U32, +dst: U32) -> WorkspaceDb:
  merge_customers_if(P.u32_eq(src, dst), db, src, dst)

# --- Reference Counters (for Formal Conservation & Zero-Orphan Proofs) ---

def inc_if(cond: Bool, n: Nat) -> Nat:
  match cond:
    case True{}:
      1n+n
    case False{}:
      n

def count_customers(xs: +List<CustomerRow>, +target: U32) -> Nat:
  match xs:
    case Nil{}:
      0n
    case Con{Cust{id, _, _}, t}:
      inc_if(P.u32_eq(id, target), count_customers(t, target))

def count_ident_refs(xs: +List<IdentityRow>, +target: U32) -> Nat:
  match xs:
    case Nil{}:
      0n
    case Con{Ident{_, cid, _, _}, t}:
      inc_if(P.u32_eq(cid, target), count_ident_refs(t, target))

def count_ticket_cust_refs(xs: +List<TicketRow>, +target: U32) -> Nat:
  match xs:
    case Nil{}:
      0n
    case Con{Tkt{_, cid}, t}:
      inc_if(P.u32_eq(cid, target), count_ticket_cust_refs(t, target))

def count_csat_cust_refs(xs: +List<CsatRow>, +target: U32) -> Nat:
  match xs:
    case Nil{}:
      0n
    case Con{Csat{_, _, cid, _}, t}:
      inc_if(P.u32_eq(cid, target), count_csat_cust_refs(t, target))

def count_customer_refs(db: WorkspaceDb, +target: U32) -> Nat:
  match db:
    case Db{custs, idents, tkts, _, csats, _, _, _}:
      Nat.add(count_customers(custs, target),
      Nat.add(count_ident_refs(idents, target),
      Nat.add(count_ticket_cust_refs(tkts, target),
              count_csat_cust_refs(csats, target))))

# --- GDPR Ticket Erasure (zero orphaned rows across all 5 ticket-scoped tables) ---

def keep_if_not_ticket(drop: Bool, row: TicketRow, rest: +List<TicketRow>) -> +List<TicketRow>:
  match drop:
    case True{}:
      rest
    case False{}:
      Con{row, rest}

def drop_tickets_by_id(xs: +List<TicketRow>, +tid: U32) -> +List<TicketRow>:
  match xs:
    case Nil{}:
      Nil{}
    case Con{Tkt{+id, cid}, t}:
      keep_if_not_ticket(P.u32_eq(id, tid), Tkt{id, cid}, drop_tickets_by_id(t, tid))

def keep_if_not_msg(drop: Bool, row: MessageRow, rest: +List<MessageRow>) -> +List<MessageRow>:
  match drop:
    case True{}:
      rest
    case False{}:
      Con{row, rest}

def drop_msgs_by_ticket(xs: +List<MessageRow>, +tid: U32) -> +List<MessageRow>:
  match xs:
    case Nil{}:
      Nil{}
    case Con{Msg{id, +mtid, is_int, body}, t}:
      keep_if_not_msg(P.u32_eq(mtid, tid), Msg{id, mtid, is_int, body}, drop_msgs_by_ticket(t, tid))

def keep_if_not_csat(drop: Bool, row: CsatRow, rest: +List<CsatRow>) -> +List<CsatRow>:
  match drop:
    case True{}:
      rest
    case False{}:
      Con{row, rest}

def drop_csat_by_ticket(xs: +List<CsatRow>, +tid: U32) -> +List<CsatRow>:
  match xs:
    case Nil{}:
      Nil{}
    case Con{Csat{id, +ctid, cid, score}, t}:
      keep_if_not_csat(P.u32_eq(ctid, tid), Csat{id, ctid, cid, score}, drop_csat_by_ticket(t, tid))

def keep_if_not_autorun(drop: Bool, row: AutoRunRow, rest: +List<AutoRunRow>) -> +List<AutoRunRow>:
  match drop:
    case True{}:
      rest
    case False{}:
      Con{row, rest}

def drop_autoruns_by_ticket(xs: +List<AutoRunRow>, +tid: U32) -> +List<AutoRunRow>:
  match xs:
    case Nil{}:
      Nil{}
    case Con{AutoRun{id, +rtid}, t}:
      keep_if_not_autorun(P.u32_eq(rtid, tid), AutoRun{id, rtid}, drop_autoruns_by_ticket(t, tid))

def keep_if_not_attach(drop: Bool, row: AttachmentRow, rest: +List<AttachmentRow>) -> +List<AttachmentRow>:
  match drop:
    case True{}:
      rest
    case False{}:
      Con{row, rest}

def drop_attachments_by_ticket(xs: +List<AttachmentRow>, +tid: U32) -> +List<AttachmentRow>:
  match xs:
    case Nil{}:
      Nil{}
    case Con{Attach{id, mid, +atid, key}, t}:
      keep_if_not_attach(P.u32_eq(atid, tid), Attach{id, mid, atid, key}, drop_attachments_by_ticket(t, tid))

def erase_ticket(db: WorkspaceDb, +tid: U32) -> WorkspaceDb:
  match db:
    case Db{custs, idents, tkts, msgs, csats, runs, atts, jobs}:
      Db{
        custs,
        idents,
        drop_tickets_by_id(tkts, tid),
        drop_msgs_by_ticket(msgs, tid),
        drop_csat_by_ticket(csats, tid),
        drop_autoruns_by_ticket(runs, tid),
        drop_attachments_by_ticket(atts, tid),
        jobs
      }

def count_tickets_by_id(xs: +List<TicketRow>, +tid: U32) -> Nat:
  match xs:
    case Nil{}:
      0n
    case Con{Tkt{id, _}, t}:
      inc_if(P.u32_eq(id, tid), count_tickets_by_id(t, tid))

def count_msgs_by_ticket(xs: +List<MessageRow>, +tid: U32) -> Nat:
  match xs:
    case Nil{}:
      0n
    case Con{Msg{_, mtid, _, _}, t}:
      inc_if(P.u32_eq(mtid, tid), count_msgs_by_ticket(t, tid))

def count_csat_by_ticket(xs: +List<CsatRow>, +tid: U32) -> Nat:
  match xs:
    case Nil{}:
      0n
    case Con{Csat{_, ctid, _, _}, t}:
      inc_if(P.u32_eq(ctid, tid), count_csat_by_ticket(t, tid))

def count_autoruns_by_ticket(xs: +List<AutoRunRow>, +tid: U32) -> Nat:
  match xs:
    case Nil{}:
      0n
    case Con{AutoRun{_, rtid}, t}:
      inc_if(P.u32_eq(rtid, tid), count_autoruns_by_ticket(t, tid))

def count_attachments_by_ticket(xs: +List<AttachmentRow>, +tid: U32) -> Nat:
  match xs:
    case Nil{}:
      0n
    case Con{Attach{_, _, atid, _}, t}:
      inc_if(P.u32_eq(atid, tid), count_attachments_by_ticket(t, tid))

def count_ticket_refs(db: WorkspaceDb, +tid: U32) -> Nat:
  match db:
    case Db{_, _, tkts, msgs, csats, runs, atts, _}:
      Nat.add(count_tickets_by_id(tkts, tid),
      Nat.add(count_msgs_by_ticket(msgs, tid),
      Nat.add(count_csat_by_ticket(csats, tid),
      Nat.add(count_autoruns_by_ticket(runs, tid),
              count_attachments_by_ticket(atts, tid)))))

# --- DSAR Export Projection & Backup Redaction ---

def project_dsar_customer(row: CustomerRow) -> DsarCustomer:
  match row:
    case Cust{id, email, _}:
      DsarCust{id, email}

def filter_dsar_messages(xs: +List<MessageRow>) -> +List<DsarMessage>:
  match xs:
    case Nil{}:
      Nil{}
    case Con{Msg{id, tid, is_internal, body}, t}:
      match is_internal:
        case True{}:
          filter_dsar_messages(t)
        case False{}:
          Con{DsarMsg{id, tid, body}, filter_dsar_messages(t)}

def project_dsar_attachments(xs: +List<AttachmentRow>) -> +List<DsarAttachment>:
  match xs:
    case Nil{}:
      Nil{}
    case Con{Attach{id, mid, tid, _}, t}:
      Con{DsarAttach{id, mid, tid}, project_dsar_attachments(t)}

def redact_outbound_jobs(xs: +List<OutboundJobRow>) -> +List<OutboundJobRow>:
  match xs:
    case Nil{}:
      Nil{}
    case Con{OutJob{id, _}, t}:
      Con{OutJob{id, None{}}, redact_outbound_jobs(t)}

def all_jobs_redacted(xs: +List<OutboundJobRow>) -> Bool:
  match xs:
    case Nil{}:
      True{}
    case Con{OutJob{_, env}, t}:
      match env:
        case None{}:
          all_jobs_redacted(t)
        case Some{_}:
          False{}

# --- Bounded D1 SQL Parameter Chunker (strictly <= 50 params/batch, lossless) ---

def chunk_push_if(
  fits: Bool,
  x: U32,
  first: +List<U32>,
  others: +List<+List<U32>>
) -> +List<+List<U32>>:
  match fits:
    case True{}:
      Con{Con{x, first}, others}
    case False{}:
      Con{Con{x, Nil{}}, Con{first, others}}

def chunk_push(x: U32, cap: Nat, chunks: +List<+List<U32>>) -> +List<+List<U32>>:
  match chunks:
    case Nil{}:
      Con{Con{x, Nil{}}, Nil{}}
    case Con{+first, others}:
      chunk_push_if(Nat.is_lt(List.length(&2, U32, first), cap), x, first, others)

def chunk_u32(xs: +List<U32>, +cap: Nat) -> +List<+List<U32>>:
  match xs:
    case Nil{}:
      Nil{}
    case Con{h, t}:
      chunk_push(h, cap, chunk_u32(t, cap))

def chunk_u32_d1(xs: +List<U32>) -> +List<+List<U32>>:
  chunk_u32(xs, 50n)

def all_chunks_le(+cap: Nat, xss: +List<+List<U32>>) -> Bool:
  match xss:
    case Nil{}:
      True{}
    case Con{c, rest}:
      Bool.and(Nat.is_le(List.length(&2, U32, c), cap), all_chunks_le(cap, rest))

# --- M7: Primary Identity Rotation & Safe Deletion Invariants ---

def count_primary_for(xs: +List<IdentityRow>, +cid: U32) -> Nat:
  match xs:
    case Nil{}:
      0n
    case Con{Ident{_, row_cid, _, is_prim}, t}:
      inc_if(Bool.and(P.u32_eq(row_cid, cid), is_prim), count_primary_for(t, cid))

def count_matching_id_for(xs: +List<IdentityRow>, +cid: U32, +target_id: U32) -> Nat:
  match xs:
    case Nil{}:
      0n
    case Con{Ident{id, row_cid, _, _}, t}:
      inc_if(Bool.and(P.u32_eq(row_cid, cid), P.u32_eq(id, target_id)), count_matching_id_for(t, cid, target_id))

def rotate_ident_row(
  same_cust: Bool,
  +id: U32,
  cid: U32,
  addr: U32,
  is_prim: Bool,
  new_prim_id: U32
) -> IdentityRow:
  match same_cust:
    case True{}:
      Ident{id, cid, addr, P.u32_eq(id, new_prim_id)}
    case False{}:
      Ident{id, cid, addr, is_prim}

def rotate_primary_identity(
  xs: +List<IdentityRow>,
  +cid: U32,
  +new_prim_id: U32
) -> +List<IdentityRow>:
  match xs:
    case Nil{}:
      Nil{}
    case Con{Ident{id, +row_cid, addr, is_prim}, t}:
      Con{
        rotate_ident_row(P.u32_eq(row_cid, cid), id, row_cid, addr, is_prim, new_prim_id),
        rotate_primary_identity(t, cid, new_prim_id)
      }

def keep_if_not_del_ident(drop: Bool, row: IdentityRow, rest: +List<IdentityRow>) -> +List<IdentityRow>:
  match drop:
    case True{}:
      rest
    case False{}:
      Con{row, rest}

# Mirrors SQL: DELETE FROM customer_identities WHERE id = ? AND customer_id = ? AND is_primary = 0
def delete_identity_safe(
  xs: +List<IdentityRow>,
  +cid: U32,
  +target_id: U32
) -> +List<IdentityRow>:
  match xs:
    case Nil{}:
      Nil{}
    case Con{Ident{+id, +row_cid, addr, +is_prim}, t}:
      drop = Bool.and(P.u32_eq(row_cid, cid), Bool.and(P.u32_eq(id, target_id), Bool.not(is_prim)))
      keep_if_not_del_ident(drop, Ident{id, row_cid, addr, is_prim}, delete_identity_safe(t, cid, target_id))
