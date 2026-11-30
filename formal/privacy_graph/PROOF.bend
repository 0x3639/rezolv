# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026 Rezolv Contributors

# Module 6 Proofs
import Base
import ../Prelude.bend as P
import ../ProofLemmas.bend as Lem
import ./PrivacyGraph.bend as G
import ./LAWS.bend as L

def L.merge_preserves_csat_count(xs, src, dst):
  match xs:
    case Nil{}:
      {==}
    case Con{_, t}:
      %L.merge_preserves_csat_count(t, src, dst) : {
        1n+List.length(&2, G.CsatRow, G.reparent_csat(t, src, dst)) == 1n+_ : Nat
      }
      {==}

def count_remove_cust_step(
  eq: Bool,
  -id: U32,
  -email: U32,
  -notes: +Maybe<U32>,
  -rest: +List<G.CustomerRow>,
  -src: U32,
  h_eq: {P.u32_eq(id, src) == eq : Bool},
  ih: {G.count_customers(rest, src) == 0n : Nat}
) -> {G.count_customers(G.keep_if_not_customer(eq, G.Cust{id, email, notes}, rest), src) == 0n : Nat}:
  match eq:
    case True{}:
      ih
    case False{}:
      %Equal.sym(Bool, P.u32_eq(id, src), False{}, h_eq) : {
        G.inc_if(_, G.count_customers(rest, src)) == 0n : Nat
      }
      ih

def remove_customer_zero(xs: +List<G.CustomerRow>, +src: U32) -> {
  G.count_customers(G.remove_customer(xs, src), src) == 0n : Nat
}:
  match xs:
    case Nil{}:
      {==}
    case Con{G.Cust{+id, email, notes}, +t}:
      count_remove_cust_step(
        P.u32_eq(id, src),
        id,
        email,
        notes,
        G.remove_customer(t, src),
        src,
        {==},
        remove_customer_zero(t, src)
      )

def cmp_swap(c: Cmp) -> Cmp:
  match c:
    case LT{}:
      GT{}
    case EQ{}:
      EQ{}
    case GT{}:
      LT{}

def cmp_is_eq_swap(c: Cmp) -> {Cmp.is_eq(cmp_swap(c)) == Cmp.is_eq(c) : Bool}:
  match c:
    case LT{}:
      {==}
    case EQ{}:
      {==}
    case GT{}:
      {==}

def bool_cmp_swap(a: Bool, b: Bool) -> {Bool.cmp(b, a) == cmp_swap(Bool.cmp(a, b)) : Cmp}:
  match a b:
    case False{} False{}:
      {==}
    case False{} True{}:
      {==}
    case True{} False{}:
      {==}
    case True{} True{}:
      {==}

def word_cmp_fin_swap(ab: Bool, bb: Bool, t: Cmp) -> {
  Word.cmp.fin(bb, ab, cmp_swap(t)) == cmp_swap(Word.cmp.fin(ab, bb, t)) : Cmp
}:
  match t:
    case LT{}:
      {==}
    case EQ{}:
      bool_cmp_swap(ab, bb)
    case GT{}:
      {==}

def word_cmp_swap(+n: Nat, wa: Word(n), wb: Word(n)) -> {
  Word.cmp(n, wb, wa) == cmp_swap(Word.cmp(n, wa, wb)) : Cmp
}:
  match n:
    case 0n:
      match wa wb:
        case WNil{} WNil{}:
          {==}
    case 1n+p:
      match wa wb:
        case WCon{+ab, +at} WCon{+bb, +bt}:
          %Equal.sym(Cmp, Word.cmp(p, bt, at), cmp_swap(Word.cmp(p, at, bt)), word_cmp_swap(p, at, bt)) : {
            Word.cmp.fin(bb, ab, _) == cmp_swap(Word.cmp.fin(ab, bb, Word.cmp(p, at, bt))) : Cmp
          }
          word_cmp_fin_swap(ab, bb, Word.cmp(p, at, bt))

def u32_eq_sym(+a: U32, +b: U32) -> {P.u32_eq(b, a) == P.u32_eq(a, b) : Bool}:
  match a b:
    case U32{+wa} U32{+wb}:
      %Equal.sym(Cmp, Word.cmp(32n, wb, wa), cmp_swap(Word.cmp(32n, wa, wb)), word_cmp_swap(32n, wa, wb)) : {
        Cmp.is_eq(_) == Cmp.is_eq(Word.cmp(32n, wa, wb)) : Bool
      }
      cmp_is_eq_swap(Word.cmp(32n, wa, wb))

def count_reparent_ident_step(
  eq: Bool,
  -id: U32,
  -cid: U32,
  -src: U32,
  -dst: U32,
  -addr: U32,
  -prim: Bool,
  -rest: +List<G.IdentityRow>,
  h_eq: {P.u32_eq(cid, src) == eq : Bool},
  neq_dst_src: {P.u32_eq(dst, src) == False{} : Bool},
  ih: {G.count_ident_refs(rest, src) == 0n : Nat}
) -> {G.count_ident_refs(Con{G.choose_ident_cid(eq, id, cid, dst, addr, prim), rest}, src) == 0n : Nat}:
  match eq:
    case True{}:
      %Equal.sym(Bool, P.u32_eq(dst, src), False{}, neq_dst_src) : {
        G.inc_if(_, G.count_ident_refs(rest, src)) == 0n : Nat
      }
      ih
    case False{}:
      %Equal.sym(Bool, P.u32_eq(cid, src), False{}, h_eq) : {
        G.inc_if(_, G.count_ident_refs(rest, src)) == 0n : Nat
      }
      ih

def reparent_ident_zero(
  xs: +List<G.IdentityRow>,
  +src: U32,
  +dst: U32,
  +neq_dst_src: {P.u32_eq(dst, src) == False{} : Bool}
) -> {G.count_ident_refs(G.reparent_identities(xs, src, dst), src) == 0n : Nat}:
  match xs:
    case Nil{}:
      {==}
    case Con{G.Ident{id, +cid, addr, prim}, +t}:
      count_reparent_ident_step(
        P.u32_eq(cid, src),
        id,
        cid,
        src,
        dst,
        addr,
        prim,
        G.reparent_identities(t, src, dst),
        {==},
        neq_dst_src,
        reparent_ident_zero(t, src, dst, neq_dst_src)
      )

def count_reparent_tkt_step(
  eq: Bool,
  -id: U32,
  -cid: U32,
  -src: U32,
  -dst: U32,
  -rest: +List<G.TicketRow>,
  h_eq: {P.u32_eq(cid, src) == eq : Bool},
  neq_dst_src: {P.u32_eq(dst, src) == False{} : Bool},
  ih: {G.count_ticket_cust_refs(rest, src) == 0n : Nat}
) -> {G.count_ticket_cust_refs(Con{G.choose_ticket_cid(eq, id, cid, dst), rest}, src) == 0n : Nat}:
  match eq:
    case True{}:
      %Equal.sym(Bool, P.u32_eq(dst, src), False{}, neq_dst_src) : {
        G.inc_if(_, G.count_ticket_cust_refs(rest, src)) == 0n : Nat
      }
      ih
    case False{}:
      %Equal.sym(Bool, P.u32_eq(cid, src), False{}, h_eq) : {
        G.inc_if(_, G.count_ticket_cust_refs(rest, src)) == 0n : Nat
      }
      ih

def reparent_tkt_zero(
  xs: +List<G.TicketRow>,
  +src: U32,
  +dst: U32,
  +neq_dst_src: {P.u32_eq(dst, src) == False{} : Bool}
) -> {G.count_ticket_cust_refs(G.reparent_tickets(xs, src, dst), src) == 0n : Nat}:
  match xs:
    case Nil{}:
      {==}
    case Con{G.Tkt{id, +cid}, +t}:
      count_reparent_tkt_step(
        P.u32_eq(cid, src),
        id,
        cid,
        src,
        dst,
        G.reparent_tickets(t, src, dst),
        {==},
        neq_dst_src,
        reparent_tkt_zero(t, src, dst, neq_dst_src)
      )

def count_reparent_csat_step(
  eq: Bool,
  -id: U32,
  -tid: U32,
  -cid: U32,
  -src: U32,
  -dst: U32,
  -score: U32,
  -rest: +List<G.CsatRow>,
  h_eq: {P.u32_eq(cid, src) == eq : Bool},
  neq_dst_src: {P.u32_eq(dst, src) == False{} : Bool},
  ih: {G.count_csat_cust_refs(rest, src) == 0n : Nat}
) -> {G.count_csat_cust_refs(Con{G.choose_csat_cid(eq, id, tid, cid, dst, score), rest}, src) == 0n : Nat}:
  match eq:
    case True{}:
      %Equal.sym(Bool, P.u32_eq(dst, src), False{}, neq_dst_src) : {
        G.inc_if(_, G.count_csat_cust_refs(rest, src)) == 0n : Nat
      }
      ih
    case False{}:
      %Equal.sym(Bool, P.u32_eq(cid, src), False{}, h_eq) : {
        G.inc_if(_, G.count_csat_cust_refs(rest, src)) == 0n : Nat
      }
      ih

def reparent_csat_zero(
  xs: +List<G.CsatRow>,
  +src: U32,
  +dst: U32,
  +neq_dst_src: {P.u32_eq(dst, src) == False{} : Bool}
) -> {G.count_csat_cust_refs(G.reparent_csat(xs, src, dst), src) == 0n : Nat}:
  match xs:
    case Nil{}:
      {==}
    case Con{G.Csat{id, tid, +cid, score}, +t}:
      count_reparent_csat_step(
        P.u32_eq(cid, src),
        id,
        tid,
        cid,
        src,
        dst,
        score,
        G.reparent_csat(t, src, dst),
        {==},
        neq_dst_src,
        reparent_csat_zero(t, src, dst, neq_dst_src)
      )

def L.merge_eliminates_source_refs(db, src, dst, distinct):
  match db:
    case G.Db{custs, idents, tkts, msgs, csats, runs, atts, jobs}:
      +neq_ds = Equal.trans(Bool, P.u32_eq(dst, src), P.u32_eq(src, dst), False{}, u32_eq_sym(src, dst), distinct)
      %Equal.sym(Bool, P.u32_eq(src, dst), False{}, distinct) : {
        G.count_customer_refs(
          G.merge_customers_if(_, G.Db{custs, idents, tkts, msgs, csats, runs, atts, jobs}, src, dst),
          src
        ) == 0n : Nat
      }
      %Equal.sym(Nat, G.count_customers(G.remove_customer(custs, src), src), 0n, remove_customer_zero(custs, src)) : {
        Nat.add(_,
        Nat.add(G.count_ident_refs(G.reparent_identities(idents, src, dst), src),
        Nat.add(G.count_ticket_cust_refs(G.reparent_tickets(tkts, src, dst), src),
                G.count_csat_cust_refs(G.reparent_csat(csats, src, dst), src)))) == 0n : Nat
      }
      %Equal.sym(Nat, G.count_ident_refs(G.reparent_identities(idents, src, dst), src), 0n, reparent_ident_zero(idents, src, dst, neq_ds)) : {
        Nat.add(_,
        Nat.add(G.count_ticket_cust_refs(G.reparent_tickets(tkts, src, dst), src),
                G.count_csat_cust_refs(G.reparent_csat(csats, src, dst), src))) == 0n : Nat
      }
      %Equal.sym(Nat, G.count_ticket_cust_refs(G.reparent_tickets(tkts, src, dst), src), 0n, reparent_tkt_zero(tkts, src, dst, neq_ds)) : {
        Nat.add(_, G.count_csat_cust_refs(G.reparent_csat(csats, src, dst), src)) == 0n : Nat
      }
      reparent_csat_zero(csats, src, dst, neq_ds)

# --- Erase Ticket Zero Orphans Proofs ---

def drop_tkts_step(
  eq: Bool, -id: U32, -cid: U32, -rest: +List<G.TicketRow>, -tid: U32,
  h: {P.u32_eq(id, tid) == eq : Bool},
  ih: {G.count_tickets_by_id(rest, tid) == 0n : Nat}
) -> {G.count_tickets_by_id(G.keep_if_not_ticket(eq, G.Tkt{id, cid}, rest), tid) == 0n : Nat}:
  match eq:
    case True{}:
      ih
    case False{}:
      %Equal.sym(Bool, P.u32_eq(id, tid), False{}, h) : {G.inc_if(_, G.count_tickets_by_id(rest, tid)) == 0n : Nat}
      ih

def drop_tkts_zero(xs: +List<G.TicketRow>, +tid: U32) -> {G.count_tickets_by_id(G.drop_tickets_by_id(xs, tid), tid) == 0n : Nat}:
  match xs:
    case Nil{}:
      {==}
    case Con{G.Tkt{+id, cid}, +t}:
      drop_tkts_step(P.u32_eq(id, tid), id, cid, G.drop_tickets_by_id(t, tid), tid, {==}, drop_tkts_zero(t, tid))

def drop_msgs_step(
  eq: Bool, -id: U32, -mtid: U32, -is_int: Bool, -body: U32, -rest: +List<G.MessageRow>, -tid: U32,
  h: {P.u32_eq(mtid, tid) == eq : Bool},
  ih: {G.count_msgs_by_ticket(rest, tid) == 0n : Nat}
) -> {G.count_msgs_by_ticket(G.keep_if_not_msg(eq, G.Msg{id, mtid, is_int, body}, rest), tid) == 0n : Nat}:
  match eq:
    case True{}:
      ih
    case False{}:
      %Equal.sym(Bool, P.u32_eq(mtid, tid), False{}, h) : {G.inc_if(_, G.count_msgs_by_ticket(rest, tid)) == 0n : Nat}
      ih

def drop_msgs_zero(xs: +List<G.MessageRow>, +tid: U32) -> {G.count_msgs_by_ticket(G.drop_msgs_by_ticket(xs, tid), tid) == 0n : Nat}:
  match xs:
    case Nil{}:
      {==}
    case Con{G.Msg{id, +mtid, is_int, body}, +t}:
      drop_msgs_step(P.u32_eq(mtid, tid), id, mtid, is_int, body, G.drop_msgs_by_ticket(t, tid), tid, {==}, drop_msgs_zero(t, tid))

def drop_csat_step(
  eq: Bool, -id: U32, -ctid: U32, -cid: U32, -score: U32, -rest: +List<G.CsatRow>, -tid: U32,
  h: {P.u32_eq(ctid, tid) == eq : Bool},
  ih: {G.count_csat_by_ticket(rest, tid) == 0n : Nat}
) -> {G.count_csat_by_ticket(G.keep_if_not_csat(eq, G.Csat{id, ctid, cid, score}, rest), tid) == 0n : Nat}:
  match eq:
    case True{}:
      ih
    case False{}:
      %Equal.sym(Bool, P.u32_eq(ctid, tid), False{}, h) : {G.inc_if(_, G.count_csat_by_ticket(rest, tid)) == 0n : Nat}
      ih

def drop_csat_zero(xs: +List<G.CsatRow>, +tid: U32) -> {G.count_csat_by_ticket(G.drop_csat_by_ticket(xs, tid), tid) == 0n : Nat}:
  match xs:
    case Nil{}:
      {==}
    case Con{G.Csat{id, +ctid, cid, score}, +t}:
      drop_csat_step(P.u32_eq(ctid, tid), id, ctid, cid, score, G.drop_csat_by_ticket(t, tid), tid, {==}, drop_csat_zero(t, tid))

def drop_runs_step(
  eq: Bool, -id: U32, -rtid: U32, -rest: +List<G.AutoRunRow>, -tid: U32,
  h: {P.u32_eq(rtid, tid) == eq : Bool},
  ih: {G.count_autoruns_by_ticket(rest, tid) == 0n : Nat}
) -> {G.count_autoruns_by_ticket(G.keep_if_not_autorun(eq, G.AutoRun{id, rtid}, rest), tid) == 0n : Nat}:
  match eq:
    case True{}:
      ih
    case False{}:
      %Equal.sym(Bool, P.u32_eq(rtid, tid), False{}, h) : {G.inc_if(_, G.count_autoruns_by_ticket(rest, tid)) == 0n : Nat}
      ih

def drop_runs_zero(xs: +List<G.AutoRunRow>, +tid: U32) -> {G.count_autoruns_by_ticket(G.drop_autoruns_by_ticket(xs, tid), tid) == 0n : Nat}:
  match xs:
    case Nil{}:
      {==}
    case Con{G.AutoRun{id, +rtid}, +t}:
      drop_runs_step(P.u32_eq(rtid, tid), id, rtid, G.drop_autoruns_by_ticket(t, tid), tid, {==}, drop_runs_zero(t, tid))

def drop_atts_step(
  eq: Bool, -id: U32, -mid: U32, -atid: U32, -key: U32, -rest: +List<G.AttachmentRow>, -tid: U32,
  h: {P.u32_eq(atid, tid) == eq : Bool},
  ih: {G.count_attachments_by_ticket(rest, tid) == 0n : Nat}
) -> {G.count_attachments_by_ticket(G.keep_if_not_attach(eq, G.Attach{id, mid, atid, key}, rest), tid) == 0n : Nat}:
  match eq:
    case True{}:
      ih
    case False{}:
      %Equal.sym(Bool, P.u32_eq(atid, tid), False{}, h) : {G.inc_if(_, G.count_attachments_by_ticket(rest, tid)) == 0n : Nat}
      ih

def drop_atts_zero(xs: +List<G.AttachmentRow>, +tid: U32) -> {G.count_attachments_by_ticket(G.drop_attachments_by_ticket(xs, tid), tid) == 0n : Nat}:
  match xs:
    case Nil{}:
      {==}
    case Con{G.Attach{id, mid, +atid, key}, +t}:
      drop_atts_step(P.u32_eq(atid, tid), id, mid, atid, key, G.drop_attachments_by_ticket(t, tid), tid, {==}, drop_atts_zero(t, tid))

def L.erase_ticket_zero_orphans(db, tid):
  match db:
    case G.Db{_, _, tkts, msgs, csats, runs, atts, _}:
      %Equal.sym(Nat, G.count_tickets_by_id(G.drop_tickets_by_id(tkts, tid), tid), 0n, drop_tkts_zero(tkts, tid)) : {
        Nat.add(_,
        Nat.add(G.count_msgs_by_ticket(G.drop_msgs_by_ticket(msgs, tid), tid),
        Nat.add(G.count_csat_by_ticket(G.drop_csat_by_ticket(csats, tid), tid),
        Nat.add(G.count_autoruns_by_ticket(G.drop_autoruns_by_ticket(runs, tid), tid),
                G.count_attachments_by_ticket(G.drop_attachments_by_ticket(atts, tid), tid))))) == 0n : Nat
      }
      %Equal.sym(Nat, G.count_msgs_by_ticket(G.drop_msgs_by_ticket(msgs, tid), tid), 0n, drop_msgs_zero(msgs, tid)) : {
        Nat.add(_,
        Nat.add(G.count_csat_by_ticket(G.drop_csat_by_ticket(csats, tid), tid),
        Nat.add(G.count_autoruns_by_ticket(G.drop_autoruns_by_ticket(runs, tid), tid),
                G.count_attachments_by_ticket(G.drop_attachments_by_ticket(atts, tid), tid)))) == 0n : Nat
      }
      %Equal.sym(Nat, G.count_csat_by_ticket(G.drop_csat_by_ticket(csats, tid), tid), 0n, drop_csat_zero(csats, tid)) : {
        Nat.add(_,
        Nat.add(G.count_autoruns_by_ticket(G.drop_autoruns_by_ticket(runs, tid), tid),
                G.count_attachments_by_ticket(G.drop_attachments_by_ticket(atts, tid), tid))) == 0n : Nat
      }
      %Equal.sym(Nat, G.count_autoruns_by_ticket(G.drop_autoruns_by_ticket(runs, tid), tid), 0n, drop_runs_zero(runs, tid)) : {
        Nat.add(_, G.count_attachments_by_ticket(G.drop_attachments_by_ticket(atts, tid), tid)) == 0n : Nat
      }
      drop_atts_zero(atts, tid)

# --- DSAR & Backup Redaction Proofs ---

def L.dsar_export_never_includes_internal_notes(id, tid, body, rest):
  {==}

def L.backup_outbound_jobs_redacted(xs):
  match xs:
    case Nil{}:
      {==}
    case Con{G.OutJob{_, _}, t}:
      L.backup_outbound_jobs_redacted(t)

# --- Bounded & Lossless D1 SQL Chunker Proofs ---

def bool_and_elim_r(a: Bool, -b: Bool, h: {Bool.and(a, b) == True{} : Bool}) -> {b == True{} : Bool}:
  match a:
    case True{}:
      h
    case False{}:
      Empty.absurd({b == True{} : Bool}, Lem.false_eq_true_absurd(h))

def chunk_push_bounded_if(
  fits: Bool,
  -x: U32,
  +cap_p: Nat,
  +first: +List<U32>,
  -others: +List<+List<U32>>,
  h_fits: {Nat.is_lt(List.length(&2, U32, first), 1n+cap_p) == fits : Bool},
  h_all: {G.all_chunks_le(1n+cap_p, Con{first, others}) == True{} : Bool}
) -> {G.all_chunks_le(1n+cap_p, G.chunk_push_if(fits, x, first, others)) == True{} : Bool}:
  match fits:
    case True{}:
      h_le_succ = Lem.nat_lt_implies_succ_le(List.length(&2, U32, first), 1n+cap_p, h_fits)
      h_rest = bool_and_elim_r(Nat.is_le(List.length(&2, U32, first), 1n+cap_p), G.all_chunks_le(1n+cap_p, others), h_all)
      %Equal.sym(Bool, Nat.is_le(1n+List.length(&2, U32, first), 1n+cap_p), True{}, h_le_succ) : {
        Bool.and(_, G.all_chunks_le(1n+cap_p, others)) == True{} : Bool
      }
      h_rest
    case False{}:
      %Equal.sym(Bool, Nat.is_le(0n, cap_p), True{}, Lem.nat_le_zero_l(cap_p)) : {
        Bool.and(_, G.all_chunks_le(1n+cap_p, Con{first, others})) == True{} : Bool
      }
      h_all

def chunk_push_bounded(
  -x: U32,
  +cap_p: Nat,
  chunks: +List<+List<U32>>,
  h_all: {G.all_chunks_le(1n+cap_p, chunks) == True{} : Bool}
) -> {G.all_chunks_le(1n+cap_p, G.chunk_push(x, 1n+cap_p, chunks)) == True{} : Bool}:
  match chunks:
    case Nil{}:
      %Equal.sym(Bool, Nat.is_le(0n, cap_p), True{}, Lem.nat_le_zero_l(cap_p)) : {
        Bool.and(_, True{}) == True{} : Bool
      }
      {==}
    case Con{+first, others}:
      chunk_push_bounded_if(
        Nat.is_lt(List.length(&2, U32, first), 1n+cap_p),
        x,
        cap_p,
        first,
        others,
        {==},
        h_all
      )

def chunk_u32_bounded_gen(xs: +List<U32>, +cap_p: Nat) -> {
  G.all_chunks_le(1n+cap_p, G.chunk_u32(xs, 1n+cap_p)) == True{} : Bool
}:
  match xs:
    case Nil{}:
      {==}
    case Con{h, +t}:
      chunk_push_bounded(h, cap_p, G.chunk_u32(t, 1n+cap_p), chunk_u32_bounded_gen(t, cap_p))

def L.sql_chunks_bounded(xs):
  chunk_u32_bounded_gen(xs, 49n)

def chunk_push_if_concat(
  fits: Bool,
  -x: U32,
  -first: +List<U32>,
  -others: +List<+List<U32>>
) -> {
  List.concat(&2, U32, G.chunk_push_if(fits, x, first, others))
    == Con{x, List.concat(&2, U32, Con{first, others})} : +List<U32>
}:
  match fits:
    case True{}:
      {==}
    case False{}:
      {==}

def chunk_push_concat(
  -x: U32,
  cap: Nat,
  chunks: +List<+List<U32>>
) -> {List.concat(&2, U32, G.chunk_push(x, cap, chunks)) == Con{x, List.concat(&2, U32, chunks)} : +List<U32>}:
  match chunks:
    case Nil{}:
      {==}
    case Con{first, others}:
      chunk_push_if_concat(Nat.is_lt(List.length(&2, U32, first), cap), x, first, others)

def chunk_u32_complete_gen(xs: +List<U32>, +cap: Nat) -> {
  List.concat(&2, U32, G.chunk_u32(xs, cap)) == xs : +List<U32>
}:
  match xs:
    case Nil{}:
      {==}
    case Con{h, +t}:
      %Equal.sym(
        +List<U32>,
        List.concat(&2, U32, G.chunk_push(h, cap, G.chunk_u32(t, cap))),
        Con{h, List.concat(&2, U32, G.chunk_u32(t, cap))},
        chunk_push_concat(h, cap, G.chunk_u32(t, cap))
      ) : {_ == Con{h, t} : +List<U32>}
      %chunk_u32_complete_gen(t, cap) : {Con{h, List.concat(&2, U32, G.chunk_u32(t, cap))} == Con{h, _} : +List<U32>}
      {==}

def L.sql_chunks_complete(xs):
  chunk_u32_complete_gen(xs, 50n)

# --- M7: Primary Identity Rotation & Safe Deletion Proofs ---

def del_ident_prim_step(
  eq_c: Bool,
  eq_i: Bool,
  is_prim: Bool,
  -id: U32,
  -row_cid: U32,
  -addr: U32,
  -rest: +List<G.IdentityRow>,
  -orig: +List<G.IdentityRow>,
  -cid: U32,
  h_eqc: {P.u32_eq(row_cid, cid) == eq_c : Bool},
  ih: {G.count_primary_for(rest, cid) == G.count_primary_for(orig, cid) : Nat}
) -> {
  G.count_primary_for(
    G.keep_if_not_del_ident(
      Bool.and(eq_c, Bool.and(eq_i, Bool.not(is_prim))),
      G.Ident{id, row_cid, addr, is_prim},
      rest
    ),
    cid
  ) == G.inc_if(Bool.and(eq_c, is_prim), G.count_primary_for(orig, cid)) : Nat
}:
  match eq_c eq_i is_prim:
    case True{} True{} False{}:
      ih
    case True{} True{} True{}:
      %Equal.sym(Bool, P.u32_eq(row_cid, cid), True{}, h_eqc) : {
        G.inc_if(Bool.and(_, True{}), G.count_primary_for(rest, cid)) == 1n+G.count_primary_for(orig, cid) : Nat
      }
      %ih : {1n+G.count_primary_for(rest, cid) == 1n+_ : Nat}
      {==}
    case True{} False{} False{}:
      %Equal.sym(Bool, P.u32_eq(row_cid, cid), True{}, h_eqc) : {
        G.inc_if(Bool.and(_, False{}), G.count_primary_for(rest, cid)) == G.count_primary_for(orig, cid) : Nat
      }
      ih
    case True{} False{} True{}:
      %Equal.sym(Bool, P.u32_eq(row_cid, cid), True{}, h_eqc) : {
        G.inc_if(Bool.and(_, True{}), G.count_primary_for(rest, cid)) == 1n+G.count_primary_for(orig, cid) : Nat
      }
      %ih : {1n+G.count_primary_for(rest, cid) == 1n+_ : Nat}
      {==}
    case False{} _ False{}:
      %Equal.sym(Bool, P.u32_eq(row_cid, cid), False{}, h_eqc) : {
        G.inc_if(Bool.and(_, False{}), G.count_primary_for(rest, cid)) == G.count_primary_for(orig, cid) : Nat
      }
      ih
    case False{} _ True{}:
      %Equal.sym(Bool, P.u32_eq(row_cid, cid), False{}, h_eqc) : {
        G.inc_if(Bool.and(_, True{}), G.count_primary_for(rest, cid)) == G.count_primary_for(orig, cid) : Nat
      }
      ih

def L.delete_identity_preserves_primary_count(xs, cid, target_id):
  match xs:
    case Nil{}:
      {==}
    case Con{G.Ident{+id, +row_cid, addr, +is_prim}, +t}:
      del_ident_prim_step(
        P.u32_eq(row_cid, cid),
        P.u32_eq(id, target_id),
        is_prim,
        id,
        row_cid,
        addr,
        G.delete_identity_safe(t, cid, target_id),
        t,
        cid,
        {==},
        L.delete_identity_preserves_primary_count(t, cid, target_id)
      )

def rotate_prim_step(
  eq_c: Bool,
  -id: U32,
  -row_cid: U32,
  -addr: U32,
  -is_prim: Bool,
  -cid: U32,
  -new_prim_id: U32,
  -rest: +List<G.IdentityRow>,
  -orig: +List<G.IdentityRow>,
  h_eqc: {P.u32_eq(row_cid, cid) == eq_c : Bool},
  ih: {G.count_primary_for(rest, cid) == G.count_matching_id_for(orig, cid, new_prim_id) : Nat}
) -> {
  G.count_primary_for(Con{G.rotate_ident_row(eq_c, id, row_cid, addr, is_prim, new_prim_id), rest}, cid)
    == G.inc_if(Bool.and(eq_c, P.u32_eq(id, new_prim_id)), G.count_matching_id_for(orig, cid, new_prim_id)) : Nat
}:
  match eq_c:
    case True{}:
      %Equal.sym(Bool, P.u32_eq(row_cid, cid), True{}, h_eqc) : {
        G.inc_if(Bool.and(_, P.u32_eq(id, new_prim_id)), G.count_primary_for(rest, cid))
          == G.inc_if(P.u32_eq(id, new_prim_id), G.count_matching_id_for(orig, cid, new_prim_id)) : Nat
      }
      %ih : {
        G.inc_if(P.u32_eq(id, new_prim_id), G.count_primary_for(rest, cid))
          == G.inc_if(P.u32_eq(id, new_prim_id), _) : Nat
      }
      {==}
    case False{}:
      %Equal.sym(Bool, P.u32_eq(row_cid, cid), False{}, h_eqc) : {
        G.inc_if(Bool.and(_, is_prim), G.count_primary_for(rest, cid))
          == G.count_matching_id_for(orig, cid, new_prim_id) : Nat
      }
      ih

def L.rotate_primary_exact_count(xs, cid, new_prim_id):
  match xs:
    case Nil{}:
      {==}
    case Con{G.Ident{+id, +row_cid, addr, is_prim}, +t}:
      rotate_prim_step(
        P.u32_eq(row_cid, cid),
        id,
        row_cid,
        addr,
        is_prim,
        cid,
        new_prim_id,
        G.rotate_primary_identity(t, cid, new_prim_id),
        t,
        {==},
        L.rotate_primary_exact_count(t, cid, new_prim_id)
      )

def bool_cmp_eq_true(a: Bool, b: Bool, h: {Cmp.is_eq(Bool.cmp(a, b)) == True{} : Bool}) -> {a == b : Bool}:
  match a b:
    case False{} False{}:
      {==}
    case False{} True{}:
      Empty.absurd({False{} == True{} : Bool}, Lem.false_eq_true_absurd(h))
    case True{} False{}:
      Empty.absurd({True{} == False{} : Bool}, Lem.false_eq_true_absurd(h))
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
      Empty.absurd({False{} == True{} : Bool}, Lem.false_eq_true_absurd(h))
    case GT{}:
      Empty.absurd({False{} == True{} : Bool}, Lem.false_eq_true_absurd(h))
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
      Empty.absurd({ab == bb : Bool}, Lem.false_eq_true_absurd(h))
    case GT{}:
      Empty.absurd({ab == bb : Bool}, Lem.false_eq_true_absurd(h))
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

def u32_eq_implies_equal(a: U32, b: U32, h: {P.u32_eq(a, b) == True{} : Bool}) -> {a == b : U32}:
  match a b:
    case U32{wa} U32{wb}:
      Equal.cong(Word(32n), U32, w => U32{w}, wa, wb, word_cmp_eq_implies_equal(32n, wa, wb, h))

def u32_eq_both_absurd(
  +cid: U32,
  +src: U32,
  +dst: U32,
  h_src: {P.u32_eq(cid, src) == True{} : Bool},
  h_dst: {P.u32_eq(cid, dst) == True{} : Bool},
  neq_ds: {P.u32_eq(dst, src) == False{} : Bool}
) -> Empty:
  e_cid_dst = u32_eq_implies_equal(cid, dst, h_dst)
  h_dst_src_true = Equal.trans(
    Bool,
    P.u32_eq(dst, src),
    P.u32_eq(cid, src),
    True{},
    Equal.cong(U32, Bool, x => P.u32_eq(x, src), dst, cid, Equal.sym(U32, cid, dst, e_cid_dst)),
    h_src
  )
  Lem.true_eq_false_absurd(
    Equal.trans(Bool, True{}, P.u32_eq(dst, src), False{},
      Equal.sym(Bool, P.u32_eq(dst, src), True{}, h_dst_src_true),
      neq_ds
    )
  )

def merge_target_prim_step(
  eq_src: Bool,
  eq_dst: Bool,
  -id: U32,
  +cid: U32,
  +src: U32,
  +dst: U32,
  -addr: U32,
  -prim: Bool,
  -rest: +List<G.IdentityRow>,
  -orig: +List<G.IdentityRow>,
  h_src: {P.u32_eq(cid, src) == eq_src : Bool},
  h_dst: {P.u32_eq(cid, dst) == eq_dst : Bool},
  neq_ds: {P.u32_eq(dst, src) == False{} : Bool},
  ih: {G.count_primary_for(rest, dst) == G.count_primary_for(orig, dst) : Nat}
) -> {
  G.count_primary_for(Con{G.choose_ident_cid(eq_src, id, cid, dst, addr, prim), rest}, dst)
    == G.inc_if(Bool.and(eq_dst, prim), G.count_primary_for(orig, dst)) : Nat
}:
  match eq_src eq_dst:
    case True{} True{}:
      Empty.absurd(
        {G.count_primary_for(Con{G.Ident{id, dst, addr, False{}}, rest}, dst)
          == G.inc_if(prim, G.count_primary_for(orig, dst)) : Nat},
        u32_eq_both_absurd(cid, src, dst, h_src, h_dst, neq_ds)
      )
    case True{} False{}:
      %Equal.sym(Bool, Bool.and(P.u32_eq(dst, dst), False{}), False{}, Lem.bool_and_false_r(P.u32_eq(dst, dst))) : {
        G.inc_if(_, G.count_primary_for(rest, dst)) == G.count_primary_for(orig, dst) : Nat
      }
      ih
    case False{} True{}:
      %Equal.sym(Bool, P.u32_eq(cid, dst), True{}, h_dst) : {
        G.inc_if(Bool.and(_, prim), G.count_primary_for(rest, dst))
          == G.inc_if(prim, G.count_primary_for(orig, dst)) : Nat
      }
      %ih : {
        G.inc_if(prim, G.count_primary_for(rest, dst))
          == G.inc_if(prim, _) : Nat
      }
      {==}
    case False{} False{}:
      %Equal.sym(Bool, P.u32_eq(cid, dst), False{}, h_dst) : {
        G.inc_if(Bool.and(_, prim), G.count_primary_for(rest, dst))
          == G.count_primary_for(orig, dst) : Nat
      }
      ih

def L.merge_preserves_target_primary_count(xs, src, dst, distinct):
  match xs:
    case Nil{}:
      {==}
    case Con{G.Ident{id, +cid, addr, prim}, +t}:
      merge_target_prim_step(
        P.u32_eq(cid, src),
        P.u32_eq(cid, dst),
        id,
        cid,
        src,
        dst,
        addr,
        prim,
        G.reparent_identities(t, src, dst),
        t,
        {==},
        {==},
        distinct,
        L.merge_preserves_target_primary_count(t, src, dst, distinct)
      )
