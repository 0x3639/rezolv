# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026 Rezolv Contributors

# Module 6 Laws: Customer Merge, GDPR Erasure, DSAR/Backup Redaction,
# Bounded SQL Chunker & Primary Identity Rotation (M7)
import Base
import ./PrivacyGraph.bend as G

# Law 1: Customer merge preserves EVERY csat_surveys row (zero cascade loss)
law merge_preserves_csat_count:
  for xs: +List<G.CsatRow>
  for +src: U32
  for +dst: U32
  {List.length(&2, G.CsatRow, G.reparent_csat(xs, src, dst))
    == List.length(&2, G.CsatRow, xs) : Nat}

# Law 2: Customer merge eliminates ALL references to source customer across all tables
law merge_eliminates_source_refs:
  for db: G.WorkspaceDb
  for +src: U32
  for +dst: U32
  for +distinct: {U32.is_eq(src, dst) == False{} : Bool}
  {G.count_customer_refs(G.merge_customers(db, src, dst), src) == 0n : Nat}

# Law 3: Ticket erasure leaves ZERO orphaned rows across tickets/messages/csat_surveys/automation_runs/attachments
law erase_ticket_zero_orphans:
  for db: G.WorkspaceDb
  for +tid: U32
  {G.count_ticket_refs(G.erase_ticket(db, tid), tid) == 0n : Nat}

# Law 4: DSAR export strictly strips internal notes
law dsar_export_never_includes_internal_notes:
  for id: U32
  for tid: U32
  for body: U32
  for rest: +List<G.MessageRow>
  {G.filter_dsar_messages(Con{G.Msg{id, tid, True{}, body}, rest})
    == G.filter_dsar_messages(rest) : +List<G.DsarMessage>}

# Law 5: Backup export redacts signed_envelope from every outbound_mail_jobs row
law backup_outbound_jobs_redacted:
  for xs: +List<G.OutboundJobRow>
  {G.all_jobs_redacted(G.redact_outbound_jobs(xs)) == True{} : Bool}

# Law 6: D1 SQL parameter chunker strictly bounds every chunk to <= 50 params
law sql_chunks_bounded:
  for xs: +List<U32>
  {G.all_chunks_le(50n, G.chunk_u32_d1(xs)) == True{} : Bool}

# Law 7: D1 SQL parameter chunker is 100% lossless (concat(chunks) == ids)
law sql_chunks_complete:
  for xs: +List<U32>
  {List.concat(&2, U32, G.chunk_u32_d1(xs)) == xs : +List<U32>}

# Law 8 (M7): Safe identity deletion NEVER reduces a customer's primary identity count
law delete_identity_preserves_primary_count:
  for xs: +List<G.IdentityRow>
  for +cid: U32
  for +target_id: U32
  {G.count_primary_for(G.delete_identity_safe(xs, cid, target_id), cid)
    == G.count_primary_for(xs, cid) : Nat}

# Law 9 (M7): Rotating primary identity sets exact primary count equal to matching identity count
law rotate_primary_exact_count:
  for xs: +List<G.IdentityRow>
  for +cid: U32
  for +new_prim_id: U32
  {G.count_primary_for(G.rotate_primary_identity(xs, cid, new_prim_id), cid)
    == G.count_matching_id_for(xs, cid, new_prim_id) : Nat}

# Law 10 (M7): Merge reparents source identities as non-primary, preserving target's primary count
law merge_preserves_target_primary_count:
  for xs: +List<G.IdentityRow>
  for +src: U32
  for +dst: U32
  for +distinct: {U32.is_eq(dst, src) == False{} : Bool}
  {G.count_primary_for(G.reparent_identities(xs, src, dst), dst)
    == G.count_primary_for(xs, dst) : Nat}
