// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { describe, expect, it } from "vitest";
import authz from "../../src/core/generated/authz.mjs";
import cryptoFle from "../../src/core/generated/crypto_fle.mjs";
import mailDelivery from "../../src/core/generated/mail_delivery.mjs";
import mailInbound from "../../src/core/generated/mail_inbound.mjs";
import privacyGraph from "../../src/core/generated/privacy_graph.mjs";
import ssrf from "../../src/core/generated/ssrf.mjs";
import ticketSla from "../../src/core/generated/ticket_sla.mjs";
import type { BendList } from "../../src/core/generated/types.d.ts";

function toList<T>(items: readonly T[]): BendList<T> {
  let acc: BendList<T> = { $: "Nil" };
  for (let i = items.length - 1; i >= 0; i--) {
    acc = { $: "Con", head: items[i] as T, tail: acc };
  }
  return acc;
}

function fromList<T>(xs: BendList<T>): T[] {
  const out: T[] = [];
  let cur = xs;
  while (cur.$ === "Con") {
    out.push(cur.head);
    cur = cur.tail;
  }
  return out;
}

describe("Phase 2a — Bend 2.0.40 Tier 1 Formal Kernels on workerd", () => {
  it("executes authz.mjs (tenant isolation, inbox confinement, disabled fail-closed & M7 auth_state)", () => {
    const restrictedKey = {
      $: "ApiKeyPrincipal" as const,
      tenant: 1,
      key_role: { $: "Admin" as const },
      live_member_role: { $: "Admin" as const },
      scopes: {
        $: "KeyScopes" as const,
        tickets_read: true,
        tickets_write: false,
        customers_read: true,
        customers_write: false,
        reports_read: true,
        mcp_read: false,
      },
      inbox_scope: { $: "RestrictedInboxes" as const, allowed: toList([10, 20]) },
    };

    expect(
      authz.authorize(
        restrictedKey,
        { $: "TicketRead" },
        { $: "Res", tenant: 1, inbox: 10, is_internal_note: false },
      ),
    ).toEqual({ $: "Allow" });

    // Scope confinement: tickets_read-only key denied on TicketWrite
    expect(
      authz.authorize(
        restrictedKey,
        { $: "TicketWrite" },
        { $: "Res", tenant: 1, inbox: 10, is_internal_note: false },
      ),
    ).toEqual({ $: "Deny" });

    // Demoted live member (Agent) cannot retain Admin report access
    expect(
      authz.authorize(
        { ...restrictedKey, live_member_role: { $: "Agent" } },
        { $: "ReportRead" },
        { $: "Res", tenant: 1, inbox: 10, is_internal_note: false },
      ),
    ).toEqual({ $: "Deny" });

    expect(
      authz.authorize(
        restrictedKey,
        { $: "TicketRead" },
        { $: "Res", tenant: 1, inbox: 99, is_internal_note: false },
      ),
    ).toEqual({ $: "Deny" });

    expect(
      authz.authorize(
        restrictedKey,
        { $: "InternalNoteExternalSink" },
        { $: "Res", tenant: 1, inbox: 10, is_internal_note: true },
      ),
    ).toEqual({ $: "Deny" });

    expect(
      authz.authorize(
        { ...restrictedKey, live_member_role: { $: "Disabled" } },
        { $: "TicketRead" },
        { $: "Res", tenant: 1, inbox: 10, is_internal_note: false },
      ),
    ).toEqual({ $: "Deny" });

    expect(authz.check_dual_auth(true, true)).toEqual({ $: "AuthAmbiguous" });
    expect(authz.can_manage_member({ $: "Admin" }, { $: "Admin" })).toEqual({ $: "Deny" });
    expect(authz.can_manage_member({ $: "Owner" }, { $: "Admin" })).toEqual({ $: "Allow" });

    const firstClaim = authz.claim_single_use_token({ $: "TokenUnused", expires_at: 200 }, 100);
    expect(firstClaim).toEqual({ $: "ClaimAccepted", next: { $: "TokenConsumed" } });
    expect(authz.claim_single_use_token(firstClaim.next, 101)).toEqual({
      $: "ClaimRejected",
      next: { $: "TokenConsumed" },
    });
  });

  it("executes ticket_sla.mjs (snooze overlay, SLA dual-target, business hours, dedup & queue parity)", () => {
    const baseState = {
      $: "TState" as const,
      status: { $: "Open" as const },
      snoozed_until: { $: "None" as const },
      first_response_at: { $: "None" as const },
      resolved_at: { $: "None" as const },
      first_response_due_at: { $: "Some" as const, value: 100 },
      resolution_due_at: { $: "Some" as const, value: 200 },
      breach_notified: true,
    };

    const afterNote = ticketSla.transition(baseState, {
      $: "OnMessage",
      kind: { $: "InternalNote" },
      now: 50,
    });
    expect(afterNote.first_response_at).toEqual({ $: "None" });

    const afterSnooze = ticketSla.transition(baseState, { $: "OnSnooze", wake_at: 500 });
    expect(afterSnooze.status).toEqual({ $: "Open" });
    expect(ticketSla.is_open_for_counts(afterSnooze)).toBe(false);
    expect(ticketSla.eval_sla(afterSnooze, 999)).toEqual({ $: "SlaOk" });

    const afterReply = ticketSla.transition(baseState, {
      $: "OnMessage",
      kind: { $: "AgentPublicReply" },
      now: 60,
    });
    expect(ticketSla.eval_sla(afterReply, 250)).toEqual({ $: "ResolutionBreached" });

    const resolved = ticketSla.transition(baseState, { $: "OnResolve", now: 120 });
    const closed = ticketSla.transition(resolved, { $: "OnClose", now: 150 });
    expect(closed.resolved_at).toEqual({ $: "Some", value: 120 });

    const refreshed = ticketSla.transition(baseState, {
      $: "OnTargetsRefreshed",
      new_frt_due: { $: "Some", value: 300 },
      new_res_due: { $: "Some", value: 600 },
    });
    expect(refreshed.breach_notified).toBe(false);

    // Every day open 00:00..24:00 (mask 0x7f = 127)
    const sched = { $: "Sched" as const, day_mask: 127, open_start_min: 0, open_end_min: 1440 };
    expect(ticketSla.add_business_minutes(20, 10, sched, 1000)).toBe(1010);

    // M7 automation dedup & queue/count parity
    const executed = ticketSla.record_rule_run(toList([]), 42, 7);
    expect(fromList(ticketSla.filter_unexecuted_rules(toList([7, 8]), executed, 42))).toEqual([8]);

    const qTicket = {
      $: "QTicket" as const,
      status: { $: "Open" as const },
      is_snoozed: false,
      assignee_id: { $: "None" as const },
      inbox_allowed: true,
      sla_overdue: false,
      sla_due_soon: false,
    };
    expect(ticketSla.matches_queue({ $: "QOpen" }, qTicket, 1)).toBe(true);
    expect(ticketSla.count_increment({ $: "QOpen" }, qTicket, 1)).toBe(1);
    expect(ticketSla.matches_queue({ $: "QOpen" }, { ...qTicket, is_snoozed: true }, 1)).toBe(
      false,
    );
  });

  it("executes mail_delivery.mjs (generation fencing, SendUncertain barrier, pre-send throttle & absorbing states)", () => {
    const acquired = mailDelivery.step_delivery(
      { $: "Queued" },
      {
        $: "EvAcquireAndPrecheck",
        req_gen: 1,
        is_complained: false,
        is_suppressed: false,
        wants_csat: true,
      },
    );
    expect(acquired).toEqual({
      $: "StepOut",
      next: { $: "Leased", gen: 1, send_attempted: false },
      effect: { $: "ClaimCsatAndDispatch", gen: 1 },
    });

    const attempted = mailDelivery.step_delivery(acquired.next, {
      $: "EvMarkSendAttempted",
      req_gen: 1,
    });
    expect(attempted.next).toEqual({ $: "Leased", gen: 1, send_attempted: true });

    // Stale generation is ignored
    const staleAck = mailDelivery.step_delivery(attempted.next, {
      $: "EvProviderAck",
      req_gen: 99,
    });
    expect(staleAck.next).toEqual(attempted.next);

    // Non-idempotent transient error -> SendUncertain
    const uncertain = mailDelivery.step_delivery(attempted.next, {
      $: "EvProviderTransientErr",
      req_gen: 1,
      provider: { $: "ProviderNonIdempotent" },
      retries_left: true,
    });
    expect(uncertain).toEqual({
      $: "StepOut",
      next: { $: "SendUncertain", gen: 1 },
      effect: { $: "AlertOperatorUncertain", gen: 1 },
    });

    // Manual retry requires explicit ack_duplicate_risk
    expect(
      mailDelivery.step_delivery(uncertain.next, {
        $: "EvOperatorManualRetry",
        ack_duplicate_risk: false,
      }).next,
    ).toEqual({ $: "SendUncertain", gen: 1 });
    expect(
      mailDelivery.step_delivery(uncertain.next, {
        $: "EvOperatorManualRetry",
        ack_duplicate_risk: true,
      }).next,
    ).toEqual({ $: "Queued" });

    // Pre-send throttle clears uncertainty cleanly into RetryWait
    expect(
      mailDelivery.step_delivery(attempted.next, {
        $: "EvProviderPreSendThrottle",
        req_gen: 1,
        retries_left: true,
      }).next,
    ).toEqual({ $: "RetryWait", attempts: 1 });

    // SendUncertain and Leased(send_attempted=true) absorb EvStagingFailed (G2-M2)
    expect(mailDelivery.step_delivery(uncertain.next, { $: "EvStagingFailed" })).toEqual({
      $: "StepOut",
      next: { $: "SendUncertain", gen: 1 },
      effect: { $: "NoEffect" },
    });
    expect(mailDelivery.step_delivery(attempted.next, { $: "EvStagingFailed" })).toEqual({
      $: "StepOut",
      next: { $: "Leased", gen: 1, send_attempted: true },
      effect: { $: "NoEffect" },
    });

    // Sent is absorbing
    expect(mailDelivery.step_delivery({ $: "Sent" }, { $: "EvStagingFailed" })).toEqual({
      $: "StepOut",
      next: { $: "Sent" },
      effect: { $: "NoEffect" },
    });
  });

  it("executes mail_inbound.mjs (RFC 3834 loop suppression, Chunk-1 gate & threading)", () => {
    const baseSignals = {
      $: "Signals" as const,
      auto_submitted: { $: "AutoNo" as const },
      precedence: { $: "PrecNormal" as const },
      return_path_null: false,
      is_multipart_report: false,
      is_mailer_daemon: false,
      sender_is_own_inbox: false,
      x_auto_response_suppress: false,
      has_list_id: false,
      existing_ticket_closed: true,
    };

    expect(mailInbound.classify_inbound({ ...baseSignals, sender_is_own_inbox: true })).toEqual({
      $: "DropSilent",
    });

    const autoDisp = mailInbound.classify_inbound({
      ...baseSignals,
      auto_submitted: { $: "AutoReplied" },
    });
    expect(mailInbound.allows_auto_reply(autoDisp)).toBe(false);
    expect(mailInbound.triggers_reopen(autoDisp)).toBe(false);

    const chunk1 = mailInbound.process_chunk({ $: "AwaitingFirstChunk", is_new_ticket: true });
    expect(chunk1.effect).toEqual({ $: "EmitTicketCreatedAndNotify" });
    const chunk2 = mailInbound.process_chunk(chunk1.state);
    expect(chunk2.effect).toEqual({ $: "NoIngestEffect" });

    const refs = mailInbound.build_references(toList([101, 102]), 103);
    expect(refs.in_reply_to).toEqual({ $: "Some", value: 103 });
    expect(fromList(refs.references)).toEqual([101, 102, 103]);
  });

  it("executes ssrf.mjs (IPv4/IPv6 RFC 6890 blocking, trailing dots & M7 safeRedirectPath)", () => {
    expect(
      ssrf.check_destination(
        { $: "SchemeHttp" },
        { $: "HostV4", ip: { $: "V4", a: 169, b: 254, c: 169, d: 254 } },
        true,
      ),
    ).toEqual({ $: "UrlRejected" });

    expect(
      ssrf.check_destination(
        { $: "SchemeHttps" },
        {
          $: "HostV6",
          ip: { $: "V6", h0: 0, h1: 0, h2: 0, h3: 0, h4: 0, h5: 65535, h6: 43518, h7: 43518 },
        },
        true,
      ),
    ).toEqual({ $: "UrlRejected" });

    expect(
      ssrf.check_destination(
        { $: "SchemeHttps" },
        { $: "HostV6", ip: { $: "V6", h0: 0, h1: 0, h2: 0, h3: 0, h4: 0, h5: 0, h6: 0, h7: 1 } },
        true,
      ),
    ).toEqual({ $: "UrlAllowed" });

    expect(
      ssrf.check_destination(
        { $: "SchemeHttps" },
        { $: "HostV4", ip: { $: "V4", a: 93, b: 184, c: 216, d: 34 } },
        false,
      ),
    ).toEqual({ $: "UrlAllowed" });

    // Newly blocked RFC 6890 / RFC 9637 ranges (G2-M1)
    expect(
      ssrf.check_destination(
        { $: "SchemeHttps" },
        { $: "HostV4", ip: { $: "V4", a: 192, b: 88, c: 99, d: 1 } },
        true,
      ),
    ).toEqual({ $: "UrlRejected" });
    expect(
      ssrf.check_destination(
        { $: "SchemeHttps" },
        {
          $: "HostV6",
          ip: { $: "V6", h0: 0x2001, h1: 0x0002, h2: 0, h3: 0, h4: 0, h5: 0, h6: 0, h7: 1 },
        },
        true,
      ),
    ).toEqual({ $: "UrlRejected" });
    expect(
      ssrf.check_destination(
        { $: "SchemeHttps" },
        {
          $: "HostV6",
          ip: { $: "V6", h0: 0x2001, h1: 0x0010, h2: 0, h3: 0, h4: 0, h5: 0, h6: 0, h7: 1 },
        },
        true,
      ),
    ).toEqual({ $: "UrlRejected" });
    expect(
      ssrf.check_destination(
        { $: "SchemeHttps" },
        {
          $: "HostV6",
          ip: { $: "V6", h0: 0x3fff, h1: 0x0fff, h2: 0, h3: 0, h4: 0, h5: 0, h6: 0, h7: 1 },
        },
        true,
      ),
    ).toEqual({ $: "UrlRejected" });

    expect(ssrf.strip_trailing_dots_str("localhost...")).toBe("localhost");
    expect(ssrf.classify_redirect_path_str("/tickets/tkt_1")).toEqual({ $: "RedirectSafe" });
    expect(ssrf.classify_redirect_path_str("//evil.example")).toEqual({ $: "RedirectUnsafe" });
    expect(ssrf.classify_redirect_path_str("/\\evil.example")).toEqual({ $: "RedirectUnsafe" });
  });

  it("executes privacy_graph.mjs (csat_surveys merge preservation, erasure, DSAR/backup, D1 chunker & M7 identity rotation)", () => {
    const db = {
      $: "Db" as const,
      customers: toList([
        { $: "Cust" as const, id: 1, email: 10, internal_notes: { $: "Some" as const, value: 99 } },
        { $: "Cust" as const, id: 2, email: 20, internal_notes: { $: "None" as const } },
      ]),
      identities: toList([
        { $: "Ident" as const, id: 10, customer_id: 1, address_idx: 100, is_primary: true },
        { $: "Ident" as const, id: 20, customer_id: 2, address_idx: 200, is_primary: true },
      ]),
      tickets: toList([{ $: "Tkt" as const, id: 500, customer_id: 1 }]),
      messages: toList([
        { $: "Msg" as const, id: 1, ticket_id: 500, is_internal_note: true, body: 11 },
        { $: "Msg" as const, id: 2, ticket_id: 500, is_internal_note: false, body: 22 },
      ]),
      csat_surveys: toList([
        { $: "Csat" as const, id: 700, ticket_id: 500, customer_id: 1, score: 5 },
      ]),
      automation_runs: toList([{ $: "AutoRun" as const, id: 800, ticket_id: 500 }]),
      attachments: toList([
        { $: "Attach" as const, id: 900, message_id: 2, ticket_id: 500, r2_object_key: 777 },
      ]),
      outbound_jobs: toList([
        { $: "OutJob" as const, id: 1000, signed_envelope: { $: "Some" as const, value: 42 } },
      ]),
    };

    const merged = privacyGraph.merge_customers(db, 1, 2);
    expect(privacyGraph.count_customer_refs(merged, 1)).toBe(0);
    expect(fromList(merged.csat_surveys)).toEqual([
      { $: "Csat", id: 700, ticket_id: 500, customer_id: 2, score: 5 },
    ]);
    expect(privacyGraph.count_primary_for(merged.identities, 2)).toBe(1);

    const erased = privacyGraph.erase_ticket(merged, 500);
    expect(privacyGraph.count_ticket_refs(erased, 500)).toBe(0);

    expect(fromList(privacyGraph.filter_dsar_messages(db.messages))).toEqual([
      { $: "DsarMsg", id: 2, ticket_id: 500, body: 22 },
    ]);
    expect(
      privacyGraph.all_jobs_redacted(privacyGraph.redact_outbound_jobs(db.outbound_jobs)),
    ).toBe(true);

    const ids = Array.from({ length: 120 }, (_, i) => i + 1);
    const chunks = privacyGraph.chunk_u32_d1(toList(ids));
    expect(privacyGraph.all_chunks_le(50, chunks)).toBe(true);
    expect(fromList(chunks).flatMap(fromList)).toEqual(ids);
  });

  it("executes crypto_fle.mjs (no plaintext at rest, 6-field AAD, search mode, AI egress & rotation)", () => {
    const cfg = {
      $: "FleEnabled" as const,
      primary_key_id: 2,
      active_keys: toList([1, 2]),
    };
    const d1Sink = {
      $: "D1RowSink" as const,
      is_encrypted_col: true,
      expected_ver: 1,
      org_id: 10,
      table_id: 3,
      row_id: 42,
      col_id: 7,
    };

    expect(
      cryptoFle.check_write(
        cfg,
        { $: "PlaintextSensitive", msg_vis: { $: "ExternalMessage" } },
        d1Sink,
      ),
    ).toEqual({ $: "Reject" });

    expect(
      cryptoFle.check_write(
        cfg,
        {
          $: "Ciphertext",
          key_id: 2,
          aad: { $: "Aad", ver: 1, key_id: 2, org_id: 10, table_id: 3, row_id: 42, col_id: 7 },
        },
        d1Sink,
      ),
    ).toEqual({ $: "Permit" });

    // Stale key rejected for new writes, accepted for decrypt
    expect(
      cryptoFle.check_write(
        cfg,
        {
          $: "Ciphertext",
          key_id: 1,
          aad: { $: "Aad", ver: 1, key_id: 1, org_id: 10, table_id: 3, row_id: 42, col_id: 7 },
        },
        d1Sink,
      ),
    ).toEqual({ $: "Reject" });
    expect(cryptoFle.can_decrypt(cfg, 1)).toEqual({ $: "Permit" });

    // Search non-leakage & AI internal-note block
    expect(
      cryptoFle.check_write(
        cfg,
        { $: "PlaintextSensitive", msg_vis: { $: "ExternalMessage" } },
        { $: "SearchIndexSink", org_id: 10, mode: { $: "SearchBlindTokens" } },
      ),
    ).toEqual({ $: "Reject" });

    expect(
      cryptoFle.check_write(
        cfg,
        { $: "PlaintextSensitive", msg_vis: { $: "InternalNoteMsg" } },
        { $: "AiPromptSink", ai_consent: true },
      ),
    ).toEqual({ $: "Reject" });
  });
});
