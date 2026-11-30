// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

/**
 * Shared TypeScript types matching Bend 2.0.40 `.mjs` runtime encodings for all
 * 7 Tier 1 generated kernels (`src/core/generated/*.mjs`) and the Tier 2
 * sanitizer oracle (`.bend-oracle/sanitizer.mjs`).
 *
 * Bend 2.0.40 JS runtime value representation:
 * - `Bool`   -> native `boolean`
 * - `U32`    -> unsigned 32-bit `number` (`0..0xffffffff`)
 * - `Nat`    -> non-negative integer `number` (`0..2^48-1`)
 * - `String` -> native `string`
 * - `Char`   -> single-code-point `string`
 * - `List`   -> `{ $: "Nil" } | { $: "Con"; head: T; tail: BendList<T> }`
 * - `Maybe`  -> `{ $: "None" } | { $: "Some"; value: T }`
 * - ADTs     -> `{ $: "ConstructorName"; ...fields }`
 */

export type BendList<T> =
  { readonly $: "Nil" } | { readonly $: "Con"; readonly head: T; readonly tail: BendList<T> };

export type BendMaybe<T> = { readonly $: "None" } | { readonly $: "Some"; readonly value: T };

// --- Module 1: authz.mjs ---

export type AuthzDecision = { readonly $: "Allow" } | { readonly $: "Deny" };
export type AuthzRole =
  | { readonly $: "Disabled" }
  | { readonly $: "Agent" }
  | { readonly $: "Admin" }
  | { readonly $: "Owner" };
export type AuthzInboxScope =
  | { readonly $: "AllInboxes" }
  | { readonly $: "RestrictedInboxes"; readonly allowed: BendList<number> };
export type AuthzApiKeyScopes = {
  readonly $: "KeyScopes";
  readonly tickets_read: boolean;
  readonly tickets_write: boolean;
  readonly customers_read: boolean;
  readonly customers_write: boolean;
  readonly reports_read: boolean;
  readonly mcp_read: boolean;
};
export type AuthzOp =
  | { readonly $: "TicketRead" }
  | { readonly $: "TicketWrite" }
  | { readonly $: "CustomerTicketsRead" }
  | { readonly $: "CustomerWrite" }
  | { readonly $: "ReportRead" }
  | { readonly $: "ReportExport" }
  | { readonly $: "McpRead" }
  | { readonly $: "InternalNoteExternalSink" };
export type AuthzPrincipal =
  | { readonly $: "SessionPrincipal"; readonly tenant: number; readonly live_role: AuthzRole }
  | {
      readonly $: "ApiKeyPrincipal";
      readonly tenant: number;
      readonly key_role: AuthzRole;
      readonly live_member_role: AuthzRole;
      readonly scopes: AuthzApiKeyScopes;
      readonly inbox_scope: AuthzInboxScope;
    };
export type AuthzResource = {
  readonly $: "Res";
  readonly tenant: number;
  readonly inbox: number;
  readonly is_internal_note: boolean;
};
export type AuthHeaderCheck =
  | { readonly $: "AuthNoCredentials" }
  | { readonly $: "AuthSessionOnly" }
  | { readonly $: "AuthBearerOnly" }
  | { readonly $: "AuthAmbiguous" };
export type AuthTokenState =
  | { readonly $: "TokenUnused"; readonly expires_at: number }
  | { readonly $: "TokenConsumed" }
  | { readonly $: "TokenRevoked" };
export type AuthTokenClaimOutcome =
  | { readonly $: "ClaimAccepted"; readonly next: AuthTokenState }
  | { readonly $: "ClaimRejected"; readonly next: AuthTokenState };
export type AuthSessionState =
  | {
      readonly $: "SessionActive";
      readonly gen: number;
      readonly user_disabled: boolean;
      readonly member_disabled: boolean;
    }
  | { readonly $: "SessionInvalidated"; readonly gen: number };
export type AuthSessionEvent =
  | { readonly $: "EvPasswordReset" }
  | { readonly $: "EvMemberDisabled" }
  | { readonly $: "EvUserDisabled" }
  | { readonly $: "EvLogout" };

export interface AuthzKernel {
  role_rank(r: AuthzRole): number;
  can_manage_member(actor: AuthzRole, target: AuthzRole): AuthzDecision;
  intersect_role(a: AuthzRole, b: AuthzRole): AuthzRole;
  u32_mem(target: number, xs: BendList<number>): boolean;
  inbox_allowed(scope: AuthzInboxScope, inbox: number): boolean;
  role_permits_op(role: AuthzRole, op: AuthzOp): boolean;
  scope_permits_op(scopes: AuthzApiKeyScopes, op: AuthzOp): boolean;
  op_perm_for_key(op: AuthzOp, scopes: AuthzApiKeyScopes, eff_role: AuthzRole): boolean;
  check_external_sink(is_internal: boolean, op: AuthzOp): boolean;
  same_tenant_of(p: AuthzPrincipal, r: AuthzResource): boolean;
  authorize(p: AuthzPrincipal, op: AuthzOp, r: AuthzResource): AuthzDecision;
  check_dual_auth(has_session_cookie: boolean, has_bearer_header: boolean): AuthHeaderCheck;
  claim_single_use_token(st: AuthTokenState, now: number): AuthTokenClaimOutcome;
  claim_next_state(outcome: AuthTokenClaimOutcome): AuthTokenState;
  step_session(st: AuthSessionState, ev: AuthSessionEvent): AuthSessionState;
  is_session_valid(st: AuthSessionState): boolean;
}

// --- Module 2: ticket_sla.mjs ---

export type TicketStatus =
  | { readonly $: "Open" }
  | { readonly $: "Pending" }
  | { readonly $: "WaitingCustomer" }
  | { readonly $: "Resolved" }
  | { readonly $: "Closed" };
export type MsgKind =
  | { readonly $: "CustomerMsg" }
  | { readonly $: "AgentPublicReply" }
  | { readonly $: "InternalNote" };
export type SlaEval =
  | { readonly $: "SlaOk" }
  | { readonly $: "FirstResponseBreached" }
  | { readonly $: "ResolutionBreached" }
  | { readonly $: "BothBreached" };
export type TicketState = {
  readonly $: "TState";
  readonly status: TicketStatus;
  readonly snoozed_until: BendMaybe<number>;
  readonly first_response_at: BendMaybe<number>;
  readonly resolved_at: BendMaybe<number>;
  readonly first_response_due_at: BendMaybe<number>;
  readonly resolution_due_at: BendMaybe<number>;
  readonly breach_notified: boolean;
};
export type TicketEvent =
  | { readonly $: "OnMessage"; readonly kind: MsgKind; readonly now: number }
  | { readonly $: "OnSnooze"; readonly wake_at: number }
  | { readonly $: "OnWakeTick"; readonly now: number }
  | { readonly $: "OnResolve"; readonly now: number }
  | { readonly $: "OnClose"; readonly now: number }
  | { readonly $: "OnReopen" }
  | {
      readonly $: "OnTargetsRefreshed";
      readonly new_frt_due: BendMaybe<number>;
      readonly new_res_due: BendMaybe<number>;
    };
export type WeekSchedule = {
  readonly $: "Sched";
  readonly day_mask: number;
  readonly open_start_min: number;
  readonly open_end_min: number;
};
export type SlaClock = {
  readonly $: "Clock";
  readonly snooze_started_at: BendMaybe<number>;
  readonly snoozed_total_min: number;
};
export type RuleRunRecord = {
  readonly $: "RunKey";
  readonly event_key: number;
  readonly rule_id: number;
};
export type QueueKind =
  | { readonly $: "QOpen" }
  | { readonly $: "QPending" }
  | { readonly $: "QUnassigned" }
  | { readonly $: "QMine" }
  | { readonly $: "QOverdue" }
  | { readonly $: "QDueSoon" };
export type QueueTicketView = {
  readonly $: "QTicket";
  readonly status: TicketStatus;
  readonly is_snoozed: boolean;
  readonly assignee_id: BendMaybe<number>;
  readonly inbox_allowed: boolean;
  readonly sla_overdue: boolean;
  readonly sla_due_soon: boolean;
};

export interface TicketSlaKernel {
  is_open_for_counts(st: TicketState): boolean;
  transition(st: TicketState, ev: TicketEvent): TicketState;
  eval_sla(st: TicketState, now: number): SlaEval;
  schedule_is_open(sched: WeekSchedule, minute_of_epoch: number): boolean;
  add_business_minutes(
    max_scan_steps: number,
    budget: number,
    sched: WeekSchedule,
    start_min: number,
  ): number;
  apply_snooze(c: SlaClock, now: number): SlaClock;
  apply_wake(c: SlaClock, now: number): SlaClock;
  clock_total(c: SlaClock): number;
  is_rule_executed(executed: BendList<RuleRunRecord>, ev: number, rid: number): boolean;
  record_rule_run(
    executed: BendList<RuleRunRecord>,
    ev: number,
    rid: number,
  ): BendList<RuleRunRecord>;
  filter_unexecuted_rules(
    rules: BendList<number>,
    executed: BendList<RuleRunRecord>,
    ev: number,
  ): BendList<number>;
  matches_queue(q: QueueKind, t: QueueTicketView, actor_id: number): boolean;
  count_increment(q: QueueKind, t: QueueTicketView, actor_id: number): number;
}

// --- Module 3: mail_delivery.mjs ---

export type ProviderIdempotency =
  { readonly $: "ProviderIdempotent" } | { readonly $: "ProviderNonIdempotent" };
export type TerminalReason =
  | { readonly $: "ReasonStagingFailed" }
  | { readonly $: "ReasonSuppressed" }
  | { readonly $: "ReasonComplained" }
  | { readonly $: "ReasonPermanentProviderError" }
  | { readonly $: "ReasonMaxRetriesExhausted" };
export type JobStatus =
  | { readonly $: "Queued" }
  | { readonly $: "Leased"; readonly gen: number; readonly send_attempted: boolean }
  | { readonly $: "SendUncertain"; readonly gen: number }
  | { readonly $: "RetryWait"; readonly attempts: number }
  | { readonly $: "Sent" }
  | { readonly $: "FailedTerminal"; readonly reason: TerminalReason };
export type OutboundEffect =
  | { readonly $: "NoEffect" }
  | { readonly $: "DispatchToProvider"; readonly gen: number }
  | { readonly $: "ClaimCsatAndDispatch"; readonly gen: number }
  | { readonly $: "AlertOperatorUncertain"; readonly gen: number };
export type StepResult = {
  readonly $: "StepOut";
  readonly next: JobStatus;
  readonly effect: OutboundEffect;
};
export type DeliveryEvent =
  | {
      readonly $: "EvAcquireAndPrecheck";
      readonly req_gen: number;
      readonly is_complained: boolean;
      readonly is_suppressed: boolean;
      readonly wants_csat: boolean;
    }
  | { readonly $: "EvMarkSendAttempted"; readonly req_gen: number }
  | { readonly $: "EvProviderAck"; readonly req_gen: number }
  | {
      readonly $: "EvProviderPreSendThrottle";
      readonly req_gen: number;
      readonly retries_left: boolean;
    }
  | {
      readonly $: "EvProviderTransientErr";
      readonly req_gen: number;
      readonly provider: ProviderIdempotency;
      readonly retries_left: boolean;
    }
  | { readonly $: "EvProviderPermanentErr"; readonly req_gen: number }
  | {
      readonly $: "EvLeaseExpired";
      readonly provider: ProviderIdempotency;
      readonly retries_left: boolean;
    }
  | { readonly $: "EvStagingFailed" }
  | { readonly $: "EvOperatorManualRetry"; readonly ack_duplicate_risk: boolean };

export interface MailDeliveryKernel {
  step_delivery(st: JobStatus, ev: DeliveryEvent): StepResult;
  step_next(res: StepResult): JobStatus;
  step_effect(res: StepResult): OutboundEffect;
}

// --- Module 4: mail_inbound.mjs ---

export type AutoSubmitted =
  | { readonly $: "AutoNo" }
  | { readonly $: "AutoGenerated" }
  | { readonly $: "AutoReplied" }
  | { readonly $: "AutoNotified" };
export type Precedence =
  | { readonly $: "PrecNormal" }
  | { readonly $: "PrecBulk" }
  | { readonly $: "PrecJunk" }
  | { readonly $: "PrecList" }
  | { readonly $: "PrecAutoReply" };
export type InboundSignals = {
  readonly $: "Signals";
  readonly auto_submitted: AutoSubmitted;
  readonly precedence: Precedence;
  readonly return_path_null: boolean;
  readonly is_multipart_report: boolean;
  readonly is_mailer_daemon: boolean;
  readonly sender_is_own_inbox: boolean;
  readonly x_auto_response_suppress: boolean;
  readonly has_list_id: boolean;
  readonly existing_ticket_closed: boolean;
};
export type InboundDisposition =
  | { readonly $: "DropSilent" }
  | {
      readonly $: "RecordAutomated";
      readonly allow_auto_reply: boolean;
      readonly reopen_ticket: boolean;
    }
  | {
      readonly $: "DeliverHuman";
      readonly allow_auto_reply: boolean;
      readonly reopen_ticket: boolean;
    };
export type ChunkState =
  | { readonly $: "AwaitingFirstChunk"; readonly is_new_ticket: boolean }
  | { readonly $: "StreamingRemainingChunks" };
export type IngestEffect =
  | { readonly $: "NoIngestEffect" }
  | { readonly $: "EmitTicketCreatedAndNotify" }
  | { readonly $: "EmitReplyAndNotify" };
export type ChunkStep = {
  readonly $: "ChunkOut";
  readonly state: ChunkState;
  readonly effect: IngestEffect;
};
export type ThreadHeaders = {
  readonly $: "Headers";
  readonly in_reply_to: BendMaybe<number>;
  readonly references: BendList<number>;
};

export interface MailInboundKernel {
  is_rfc3834_automated(sig: InboundSignals): boolean;
  classify_inbound(sig: InboundSignals): InboundDisposition;
  allows_auto_reply(d: InboundDisposition): boolean;
  triggers_reopen(d: InboundDisposition): boolean;
  process_chunk(st: ChunkState): ChunkStep;
  count_emitted_chunks(k: number, st: ChunkState): number;
  build_references(prev_refs: BendList<number>, last_msg_id: number): ThreadHeaders;
}

// --- Module 5A: ssrf.mjs ---

export type SsrfScheme =
  { readonly $: "SchemeHttps" } | { readonly $: "SchemeHttp" } | { readonly $: "SchemeOther" };
export type SsrfIPv4 = {
  readonly $: "V4";
  readonly a: number;
  readonly b: number;
  readonly c: number;
  readonly d: number;
};
export type SsrfIPv6 = {
  readonly $: "V6";
  readonly h0: number;
  readonly h1: number;
  readonly h2: number;
  readonly h3: number;
  readonly h4: number;
  readonly h5: number;
  readonly h6: number;
  readonly h7: number;
};
export type SsrfHost =
  | { readonly $: "HostV4"; readonly ip: SsrfIPv4 }
  | { readonly $: "HostV6"; readonly ip: SsrfIPv6 }
  | {
      readonly $: "HostDomain";
      readonly is_localhost_or_local: boolean;
      readonly is_cloud_metadata_host: boolean;
      readonly matches_self_host: boolean;
    };
export type SsrfVerdict = { readonly $: "UrlAllowed" } | { readonly $: "UrlRejected" };
export type RedirectVerdict = { readonly $: "RedirectSafe" } | { readonly $: "RedirectUnsafe" };

export interface SsrfKernel {
  is_link_local_v4(ip: SsrfIPv4): boolean;
  is_loopback_v4(ip: SsrfIPv4): boolean;
  is_non_public_v4(ip: SsrfIPv4): boolean;
  ipv4_from_hextets(hi: number, lo: number): SsrfIPv4;
  is_blocked_v4(ip: SsrfIPv4, allow_local: boolean): boolean;
  is_link_local_v6(ip: SsrfIPv6): boolean;
  is_blocked_v6(ip: SsrfIPv6, allow_local: boolean): boolean;
  check_host(host: SsrfHost, allow_local: boolean): SsrfVerdict;
  check_destination(scheme: SsrfScheme, host: SsrfHost, allow_local: boolean): SsrfVerdict;
  strip_trailing_dots(xs: BendList<string>): BendList<string>;
  strip_trailing_dots_str(s: string): string;
  classify_redirect_path(path: BendList<string>): RedirectVerdict;
  classify_redirect_path_str(s: string): RedirectVerdict;
}

// --- Module 5B: .bend-oracle/sanitizer.mjs (Tier 2 Oracle) ---

export type ContentFormat = { readonly $: "PlainText" } | { readonly $: "SanitizedHtml" };

export interface SanitizerOracleKernel {
  is_safe_href(uri: BendList<string>): boolean;
  is_safe_href_str(s: string): boolean;
  sanitize_html(xs: BendList<string>): BendList<string>;
  sanitize_html_with_cap(xs: BendList<string>, max_output: number): BendList<string>;
  sanitize_html_str(s: string): string;
  sanitize_html_str_with_cap(s: string, max_output: number): string;
  render_article(fmt: ContentFormat, raw: BendList<string>): BendList<string>;
  render_article_str(fmt: ContentFormat, raw: string): string;
}

// --- Module 6: privacy_graph.mjs ---

export type CustomerRow = {
  readonly $: "Cust";
  readonly id: number;
  readonly email: number;
  readonly internal_notes: BendMaybe<number>;
};
export type IdentityRow = {
  readonly $: "Ident";
  readonly id: number;
  readonly customer_id: number;
  readonly address_idx: number;
  readonly is_primary: boolean;
};
export type TicketRow = { readonly $: "Tkt"; readonly id: number; readonly customer_id: number };
export type MessageRow = {
  readonly $: "Msg";
  readonly id: number;
  readonly ticket_id: number;
  readonly is_internal_note: boolean;
  readonly body: number;
};
export type CsatRow = {
  readonly $: "Csat";
  readonly id: number;
  readonly ticket_id: number;
  readonly customer_id: number;
  readonly score: number;
};
export type AutoRunRow = { readonly $: "AutoRun"; readonly id: number; readonly ticket_id: number };
export type AttachmentRow = {
  readonly $: "Attach";
  readonly id: number;
  readonly message_id: number;
  readonly ticket_id: number;
  readonly r2_object_key: number;
};
export type OutboundJobRow = {
  readonly $: "OutJob";
  readonly id: number;
  readonly signed_envelope: BendMaybe<number>;
};
export type WorkspaceDb = {
  readonly $: "Db";
  readonly customers: BendList<CustomerRow>;
  readonly identities: BendList<IdentityRow>;
  readonly tickets: BendList<TicketRow>;
  readonly messages: BendList<MessageRow>;
  readonly csat_surveys: BendList<CsatRow>;
  readonly automation_runs: BendList<AutoRunRow>;
  readonly attachments: BendList<AttachmentRow>;
  readonly outbound_jobs: BendList<OutboundJobRow>;
};
export type DsarCustomer = { readonly $: "DsarCust"; readonly id: number; readonly email: number };
export type DsarMessage = {
  readonly $: "DsarMsg";
  readonly id: number;
  readonly ticket_id: number;
  readonly body: number;
};
export type DsarAttachment = {
  readonly $: "DsarAttach";
  readonly id: number;
  readonly message_id: number;
  readonly ticket_id: number;
};

export interface PrivacyGraphKernel {
  reparent_csat(xs: BendList<CsatRow>, src: number, dst: number): BendList<CsatRow>;
  reparent_tickets(xs: BendList<TicketRow>, src: number, dst: number): BendList<TicketRow>;
  reparent_identities(xs: BendList<IdentityRow>, src: number, dst: number): BendList<IdentityRow>;
  merge_customers(db: WorkspaceDb, src: number, dst: number): WorkspaceDb;
  count_customer_refs(db: WorkspaceDb, target: number): number;
  erase_ticket(db: WorkspaceDb, tid: number): WorkspaceDb;
  count_ticket_refs(db: WorkspaceDb, tid: number): number;
  project_dsar_customer(row: CustomerRow): DsarCustomer;
  filter_dsar_messages(xs: BendList<MessageRow>): BendList<DsarMessage>;
  project_dsar_attachments(xs: BendList<AttachmentRow>): BendList<DsarAttachment>;
  redact_outbound_jobs(xs: BendList<OutboundJobRow>): BendList<OutboundJobRow>;
  all_jobs_redacted(xs: BendList<OutboundJobRow>): boolean;
  chunk_u32(xs: BendList<number>, cap: number): BendList<BendList<number>>;
  chunk_u32_d1(xs: BendList<number>): BendList<BendList<number>>;
  all_chunks_le(cap: number, xss: BendList<BendList<number>>): boolean;
  count_primary_for(xs: BendList<IdentityRow>, cid: number): number;
  rotate_primary_identity(
    xs: BendList<IdentityRow>,
    cid: number,
    new_prim_id: number,
  ): BendList<IdentityRow>;
  delete_identity_safe(
    xs: BendList<IdentityRow>,
    cid: number,
    target_id: number,
  ): BendList<IdentityRow>;
}

// --- Module 7: crypto_fle.mjs ---

export type AadTuple = {
  readonly $: "Aad";
  readonly ver: number;
  readonly key_id: number;
  readonly org_id: number;
  readonly table_id: number;
  readonly row_id: number;
  readonly col_id: number;
};
export type BlindKind = { readonly $: "EmailExactIdx" } | { readonly $: "SearchWordToken" };
export type MsgVisibility = { readonly $: "ExternalMessage" } | { readonly $: "InternalNoteMsg" };
export type PayloadValue =
  | { readonly $: "PlaintextSensitive"; readonly msg_vis: MsgVisibility }
  | { readonly $: "Ciphertext"; readonly key_id: number; readonly aad: AadTuple }
  | { readonly $: "BlindToken"; readonly org_id: number; readonly kind: BlindKind }
  | { readonly $: "PublicMetadata" };
export type FleConfig =
  | {
      readonly $: "FleEnabled";
      readonly primary_key_id: number;
      readonly active_keys: BendList<number>;
    }
  | { readonly $: "FleDisabled" };
export type SearchMode =
  | { readonly $: "SearchBlindTokens" }
  | { readonly $: "SearchMetadataOnly" }
  | { readonly $: "SearchPlaintextFts" };
export type FleSink =
  | {
      readonly $: "D1RowSink";
      readonly is_encrypted_col: boolean;
      readonly expected_ver: number;
      readonly org_id: number;
      readonly table_id: number;
      readonly row_id: number;
      readonly col_id: number;
    }
  | { readonly $: "SearchIndexSink"; readonly org_id: number; readonly mode: SearchMode }
  | {
      readonly $: "BackupSink";
      readonly expected_ver: number;
      readonly org_id: number;
      readonly table_id: number;
      readonly row_id: number;
      readonly col_id: number;
    }
  | { readonly $: "AiPromptSink"; readonly ai_consent: boolean }
  | { readonly $: "LogSink" };
export type FlePolicyDecision = { readonly $: "Permit" } | { readonly $: "Reject" };

export interface CryptoFleKernel {
  key_in_ring(xs: BendList<number>, target: number): boolean;
  aad_eq(a: AadTuple, b: AadTuple): boolean;
  can_decrypt(cfg: FleConfig, key_id: number): FlePolicyDecision;
  check_write(cfg: FleConfig, val: PayloadValue, sink: FleSink): FlePolicyDecision;
}
