// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import {
  applySnooze,
  applyWake,
  buildThreadReferences,
  extractPlainText,
  isOpenForCounts,
  matchesQueue,
  sanitizeHtml,
  transitionTicket,
  type QueueKind,
  type QueueTicketView,
  type TicketSlaState,
} from "../core";
import {
  decryptField,
  decryptNullableField,
  encryptField,
  encryptNullableField,
  resolveSearchEncryptionMode,
  signReplyToTag,
  type Keyring,
} from "../crypto";
import {
  assertSingleRowChanged,
  getChangedRowCount,
  isUniqueConstraintError,
} from "../db/d1-helpers";
import type { Env } from "../env";
import type { RequestWaitUntil, SessionRecord } from "../middleware";
import { sanitizeLogPayload } from "../security";
import {
  applyAutomations,
  buildActivityLogStatement,
  computeStatusTimestamps,
  computeTicketSlaTargets,
  emitWebhookEvent,
  isOrgSatisfactionEnabled,
  loadOrgBusinessHours,
  recordActivity,
  refreshTicketTargets,
  type SlaPolicyRecord,
} from "../services/primitives";
import {
  AppError,
  ConflictError,
  ERROR_CODES,
  NotFoundError,
  ValidationError,
} from "../shared/errors";
import { generateId, ID_PREFIXES } from "../shared/ids";
import {
  TICKET_PRIORITIES,
  type BodyFormat,
  type MessageAuthorType,
  type MessageDeliveryStatus,
  type MessageKind,
  type PaginatedResponse,
  type Principal,
  type SlaKind,
  type SlaState,
  type TicketPriority,
  type TicketStatus,
} from "../shared/types";
import {
  findEmailOwnerCustomerId,
  findOrCreateCustomerByEmail,
  isCustomerVisibleToPrincipal,
  type CustomerRecord,
  type CustomerTagSummary,
} from "./customers";
import { safeRefreshTicketSearchDocument, upsertTicketSearchIndex } from "./search";
import {
  assertInboxAllowedOrNotFound,
  buildDraftFleRowId,
  buildTicketInboxClause,
  clampPaginationLimit,
  decodeKeysetCursor,
  encodeKeysetCursor,
  formatNormalizedSearch,
  normalizeTagName,
  resolveActorLabel,
  resolveActorType,
  type SqlClause,
} from "./shared";

export type TicketRepoEnv = Pick<
  Env,
  | "APP_URL"
  | "APP_ENV"
  | "ADDITIONAL_SELF_HOSTS"
  | "ALLOW_LOCAL_WEBHOOKS"
  | "SEARCH_ENCRYPTION_MODE"
  | "OUTBOUND_MAIL_QUEUE"
  | "OUTBOUND_REPLY_TOKEN"
>;

export const TICKET_QUEUES = [
  "all",
  "open",
  "overdue",
  "due_soon",
  "pending",
  "unassigned",
  "mine",
  "waiting",
  "snoozed",
  "resolved",
  "closed",
] as const;
export type TicketQueue = (typeof TICKET_QUEUES)[number];

export const MAX_BULK_TICKET_IDS = 20;
export const MAX_SNOOZE_DURATION_MS = 365 * 86_400_000; // 365 days
const MAX_PREVIEW_CHARS = 160;
const MAX_MESSAGES_PER_TICKET_DETAIL = 200;

export interface TicketRecord {
  readonly id: string;
  readonly organizationId: string;
  readonly number: number;
  readonly customerId: string;
  readonly inboxId: string | null;
  readonly subject: string;
  readonly status: TicketStatus;
  readonly priority: TicketPriority;
  readonly assignedUserId: string | null;
  readonly assignedTeamId: string | null;
  readonly lastMessagePreview: string | null;
  readonly encKeyVersion: string;
  readonly messageCount: number;
  readonly lastCustomerReplyAt: number | null;
  readonly lastAgentReplyAt: number | null;
  readonly lastReplyAt: number | null;
  readonly waitingSince: number | null;
  readonly resolvedAt: number | null;
  readonly closedAt: number | null;
  readonly version: number;
  readonly slaPolicyId: string | null;
  readonly firstResponseDueAt: number | null;
  readonly resolutionDueAt: number | null;
  readonly firstResponseAt: number | null;
  readonly nextSlaDueAt: number | null;
  readonly nextSlaKind: SlaKind | null;
  readonly slaState: SlaState;
  readonly slaBreachNotifiedAt: number | null;
  readonly snoozedUntil: number | null;
  readonly snoozeStartedAt: number | null;
  readonly snoozeReason: string | null;
  readonly snoozedTotalMs: number;
  readonly createdAt: number;
  readonly updatedAt: number;
}

export interface MessageRecord {
  readonly id: string;
  readonly organizationId: string;
  readonly ticketId: string;
  readonly authorType: MessageAuthorType;
  readonly authorUserId: string | null;
  readonly authorCustomerId: string | null;
  readonly kind: MessageKind;
  readonly bodyFormat: BodyFormat;
  readonly bodyText: string;
  readonly bodyHtml: string | null;
  readonly encKeyVersion: string;
  readonly providerMessageId: string | null;
  readonly clientMessageId: string | null;
  readonly rfcMessageId: string | null;
  readonly deliveryStatus: MessageDeliveryStatus;
  readonly createdAt: number;
}

export interface TicketAttachmentSummary {
  readonly id: string;
  readonly ticketId: string;
  readonly messageId: string | null;
  readonly filename: string;
  readonly contentType: string;
  readonly size: number;
  readonly checksum: string;
  readonly createdAt: number;
}

export interface TicketDraftRecord {
  readonly ticketId: string;
  readonly userId: string;
  readonly kind: MessageKind;
  readonly bodyFormat: BodyFormat;
  readonly body: string;
  readonly revision: number;
  readonly updatedAt: number;
}

export interface TicketDetail {
  readonly ticket: TicketRecord;
  readonly customer: CustomerRecord;
  readonly messages: readonly MessageRecord[];
  readonly attachments: readonly TicketAttachmentSummary[];
  readonly tags: readonly CustomerTagSummary[];
  readonly draft: TicketDraftRecord | null;
}

export type TicketQueueCounts = Readonly<Record<TicketQueue, number>>;

export interface OutboundMailEnvelopeAttachmentRef {
  readonly attachmentId?: string;
  readonly objectKey: string;
  readonly filename: string;
  readonly contentType: string;
  readonly size: number;
  readonly checksum: string;
  readonly encKeyVersion?: string;
}

export interface OutboundMailEnvelopePayload {
  readonly from: string;
  readonly to: string;
  readonly subject: string;
  readonly text: string;
  readonly html?: string | null;
  readonly replyTo?: string | null;
  readonly inboxEmail?: string | null;
  readonly ticketId?: string | null;
  readonly ticketNumber?: number | null;
  readonly customerId?: string | null;
  readonly includeCsatPrompt?: boolean;
  readonly wantsCsat?: boolean;
  readonly attachments?: readonly OutboundMailEnvelopeAttachmentRef[];
  readonly headers?: Readonly<Record<string, string>>;
}

export interface TicketMutationContext {
  readonly selfHosts: ReadonlySet<string> | readonly string[];
  readonly waitUntil?: RequestWaitUntil;
  readonly session?: SessionRecord;
  readonly requestId?: string | null;
  readonly nowMs?: number;
}

export interface ListTicketsOptions {
  readonly queue?: TicketQueue;
  readonly status?: TicketStatus;
  readonly priority?: TicketPriority;
  readonly inboxId?: string;
  readonly assignedUserId?: string;
  readonly assignedTeamId?: string;
  readonly customerId?: string;
  readonly tagId?: string;
  readonly limit?: string | number;
  readonly cursor?: string;
  readonly nowMs?: number;
}

export interface CreateTicketInput {
  readonly customerId?: string;
  readonly customerEmail?: string;
  readonly customerName?: string;
  readonly inboxId?: string | null;
  readonly subject: string;
  readonly body?: string;
  readonly bodyText?: string;
  readonly bodyHtml?: string | null;
  readonly bodyFormat?: BodyFormat;
  readonly kind?: MessageKind;
  readonly authorType?: MessageAuthorType;
  readonly status?: TicketStatus;
  readonly priority?: TicketPriority;
  readonly assignedUserId?: string | null;
  readonly assignedTeamId?: string | null;
  readonly tagIds?: readonly string[];
  readonly sendEmail?: boolean;
}

export interface UpdateTicketInput {
  readonly subject?: string;
  readonly status?: TicketStatus;
  readonly priority?: TicketPriority;
  readonly inboxId?: string | null;
  readonly assignedUserId?: string | null;
  readonly assignedTeamId?: string | null;
  readonly version?: number;
}

export interface SnoozeTicketInput {
  readonly until: number;
  readonly reason?: string | null;
  readonly version?: number;
}

export interface WakeTicketInput {
  readonly version?: number;
}

export interface AddTicketMessageInput {
  readonly body?: string;
  readonly bodyText?: string;
  readonly bodyHtml?: string | null;
  readonly bodyFormat?: BodyFormat;
  readonly kind?: MessageKind;
  readonly clientMessageId?: string | null;
  readonly attachmentIds?: readonly string[];
  readonly status?: TicketStatus;
  readonly sendEmail?: boolean;
  readonly version?: number;
}

export interface BulkUpdateTicketsInput {
  readonly ticketIds: readonly string[];
  readonly status?: TicketStatus;
  readonly priority?: TicketPriority;
  readonly assignedUserId?: string | null;
  readonly assignedTeamId?: string | null;
  readonly addTagId?: string;
  readonly removeTagId?: string;
  readonly versions?: Readonly<Record<string, number>>;
}

export interface BulkUpdateTicketsResult {
  readonly updatedIds: readonly string[];
  readonly skippedIds: readonly string[];
  readonly updatedCount: number;
}

interface TicketDbRow {
  readonly id: string;
  readonly organization_id: string;
  readonly number: number;
  readonly customer_id: string;
  readonly inbox_id: string | null;
  readonly subject: string;
  readonly status: string;
  readonly priority: string;
  readonly assigned_user_id: string | null;
  readonly assigned_team_id: string | null;
  readonly normalized_search: string;
  readonly last_message_preview: string | null;
  readonly enc_key_version: string;
  readonly message_count: number;
  readonly last_customer_reply_at: number | null;
  readonly last_agent_reply_at: number | null;
  readonly last_reply_at: number | null;
  readonly waiting_since: number | null;
  readonly resolved_at: number | null;
  readonly closed_at: number | null;
  readonly version: number;
  readonly sla_policy_id: string | null;
  readonly first_response_due_at: number | null;
  readonly resolution_due_at: number | null;
  readonly first_response_at: number | null;
  readonly next_sla_due_at: number | null;
  readonly next_sla_kind: string | null;
  readonly sla_state: string;
  readonly sla_breach_notified_at: number | null;
  readonly snoozed_until: number | null;
  readonly snooze_started_at: number | null;
  readonly snooze_reason: string | null;
  readonly snoozed_total_ms: number;
  readonly created_at: number;
  readonly updated_at: number;
}

interface MessageDbRow {
  readonly id: string;
  readonly organization_id: string;
  readonly ticket_id: string;
  readonly author_type: string;
  readonly author_user_id: string | null;
  readonly author_customer_id: string | null;
  readonly kind: string;
  readonly body_format: string;
  readonly body_text: string;
  readonly body_html: string | null;
  readonly normalized_search: string;
  readonly enc_key_version: string;
  readonly provider_message_id: string | null;
  readonly client_message_id: string | null;
  readonly rfc_message_id: string | null;
  readonly delivery_status: string;
  readonly created_at: number;
}

const TICKET_SELECT_COLS = `
  t.id, t.organization_id, t.number, t.customer_id, t.inbox_id,
  t.subject, t.status, t.priority, t.assigned_user_id, t.assigned_team_id,
  t.normalized_search, t.last_message_preview, t.enc_key_version,
  t.message_count, t.last_customer_reply_at, t.last_agent_reply_at,
  t.last_reply_at, t.waiting_since, t.resolved_at, t.closed_at,
  t.version, t.sla_policy_id, t.first_response_due_at, t.resolution_due_at,
  t.first_response_at, t.next_sla_due_at, t.next_sla_kind, t.sla_state,
  t.sla_breach_notified_at, t.snoozed_until, t.snooze_started_at,
  t.snooze_reason, t.snoozed_total_ms, t.created_at, t.updated_at
`;

const MESSAGE_SELECT_COLS = `
  m.id, m.organization_id, m.ticket_id, m.author_type, m.author_user_id,
  m.author_customer_id, m.kind, m.body_format, m.body_text, m.body_html,
  m.normalized_search, m.enc_key_version, m.provider_message_id,
  m.client_message_id, m.rfc_message_id, m.delivery_status, m.created_at
`;

function toUnixSec(ms: number | null): number | null {
  return ms === null ? null : Math.max(0, Math.floor(ms / 1_000));
}

function buildMessagePreview(plainText: string): string {
  const collapsed = plainText.replace(/\s+/g, " ").trim();
  return collapsed.slice(0, MAX_PREVIEW_CHARS);
}

/**
 * Pure canonical SQL predicate for all 11 queues (`all`, `open`, `overdue`, `due_soon`,
 * `pending`, `unassigned`, `mine`, `waiting`, `snoozed`, `resolved`, `closed`).
 * Shared verbatim between `listTickets` and `getTicketCounts` and aligned 1:1 with
 * Bend 2 `matchesQueue` & `isOpenForCounts`.
 */
export function buildTicketQueueClause(
  queue: TicketQueue,
  principal: Principal,
  nowMs: number,
  alias = "t",
): SqlClause {
  const notSnoozed = `(${alias}.snoozed_until IS NULL OR ${alias}.snoozed_until <= ?)`;
  const isSnoozed = `(${alias}.snoozed_until IS NOT NULL AND ${alias}.snoozed_until > ?)`;
  const activeWorking = `${alias}.status IN ('open', 'pending', 'waiting_customer')`;

  switch (queue) {
    case "all":
      return { sql: "1 = 1", params: [] };
    case "open":
      return { sql: `(${alias}.status = 'open' AND ${notSnoozed})`, params: [nowMs] };
    case "overdue":
      return {
        sql: `(${activeWorking} AND ${notSnoozed} AND ${alias}.sla_state = 'breached')`,
        params: [nowMs],
      };
    case "due_soon":
      return {
        sql: `(${activeWorking} AND ${notSnoozed} AND ${alias}.sla_state = 'due_soon')`,
        params: [nowMs],
      };
    case "pending":
      return { sql: `(${alias}.status = 'pending' AND ${notSnoozed})`, params: [nowMs] };
    case "unassigned":
      return {
        sql: `(${activeWorking} AND ${notSnoozed} AND ${alias}.assigned_user_id IS NULL)`,
        params: [nowMs],
      };
    case "mine":
      return {
        sql: `(${activeWorking} AND ${notSnoozed} AND ${alias}.assigned_user_id = ?)`,
        params: [nowMs, principal.userId],
      };
    case "waiting":
      return {
        sql: `(${alias}.status = 'waiting_customer' AND ${notSnoozed})`,
        params: [nowMs],
      };
    case "snoozed":
      return { sql: isSnoozed, params: [nowMs] };
    case "resolved":
      return { sql: `(${alias}.status = 'resolved')`, params: [] };
    case "closed":
      return { sql: `(${alias}.status = 'closed')`, params: [] };
  }
}

/**
 * Pure Bend 2 queue-membership parity helper verifying a decrypted ticket against
 * Bend 2 `matchesQueue` & `isOpenForCounts` for any of the 11 queues.
 */
export function evaluateTicketQueueMatch(
  queue: TicketQueue,
  ticket: Pick<
    TicketRecord,
    | "status"
    | "snoozedUntil"
    | "assignedUserId"
    | "slaState"
    | "firstResponseAt"
    | "resolvedAt"
    | "firstResponseDueAt"
    | "resolutionDueAt"
    | "slaBreachNotifiedAt"
  >,
  actorUserId: string,
  inboxAllowed: boolean,
  nowMs: number,
): boolean {
  if (!inboxAllowed) {
    return false;
  }
  const isActivelySnoozed = ticket.snoozedUntil !== null && ticket.snoozedUntil > nowMs;

  if (queue === "all") return true;
  if (queue === "snoozed") return isActivelySnoozed;
  if (queue === "resolved") return ticket.status === "resolved";
  if (queue === "closed") return ticket.status === "closed";
  if (queue === "waiting") return ticket.status === "waiting_customer" && !isActivelySnoozed;

  if (queue === "open") {
    const slaState: TicketSlaState = {
      status: ticket.status,
      snoozedUntil: isActivelySnoozed ? toUnixSec(ticket.snoozedUntil) : null,
      firstResponseAt: toUnixSec(ticket.firstResponseAt),
      resolvedAt: toUnixSec(ticket.resolvedAt),
      firstResponseDueAt: toUnixSec(ticket.firstResponseDueAt),
      resolutionDueAt: toUnixSec(ticket.resolutionDueAt),
      breachNotified: ticket.slaBreachNotifiedAt !== null,
    };
    return isOpenForCounts(slaState);
  }

  const view: QueueTicketView = {
    status: ticket.status,
    isSnoozed: isActivelySnoozed,
    assigneeId: ticket.assignedUserId,
    inboxAllowed: true,
    slaOverdue: ticket.slaState === "breached",
    slaDueSoon: ticket.slaState === "due_soon",
  };
  return matchesQueue(queue as QueueKind, view, actorUserId);
}

async function decryptTicketRow(keyring: Keyring, row: TicketDbRow): Promise<TicketRecord> {
  const [subject, lastMessagePreview, snoozeReason] = await Promise.all([
    decryptField(
      keyring,
      {
        organizationId: row.organization_id,
        tableName: "tickets",
        rowId: row.id,
        columnName: "subject",
      },
      row.subject,
    ),
    decryptNullableField(
      keyring,
      {
        organizationId: row.organization_id,
        tableName: "tickets",
        rowId: row.id,
        columnName: "last_message_preview",
      },
      row.last_message_preview,
    ),
    decryptNullableField(
      keyring,
      {
        organizationId: row.organization_id,
        tableName: "tickets",
        rowId: row.id,
        columnName: "snooze_reason",
      },
      row.snooze_reason,
    ),
  ]);

  return {
    id: row.id,
    organizationId: row.organization_id,
    number: row.number,
    customerId: row.customer_id,
    inboxId: row.inbox_id,
    subject,
    status: row.status as TicketStatus,
    priority: row.priority as TicketPriority,
    assignedUserId: row.assigned_user_id,
    assignedTeamId: row.assigned_team_id,
    lastMessagePreview,
    encKeyVersion: row.enc_key_version,
    messageCount: row.message_count,
    lastCustomerReplyAt: row.last_customer_reply_at,
    lastAgentReplyAt: row.last_agent_reply_at,
    lastReplyAt: row.last_reply_at,
    waitingSince: row.waiting_since,
    resolvedAt: row.resolved_at,
    closedAt: row.closed_at,
    version: row.version,
    slaPolicyId: row.sla_policy_id,
    firstResponseDueAt: row.first_response_due_at,
    resolutionDueAt: row.resolution_due_at,
    firstResponseAt: row.first_response_at,
    nextSlaDueAt: row.next_sla_due_at,
    nextSlaKind: row.next_sla_kind as SlaKind | null,
    slaState: row.sla_state as SlaState,
    slaBreachNotifiedAt: row.sla_breach_notified_at,
    snoozedUntil: row.snoozed_until,
    snoozeStartedAt: row.snooze_started_at,
    snoozeReason,
    snoozedTotalMs: row.snoozed_total_ms,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

async function decryptMessageRow(keyring: Keyring, row: MessageDbRow): Promise<MessageRecord> {
  const [bodyText, bodyHtml] = await Promise.all([
    decryptField(
      keyring,
      {
        organizationId: row.organization_id,
        tableName: "messages",
        rowId: row.id,
        columnName: "body_text",
      },
      row.body_text,
    ),
    decryptNullableField(
      keyring,
      {
        organizationId: row.organization_id,
        tableName: "messages",
        rowId: row.id,
        columnName: "body_html",
      },
      row.body_html,
    ),
  ]);

  return {
    id: row.id,
    organizationId: row.organization_id,
    ticketId: row.ticket_id,
    authorType: row.author_type as MessageAuthorType,
    authorUserId: row.author_user_id,
    authorCustomerId: row.author_customer_id,
    kind: row.kind as MessageKind,
    bodyFormat: row.body_format as BodyFormat,
    bodyText,
    bodyHtml,
    encKeyVersion: row.enc_key_version,
    providerMessageId: row.provider_message_id,
    clientMessageId: row.client_message_id,
    rfcMessageId: row.rfc_message_id,
    deliveryStatus: row.delivery_status as MessageDeliveryStatus,
    createdAt: row.created_at,
  };
}

function normalizeMessageBody(input: {
  readonly body?: string;
  readonly bodyText?: string;
  readonly bodyHtml?: string | null;
  readonly bodyFormat?: BodyFormat;
}): {
  readonly bodyFormat: BodyFormat;
  readonly bodyText: string;
  readonly bodyHtml: string | null;
} {
  const format: BodyFormat =
    input.bodyFormat ??
    (input.bodyHtml !== undefined && input.bodyHtml !== null ? "html" : "plain");

  if (format === "html") {
    const rawHtml = input.bodyHtml ?? input.body ?? input.bodyText ?? "";
    const sanitized = sanitizeHtml(rawHtml);
    const derivedPlain =
      input.bodyText && input.bodyText.trim().length > 0
        ? input.bodyText
        : extractPlainText(sanitized);
    if (sanitized.trim().length === 0 && derivedPlain.trim().length === 0) {
      throw new ValidationError("Message body cannot be empty.");
    }
    return {
      bodyFormat: "html",
      bodyText: derivedPlain,
      bodyHtml: sanitized,
    };
  }

  const plain = input.bodyText ?? input.body ?? "";
  if (plain.trim().length === 0) {
    throw new ValidationError("Message body cannot be empty.");
  }
  return {
    bodyFormat: "plain",
    bodyText: plain,
    bodyHtml: null,
  };
}

async function assertActiveAssigneeInOrg(
  d1: D1Database,
  organizationId: string,
  userId: string,
): Promise<void> {
  const row = await d1
    .prepare(
      `SELECT m.user_id
       FROM organization_memberships m
       INNER JOIN users u ON u.id = m.user_id
       WHERE m.organization_id = ?
         AND m.user_id = ?
         AND m.disabled_at IS NULL
         AND u.disabled_at IS NULL
       LIMIT 1`,
    )
    .bind(organizationId, userId)
    .first<{ user_id: string }>();
  if (!row) {
    throw new ValidationError("Assigned user is not an active member of this organization.");
  }
}

async function assertTeamInOrg(
  d1: D1Database,
  organizationId: string,
  teamId: string,
): Promise<void> {
  const row = await d1
    .prepare("SELECT id FROM teams WHERE organization_id = ? AND id = ? LIMIT 1")
    .bind(organizationId, teamId)
    .first<{ id: string }>();
  if (!row) {
    throw new ValidationError("Assigned team does not exist in this organization.");
  }
}

async function resolveInboxForWrite(
  d1: D1Database,
  principal: Principal,
  requestedInboxId: string | null | undefined,
): Promise<{ readonly id: string; readonly name: string; readonly emailAddress: string } | null> {
  if (requestedInboxId !== undefined && requestedInboxId !== null) {
    const row = await d1
      .prepare(
        `SELECT id, name, email_address
         FROM inboxes
         WHERE organization_id = ? AND id = ? AND disabled_at IS NULL
         LIMIT 1`,
      )
      .bind(principal.organizationId, requestedInboxId)
      .first<{ id: string; name: string; email_address: string }>();

    if (!row) {
      throw new NotFoundError("Inbox not found.");
    }
    assertInboxAllowedOrNotFound(principal, row.id, "Inbox not found.");
    return { id: row.id, name: row.name, emailAddress: row.email_address };
  }

  // Pick default active inbox (restricted to allowed inboxes when principal is restricted)
  const filterSql =
    principal.inboxes.kind === "all"
      ? "1 = 1"
      : principal.inboxes.inboxIds.length === 0
        ? "1 = 0"
        : "i.id IN (SELECT value FROM json_each(?))";
  const filterParams =
    principal.inboxes.kind === "restricted" && principal.inboxes.inboxIds.length > 0
      ? [JSON.stringify(principal.inboxes.inboxIds)]
      : [];

  const row = await d1
    .prepare(
      `SELECT i.id, i.name, i.email_address
       FROM inboxes i
       WHERE i.organization_id = ?
         AND i.disabled_at IS NULL
         AND ${filterSql}
       ORDER BY i.is_default DESC, i.created_at ASC
       LIMIT 1`,
    )
    .bind(principal.organizationId, ...filterParams)
    .first<{ id: string; name: string; email_address: string }>();

  if (!row) {
    if (principal.inboxes.kind === "restricted") {
      throw new NotFoundError("No accessible inbox found.");
    }
    return null;
  }
  assertInboxAllowedOrNotFound(principal, row.id, "Inbox not found.");
  return { id: row.id, name: row.name, emailAddress: row.email_address };
}

async function loadScopedTicketRow(
  d1: D1Database,
  principal: Principal,
  ticketId: string,
): Promise<TicketDbRow> {
  const inboxClause = buildTicketInboxClause(principal, "t");
  const row = await d1
    .prepare(
      `SELECT ${TICKET_SELECT_COLS}
       FROM tickets t
       WHERE t.organization_id = ?
         AND t.id = ?
         AND ${inboxClause.sql}
       LIMIT 1`,
    )
    .bind(principal.organizationId, ticketId, ...inboxClause.params)
    .first<TicketDbRow>();

  if (!row) {
    throw new NotFoundError("Ticket not found.");
  }
  assertInboxAllowedOrNotFound(principal, row.inbox_id, "Ticket not found.");
  return row;
}

async function buildSignedReplyToAddress(
  keyring: Keyring,
  env: Pick<TicketRepoEnv, "OUTBOUND_REPLY_TOKEN">,
  organizationId: string,
  ticketId: string,
  ticketNumber: number,
  inboxEmail: string | null,
): Promise<string | null> {
  // M12: Honor `OUTBOUND_REPLY_TOKEN=disabled` so replies never emit `+t...` plus-addresses
  // when catch-all plus-address routing is disabled.
  if (env.OUTBOUND_REPLY_TOKEN?.trim().toLowerCase() === "disabled") {
    return null;
  }
  if (!inboxEmail) {
    return null;
  }
  const atIdx = inboxEmail.indexOf("@");
  if (atIdx <= 0 || atIdx >= inboxEmail.length - 1) {
    return inboxEmail;
  }
  const local = inboxEmail.slice(0, atIdx);
  const domain = inboxEmail.slice(atIdx + 1);
  const sig = await signReplyToTag(keyring, organizationId, ticketId);
  return `${local}+t${ticketNumber}.${sig}@${domain}`;
}

async function loadOutboundThreadHeaders(
  d1: D1Database,
  organizationId: string,
  ticketId: string,
): Promise<{ readonly inReplyTo: string | null; readonly references: readonly string[] }> {
  const res = await d1
    .prepare(
      `SELECT rfc_message_id
       FROM messages
       WHERE organization_id = ?
         AND ticket_id = ?
         AND rfc_message_id IS NOT NULL
       ORDER BY created_at DESC, id DESC
       LIMIT 10`,
    )
    .bind(organizationId, ticketId)
    .all<{ rfc_message_id: string }>();

  const chronological = res.results
    .map((r) => r.rfc_message_id)
    .filter((id) => id.length > 0)
    .reverse();

  if (chronological.length === 0) {
    return { inReplyTo: null, references: [] };
  }

  const latest = chronological[chronological.length - 1]!;
  const built = buildThreadReferences(chronological.slice(0, -1), latest);
  return {
    inReplyTo: latest,
    references: built.references,
  };
}

function scheduleOutboundQueueSend(
  env: TicketRepoEnv,
  waitUntil: RequestWaitUntil | undefined,
  jobId: string,
  organizationId: string,
  generation: number,
): void {
  if (!env.OUTBOUND_MAIL_QUEUE || !waitUntil) {
    return;
  }
  waitUntil(
    env.OUTBOUND_MAIL_QUEUE.send({ jobId, organizationId, generation }).catch((err: unknown) => {
      console.error(
        sanitizeLogPayload({
          event: "outbound_mail_queue_dispatch_failed",
          organizationId,
          jobId,
          error: err,
        }),
      );
    }),
  );
}

/**
 * Computes all 11 queue counts in a SINGLE D1 SQL query using the exact same
 * `buildTicketQueueClause` predicates and `InboxLattice` filter as `listTickets`.
 */
export async function getTicketCounts(
  d1: D1Database,
  principal: Principal,
  nowMs: number = Date.now(),
): Promise<TicketQueueCounts> {
  const inboxClause = buildTicketInboxClause(principal, "t");
  const clauses = TICKET_QUEUES.map((q) => ({
    queue: q,
    clause: buildTicketQueueClause(q, principal, nowMs, "t"),
  }));

  const selectExprs = clauses.map(
    ({ queue, clause }) =>
      `COALESCE(SUM(CASE WHEN ${clause.sql} THEN 1 ELSE 0 END), 0) AS cnt_${queue}`,
  );
  const selectParams: (string | number)[] = [];
  for (const { clause } of clauses) {
    selectParams.push(...clause.params);
  }

  const row = await d1
    .prepare(
      `SELECT ${selectExprs.join(", ")}
       FROM tickets t
       WHERE t.organization_id = ?
         AND ${inboxClause.sql}`,
    )
    .bind(...selectParams, principal.organizationId, ...inboxClause.params)
    .first<Record<string, number>>();

  return {
    all: row?.cnt_all ?? 0,
    open: row?.cnt_open ?? 0,
    overdue: row?.cnt_overdue ?? 0,
    due_soon: row?.cnt_due_soon ?? 0,
    pending: row?.cnt_pending ?? 0,
    unassigned: row?.cnt_unassigned ?? 0,
    mine: row?.cnt_mine ?? 0,
    waiting: row?.cnt_waiting ?? 0,
    snoozed: row?.cnt_snoozed ?? 0,
    resolved: row?.cnt_resolved ?? 0,
    closed: row?.cnt_closed ?? 0,
  };
}

/**
 * Keyset-paginated ticket list supporting all 11 queues + filters, enforcing BOTH
 * `organization_id` AND `InboxLattice` and decrypting FLE columns at the repo boundary.
 */
export async function listTickets(
  d1: D1Database,
  keyring: Keyring,
  principal: Principal,
  options: ListTicketsOptions = {},
): Promise<PaginatedResponse<TicketRecord>> {
  const nowMs = options.nowMs ?? Date.now();
  const limit = clampPaginationLimit(options.limit, 30, 50);
  const cursor = decodeKeysetCursor(options.cursor);
  const queue: TicketQueue = options.queue ?? "all";

  const inboxClause = buildTicketInboxClause(principal, "t");
  const queueClause = buildTicketQueueClause(queue, principal, nowMs, "t");

  const whereClauses: string[] = ["t.organization_id = ?", inboxClause.sql, queueClause.sql];
  const params: (string | number)[] = [
    principal.organizationId,
    ...inboxClause.params,
    ...queueClause.params,
  ];

  if (options.status) {
    whereClauses.push("t.status = ?");
    params.push(options.status);
  }
  if (options.priority) {
    whereClauses.push("t.priority = ?");
    params.push(options.priority);
  }
  if (options.inboxId) {
    // Reject out-of-scope inbox filters silently (returns empty list; never leaks existence)
    if (
      principal.inboxes.kind === "restricted" &&
      !principal.inboxes.inboxIds.includes(options.inboxId)
    ) {
      return { items: [], nextCursor: null, hasMore: false };
    }
    whereClauses.push("t.inbox_id = ?");
    params.push(options.inboxId);
  }
  if (options.assignedUserId) {
    whereClauses.push("t.assigned_user_id = ?");
    params.push(options.assignedUserId);
  }
  if (options.assignedTeamId) {
    whereClauses.push("t.assigned_team_id = ?");
    params.push(options.assignedTeamId);
  }
  if (options.customerId) {
    whereClauses.push("t.customer_id = ?");
    params.push(options.customerId);
  }
  if (options.tagId) {
    whereClauses.push(
      `EXISTS (
        SELECT 1 FROM ticket_tags tt
        WHERE tt.organization_id = t.organization_id
          AND tt.ticket_id = t.id
          AND tt.tag_id = ?
      )`,
    );
    params.push(options.tagId);
  }
  if (cursor) {
    whereClauses.push("(t.updated_at < ? OR (t.updated_at = ? AND t.id < ?))");
    params.push(cursor.sortKey, cursor.sortKey, cursor.id);
  }

  const res = await d1
    .prepare(
      `SELECT ${TICKET_SELECT_COLS}
       FROM tickets t
       WHERE ${whereClauses.join(" AND ")}
       ORDER BY t.updated_at DESC, t.id DESC
       LIMIT ?`,
    )
    .bind(...params, limit + 1)
    .all<TicketDbRow>();

  const hasMore = res.results.length > limit;
  const slice = hasMore ? res.results.slice(0, limit) : res.results;
  const items = await Promise.all(slice.map((row) => decryptTicketRow(keyring, row)));
  const last = slice[slice.length - 1];

  return {
    items,
    nextCursor:
      hasMore && last ? encodeKeysetCursor({ sortKey: last.updated_at, id: last.id }) : null,
    hasMore,
  };
}

/**
 * Hydrates an ordered list of ticket IDs (e.g., from `searchTicketIds`) enforcing BOTH
 * `organization_id` AND `InboxLattice` via `json_each(?)` and decrypting FLE fields.
 */
export async function getTicketsByIds(
  d1: D1Database,
  keyring: Keyring,
  principal: Principal,
  ticketIds: readonly string[],
): Promise<TicketRecord[]> {
  if (ticketIds.length === 0) {
    return [];
  }

  const uniqueIds = [...new Set(ticketIds)].slice(0, 100);
  const inboxClause = buildTicketInboxClause(principal, "t");
  const res = await d1
    .prepare(
      `SELECT ${TICKET_SELECT_COLS}
       FROM tickets t
       WHERE t.organization_id = ?
         AND t.id IN (SELECT value FROM json_each(?))
         AND ${inboxClause.sql}
       LIMIT 100`,
    )
    .bind(principal.organizationId, JSON.stringify(uniqueIds), ...inboxClause.params)
    .all<TicketDbRow>();

  const decrypted = await Promise.all(res.results.map((r) => decryptTicketRow(keyring, r)));
  const byId = new Map(decrypted.map((t) => [t.id, t]));
  const ordered: TicketRecord[] = [];
  for (const id of uniqueIds) {
    const found = byId.get(id);
    if (found) {
      ordered.push(found);
    }
  }
  return ordered;
}

/**
 * Loads full decrypted ticket detail (ticket, customer, messages, attachments, tags, and
 * current user's draft), returning `404` when out of `organization_id` or `InboxLattice` scope.
 */
export async function getTicketDetail(
  d1: D1Database,
  keyring: Keyring,
  principal: Principal,
  ticketId: string,
): Promise<TicketDetail> {
  const ticketRow = await loadScopedTicketRow(d1, principal, ticketId);

  const [ticket, custRow, msgsRes, attRes, tagsRes, draftRow] = await Promise.all([
    decryptTicketRow(keyring, ticketRow),
    d1
      .prepare(
        `SELECT id, organization_id, name, email, company, phone, notes,
                enc_key_version, last_contacted_at, created_at, updated_at
         FROM customers
         WHERE organization_id = ? AND id = ?
         LIMIT 1`,
      )
      .bind(principal.organizationId, ticketRow.customer_id)
      .first<{
        id: string;
        organization_id: string;
        name: string;
        email: string;
        company: string | null;
        phone: string | null;
        notes: string | null;
        enc_key_version: string;
        last_contacted_at: number | null;
        created_at: number;
        updated_at: number;
      }>(),
    d1
      .prepare(
        `SELECT ${MESSAGE_SELECT_COLS}
         FROM messages m
         WHERE m.organization_id = ? AND m.ticket_id = ?
         ORDER BY m.created_at ASC, m.id ASC
         LIMIT ?`,
      )
      .bind(principal.organizationId, ticketId, MAX_MESSAGES_PER_TICKET_DETAIL)
      .all<MessageDbRow>(),
    d1
      .prepare(
        `SELECT id, ticket_id, message_id, filename, content_type, size, checksum, created_at
         FROM attachments
         WHERE organization_id = ? AND ticket_id = ?
         ORDER BY created_at ASC, id ASC
         LIMIT 200`,
      )
      .bind(principal.organizationId, ticketId)
      .all<{
        id: string;
        ticket_id: string;
        message_id: string | null;
        filename: string;
        content_type: string;
        size: number;
        checksum: string;
        created_at: number;
      }>(),
    d1
      .prepare(
        `SELECT t.id, t.name, t.color
         FROM ticket_tags tt
         INNER JOIN tags t ON t.id = tt.tag_id
         WHERE tt.organization_id = ? AND tt.ticket_id = ?
         ORDER BY t.name ASC
         LIMIT 100`,
      )
      .bind(principal.organizationId, ticketId)
      .all<CustomerTagSummary>(),
    d1
      .prepare(
        `SELECT ticket_id, user_id, kind, body_format, body, revision, updated_at
         FROM ticket_drafts
         WHERE organization_id = ? AND ticket_id = ? AND user_id = ?
         LIMIT 1`,
      )
      .bind(principal.organizationId, ticketId, principal.userId)
      .first<{
        ticket_id: string;
        user_id: string;
        kind: string;
        body_format: string;
        body: string;
        revision: number;
        updated_at: number;
      }>(),
  ]);

  if (!custRow) {
    throw new NotFoundError("Ticket customer not found.");
  }

  const [custName, custEmail, custPhone, custNotes, messages, draftBody] = await Promise.all([
    decryptField(
      keyring,
      {
        organizationId: custRow.organization_id,
        tableName: "customers",
        rowId: custRow.id,
        columnName: "name",
      },
      custRow.name,
    ),
    decryptField(
      keyring,
      {
        organizationId: custRow.organization_id,
        tableName: "customers",
        rowId: custRow.id,
        columnName: "email",
      },
      custRow.email,
    ),
    decryptNullableField(
      keyring,
      {
        organizationId: custRow.organization_id,
        tableName: "customers",
        rowId: custRow.id,
        columnName: "phone",
      },
      custRow.phone,
    ),
    decryptNullableField(
      keyring,
      {
        organizationId: custRow.organization_id,
        tableName: "customers",
        rowId: custRow.id,
        columnName: "notes",
      },
      custRow.notes,
    ),
    Promise.all(msgsRes.results.map((r) => decryptMessageRow(keyring, r))),
    draftRow
      ? decryptField(
          keyring,
          {
            organizationId: principal.organizationId,
            tableName: "ticket_drafts",
            rowId: buildDraftFleRowId(draftRow.ticket_id, draftRow.user_id),
            columnName: "body",
          },
          draftRow.body,
        )
      : Promise.resolve(null),
  ]);

  return {
    ticket,
    customer: {
      id: custRow.id,
      organizationId: custRow.organization_id,
      name: custName,
      email: custEmail,
      company: custRow.company,
      phone: custPhone,
      notes: custNotes,
      encKeyVersion: custRow.enc_key_version,
      lastContactedAt: custRow.last_contacted_at,
      createdAt: custRow.created_at,
      updatedAt: custRow.updated_at,
    },
    messages,
    attachments: attRes.results.map((a) => ({
      id: a.id,
      ticketId: a.ticket_id,
      messageId: a.message_id,
      filename: a.filename,
      contentType: a.content_type,
      size: a.size,
      checksum: a.checksum,
      createdAt: a.created_at,
    })),
    tags: tagsRes.results,
    draft:
      draftRow && draftBody !== null
        ? {
            ticketId: draftRow.ticket_id,
            userId: draftRow.user_id,
            kind: draftRow.kind as MessageKind,
            bodyFormat: draftRow.body_format as BodyFormat,
            body: draftBody,
            revision: draftRow.revision,
            updatedAt: draftRow.updated_at,
          }
        : null,
  };
}

/**
 * Creates a ticket with atomic `next_ticket_number` allocation, FLE encryption, optional
 * initial message + outbound mail job enqueueing, SLA target computation, automations,
 * mode-aware search indexing, webhook emission, and activity logging.
 */
export async function createTicket(
  d1: D1Database,
  keyring: Keyring,
  env: TicketRepoEnv,
  principal: Principal,
  input: CreateTicketInput,
  ctx: TicketMutationContext,
): Promise<{ readonly ticket: TicketRecord; readonly message: MessageRecord | null }> {
  const nowMs = ctx.nowMs ?? Date.now();
  const trimmedSubject = input.subject.trim();
  if (trimmedSubject.length === 0 || trimmedSubject.length > 500) {
    throw new ValidationError("Ticket subject must be between 1 and 500 characters.");
  }

  // 1. Validate inbox & enforce InboxLattice (`404` out-of-scope)
  const resolvedInbox = await resolveInboxForWrite(d1, principal, input.inboxId);
  const inboxId = resolvedInbox?.id ?? null;

  // 2. Resolve customer (existing customerId OR findOrCreateCustomerByEmail) enforcing InboxLattice (M2)
  let customer: CustomerRecord;
  if (input.customerId) {
    if (
      principal.inboxes.kind === "restricted" &&
      !(await isCustomerVisibleToPrincipal(d1, principal, input.customerId))
    ) {
      throw new NotFoundError("Customer not found.");
    }
    const custRow = await d1
      .prepare(
        `SELECT id, organization_id, name, email, company, phone, notes,
                enc_key_version, last_contacted_at, created_at, updated_at
         FROM customers
         WHERE organization_id = ? AND id = ?
         LIMIT 1`,
      )
      .bind(principal.organizationId, input.customerId)
      .first<{
        id: string;
        organization_id: string;
        name: string;
        email: string;
        company: string | null;
        phone: string | null;
        notes: string | null;
        enc_key_version: string;
        last_contacted_at: number | null;
        created_at: number;
        updated_at: number;
      }>();
    if (!custRow) {
      throw new NotFoundError("Customer not found.");
    }
    const [cName, cEmail, cPhone, cNotes] = await Promise.all([
      decryptField(
        keyring,
        {
          organizationId: custRow.organization_id,
          tableName: "customers",
          rowId: custRow.id,
          columnName: "name",
        },
        custRow.name,
      ),
      decryptField(
        keyring,
        {
          organizationId: custRow.organization_id,
          tableName: "customers",
          rowId: custRow.id,
          columnName: "email",
        },
        custRow.email,
      ),
      decryptNullableField(
        keyring,
        {
          organizationId: custRow.organization_id,
          tableName: "customers",
          rowId: custRow.id,
          columnName: "phone",
        },
        custRow.phone,
      ),
      decryptNullableField(
        keyring,
        {
          organizationId: custRow.organization_id,
          tableName: "customers",
          rowId: custRow.id,
          columnName: "notes",
        },
        custRow.notes,
      ),
    ]);
    customer = {
      id: custRow.id,
      organizationId: custRow.organization_id,
      name: cName,
      email: cEmail,
      company: custRow.company,
      phone: cPhone,
      notes: cNotes,
      encKeyVersion: custRow.enc_key_version,
      lastContactedAt: custRow.last_contacted_at,
      createdAt: custRow.created_at,
      updatedAt: custRow.updated_at,
    };
  } else if (input.customerEmail) {
    // M2: For restricted API keys, never attach to an existing customer outside caller's InboxLattice!
    if (principal.inboxes.kind === "restricted") {
      const existingOwner = await findEmailOwnerCustomerId(
        d1,
        keyring,
        principal.organizationId,
        input.customerEmail,
      );
      if (
        existingOwner &&
        !(await isCustomerVisibleToPrincipal(d1, principal, existingOwner.customerId))
      ) {
        throw new NotFoundError("Customer not found.");
      }
    }
    const resolved = await findOrCreateCustomerByEmail(d1, keyring, env, {
      organizationId: principal.organizationId,
      email: input.customerEmail,
      name: input.customerName,
      source: "manual",
      nowMs,
    });
    customer = resolved.customer;
  } else {
    throw new ValidationError("Either customerId or customerEmail is required.");
  }

  // 3. Validate assignee / team / tags upfront
  const assignedUserId = input.assignedUserId ?? null;
  const assignedTeamId = input.assignedTeamId ?? null;
  if (assignedUserId) {
    await assertActiveAssigneeInOrg(d1, principal.organizationId, assignedUserId);
  }
  if (assignedTeamId) {
    await assertTeamInOrg(d1, principal.organizationId, assignedTeamId);
  }

  let validatedTagIds: string[] = [];
  let validatedTagNames: string[] = [];
  if (input.tagIds && input.tagIds.length > 0) {
    const uniqueTagIds = [...new Set(input.tagIds)].slice(0, 20);
    const tagRes = await d1
      .prepare(
        `SELECT id, name
         FROM tags
         WHERE organization_id = ? AND id IN (SELECT value FROM json_each(?))
         LIMIT 20`,
      )
      .bind(principal.organizationId, JSON.stringify(uniqueTagIds))
      .all<{ id: string; name: string }>();
    validatedTagIds = tagRes.results.map((r) => r.id);
    validatedTagNames = tagRes.results.map((r) => r.name);
  }

  // 4. Normalize optional initial message
  const hasBody =
    (typeof input.body === "string" && input.body.trim().length > 0) ||
    (typeof input.bodyText === "string" && input.bodyText.trim().length > 0) ||
    (typeof input.bodyHtml === "string" && input.bodyHtml.trim().length > 0);
  const messageKind: MessageKind = input.kind ?? "message";
  const authorType: MessageAuthorType = input.authorType ?? "agent";
  const normalizedBody = hasBody
    ? normalizeMessageBody({
        body: input.body,
        bodyText: input.bodyText,
        bodyHtml: input.bodyHtml,
        bodyFormat: input.bodyFormat,
      })
    : null;

  const isPublicAgentMessage =
    normalizedBody !== null && authorType === "agent" && messageKind === "message";
  const priority: TicketPriority = input.priority ?? "normal";
  const initialStatus: TicketStatus =
    input.status ?? (isPublicAgentMessage ? "waiting_customer" : "open");
  const statusTimestamps = computeStatusTimestamps(
    { status: "open", resolvedAt: null, closedAt: null, waitingSince: null },
    initialStatus,
    nowMs,
  );
  const firstResponseAt = isPublicAgentMessage ? nowMs : null;

  // 5. Atomic `next_ticket_number` allocation
  const numRow = await d1
    .prepare(
      `UPDATE organizations
       SET next_ticket_number = next_ticket_number + 1, updated_at = ?
       WHERE id = ?
       RETURNING next_ticket_number - 1 AS allocated_number`,
    )
    .bind(nowMs, principal.organizationId)
    .first<{ allocated_number: number }>();

  if (!numRow) {
    throw new NotFoundError("Organization not found.");
  }
  const ticketNumber = numRow.allocated_number;

  const ticketId = generateId(ID_PREFIXES.ticket);
  const messageId = normalizedBody ? generateId(ID_PREFIXES.message) : null;
  const previewPlain = normalizedBody ? buildMessagePreview(normalizedBody.bodyText) : null;
  const searchMode = resolveSearchEncryptionMode(env.SEARCH_ENCRYPTION_MODE);

  const [encSubject, encPreview, encBodyText, encBodyHtml] = await Promise.all([
    encryptField(
      keyring,
      {
        organizationId: principal.organizationId,
        tableName: "tickets",
        rowId: ticketId,
        columnName: "subject",
      },
      trimmedSubject,
    ),
    encryptNullableField(
      keyring,
      {
        organizationId: principal.organizationId,
        tableName: "tickets",
        rowId: ticketId,
        columnName: "last_message_preview",
      },
      previewPlain,
    ),
    normalizedBody && messageId
      ? encryptField(
          keyring,
          {
            organizationId: principal.organizationId,
            tableName: "messages",
            rowId: messageId,
            columnName: "body_text",
          },
          normalizedBody.bodyText,
        )
      : Promise.resolve(null),
    normalizedBody && messageId
      ? encryptNullableField(
          keyring,
          {
            organizationId: principal.organizationId,
            tableName: "messages",
            rowId: messageId,
            columnName: "body_html",
          },
          normalizedBody.bodyHtml,
        )
      : Promise.resolve(null),
  ]);

  const ticketNormSearch = formatNormalizedSearch(searchMode, [
    trimmedSubject,
    previewPlain,
    ...validatedTagNames,
  ]);
  const msgNormSearch = normalizedBody
    ? formatNormalizedSearch(searchMode, [normalizedBody.bodyText])
    : "";

  const shouldEnqueueOutbound =
    isPublicAgentMessage &&
    input.sendEmail !== false &&
    resolvedInbox !== null &&
    messageId !== null;
  const outboundJobId = shouldEnqueueOutbound ? generateId(ID_PREFIXES.outboundMailJob) : null;
  let encOutboundEnvelope: string | null = null;

  if (shouldEnqueueOutbound && outboundJobId && messageId && normalizedBody && resolvedInbox) {
    const [replyTo, wantsCsat] = await Promise.all([
      buildSignedReplyToAddress(
        keyring,
        env,
        principal.organizationId,
        ticketId,
        ticketNumber,
        resolvedInbox.emailAddress,
      ),
      initialStatus === "resolved"
        ? isOrgSatisfactionEnabled(d1, principal.organizationId)
        : Promise.resolve(false),
    ]);
    const envelopePayload: OutboundMailEnvelopePayload = {
      from: resolvedInbox.emailAddress,
      to: customer.email,
      subject: `[#${ticketNumber}] ${trimmedSubject}`,
      text: normalizedBody.bodyText,
      html: normalizedBody.bodyHtml,
      ...(replyTo !== null ? { replyTo } : {}),
      inboxEmail: resolvedInbox.emailAddress,
      ticketId,
      ticketNumber,
      customerId: customer.id,
      ...(wantsCsat ? { includeCsatPrompt: true } : {}),
      attachments: [],
    };
    encOutboundEnvelope = await encryptField(
      keyring,
      {
        organizationId: principal.organizationId,
        tableName: "outbound_mail_jobs",
        rowId: outboundJobId,
        columnName: "envelope",
      },
      JSON.stringify(envelopePayload),
    );
  }

  const batchStmts: D1PreparedStatement[] = [
    d1
      .prepare(
        `INSERT INTO tickets (
           id, organization_id, number, customer_id, inbox_id,
           subject, status, priority, assigned_user_id, assigned_team_id,
           normalized_search, last_message_preview, enc_key_version,
           message_count, last_customer_reply_at, last_agent_reply_at,
           last_reply_at, waiting_since, resolved_at, closed_at,
           version, sla_policy_id, first_response_due_at, resolution_due_at,
           first_response_at, next_sla_due_at, next_sla_kind, sla_state,
           sla_breach_notified_at, snoozed_until, snooze_started_at,
           snooze_reason, snoozed_total_ms, created_at, updated_at
         ) VALUES (
           ?, ?, ?, ?, ?,
           ?, ?, ?, ?, ?,
           ?, ?, ?,
           ?, ?, ?,
           ?, ?, ?, ?,
           1, NULL, NULL, NULL,
           ?, NULL, NULL, 'none',
           NULL, NULL, NULL,
           NULL, 0, ?, ?
         )`,
      )
      .bind(
        ticketId,
        principal.organizationId,
        ticketNumber,
        customer.id,
        inboxId,
        encSubject,
        initialStatus,
        priority,
        assignedUserId,
        assignedTeamId,
        ticketNormSearch,
        encPreview,
        keyring.activeKeyId,
        normalizedBody ? 1 : 0,
        normalizedBody && authorType === "customer" ? nowMs : null,
        isPublicAgentMessage ? nowMs : null,
        normalizedBody ? nowMs : null,
        statusTimestamps.waitingSince,
        statusTimestamps.resolvedAt,
        statusTimestamps.closedAt,
        firstResponseAt,
        nowMs,
        nowMs,
      ),
  ];

  if (normalizedBody && messageId && encBodyText !== null) {
    batchStmts.push(
      d1
        .prepare(
          `INSERT INTO messages (
             id, organization_id, ticket_id, author_type, author_user_id,
             author_customer_id, kind, body_format, body_text, body_html,
             normalized_search, enc_key_version, provider_message_id,
             client_message_id, rfc_message_id, delivery_status, created_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, NULL, ?, ?)`,
        )
        .bind(
          messageId,
          principal.organizationId,
          ticketId,
          authorType,
          authorType === "agent" ? principal.userId : null,
          authorType === "customer" ? customer.id : null,
          messageKind,
          normalizedBody.bodyFormat,
          encBodyText,
          encBodyHtml,
          msgNormSearch,
          keyring.activeKeyId,
          shouldEnqueueOutbound ? "queued" : "received",
          nowMs,
        ),
    );
  }

  if (shouldEnqueueOutbound && outboundJobId && messageId && encOutboundEnvelope !== null) {
    batchStmts.push(
      d1
        .prepare(
          `INSERT INTO outbound_mail_jobs (
             id, organization_id, message_id, idempotency_key, status,
             attempts, next_attempt_at, provider_message_id, last_error,
             lease_until, dispatch_until, terminal_reason, generation,
             first_attempt_at, send_attempted_at, envelope, enc_key_version,
             sent_at, created_at, updated_at
           ) VALUES (
             ?, ?, ?, ?, 'pending',
             0, ?, NULL, NULL,
             0, 0, NULL, 1,
             NULL, NULL, ?, ?,
             NULL, ?, ?
           )`,
        )
        .bind(
          outboundJobId,
          principal.organizationId,
          messageId,
          `omj:${messageId}`,
          nowMs,
          encOutboundEnvelope,
          keyring.activeKeyId,
          nowMs,
          nowMs,
        ),
    );
  }

  for (const tagId of validatedTagIds) {
    batchStmts.push(
      d1
        .prepare(
          `INSERT INTO ticket_tags (organization_id, ticket_id, tag_id)
           VALUES (?, ?, ?)
           ON CONFLICT(ticket_id, tag_id) DO NOTHING`,
        )
        .bind(principal.organizationId, ticketId, tagId),
    );
  }

  if (assignedUserId) {
    const assignId = generateId(ID_PREFIXES.ticketAssignment);
    batchStmts.push(
      d1
        .prepare(
          `INSERT INTO ticket_assignments (
             id, organization_id, ticket_id, assigned_to_user_id, assigned_by_user_id, created_at
           ) VALUES (?, ?, ?, ?, ?, ?)`,
        )
        .bind(
          assignId,
          principal.organizationId,
          ticketId,
          assignedUserId,
          principal.userId,
          nowMs,
        ),
    );
    if (assignedUserId !== principal.userId) {
      const notifId = generateId(ID_PREFIXES.notification);
      batchStmts.push(
        d1
          .prepare(
            `INSERT INTO notifications (
               id, organization_id, user_id, ticket_id, type, title, read_at, created_at
             ) VALUES (?, ?, ?, ?, 'ticket_assigned', ?, NULL, ?)`,
          )
          .bind(
            notifId,
            principal.organizationId,
            assignedUserId,
            ticketId,
            `Ticket #${ticketNumber} assigned to you`,
            nowMs,
          ),
      );
    }
  }

  batchStmts.push(
    d1
      .prepare(
        `UPDATE customers
         SET last_contacted_at = MAX(COALESCE(last_contacted_at, 0), ?), updated_at = ?
         WHERE organization_id = ? AND id = ?`,
      )
      .bind(nowMs, nowMs, principal.organizationId, customer.id),
  );

  batchStmts.push(
    buildActivityLogStatement(d1, {
      organizationId: principal.organizationId,
      ticketId,
      actorUserId: principal.userId,
      actorType: resolveActorType(principal),
      actorLabel: resolveActorLabel(principal, ctx.session),
      eventType: "ticket.created",
      entityType: "ticket",
      entityId: ticketId,
      metadata: {
        ticketNumber,
        status: initialStatus,
        priority,
        inboxId,
      },
      requestId: ctx.requestId,
      createdAt: nowMs,
    }).statement,
  );

  await d1.batch(batchStmts);

  // 6. Transactional primitives: SLA targets, automations, CSAT (if resolved), search index, webhook & mail queue
  await refreshTicketTargets(
    d1,
    principal.organizationId,
    {
      id: ticketId,
      priority,
      status: initialStatus,
      createdAt: nowMs,
      snoozedTotalMs: 0,
      snoozedUntil: null,
      firstResponseAt,
      resolvedAt: statusTimestamps.resolvedAt,
      slaBreachNotifiedAt: null,
    },
    nowMs,
  );

  await applyAutomations(d1, keyring, {
    organizationId: principal.organizationId,
    eventKey: `ticket.created:${ticketId}`,
    ticket: {
      id: ticketId,
      inboxId,
      customerId: customer.id,
      subject: encSubject,
      status: initialStatus,
      priority,
      assignedUserId,
      assignedTeamId,
      createdAt: nowMs,
      resolvedAt: statusTimestamps.resolvedAt,
      closedAt: statusTimestamps.closedAt,
      waitingSince: statusTimestamps.waitingSince,
      snoozedUntil: null,
      snoozeStartedAt: null,
      snoozedTotalMs: 0,
      firstResponseAt,
      slaBreachNotifiedAt: null,
      version: 1,
    },
    nowMs,
    env,
    selfHosts: ctx.selfHosts,
    waitUntil: ctx.waitUntil,
    requestId: ctx.requestId,
    onSearchRefreshNeeded: async (tid) => {
      await safeRefreshTicketSearchDocument(d1, keyring, env, principal.organizationId, tid);
    },
  });

  // Index in FTS5 (wrapped so a search error never suppresses outbound queue dispatch!)
  try {
    await upsertTicketSearchIndex(d1, keyring, env, principal.organizationId, ticketId, [
      trimmedSubject,
      ...validatedTagNames,
      normalizedBody?.bodyText,
    ]);
  } catch (err: unknown) {
    console.error(
      sanitizeLogPayload({
        event: "ticket_create_search_index_failed",
        organizationId: principal.organizationId,
        ticketId,
        error: err,
      }),
    );
  }

  if (shouldEnqueueOutbound && outboundJobId) {
    scheduleOutboundQueueSend(env, ctx.waitUntil, outboundJobId, principal.organizationId, 1);
  }

  await emitWebhookEvent(d1, keyring, env, {
    organizationId: principal.organizationId,
    event: "ticket.created",
    payload: {
      ticketId,
      ticketNumber,
      status: initialStatus,
      priority,
      inboxId,
    },
    selfHosts: ctx.selfHosts,
    waitUntil: ctx.waitUntil,
    nowMs,
  });

  const refreshedRow = await loadScopedTicketRow(d1, principal, ticketId);
  const ticket = await decryptTicketRow(keyring, refreshedRow);

  const createdMessage: MessageRecord | null =
    normalizedBody && messageId
      ? {
          id: messageId,
          organizationId: principal.organizationId,
          ticketId,
          authorType,
          authorUserId: authorType === "agent" ? principal.userId : null,
          authorCustomerId: authorType === "customer" ? customer.id : null,
          kind: messageKind,
          bodyFormat: normalizedBody.bodyFormat,
          bodyText: normalizedBody.bodyText,
          bodyHtml: normalizedBody.bodyHtml,
          encKeyVersion: keyring.activeKeyId,
          providerMessageId: null,
          clientMessageId: null,
          rfcMessageId: null,
          deliveryStatus: shouldEnqueueOutbound ? "queued" : "received",
          createdAt: nowMs,
        }
      : null;

  return { ticket, message: createdMessage };
}

/**
 * Updates mutable ticket properties with optimistic locking (`WHERE version = :expectedVersion`
 * -> `409 ticket_version_conflict`), canonical `computeStatusTimestamps`, SLA refresh,
 * CSAT claim on resolve, search reindex on subject edit, and webhook/activity emission.
 */
export async function updateTicket(
  d1: D1Database,
  keyring: Keyring,
  env: TicketRepoEnv,
  principal: Principal,
  ticketId: string,
  input: UpdateTicketInput,
  ctx: TicketMutationContext,
): Promise<TicketRecord> {
  const nowMs = ctx.nowMs ?? Date.now();
  const existingRow = await loadScopedTicketRow(d1, principal, ticketId);
  const existing = await decryptTicketRow(keyring, existingRow);

  const expectedVersion = input.version ?? existing.version;
  if (expectedVersion !== existing.version) {
    throw new ConflictError(
      ERROR_CODES.TICKET_VERSION_CONFLICT,
      "This ticket changed in another session. Refresh and try again.",
      { expectedVersion, currentVersion: existing.version },
    );
  }

  let nextSubject = existing.subject;
  let subjectChanged = false;
  if (input.subject !== undefined) {
    const trimmed = input.subject.trim();
    if (trimmed.length === 0 || trimmed.length > 500) {
      throw new ValidationError("Ticket subject must be between 1 and 500 characters.");
    }
    subjectChanged = trimmed !== existing.subject;
    nextSubject = trimmed;
  }

  let nextInboxId = existing.inboxId;
  if (input.inboxId !== undefined && input.inboxId !== existing.inboxId) {
    if (input.inboxId === null) {
      if (principal.inboxes.kind === "restricted") {
        throw new NotFoundError("Inbox not found.");
      }
      nextInboxId = null;
    } else {
      const resolved = await resolveInboxForWrite(d1, principal, input.inboxId);
      nextInboxId = resolved?.id ?? null;
    }
  }

  const nextAssignedUserId =
    input.assignedUserId !== undefined ? input.assignedUserId : existing.assignedUserId;
  if (nextAssignedUserId !== null && nextAssignedUserId !== existing.assignedUserId) {
    await assertActiveAssigneeInOrg(d1, principal.organizationId, nextAssignedUserId);
  }

  const nextAssignedTeamId =
    input.assignedTeamId !== undefined ? input.assignedTeamId : existing.assignedTeamId;
  if (nextAssignedTeamId !== null && nextAssignedTeamId !== existing.assignedTeamId) {
    await assertTeamInOrg(d1, principal.organizationId, nextAssignedTeamId);
  }

  const nextStatus: TicketStatus = input.status ?? existing.status;
  const nextPriority: TicketPriority = input.priority ?? existing.priority;
  const statusChanged = nextStatus !== existing.status;
  const priorityChanged = nextPriority !== existing.priority;
  const assigneeChanged = nextAssignedUserId !== existing.assignedUserId;

  const timestamps = statusChanged
    ? computeStatusTimestamps(existing, nextStatus, nowMs)
    : {
        resolvedAt: existing.resolvedAt,
        closedAt: existing.closedAt,
        waitingSince: existing.waitingSince,
      };

  // Resolving or closing a snoozed ticket wakes it atomically via Bend 2 `applyWake`
  let nextSnoozedUntil = existing.snoozedUntil;
  let nextSnoozeStartedAt = existing.snoozeStartedAt;
  let nextSnoozedTotalMs = existing.snoozedTotalMs;
  let nextSnoozeReasonPlain = existing.snoozeReason;
  if ((nextStatus === "resolved" || nextStatus === "closed") && existing.snoozedUntil !== null) {
    const woken = applyWake(
      { snoozeStartedAt: existing.snoozeStartedAt, snoozedTotalMin: existing.snoozedTotalMs },
      nowMs,
    );
    nextSnoozedUntil = null;
    nextSnoozeStartedAt = null;
    nextSnoozedTotalMs = woken.snoozedTotalMin;
    nextSnoozeReasonPlain = null;
  }

  const needsFleRewrite =
    subjectChanged ||
    nextSnoozeReasonPlain !== existing.snoozeReason ||
    existing.encKeyVersion !== keyring.activeKeyId;

  let encSubject = existingRow.subject;
  let encPreview = existingRow.last_message_preview;
  let encSnoozeReason = existingRow.snooze_reason;
  let nextEncKeyVersion = existingRow.enc_key_version;

  if (needsFleRewrite) {
    [encSubject, encPreview, encSnoozeReason] = await Promise.all([
      encryptField(
        keyring,
        {
          organizationId: principal.organizationId,
          tableName: "tickets",
          rowId: ticketId,
          columnName: "subject",
        },
        nextSubject,
      ),
      encryptNullableField(
        keyring,
        {
          organizationId: principal.organizationId,
          tableName: "tickets",
          rowId: ticketId,
          columnName: "last_message_preview",
        },
        existing.lastMessagePreview,
      ),
      encryptNullableField(
        keyring,
        {
          organizationId: principal.organizationId,
          tableName: "tickets",
          rowId: ticketId,
          columnName: "snooze_reason",
        },
        nextSnoozeReasonPlain,
      ),
    ]);
    nextEncKeyVersion = keyring.activeKeyId;
  }

  const searchMode = resolveSearchEncryptionMode(env.SEARCH_ENCRYPTION_MODE);
  const normalizedSearch = subjectChanged
    ? formatNormalizedSearch(searchMode, [nextSubject, existing.lastMessagePreview])
    : existingRow.normalized_search;

  const updateRes = await d1
    .prepare(
      `UPDATE tickets
       SET subject = ?,
           status = ?,
           priority = ?,
           inbox_id = ?,
           assigned_user_id = ?,
           assigned_team_id = ?,
           normalized_search = ?,
           last_message_preview = ?,
           enc_key_version = ?,
           resolved_at = ?,
           closed_at = ?,
           waiting_since = ?,
           snoozed_until = ?,
           snooze_started_at = ?,
           snooze_reason = ?,
           snoozed_total_ms = ?,
           version = version + 1,
           updated_at = ?
       WHERE organization_id = ?
         AND id = ?
         AND version = ?`,
    )
    .bind(
      encSubject,
      nextStatus,
      nextPriority,
      nextInboxId,
      nextAssignedUserId,
      nextAssignedTeamId,
      normalizedSearch,
      encPreview,
      nextEncKeyVersion,
      timestamps.resolvedAt,
      timestamps.closedAt,
      timestamps.waitingSince,
      nextSnoozedUntil,
      nextSnoozeStartedAt,
      encSnoozeReason,
      nextSnoozedTotalMs,
      nowMs,
      principal.organizationId,
      ticketId,
      expectedVersion,
    )
    .run();

  assertSingleRowChanged(
    updateRes,
    () =>
      new ConflictError(
        ERROR_CODES.TICKET_VERSION_CONFLICT,
        "This ticket changed in another session. Refresh and try again.",
      ),
  );

  // Side-effect batch: assignment audit, notification, activity log
  const sideEffects: D1PreparedStatement[] = [];
  if (assigneeChanged) {
    const assignId = generateId(ID_PREFIXES.ticketAssignment);
    sideEffects.push(
      d1
        .prepare(
          `INSERT INTO ticket_assignments (
             id, organization_id, ticket_id, assigned_to_user_id, assigned_by_user_id, created_at
           ) VALUES (?, ?, ?, ?, ?, ?)`,
        )
        .bind(
          assignId,
          principal.organizationId,
          ticketId,
          nextAssignedUserId,
          principal.userId,
          nowMs,
        ),
    );
    if (nextAssignedUserId && nextAssignedUserId !== principal.userId) {
      const notifId = generateId(ID_PREFIXES.notification);
      sideEffects.push(
        d1
          .prepare(
            `INSERT INTO notifications (
               id, organization_id, user_id, ticket_id, type, title, read_at, created_at
             ) VALUES (?, ?, ?, ?, 'ticket_assigned', ?, NULL, ?)`,
          )
          .bind(
            notifId,
            principal.organizationId,
            nextAssignedUserId,
            ticketId,
            `Ticket #${existing.number} assigned to you`,
            nowMs,
          ),
      );
    }
  }

  sideEffects.push(
    buildActivityLogStatement(d1, {
      organizationId: principal.organizationId,
      ticketId,
      actorUserId: principal.userId,
      actorType: resolveActorType(principal),
      actorLabel: resolveActorLabel(principal, ctx.session),
      eventType: statusChanged ? "ticket.status_changed" : "ticket.updated",
      entityType: "ticket",
      entityId: ticketId,
      metadata: {
        ...(statusChanged ? { fromStatus: existing.status, toStatus: nextStatus } : {}),
        ...(priorityChanged ? { fromPriority: existing.priority, toPriority: nextPriority } : {}),
        ...(assigneeChanged ? { assignedUserId: nextAssignedUserId } : {}),
      },
      requestId: ctx.requestId,
      createdAt: nowMs,
    }).statement,
  );

  if (sideEffects.length > 0) {
    await d1.batch(sideEffects);
  }

  if (priorityChanged || statusChanged) {
    await refreshTicketTargets(
      d1,
      principal.organizationId,
      {
        id: ticketId,
        priority: nextPriority,
        status: nextStatus,
        createdAt: existing.createdAt,
        snoozedTotalMs: nextSnoozedTotalMs,
        snoozedUntil: nextSnoozedUntil,
        firstResponseAt: existing.firstResponseAt,
        resolvedAt: timestamps.resolvedAt,
        slaBreachNotifiedAt: existing.slaBreachNotifiedAt,
      },
      nowMs,
    );
  }

  if (subjectChanged) {
    await safeRefreshTicketSearchDocument(d1, keyring, env, principal.organizationId, ticketId);
  }

  if (statusChanged) {
    await emitWebhookEvent(d1, keyring, env, {
      organizationId: principal.organizationId,
      event: "ticket.status_changed",
      payload: {
        ticketId,
        ticketNumber: existing.number,
        previousStatus: existing.status,
        status: nextStatus,
      },
      selfHosts: ctx.selfHosts,
      waitUntil: ctx.waitUntil,
      nowMs,
    });
  }
  if (assigneeChanged) {
    await emitWebhookEvent(d1, keyring, env, {
      organizationId: principal.organizationId,
      event: "ticket.assigned",
      payload: {
        ticketId,
        ticketNumber: existing.number,
        assignedUserId: nextAssignedUserId,
      },
      selfHosts: ctx.selfHosts,
      waitUntil: ctx.waitUntil,
      nowMs,
    });
  }

  const refreshedRow = await loadScopedTicketRow(d1, principal, ticketId);
  return decryptTicketRow(keyring, refreshedRow);
}

/**
 * Orthogonal snooze (`POST /tickets/:id/snooze`):
 * - Validates `now < until <= now + 365d`.
 * - Uses Bend 2 `applyWake` + `applySnooze` so re-snoozing banks elapsed pause into
 *   `snoozed_total_ms` and shifts SLA due dates cleanly without losing pause time.
 * - Encrypts `snooze_reason` with exact 6-field AAD and enforces optimistic `version`.
 */
export async function snoozeTicket(
  d1: D1Database,
  keyring: Keyring,
  principal: Principal,
  ticketId: string,
  input: SnoozeTicketInput,
  ctx: TicketMutationContext,
): Promise<TicketRecord> {
  const nowMs = ctx.nowMs ?? Date.now();
  if (
    !Number.isSafeInteger(input.until) ||
    input.until <= nowMs ||
    input.until > nowMs + MAX_SNOOZE_DURATION_MS
  ) {
    throw new ValidationError("Snooze until timestamp must be in the future and within 365 days.");
  }

  const existingRow = await loadScopedTicketRow(d1, principal, ticketId);
  const existing = await decryptTicketRow(keyring, existingRow);

  if (existing.status === "resolved" || existing.status === "closed") {
    throw new ValidationError("Cannot snooze a resolved or closed ticket.");
  }

  const expectedVersion = input.version ?? existing.version;
  if (expectedVersion !== existing.version) {
    throw new ConflictError(
      ERROR_CODES.TICKET_VERSION_CONFLICT,
      "This ticket changed in another session. Refresh and try again.",
    );
  }

  // Re-snooze banking via Bend 2 `applyWake` + `applySnooze`:
  // - Unsnoozed -> `bankedDeltaMs = 0`, `snoozeStartedAt = nowMs`
  // - Already snoozed -> banks `(nowMs - snoozeStartedAt)` into `snoozedTotalMs`, resets `snoozeStartedAt = nowMs`
  const woken = applyWake(
    { snoozeStartedAt: existing.snoozeStartedAt, snoozedTotalMin: existing.snoozedTotalMs },
    nowMs,
  );
  const bankedDeltaMs = Math.max(0, woken.snoozedTotalMin - existing.snoozedTotalMs);
  const nextClock = applySnooze(woken, nowMs);

  const nextReason =
    input.reason !== undefined
      ? input.reason?.trim()
        ? input.reason.trim()
        : null
      : existing.snoozeReason;

  // Keep all FLE columns on `keyring.activeKeyId` if row was encrypted with a retired key
  const [encSubject, encPreview, encReason] =
    existing.encKeyVersion !== keyring.activeKeyId
      ? await Promise.all([
          encryptField(
            keyring,
            {
              organizationId: principal.organizationId,
              tableName: "tickets",
              rowId: ticketId,
              columnName: "subject",
            },
            existing.subject,
          ),
          encryptNullableField(
            keyring,
            {
              organizationId: principal.organizationId,
              tableName: "tickets",
              rowId: ticketId,
              columnName: "last_message_preview",
            },
            existing.lastMessagePreview,
          ),
          encryptNullableField(
            keyring,
            {
              organizationId: principal.organizationId,
              tableName: "tickets",
              rowId: ticketId,
              columnName: "snooze_reason",
            },
            nextReason,
          ),
        ])
      : [
          existingRow.subject,
          existingRow.last_message_preview,
          await encryptNullableField(
            keyring,
            {
              organizationId: principal.organizationId,
              tableName: "tickets",
              rowId: ticketId,
              columnName: "snooze_reason",
            },
            nextReason,
          ),
        ];

  const shiftedFrtDue =
    existing.firstResponseDueAt !== null ? existing.firstResponseDueAt + bankedDeltaMs : null;
  const shiftedResDue =
    existing.resolutionDueAt !== null ? existing.resolutionDueAt + bankedDeltaMs : null;
  const shiftedNextDue =
    existing.nextSlaDueAt !== null ? existing.nextSlaDueAt + bankedDeltaMs : null;

  const updateRes = await d1
    .prepare(
      `UPDATE tickets
       SET subject = ?,
           last_message_preview = ?,
           snoozed_until = ?,
           snooze_started_at = ?,
           snooze_reason = ?,
           snoozed_total_ms = ?,
           first_response_due_at = ?,
           resolution_due_at = ?,
           next_sla_due_at = ?,
           sla_state = CASE WHEN sla_policy_id IS NOT NULL THEN 'ok' ELSE sla_state END,
           enc_key_version = ?,
           version = version + 1,
           updated_at = ?
       WHERE organization_id = ?
         AND id = ?
         AND version = ?`,
    )
    .bind(
      encSubject,
      encPreview,
      input.until,
      nextClock.snoozeStartedAt,
      encReason,
      nextClock.snoozedTotalMin,
      shiftedFrtDue,
      shiftedResDue,
      shiftedNextDue,
      keyring.activeKeyId,
      nowMs,
      principal.organizationId,
      ticketId,
      expectedVersion,
    )
    .run();

  assertSingleRowChanged(
    updateRes,
    () =>
      new ConflictError(
        ERROR_CODES.TICKET_VERSION_CONFLICT,
        "This ticket changed in another session. Refresh and try again.",
      ),
  );

  await recordActivity(d1, {
    organizationId: principal.organizationId,
    ticketId,
    actorUserId: principal.userId,
    actorType: resolveActorType(principal),
    actorLabel: resolveActorLabel(principal, ctx.session),
    eventType: "ticket.snoozed",
    entityType: "ticket",
    entityId: ticketId,
    metadata: { snoozedUntil: input.until },
    requestId: ctx.requestId,
    createdAt: nowMs,
  });

  const refreshedRow = await loadScopedTicketRow(d1, principal, ticketId);
  return decryptTicketRow(keyring, refreshedRow);
}

/**
 * Atomic wake (`DELETE /tickets/:id/snooze`):
 * - Uses Bend 2 `applyWake` to accumulate elapsed snooze duration into `snoozed_total_ms`.
 * - Guards `WHERE id = ? AND organization_id = ? AND snoozed_until IS NOT NULL` (+ optional `version`)
 *   and checks `meta.changes > 0` before writing `ticket.unsnoozed` activity logs.
 * - Recomputes SLA targets from `created_at + snoozed_total_ms` upon wake.
 */
export async function wakeTicket(
  d1: D1Database,
  keyring: Keyring,
  principal: Principal,
  ticketId: string,
  input: WakeTicketInput,
  ctx: TicketMutationContext,
): Promise<{ readonly ticket: TicketRecord; readonly woke: boolean }> {
  const nowMs = ctx.nowMs ?? Date.now();
  const existingRow = await loadScopedTicketRow(d1, principal, ticketId);
  const existing = await decryptTicketRow(keyring, existingRow);

  if (input.version !== undefined && input.version !== existing.version) {
    throw new ConflictError(
      ERROR_CODES.TICKET_VERSION_CONFLICT,
      "This ticket changed in another session. Refresh and try again.",
      { expectedVersion: input.version, currentVersion: existing.version },
    );
  }

  if (existing.snoozedUntil === null) {
    return { ticket: existing, woke: false };
  }

  const woken = applyWake(
    { snoozeStartedAt: existing.snoozeStartedAt, snoozedTotalMin: existing.snoozedTotalMs },
    nowMs,
  );

  const whereParts = ["organization_id = ?", "id = ?", "snoozed_until IS NOT NULL"];
  const params: (string | number | null)[] = [
    woken.snoozedTotalMin,
    nowMs,
    principal.organizationId,
    ticketId,
  ];
  if (input.version !== undefined) {
    whereParts.push("version = ?");
    params.push(input.version);
  }

  const res = await d1
    .prepare(
      `UPDATE tickets
       SET snoozed_until = NULL,
           snooze_started_at = NULL,
           snooze_reason = NULL,
           snoozed_total_ms = ?,
           version = version + 1,
           updated_at = ?
       WHERE ${whereParts.join(" AND ")}`,
    )
    .bind(...params)
    .run();

  const woke = getChangedRowCount(res) > 0;
  if (!woke) {
    const latestRow = await loadScopedTicketRow(d1, principal, ticketId);
    if (
      input.version !== undefined &&
      latestRow.version !== input.version &&
      latestRow.snoozed_until !== null
    ) {
      throw new ConflictError(
        ERROR_CODES.TICKET_VERSION_CONFLICT,
        "This ticket changed in another session. Refresh and try again.",
      );
    }
    return { ticket: await decryptTicketRow(keyring, latestRow), woke: false };
  }

  await refreshTicketTargets(
    d1,
    principal.organizationId,
    {
      id: ticketId,
      priority: existing.priority,
      status: existing.status,
      createdAt: existing.createdAt,
      snoozedTotalMs: woken.snoozedTotalMin,
      snoozedUntil: null,
      firstResponseAt: existing.firstResponseAt,
      resolvedAt: existing.resolvedAt,
      slaBreachNotifiedAt: existing.slaBreachNotifiedAt,
    },
    nowMs,
  );

  await recordActivity(d1, {
    organizationId: principal.organizationId,
    ticketId,
    actorUserId: principal.userId,
    actorType: resolveActorType(principal),
    actorLabel: resolveActorLabel(principal, ctx.session),
    eventType: "ticket.unsnoozed",
    entityType: "ticket",
    entityId: ticketId,
    metadata: { snoozedTotalMs: woken.snoozedTotalMin },
    requestId: ctx.requestId,
    createdAt: nowMs,
  });

  const refreshedRow = await loadScopedTicketRow(d1, principal, ticketId);
  return { ticket: await decryptTicketRow(keyring, refreshedRow), woke: true };
}

/**
 * Appends a public agent reply or internal note (`POST /tickets/:id/messages`):
 * - `clientMessageId` idempotency (`duplicate: true` on replay).
 * - Explicit `bodyFormat` (`plain` kept plain; `html` sanitized via `sanitizeHtml`).
 * - Atomic attachment claiming with rollback on partial claim (`404`).
 * - **`internal_note` NEVER mutates `first_response_at`, NEVER transitions status to `waiting_customer`,
 *   and NEVER enqueues `outbound_mail_jobs`.**
 * - Public agent reply stamps `first_response_at = COALESCE(first_response_at, now)` (via Bend 2
 *   `transitionTicket`), transitions `open`/`pending` -> `waiting_customer`, inserts FLE-encrypted
 *   `outbound_mail_jobs`, refreshes SLA targets & FTS5 search, and dispatches `OUTBOUND_MAIL_QUEUE`
 *   via `waitUntil`.
 */
export async function addTicketMessage(
  d1: D1Database,
  keyring: Keyring,
  env: TicketRepoEnv,
  principal: Principal,
  ticketId: string,
  input: AddTicketMessageInput,
  ctx: TicketMutationContext,
): Promise<{
  readonly message: MessageRecord;
  readonly ticket: TicketRecord;
  readonly duplicate: boolean;
}> {
  const nowMs = ctx.nowMs ?? Date.now();
  const existingRow = await loadScopedTicketRow(d1, principal, ticketId);
  const existing = await decryptTicketRow(keyring, existingRow);

  if (input.version !== undefined && input.version !== existing.version) {
    throw new ConflictError(
      ERROR_CODES.TICKET_VERSION_CONFLICT,
      "This ticket changed in another session. Refresh and try again.",
      { expectedVersion: input.version, currentVersion: existing.version },
    );
  }

  const clientMessageId =
    input.clientMessageId !== undefined && input.clientMessageId !== null
      ? input.clientMessageId.trim()
      : null;

  if (clientMessageId !== null) {
    if (clientMessageId.length < 8 || clientMessageId.length > 100) {
      throw new ValidationError("clientMessageId must be between 8 and 100 characters.");
    }
    const dupRow = await d1
      .prepare(
        `SELECT ${MESSAGE_SELECT_COLS}
         FROM messages m
         WHERE m.organization_id = ? AND m.client_message_id = ?
         LIMIT 1`,
      )
      .bind(principal.organizationId, clientMessageId)
      .first<MessageDbRow>();

    if (dupRow) {
      if (dupRow.ticket_id !== ticketId) {
        throw new ConflictError(
          ERROR_CODES.CONFLICT,
          "clientMessageId was already used on a different ticket.",
        );
      }
      return {
        message: await decryptMessageRow(keyring, dupRow),
        ticket: existing,
        duplicate: true,
      };
    }
  }

  const kind: MessageKind = input.kind ?? "message";
  const normalizedBody = normalizeMessageBody({
    body: input.body,
    bodyText: input.bodyText,
    bodyHtml: input.bodyHtml,
    bodyFormat: input.bodyFormat,
  });

  const uniqueAttachmentIds = input.attachmentIds
    ? [...new Set(input.attachmentIds.filter((id) => id.trim().length > 0))]
    : [];
  if (uniqueAttachmentIds.length > 20) {
    throw new ValidationError("A single message can attach at most 20 files.");
  }

  const messageId = generateId(ID_PREFIXES.message);
  const searchMode = resolveSearchEncryptionMode(env.SEARCH_ENCRYPTION_MODE);
  const msgNormSearch = formatNormalizedSearch(searchMode, [normalizedBody.bodyText]);

  const [encBodyText, encBodyHtml] = await Promise.all([
    encryptField(
      keyring,
      {
        organizationId: principal.organizationId,
        tableName: "messages",
        rowId: messageId,
        columnName: "body_text",
      },
      normalizedBody.bodyText,
    ),
    encryptNullableField(
      keyring,
      {
        organizationId: principal.organizationId,
        tableName: "messages",
        rowId: messageId,
        columnName: "body_html",
      },
      normalizedBody.bodyHtml,
    ),
  ]);

  const isPublicReply = kind === "message";

  // Verify Bend 2 ticket transition semantics (FRT set ONLY on AgentPublicReply, NEVER on InternalNote)
  const bendBefore: TicketSlaState = {
    status: existing.status,
    snoozedUntil:
      existing.snoozedUntil !== null && existing.snoozedUntil > nowMs
        ? toUnixSec(existing.snoozedUntil)
        : null,
    firstResponseAt: toUnixSec(existing.firstResponseAt),
    resolvedAt: toUnixSec(existing.resolvedAt),
    firstResponseDueAt: toUnixSec(existing.firstResponseDueAt),
    resolutionDueAt: toUnixSec(existing.resolutionDueAt),
    breachNotified: existing.slaBreachNotifiedAt !== null,
  };
  const bendAfter = transitionTicket(bendBefore, {
    type: "message",
    kind: isPublicReply ? "agent_public_reply" : "internal_note",
    now: toUnixSec(nowMs) ?? 0,
  });

  // Derive exact next FRT & status obeying Bend 2 invariant
  const nextFirstResponseAt =
    bendAfter.firstResponseAt === null ? null : (existing.firstResponseAt ?? nowMs);

  let nextStatus: TicketStatus = existing.status;
  if (isPublicReply) {
    if (input.status !== undefined) {
      nextStatus = input.status;
    } else if (existing.status === "open" || existing.status === "pending") {
      nextStatus = "waiting_customer";
    }
  }
  const statusChanged = nextStatus !== existing.status;
  const timestamps = statusChanged
    ? computeStatusTimestamps(existing, nextStatus, nowMs)
    : {
        resolvedAt: existing.resolvedAt,
        closedAt: existing.closedAt,
        waitingSince: existing.waitingSince,
      };

  // Load inbox, customer email & attachment manifest when sending outbound mail
  let shouldEnqueueOutbound = false;
  let outboundJobId: string | null = null;
  let encOutboundEnvelope: string | null = null;

  if (isPublicReply && input.sendEmail !== false) {
    if (existing.inboxId === null) {
      throw new AppError(
        ERROR_CODES.INVALID_INBOX_ID,
        "Cannot send a public reply because this ticket has no active inbox.",
        422,
      );
    }

    const [inboxRow, custRow, threadHeaders, attachmentRows, wantsCsat] = await Promise.all([
      d1
        .prepare(
          `SELECT id, name, email_address
           FROM inboxes
           WHERE organization_id = ? AND id = ? AND disabled_at IS NULL
           LIMIT 1`,
        )
        .bind(principal.organizationId, existing.inboxId)
        .first<{ id: string; name: string; email_address: string }>(),
      d1
        .prepare(
          `SELECT id, email
           FROM customers
           WHERE organization_id = ? AND id = ?
           LIMIT 1`,
        )
        .bind(principal.organizationId, existing.customerId)
        .first<{ id: string; email: string }>(),
      loadOutboundThreadHeaders(d1, principal.organizationId, ticketId),
      uniqueAttachmentIds.length > 0
        ? d1
            .prepare(
              `SELECT id, object_key, filename, content_type, size, checksum, enc_key_version
               FROM attachments
               WHERE organization_id = ?
                 AND ticket_id = ?
                 AND uploaded_by_user_id = ?
                 AND message_id IS NULL
                 AND cleanup_claimed_at IS NULL
                 AND id IN (SELECT value FROM json_each(?))
               LIMIT 20`,
            )
            .bind(
              principal.organizationId,
              ticketId,
              principal.userId,
              JSON.stringify(uniqueAttachmentIds),
            )
            .all<{
              id: string;
              object_key: string;
              filename: string;
              content_type: string;
              size: number;
              checksum: string;
              enc_key_version: string;
            }>()
        : Promise.resolve({ results: [] }),
      nextStatus === "resolved"
        ? isOrgSatisfactionEnabled(d1, principal.organizationId)
        : Promise.resolve(false),
    ]);

    if (!inboxRow) {
      throw new AppError(
        ERROR_CODES.INVALID_INBOX_ID,
        "Cannot send a public reply because the ticket inbox is disabled or unavailable.",
        422,
      );
    }

    if (custRow) {
      const customerEmail = await decryptField(
        keyring,
        {
          organizationId: principal.organizationId,
          tableName: "customers",
          rowId: custRow.id,
          columnName: "email",
        },
        custRow.email,
      );

      const replyTo = await buildSignedReplyToAddress(
        keyring,
        env,
        principal.organizationId,
        ticketId,
        existing.number,
        inboxRow.email_address,
      );

      shouldEnqueueOutbound = true;
      outboundJobId = generateId(ID_PREFIXES.outboundMailJob);

      const threadHeaderMap: Record<string, string> = {};
      if (threadHeaders.inReplyTo) {
        threadHeaderMap["In-Reply-To"] = threadHeaders.inReplyTo;
      }
      if (threadHeaders.references.length > 0) {
        threadHeaderMap.References = threadHeaders.references.join(" ");
      }

      const attachmentRefs: OutboundMailEnvelopeAttachmentRef[] = attachmentRows.results.map(
        (att) => ({
          attachmentId: att.id,
          objectKey: att.object_key,
          filename: att.filename,
          contentType: att.content_type,
          size: att.size,
          checksum: att.checksum,
          encKeyVersion: att.enc_key_version,
        }),
      );

      const envelopePayload: OutboundMailEnvelopePayload = {
        from: inboxRow.email_address,
        to: customerEmail,
        subject: `Re: [#${existing.number}] ${existing.subject}`,
        text: normalizedBody.bodyText,
        html: normalizedBody.bodyHtml,
        ...(replyTo !== null ? { replyTo } : {}),
        inboxEmail: inboxRow.email_address,
        ticketId,
        ticketNumber: existing.number,
        customerId: existing.customerId,
        ...(wantsCsat ? { includeCsatPrompt: true } : {}),
        attachments: attachmentRefs,
        ...(Object.keys(threadHeaderMap).length > 0 ? { headers: threadHeaderMap } : {}),
      };

      encOutboundEnvelope = await encryptField(
        keyring,
        {
          organizationId: principal.organizationId,
          tableName: "outbound_mail_jobs",
          rowId: outboundJobId,
          columnName: "envelope",
        },
        JSON.stringify(envelopePayload),
      );
    }
  }

  // Step 1: Insert message with `client_message_id` idempotency guard
  const insertedMsg = await d1
    .prepare(
      `INSERT INTO messages (
         id, organization_id, ticket_id, author_type, author_user_id,
         author_customer_id, kind, body_format, body_text, body_html,
         normalized_search, enc_key_version, provider_message_id,
         client_message_id, rfc_message_id, delivery_status, created_at
       ) VALUES (?, ?, ?, 'agent', ?, NULL, ?, ?, ?, ?, ?, ?, NULL, ?, NULL, ?, ?)
       ON CONFLICT DO NOTHING
       RETURNING id`,
    )
    .bind(
      messageId,
      principal.organizationId,
      ticketId,
      principal.userId,
      kind,
      normalizedBody.bodyFormat,
      encBodyText,
      encBodyHtml,
      msgNormSearch,
      keyring.activeKeyId,
      clientMessageId,
      shouldEnqueueOutbound ? "queued" : "received",
      nowMs,
    )
    .first<{ id: string }>();

  if (!insertedMsg && clientMessageId !== null) {
    const dupRow = await d1
      .prepare(
        `SELECT ${MESSAGE_SELECT_COLS}
         FROM messages m
         WHERE m.organization_id = ? AND m.client_message_id = ?
         LIMIT 1`,
      )
      .bind(principal.organizationId, clientMessageId)
      .first<MessageDbRow>();
    if (dupRow && dupRow.ticket_id === ticketId) {
      return {
        message: await decryptMessageRow(keyring, dupRow),
        ticket: existing,
        duplicate: true,
      };
    }
    throw new ConflictError(ERROR_CODES.CONFLICT, "Duplicate clientMessageId.");
  }

  // Step 2: Atomically claim uploaded attachments; rollback in one batch on partial claim (Spec 01 §3.1)
  if (uniqueAttachmentIds.length > 0) {
    const claimRes = await d1
      .prepare(
        `UPDATE attachments
         SET message_id = ?
         WHERE organization_id = ?
           AND ticket_id = ?
           AND uploaded_by_user_id = ?
           AND message_id IS NULL
           AND cleanup_claimed_at IS NULL
           AND id IN (SELECT value FROM json_each(?))`,
      )
      .bind(
        messageId,
        principal.organizationId,
        ticketId,
        principal.userId,
        JSON.stringify(uniqueAttachmentIds),
      )
      .run();

    if (getChangedRowCount(claimRes) !== uniqueAttachmentIds.length) {
      await d1.batch([
        d1
          .prepare(
            `UPDATE attachments
             SET message_id = NULL
             WHERE organization_id = ? AND message_id = ?`,
          )
          .bind(principal.organizationId, messageId),
        d1
          .prepare("DELETE FROM messages WHERE organization_id = ? AND id = ?")
          .bind(principal.organizationId, messageId),
      ]);
      throw new NotFoundError("One or more attachments were not found or already attached.");
    }
  }

  // Step 3 (M9): Update ONLY reply-owned ticket columns (NEVER `subject` or `snooze_reason`)
  // fenced with `WHERE version = ?` so concurrent subject/snooze edits are NEVER overwritten!
  const nextPreviewPlain = isPublicReply
    ? buildMessagePreview(normalizedBody.bodyText)
    : existing.lastMessagePreview;
  const encPreview = isPublicReply
    ? await encryptNullableField(
        keyring,
        {
          organizationId: principal.organizationId,
          tableName: "tickets",
          rowId: ticketId,
          columnName: "last_message_preview",
        },
        nextPreviewPlain,
      )
    : null;

  let activeRow = existingRow;
  let finalStatus = nextStatus;
  let finalStatusChanged = statusChanged;
  let finalTimestamps = timestamps;
  let finalFirstResponseAt = nextFirstResponseAt;
  let ticketUpdated = false;

  const maxUpdateAttempts = input.version !== undefined ? 1 : 3;
  for (let attempt = 0; attempt < maxUpdateAttempts; attempt++) {
    if (attempt > 0) {
      activeRow = await loadScopedTicketRow(d1, principal, ticketId);
      const curStatus = activeRow.status as TicketStatus;
      if (isPublicReply) {
        if (input.status !== undefined) {
          finalStatus = input.status;
        } else if (curStatus === "open" || curStatus === "pending") {
          finalStatus = "waiting_customer";
        } else {
          finalStatus = curStatus;
        }
      } else {
        finalStatus = curStatus;
      }
      finalStatusChanged = finalStatus !== curStatus;
      finalTimestamps = finalStatusChanged
        ? computeStatusTimestamps(
            {
              status: curStatus,
              resolvedAt: activeRow.resolved_at,
              closedAt: activeRow.closed_at,
              waitingSince: activeRow.waiting_since,
            },
            finalStatus,
            nowMs,
          )
        : {
            resolvedAt: activeRow.resolved_at,
            closedAt: activeRow.closed_at,
            waitingSince: activeRow.waiting_since,
          };
      finalFirstResponseAt = isPublicReply
        ? (activeRow.first_response_at ?? nowMs)
        : activeRow.first_response_at;
    }

    const updateStmt = isPublicReply
      ? d1
          .prepare(
            `UPDATE tickets
             SET last_message_preview = ?,
                 message_count = message_count + 1,
                 last_agent_reply_at = ?,
                 last_reply_at = ?,
                 first_response_at = COALESCE(first_response_at, ?),
                 status = ?,
                 resolved_at = ?,
                 closed_at = ?,
                 waiting_since = ?,
                 version = version + 1,
                 updated_at = ?
             WHERE organization_id = ? AND id = ? AND version = ?`,
          )
          .bind(
            encPreview,
            nowMs,
            nowMs,
            finalFirstResponseAt,
            finalStatus,
            finalTimestamps.resolvedAt,
            finalTimestamps.closedAt,
            finalTimestamps.waitingSince,
            nowMs,
            principal.organizationId,
            ticketId,
            activeRow.version,
          )
      : d1
          .prepare(
            `UPDATE tickets
             SET message_count = message_count + 1,
                 version = version + 1,
                 updated_at = ?
             WHERE organization_id = ? AND id = ? AND version = ?`,
          )
          .bind(nowMs, principal.organizationId, ticketId, activeRow.version);

    const updateRes = await updateStmt.run();
    if (getChangedRowCount(updateRes) === 1) {
      ticketUpdated = true;
      break;
    }
  }

  if (!ticketUpdated) {
    // Rollback newly inserted message & release claimed attachments on version conflict
    const rollbackStmts: D1PreparedStatement[] = [];
    if (uniqueAttachmentIds.length > 0) {
      rollbackStmts.push(
        d1
          .prepare(
            `UPDATE attachments
             SET message_id = NULL
             WHERE organization_id = ? AND message_id = ?`,
          )
          .bind(principal.organizationId, messageId),
      );
    }
    rollbackStmts.push(
      d1
        .prepare("DELETE FROM messages WHERE organization_id = ? AND id = ?")
        .bind(principal.organizationId, messageId),
    );
    await d1.batch(rollbackStmts);
    throw new ConflictError(
      ERROR_CODES.TICKET_VERSION_CONFLICT,
      "This ticket changed in another session. Refresh and try again.",
    );
  }

  const postReplyBatch: D1PreparedStatement[] = [];
  if (shouldEnqueueOutbound && outboundJobId && encOutboundEnvelope !== null) {
    postReplyBatch.push(
      d1
        .prepare(
          `INSERT INTO outbound_mail_jobs (
             id, organization_id, message_id, idempotency_key, status,
             attempts, next_attempt_at, provider_message_id, last_error,
             lease_until, dispatch_until, terminal_reason, generation,
             first_attempt_at, send_attempted_at, envelope, enc_key_version,
             sent_at, created_at, updated_at
           ) VALUES (
             ?, ?, ?, ?, 'pending',
             0, ?, NULL, NULL,
             0, 0, NULL, 1,
             NULL, NULL, ?, ?,
             NULL, ?, ?
           )`,
        )
        .bind(
          outboundJobId,
          principal.organizationId,
          messageId,
          `omj:${messageId}`,
          nowMs,
          encOutboundEnvelope,
          keyring.activeKeyId,
          nowMs,
          nowMs,
        ),
    );
  }

  postReplyBatch.push(
    buildActivityLogStatement(d1, {
      organizationId: principal.organizationId,
      ticketId,
      actorUserId: principal.userId,
      actorType: resolveActorType(principal),
      actorLabel: resolveActorLabel(principal, ctx.session),
      eventType: isPublicReply ? "message.sent" : "note.added",
      entityType: "message",
      entityId: messageId,
      metadata: {
        kind,
        bodyFormat: normalizedBody.bodyFormat,
        attachmentCount: uniqueAttachmentIds.length,
        ...(finalStatusChanged ? { fromStatus: activeRow.status, toStatus: finalStatus } : {}),
      },
      requestId: ctx.requestId,
      createdAt: nowMs,
    }).statement,
  );

  await d1.batch(postReplyBatch);

  // Step 4: Refresh SLA targets on public reply (advances first_response -> resolution!)
  if (isPublicReply) {
    await refreshTicketTargets(
      d1,
      principal.organizationId,
      {
        id: ticketId,
        priority: activeRow.priority as TicketPriority,
        status: finalStatus,
        createdAt: activeRow.created_at,
        snoozedTotalMs: activeRow.snoozed_total_ms,
        snoozedUntil: activeRow.snoozed_until,
        firstResponseAt: finalFirstResponseAt,
        resolvedAt: finalTimestamps.resolvedAt,
        slaBreachNotifiedAt: activeRow.sla_breach_notified_at,
      },
      nowMs,
    );
  }

  // Step 5: Emit webhooks via `waitUntil`
  if (isPublicReply && finalStatusChanged) {
    await emitWebhookEvent(d1, keyring, env, {
      organizationId: principal.organizationId,
      event: "ticket.status_changed",
      payload: {
        ticketId,
        ticketNumber: existing.number,
        previousStatus: activeRow.status,
        status: finalStatus,
      },
      selfHosts: ctx.selfHosts,
      waitUntil: ctx.waitUntil,
      nowMs,
    });
  }

  await emitWebhookEvent(d1, keyring, env, {
    organizationId: principal.organizationId,
    event: isPublicReply ? "message.created" : "note.created",
    payload: {
      ticketId,
      ticketNumber: existing.number,
      messageId,
      kind,
    },
    selfHosts: ctx.selfHosts,
    waitUntil: ctx.waitUntil,
    nowMs,
  });

  // Step 6: Refresh FTS5 search index (wrapped so search errors never suppress outbound mail dispatch!)
  await safeRefreshTicketSearchDocument(d1, keyring, env, principal.organizationId, ticketId);

  if (shouldEnqueueOutbound && outboundJobId) {
    scheduleOutboundQueueSend(env, ctx.waitUntil, outboundJobId, principal.organizationId, 1);
  }

  const refreshedRow = await loadScopedTicketRow(d1, principal, ticketId);
  const ticket = await decryptTicketRow(keyring, refreshedRow);

  const createdMessage: MessageRecord = {
    id: messageId,
    organizationId: principal.organizationId,
    ticketId,
    authorType: "agent",
    authorUserId: principal.userId,
    authorCustomerId: null,
    kind,
    bodyFormat: normalizedBody.bodyFormat,
    bodyText: normalizedBody.bodyText,
    bodyHtml: normalizedBody.bodyHtml,
    encKeyVersion: keyring.activeKeyId,
    providerMessageId: null,
    clientMessageId,
    rfcMessageId: null,
    deliveryStatus: shouldEnqueueOutbound ? "queued" : "received",
    createdAt: nowMs,
  };

  return { message: createdMessage, ticket, duplicate: false };
}

/**
 * Canonical bulk ticket update (`POST /api/tickets/bulk` & `POST /api/v1/tickets/bulk`, cap 20):
 * - Enforces `organization_id` + `InboxLattice` (`json_each(?)`).
 * - Pre-validates destination user/team/tags once up front.
 * - Uses canonical `computeStatusTimestamps`, optimistic `version` fencing, `refreshTicketTargets`
 *   on priority/status changes, `ensureCsatSurvey` on resolve, `emitWebhookEvent` via `waitUntil`,
 *   search reindex on tag changes, and batched `ticket_assignments`/`notifications`/`activity_logs`.
 */
export async function bulkUpdateTickets(
  d1: D1Database,
  keyring: Keyring,
  env: TicketRepoEnv,
  principal: Principal,
  input: BulkUpdateTicketsInput,
  ctx: TicketMutationContext,
): Promise<BulkUpdateTicketsResult> {
  const nowMs = ctx.nowMs ?? Date.now();
  const uniqueIds = [
    ...new Set(input.ticketIds.map((id) => id.trim()).filter((id) => id.length > 0)),
  ];
  if (uniqueIds.length === 0) {
    throw new ValidationError("ticketIds must contain at least 1 ticket ID.");
  }
  if (uniqueIds.length > MAX_BULK_TICKET_IDS) {
    throw new ValidationError(
      `Bulk update supports at most ${MAX_BULK_TICKET_IDS} tickets per request.`,
    );
  }

  const hasMutation =
    input.status !== undefined ||
    input.priority !== undefined ||
    input.assignedUserId !== undefined ||
    input.assignedTeamId !== undefined ||
    input.addTagId !== undefined ||
    input.removeTagId !== undefined;

  if (!hasMutation) {
    throw new ValidationError("At least one update field must be provided for bulk update.");
  }

  // Pre-validate references ONCE up front (Spec 01 §3.1)
  if (input.assignedUserId !== undefined && input.assignedUserId !== null) {
    await assertActiveAssigneeInOrg(d1, principal.organizationId, input.assignedUserId);
  }
  if (input.assignedTeamId !== undefined && input.assignedTeamId !== null) {
    await assertTeamInOrg(d1, principal.organizationId, input.assignedTeamId);
  }
  if (input.addTagId !== undefined) {
    const tagRow = await d1
      .prepare("SELECT id FROM tags WHERE organization_id = ? AND id = ? LIMIT 1")
      .bind(principal.organizationId, input.addTagId)
      .first<{ id: string }>();
    if (!tagRow) {
      throw new NotFoundError("Tag to add was not found.");
    }
  }
  if (input.removeTagId !== undefined) {
    const tagRow = await d1
      .prepare("SELECT id FROM tags WHERE organization_id = ? AND id = ? LIMIT 1")
      .bind(principal.organizationId, input.removeTagId)
      .first<{ id: string }>();
    if (!tagRow) {
      throw new NotFoundError("Tag to remove was not found.");
    }
  }

  // Load all in-scope tickets in ONE query via `json_each(?)` + `InboxLattice`
  const inboxClause = buildTicketInboxClause(principal, "t");
  const rowsRes = await d1
    .prepare(
      `SELECT ${TICKET_SELECT_COLS}
       FROM tickets t
       WHERE t.organization_id = ?
         AND t.id IN (SELECT value FROM json_each(?))
         AND ${inboxClause.sql}
       LIMIT ?`,
    )
    .bind(
      principal.organizationId,
      JSON.stringify(uniqueIds),
      ...inboxClause.params,
      MAX_BULK_TICKET_IDS,
    )
    .all<TicketDbRow>();

  const rowsById = new Map(rowsRes.results.map((r) => [r.id, r]));
  const eligibleRows: TicketDbRow[] = [];
  const skippedIds: string[] = [];

  for (const id of uniqueIds) {
    const row = rowsById.get(id);
    if (!row) {
      skippedIds.push(id);
      continue;
    }
    const expectedVersion = input.versions?.[id];
    if (expectedVersion !== undefined && expectedVersion !== row.version) {
      skippedIds.push(id);
      continue;
    }
    eligibleRows.push(row);
  }

  if (eligibleRows.length === 0) {
    return { updatedIds: [], skippedIds, updatedCount: 0 };
  }

  // Execute optimistic-version-fenced updates in ONE batch
  const updateStatements: D1PreparedStatement[] = [];
  const plannedStates: Array<{
    readonly row: TicketDbRow;
    readonly nextStatus: TicketStatus;
    readonly nextPriority: TicketPriority;
    readonly nextAssignedUserId: string | null;
    readonly nextAssignedTeamId: string | null;
    readonly resolvedAt: number | null;
    readonly closedAt: number | null;
    readonly waitingSince: number | null;
    readonly nextSnoozedUntil: number | null;
    readonly nextSnoozeStartedAt: number | null;
    readonly nextSnoozedTotalMs: number;
    readonly statusChanged: boolean;
    readonly priorityChanged: boolean;
    readonly assigneeChanged: boolean;
  }> = [];

  for (const row of eligibleRows) {
    const curStatus = row.status as TicketStatus;
    const curPriority = row.priority as TicketPriority;
    const nextStatus = input.status ?? curStatus;
    const nextPriority = input.priority ?? curPriority;
    const nextAssignedUserId =
      input.assignedUserId !== undefined ? input.assignedUserId : row.assigned_user_id;
    const nextAssignedTeamId =
      input.assignedTeamId !== undefined ? input.assignedTeamId : row.assigned_team_id;
    const statusChanged = nextStatus !== curStatus;
    const priorityChanged = nextPriority !== curPriority;
    const assigneeChanged = nextAssignedUserId !== row.assigned_user_id;

    const ts = statusChanged
      ? computeStatusTimestamps(
          {
            status: curStatus,
            resolvedAt: row.resolved_at,
            closedAt: row.closed_at,
            waitingSince: row.waiting_since,
          },
          nextStatus,
          nowMs,
        )
      : {
          resolvedAt: row.resolved_at,
          closedAt: row.closed_at,
          waitingSince: row.waiting_since,
        };

    let nextSnoozedUntil = row.snoozed_until;
    let nextSnoozeStartedAt = row.snooze_started_at;
    let nextSnoozedTotalMs = row.snoozed_total_ms;
    let clearSnoozeReason = false;

    if ((nextStatus === "resolved" || nextStatus === "closed") && row.snoozed_until !== null) {
      const woken = applyWake(
        { snoozeStartedAt: row.snooze_started_at, snoozedTotalMin: row.snoozed_total_ms },
        nowMs,
      );
      nextSnoozedUntil = null;
      nextSnoozeStartedAt = null;
      nextSnoozedTotalMs = woken.snoozedTotalMin;
      clearSnoozeReason = true;
    }

    plannedStates.push({
      row,
      nextStatus,
      nextPriority,
      nextAssignedUserId,
      nextAssignedTeamId,
      resolvedAt: ts.resolvedAt,
      closedAt: ts.closedAt,
      waitingSince: ts.waitingSince,
      nextSnoozedUntil,
      nextSnoozeStartedAt,
      nextSnoozedTotalMs,
      statusChanged,
      priorityChanged,
      assigneeChanged,
    });

    updateStatements.push(
      d1
        .prepare(
          `UPDATE tickets
           SET status = ?,
               priority = ?,
               assigned_user_id = ?,
               assigned_team_id = ?,
               resolved_at = ?,
               closed_at = ?,
               waiting_since = ?,
               snoozed_until = ?,
               snooze_started_at = ?,
               snooze_reason = CASE WHEN ? = 1 THEN NULL ELSE snooze_reason END,
               snoozed_total_ms = ?,
               version = version + 1,
               updated_at = ?
           WHERE organization_id = ?
             AND id = ?
             AND version = ?`,
        )
        .bind(
          nextStatus,
          nextPriority,
          nextAssignedUserId,
          nextAssignedTeamId,
          ts.resolvedAt,
          ts.closedAt,
          ts.waitingSince,
          nextSnoozedUntil,
          nextSnoozeStartedAt,
          clearSnoozeReason ? 1 : 0,
          nextSnoozedTotalMs,
          nowMs,
          principal.organizationId,
          row.id,
          row.version,
        ),
    );
  }

  const updateResults = await d1.batch(updateStatements);
  const updatedIds: string[] = [];
  const sideEffects: D1PreparedStatement[] = [];
  const updatedStates: (typeof plannedStates)[number][] = [];

  for (let i = 0; i < plannedStates.length; i++) {
    const plan = plannedStates[i]!;
    const res = updateResults[i];
    if (getChangedRowCount(res) !== 1) {
      skippedIds.push(plan.row.id);
      continue;
    }
    updatedIds.push(plan.row.id);
    updatedStates.push(plan);

    if (input.addTagId) {
      sideEffects.push(
        d1
          .prepare(
            `INSERT INTO ticket_tags (organization_id, ticket_id, tag_id)
             VALUES (?, ?, ?)
             ON CONFLICT(ticket_id, tag_id) DO NOTHING`,
          )
          .bind(principal.organizationId, plan.row.id, input.addTagId),
      );
    }
    if (input.removeTagId) {
      sideEffects.push(
        d1
          .prepare(
            `DELETE FROM ticket_tags
             WHERE organization_id = ? AND ticket_id = ? AND tag_id = ?`,
          )
          .bind(principal.organizationId, plan.row.id, input.removeTagId),
      );
    }
    if (plan.assigneeChanged) {
      const assignId = generateId(ID_PREFIXES.ticketAssignment);
      sideEffects.push(
        d1
          .prepare(
            `INSERT INTO ticket_assignments (
               id, organization_id, ticket_id, assigned_to_user_id, assigned_by_user_id, created_at
             ) VALUES (?, ?, ?, ?, ?, ?)`,
          )
          .bind(
            assignId,
            principal.organizationId,
            plan.row.id,
            plan.nextAssignedUserId,
            principal.userId,
            nowMs,
          ),
      );
      if (plan.nextAssignedUserId && plan.nextAssignedUserId !== principal.userId) {
        const notifId = generateId(ID_PREFIXES.notification);
        sideEffects.push(
          d1
            .prepare(
              `INSERT INTO notifications (
                 id, organization_id, user_id, ticket_id, type, title, read_at, created_at
               ) VALUES (?, ?, ?, ?, 'ticket_assigned', ?, NULL, ?)`,
            )
            .bind(
              notifId,
              principal.organizationId,
              plan.nextAssignedUserId,
              plan.row.id,
              `Ticket #${plan.row.number} assigned to you`,
              nowMs,
            ),
        );
      }
    }

    sideEffects.push(
      buildActivityLogStatement(d1, {
        organizationId: principal.organizationId,
        ticketId: plan.row.id,
        actorUserId: principal.userId,
        actorType: resolveActorType(principal),
        actorLabel: resolveActorLabel(principal, ctx.session),
        eventType: "ticket.bulk_updated",
        entityType: "ticket",
        entityId: plan.row.id,
        metadata: {
          ...(plan.statusChanged ? { fromStatus: plan.row.status, toStatus: plan.nextStatus } : {}),
          ...(plan.priorityChanged
            ? { fromPriority: plan.row.priority, toPriority: plan.nextPriority }
            : {}),
          ...(plan.assigneeChanged ? { assignedUserId: plan.nextAssignedUserId } : {}),
        },
        requestId: ctx.requestId,
        createdAt: nowMs,
      }).statement,
    );
  }

  if (sideEffects.length > 0) {
    await d1.batch(sideEffects);
  }

  // Post-commit parity with single updates — batched cleanly to stay inside Free-tier 50-query budget!
  const slaPlans = updatedStates.filter((plan) => plan.priorityChanged || plan.statusChanged);
  if (slaPlans.length > 0) {
    const [businessHours, policiesRes] = await Promise.all([
      loadOrgBusinessHours(d1, principal.organizationId),
      d1
        .prepare(
          `SELECT id, organization_id, name, priority, first_response_minutes, resolution_minutes, enabled
           FROM sla_policies
           WHERE organization_id = ? AND enabled = 1
           LIMIT 10`,
        )
        .bind(principal.organizationId)
        .all<{
          id: string;
          organization_id: string;
          name: string;
          priority: string | null;
          first_response_minutes: number | null;
          resolution_minutes: number | null;
          enabled: number;
        }>(),
    ]);

    const validPriorities = new Set<string>(TICKET_PRIORITIES);
    const policies: SlaPolicyRecord[] = policiesRes.results.map((r) => ({
      id: r.id,
      organizationId: r.organization_id,
      name: r.name,
      priority:
        r.priority !== null && validPriorities.has(r.priority)
          ? (r.priority as TicketPriority)
          : null,
      firstResponseMinutes: r.first_response_minutes,
      resolutionMinutes: r.resolution_minutes,
      enabled: r.enabled === 1,
    }));

    const defaultPolicy = policies.find((p) => p.priority === null) ?? null;
    const slaBatchStmts: D1PreparedStatement[] = [];

    for (const plan of slaPlans) {
      const matchedPolicy = policies.find((p) => p.priority === plan.nextPriority) ?? defaultPolicy;
      const targets = computeTicketSlaTargets(
        matchedPolicy,
        businessHours,
        {
          status: plan.nextStatus,
          createdAt: plan.row.created_at,
          snoozedTotalMs: plan.nextSnoozedTotalMs,
          snoozedUntil: plan.nextSnoozedUntil,
          firstResponseAt: plan.row.first_response_at,
          resolvedAt: plan.resolvedAt,
          slaBreachNotifiedAt: plan.row.sla_breach_notified_at,
        },
        nowMs,
      );

      slaBatchStmts.push(
        d1
          .prepare(
            `UPDATE tickets
             SET sla_policy_id = ?,
                 first_response_due_at = ?,
                 resolution_due_at = ?,
                 next_sla_due_at = ?,
                 next_sla_kind = ?,
                 sla_state = ?,
                 sla_breach_notified_at = NULL,
                 updated_at = ?
             WHERE organization_id = ? AND id = ?`,
          )
          .bind(
            targets.slaPolicyId,
            targets.firstResponseDueAt,
            targets.resolutionDueAt,
            targets.nextSlaDueAt,
            targets.nextSlaKind,
            targets.slaState,
            nowMs,
            principal.organizationId,
            plan.row.id,
          ),
      );
    }

    if (slaBatchStmts.length > 0) {
      await d1.batch(slaBatchStmts);
    }
  }

  // Only emit webhooks if at least one active webhook endpoint exists in this org (avoids N queries when none exist)
  const needsWebhooks = updatedStates.some((p) => p.statusChanged || p.assigneeChanged);
  if (needsWebhooks) {
    const hasActiveWebhook = await d1
      .prepare(
        `SELECT 1 AS ok
         FROM webhook_endpoints
         WHERE organization_id = ? AND enabled = 1 AND disabled_at IS NULL
         LIMIT 1`,
      )
      .bind(principal.organizationId)
      .first<{ ok: number }>();

    if (hasActiveWebhook) {
      for (const plan of updatedStates) {
        if (plan.statusChanged) {
          await emitWebhookEvent(d1, keyring, env, {
            organizationId: principal.organizationId,
            event: "ticket.status_changed",
            payload: {
              ticketId: plan.row.id,
              ticketNumber: plan.row.number,
              previousStatus: plan.row.status,
              status: plan.nextStatus,
            },
            selfHosts: ctx.selfHosts,
            waitUntil: ctx.waitUntil,
            nowMs,
          });
        }
        if (plan.assigneeChanged) {
          await emitWebhookEvent(d1, keyring, env, {
            organizationId: principal.organizationId,
            event: "ticket.assigned",
            payload: {
              ticketId: plan.row.id,
              ticketNumber: plan.row.number,
              assignedUserId: plan.nextAssignedUserId,
            },
            selfHosts: ctx.selfHosts,
            waitUntil: ctx.waitUntil,
            nowMs,
          });
        }
      }
    }
  }

  if (input.addTagId || input.removeTagId) {
    for (const plan of updatedStates) {
      await safeRefreshTicketSearchDocument(
        d1,
        keyring,
        env,
        principal.organizationId,
        plan.row.id,
      );
    }
  }

  return {
    updatedIds,
    skippedIds,
    updatedCount: updatedIds.length,
  };
}

/**
 * Attaches a tag (by `tagId` or auto-creating by normalized `name`) to an in-scope ticket
 * and refreshes its FTS5 search index.
 */
export async function addTicketTag(
  d1: D1Database,
  keyring: Keyring,
  env: TicketRepoEnv,
  principal: Principal,
  ticketId: string,
  input: { readonly tagId?: string; readonly name?: string; readonly color?: string },
  ctx: TicketMutationContext,
): Promise<CustomerTagSummary> {
  const nowMs = ctx.nowMs ?? Date.now();
  await loadScopedTicketRow(d1, principal, ticketId);

  let tag: CustomerTagSummary | null = null;
  if (input.tagId) {
    tag =
      (await d1
        .prepare("SELECT id, name, color FROM tags WHERE organization_id = ? AND id = ? LIMIT 1")
        .bind(principal.organizationId, input.tagId)
        .first<CustomerTagSummary>()) ?? null;
    if (!tag) {
      throw new NotFoundError("Tag not found.");
    }
  } else if (input.name) {
    const normalized = normalizeTagName(input.name);
    if (normalized.length === 0 || normalized.length > 64) {
      throw new ValidationError("Tag name must be between 1 and 64 characters.");
    }
    const newId = generateId(ID_PREFIXES.tag);
    const color = input.color ?? "#696569";
    try {
      await d1
        .prepare(
          `INSERT INTO tags (id, organization_id, name, color, created_at)
           VALUES (?, ?, ?, ?, ?)
           ON CONFLICT(organization_id, name) DO NOTHING`,
        )
        .bind(newId, principal.organizationId, normalized, color, nowMs)
        .run();
    } catch (err: unknown) {
      if (!isUniqueConstraintError(err)) {
        throw err;
      }
    }
    tag =
      (await d1
        .prepare("SELECT id, name, color FROM tags WHERE organization_id = ? AND name = ? LIMIT 1")
        .bind(principal.organizationId, normalized)
        .first<CustomerTagSummary>()) ?? null;
    if (!tag) {
      throw new NotFoundError("Tag could not be resolved.");
    }
  } else {
    throw new ValidationError("Either tagId or name is required.");
  }

  await d1.batch([
    d1
      .prepare(
        `INSERT INTO ticket_tags (organization_id, ticket_id, tag_id)
         VALUES (?, ?, ?)
         ON CONFLICT(ticket_id, tag_id) DO NOTHING`,
      )
      .bind(principal.organizationId, ticketId, tag.id),
    buildActivityLogStatement(d1, {
      organizationId: principal.organizationId,
      ticketId,
      actorUserId: principal.userId,
      actorType: resolveActorType(principal),
      actorLabel: resolveActorLabel(principal, ctx.session),
      eventType: "ticket.tag_added",
      entityType: "ticket",
      entityId: ticketId,
      metadata: { tagId: tag.id },
      requestId: ctx.requestId,
      createdAt: nowMs,
    }).statement,
  ]);

  await safeRefreshTicketSearchDocument(d1, keyring, env, principal.organizationId, ticketId);
  return tag;
}

/**
 * Detaches a tag from an in-scope ticket and refreshes its FTS5 search index.
 */
export async function removeTicketTag(
  d1: D1Database,
  keyring: Keyring,
  env: TicketRepoEnv,
  principal: Principal,
  ticketId: string,
  tagId: string,
  ctx: TicketMutationContext,
): Promise<{ readonly ticketId: string; readonly tagId: string }> {
  const nowMs = ctx.nowMs ?? Date.now();
  await loadScopedTicketRow(d1, principal, ticketId);

  const res = await d1
    .prepare(
      `DELETE FROM ticket_tags
       WHERE organization_id = ? AND ticket_id = ? AND tag_id = ?`,
    )
    .bind(principal.organizationId, ticketId, tagId)
    .run();

  if (getChangedRowCount(res) > 0) {
    await recordActivity(d1, {
      organizationId: principal.organizationId,
      ticketId,
      actorUserId: principal.userId,
      actorType: resolveActorType(principal),
      actorLabel: resolveActorLabel(principal, ctx.session),
      eventType: "ticket.tag_removed",
      entityType: "ticket",
      entityId: ticketId,
      metadata: { tagId },
      requestId: ctx.requestId,
      createdAt: nowMs,
    });
    await safeRefreshTicketSearchDocument(d1, keyring, env, principal.organizationId, ticketId);
  }

  return { ticketId, tagId };
}
