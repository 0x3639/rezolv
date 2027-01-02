// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { decryptRow, resolveSearchEncryptionMode, type Keyring } from "../crypto";
import { getChangedRowCount } from "../db/d1-helpers";
import { camelRow, type DbRow } from "../db/rows";
import { sanitizeLogPayload } from "../security";
import { applyAutomations, emitWebhookEvent } from "../services/primitives";
import {
  automationRulesQuery,
  type PreloadedAutomationContext,
} from "../services/primitives/automation-apply";
import {
  insertRows,
  query,
  queryAll,
  TICKET_UNCHANGED,
  TicketRows,
  type SqlCondition,
  type SqlValue,
} from "../services/primitives/batch";
import {
  activeMembersQuery,
  DEFAULT_TAG_COLOR,
  ensureTag,
  tagsQuery,
  teamsQuery,
  type TagRef,
} from "../services/primitives/references";
import {
  computeContextSlaTargets,
  computeStatusTimestamps,
  planSnooze,
  planStatusChange,
  planWake,
} from "../services/primitives/sla-targets";
import { deriveTicketEvents, ticketEvent } from "../services/primitives/webhook-emit";
import {
  AppError,
  ConflictError,
  ERROR_CODES,
  NotFoundError,
  ValidationError,
} from "../shared/errors";
import { generateId, ID_PREFIXES } from "../shared/ids";
import type {
  BodyFormat,
  MessageAuthorType,
  MessageDeliveryStatus,
  MessageKind,
  PaginatedResponse,
  Principal,
  SlaKind,
  SlaState,
  TicketPriority,
  TicketStatus,
} from "../shared/types";
import {
  findOrCreateCustomerByEmail,
  type CustomerRecord,
  type CustomerTagSummary,
} from "./customers";
import { emailIndexCandidates, safeRefreshTicketSearchDocument } from "./search";
import {
  assertInboxAllowedOrNotFound,
  buildCustomerInboxClause,
  buildDraftFleRowId,
  buildTicketInboxClause,
  clampPaginationLimit,
  buildKeysetClause,
  buildKeysetPage,
  decodeKeysetCursor,
  formatNormalizedSearch,
  normalizeTagName,
  type SqlClause,
} from "./shared";
import {
  buildMessagePreview,
  buildOutboundJob,
  buildThreadHeaders,
  normalizeMessageBody,
  type MessageBodyInput,
  type OutboundMail,
} from "./ticket-messages";
import {
  addActivity,
  addAssignment,
  commitTicketWrite,
  describeChange,
  parseWriteContext,
  planTicketChange,
  retryOnRace,
  runAfterCommit,
  sealFields,
  sealTicket,
  startOperation,
  versionConflict,
  writeContextQueries,
  type TicketChange,
  type TicketMutationContext,
  type TicketOperation,
  type TicketRepoEnv,
  type WriteContext,
} from "./ticket-write";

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
const MAX_MESSAGES_PER_TICKET_DETAIL = 200;
const MAX_ATTACHMENTS_PER_TICKET_DETAIL = 1_000;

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

/** A ticket in a list, with what the list shows about its customer. */
export interface TicketListItem extends TicketRecord {
  readonly customerName: string | null;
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

export interface CreateTicketInput extends MessageBodyInput {
  readonly customerId?: string;
  readonly customerEmail?: string;
  readonly customerName?: string;
  readonly inboxId?: string | null;
  readonly subject: string;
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

export interface AddTicketMessageInput extends MessageBodyInput {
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

type TicketRow = DbRow<TicketRecord>;
type MessageRow = DbRow<MessageRecord>;

const TICKET_COLUMNS = `
  t.id, t.organization_id, t.number, t.customer_id, t.inbox_id,
  t.subject, t.status, t.priority, t.assigned_user_id, t.assigned_team_id,
  t.last_message_preview, t.enc_key_version,
  t.message_count, t.last_customer_reply_at, t.last_agent_reply_at,
  t.last_reply_at, t.waiting_since, t.resolved_at, t.closed_at,
  t.version, t.sla_policy_id, t.first_response_due_at, t.resolution_due_at,
  t.first_response_at, t.next_sla_due_at, t.next_sla_kind, t.sla_state,
  t.sla_breach_notified_at, t.snoozed_until, t.snooze_started_at,
  t.snooze_reason, t.snoozed_total_ms, t.created_at, t.updated_at
`;

const MESSAGE_COLUMNS = `
  m.id, m.organization_id, m.ticket_id, m.author_type, m.author_user_id,
  m.author_customer_id, m.kind, m.body_format, m.body_text, m.body_html,
  m.enc_key_version, m.provider_message_id, m.client_message_id,
  m.rfc_message_id, m.delivery_status, m.created_at
`;

async function toTicket(keyring: Keyring, row: TicketRow): Promise<TicketRecord> {
  return camelRow(
    await decryptRow(keyring, "tickets", row, ["subject", "last_message_preview", "snooze_reason"]),
  );
}

async function toMessage(keyring: Keyring, row: MessageRow): Promise<MessageRecord> {
  return camelRow(await decryptRow(keyring, "messages", row, ["body_text", "body_html"]));
}

type TicketListRow = TicketRow & { readonly customer_name: string | null };

async function toListItem(
  keyring: Keyring,
  { customer_name, ...row }: TicketListRow,
): Promise<TicketListItem> {
  const [ticket, customer] = await Promise.all([
    toTicket(keyring, row),
    decryptRow(keyring, "customers", { name: customer_name }, ["name"], {
      organizationId: row.organization_id,
      rowId: row.customer_id,
    }),
  ]);
  return { ...ticket, customerName: customer.name };
}

/**
 * Selects tickets for a list, with the name of the customer each one belongs to. The names are looked
 * up for the tickets of the page only, not for every ticket that matches.
 */
function ticketListQuery(
  d1: D1Database,
  conditions: string,
  params: readonly SqlValue[],
  { updatedAt = "t.updated_at", index = "" } = {},
) {
  return query<TicketListRow>(
    d1,
    `SELECT ${TICKET_COLUMNS}, c.name AS customer_name
     FROM (
       SELECT ${TICKET_COLUMNS}
       FROM tickets t ${index}
       WHERE ${conditions}
       ORDER BY ${updatedAt} DESC, t.id DESC
       LIMIT ?
     ) t
     LEFT JOIN customers c ON c.id = t.customer_id AND c.organization_id = t.organization_id
     ORDER BY t.updated_at DESC, t.id DESC`,
    ...params,
  );
}

/** Queues of a few active tickets among many. */
const ACTIVE_QUEUES: ReadonlySet<TicketQueue> = new Set(["overdue", "due_soon", "unassigned"]);

/**
 * How to find the tickets of a list. SQLite has no statistics, and left to itself would walk all
 * tickets in list order to find the few that match, or read the closed ones too.
 */
function ticketListPlan(queue: TicketQueue, options: ListTicketsOptions) {
  if (queue === "mine" || options.assignedUserId || options.customerId) {
    return { updatedAt: "+t.updated_at" };
  }
  return ACTIVE_QUEUES.has(queue) ? { index: "INDEXED BY tickets_org_status_updated_idx" } : {};
}

/** Selects those of the given tickets the principal may see. */
function scopedTicketsQuery(d1: D1Database, principal: Principal, ticketIds: readonly string[]) {
  const inboxClause = buildTicketInboxClause(principal, "t");
  return query<TicketRow>(
    d1,
    `SELECT ${TICKET_COLUMNS}
     FROM tickets t
     WHERE +t.organization_id = ?
       AND t.id IN (SELECT value FROM json_each(?))
       AND ${inboxClause.sql}`,
    principal.organizationId,
    JSON.stringify(ticketIds),
    ...inboxClause.params,
  );
}

async function requireTicket(
  keyring: Keyring,
  principal: Principal,
  row: TicketRow | undefined,
): Promise<TicketRecord> {
  if (!row) {
    throw new NotFoundError("Ticket not found.");
  }
  assertInboxAllowedOrNotFound(principal, row.inbox_id, "Ticket not found.");
  return toTicket(keyring, row);
}

function assertVersion(ticket: TicketRecord, expectedVersion: number | undefined): void {
  if (expectedVersion !== undefined && expectedVersion !== ticket.version) {
    throw versionConflict({ expectedVersion, currentVersion: ticket.version });
  }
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
  const clauses = TICKET_QUEUES.map((queue) =>
    buildTicketQueueClause(queue, principal, nowMs, "t"),
  );
  const counts = TICKET_QUEUES.map(
    (queue, i) => `COALESCE(SUM(CASE WHEN ${clauses[i]!.sql} THEN 1 ELSE 0 END), 0) AS "${queue}"`,
  );
  const row = await query(
    d1,
    `SELECT ${counts.join(", ")}
     FROM tickets t
     WHERE t.organization_id = ? AND ${inboxClause.sql}`,
    ...clauses.flatMap((clause) => clause.params),
    principal.organizationId,
    ...inboxClause.params,
  ).first<TicketQueueCounts>();
  return row!;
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
): Promise<PaginatedResponse<TicketListItem>> {
  const limit = clampPaginationLimit(options.limit, 30, 50);
  const queue = options.queue ?? "all";
  const plan = ticketListPlan(queue, options);
  const clauses: SqlCondition[] = [
    { sql: "t.organization_id = ?", params: [principal.organizationId] },
    // Filtering by an inbox outside this scope yields an empty list; it never leaks existence.
    buildTicketInboxClause(principal, "t"),
    buildTicketQueueClause(queue, principal, options.nowMs ?? Date.now(), "t"),
    buildKeysetClause(
      decodeKeysetCursor(options.cursor),
      `${plan.updatedAt ?? "t.updated_at"}, t.id`,
    ),
  ];
  const addFilter = (sql: string, value: string | undefined) => {
    if (value) {
      clauses.push({ sql, params: [value] });
    }
  };
  addFilter("t.status = ?", options.status);
  addFilter("t.priority = ?", options.priority);
  addFilter("t.inbox_id = ?", options.inboxId);
  addFilter("t.assigned_user_id = ?", options.assignedUserId);
  addFilter("t.assigned_team_id = ?", options.assignedTeamId);
  addFilter("t.customer_id = ?", options.customerId);
  addFilter(
    `EXISTS (
      SELECT 1 FROM ticket_tags tt
      WHERE tt.organization_id = t.organization_id AND tt.ticket_id = t.id AND tt.tag_id = ?
    )`,
    options.tagId,
  );

  const { results } = await ticketListQuery(
    d1,
    clauses.map((clause) => clause.sql).join(" AND "),
    [...clauses.flatMap((clause) => clause.params), limit + 1],
    plan,
  ).all<TicketListRow>();
  const { rows, ...page } = buildKeysetPage(results, limit, (row) => ({
    sortKey: row.updated_at,
    id: row.id,
  }));
  return { items: await Promise.all(rows.map((row) => toListItem(keyring, row))), ...page };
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
): Promise<TicketListItem[]> {
  if (ticketIds.length === 0) {
    return [];
  }
  const uniqueIds = [...new Set(ticketIds)].slice(0, 100);
  const inboxClause = buildTicketInboxClause(principal, "t");
  const { results } = await ticketListQuery(
    d1,
    `+t.organization_id = ? AND t.id IN (SELECT value FROM json_each(?)) AND ${inboxClause.sql}`,
    [principal.organizationId, JSON.stringify(uniqueIds), ...inboxClause.params, 100],
  ).all<TicketListRow>();
  const items = await Promise.all(results.map((row) => toListItem(keyring, row)));
  const byId = new Map(items.map((item) => [item.id, item]));
  return uniqueIds.flatMap((id) => byId.get(id) ?? []);
}

/**
 * Loads full decrypted ticket detail in one round trip, returning `404` when out of
 * `organization_id` or `InboxLattice` scope. `messages` holds the newest 200 in chronological order;
 * `before` (a message id) pages back to the 200 preceding it. Attachments are those of the returned
 * messages, plus, on the first page, uploads not sent yet.
 */
export async function getTicketDetail(
  d1: D1Database,
  keyring: Keyring,
  principal: Principal,
  ticketId: string,
  options: { readonly before?: string } = {},
): Promise<TicketDetail> {
  const { organizationId, userId } = principal;
  const messagePage = {
    sql: `
      FROM messages m
      WHERE m.organization_id = ? AND m.ticket_id = ?
      ${
        options.before
          ? `AND (m.created_at, m.id) < (
               SELECT created_at, id FROM messages
               WHERE organization_id = ? AND ticket_id = ? AND id = ?
             )`
          : ""
      }
      ORDER BY m.created_at DESC, m.id DESC
      LIMIT ${MAX_MESSAGES_PER_TICKET_DETAIL}`,
    params: [
      organizationId,
      ticketId,
      ...(options.before ? [organizationId, ticketId, options.before] : []),
    ],
  };
  const rows = await queryAll(d1, {
    tickets: scopedTicketsQuery(d1, principal, [ticketId]),
    customers: query<DbRow<CustomerRecord>>(
      d1,
      `SELECT id, organization_id, name, email, company, phone, notes,
              enc_key_version, last_contacted_at, created_at, updated_at
       FROM customers
       WHERE organization_id = ? AND id = (SELECT customer_id FROM tickets WHERE id = ?)`,
      organizationId,
      ticketId,
    ),
    messages: query<MessageRow>(
      d1,
      `SELECT ${MESSAGE_COLUMNS} ${messagePage.sql}`,
      ...messagePage.params,
    ),
    attachments: query<DbRow<TicketAttachmentSummary>>(
      d1,
      `SELECT id, ticket_id, message_id, filename, content_type, size, checksum, created_at
       FROM attachments
       WHERE organization_id = ? AND ticket_id = ?
         AND (message_id IN (SELECT id FROM (SELECT m.id ${messagePage.sql}))
              ${options.before ? "" : "OR message_id IS NULL"})
       ORDER BY created_at DESC, id DESC
       LIMIT ${MAX_ATTACHMENTS_PER_TICKET_DETAIL}`,
      organizationId,
      ticketId,
      ...messagePage.params,
    ),
    tags: query<CustomerTagSummary>(
      d1,
      `SELECT t.id, t.name, t.color
       FROM ticket_tags tt
       INNER JOIN tags t ON t.id = tt.tag_id
       WHERE +tt.organization_id = ? AND tt.ticket_id = ?
       ORDER BY t.name ASC
       LIMIT 100`,
      organizationId,
      ticketId,
    ),
    drafts: query<DbRow<TicketDraftRecord>>(
      d1,
      `SELECT ticket_id, user_id, kind, body_format, body, revision, updated_at
       FROM ticket_drafts
       WHERE organization_id = ? AND ticket_id = ? AND user_id = ?
       LIMIT 1`,
      organizationId,
      ticketId,
      userId,
    ),
  });

  const ticket = await requireTicket(keyring, principal, rows.tickets[0]);
  const [customerRow] = rows.customers;
  const [draftRow] = rows.drafts;
  if (!customerRow) {
    throw new NotFoundError("Ticket customer not found.");
  }
  const [customer, messages, draft] = await Promise.all([
    decryptRow(keyring, "customers", customerRow, ["name", "email", "phone", "notes"]),
    Promise.all(rows.messages.map((row) => toMessage(keyring, row))),
    draftRow
      ? decryptRow(keyring, "ticket_drafts", draftRow, ["body"], {
          organizationId,
          rowId: buildDraftFleRowId(ticketId, userId),
        })
      : null,
  ]);
  return {
    ticket,
    customer: camelRow(customer),
    messages: messages.reverse(),
    attachments: rows.attachments.map((row) => camelRow(row)).reverse(),
    tags: rows.tags,
    draft: draft && camelRow(draft),
  };
}

function validateSubject(raw: string): string {
  const subject = raw.trim();
  if (subject.length === 0 || subject.length > 500) {
    throw new ValidationError("Ticket subject must be between 1 and 500 characters.");
  }
  return subject;
}

interface AssigneeInput {
  readonly assignedUserId?: string | null;
  readonly assignedTeamId?: string | null;
}

function assigneeQueries(op: TicketOperation, { assignedUserId, assignedTeamId }: AssigneeInput) {
  return {
    members: activeMembersQuery(op.d1, op.organizationId, assignedUserId ? [assignedUserId] : []),
    teams: teamsQuery(op.d1, op.organizationId, assignedTeamId ? [assignedTeamId] : []),
  };
}

/** Checks the assignees a write newly sets against the rows of `assigneeQueries`. */
function assertAssignable(
  { assignedUserId, assignedTeamId }: AssigneeInput,
  found: { readonly members: readonly unknown[]; readonly teams: readonly unknown[] },
): void {
  if (assignedUserId && found.members.length === 0) {
    throw new ValidationError("Assigned user is not an active member of this organization.");
  }
  if (assignedTeamId && found.teams.length === 0) {
    throw new ValidationError("Assigned team does not exist in this organization.");
  }
}

/** The requested active inbox, or by default the best one, among those the principal may use. */
function inboxQuery(op: TicketOperation, requestedId: string | null) {
  const { inboxes } = op.principal;
  const allowedIds = inboxes.kind === "all" ? null : JSON.stringify(inboxes.inboxIds);
  return query<{ id: string; email_address: string }>(
    op.d1,
    `SELECT id, email_address
     FROM inboxes
     WHERE organization_id = ?
       AND disabled_at IS NULL
       AND id = COALESCE(?, id)
       AND (? IS NULL OR id IN (SELECT value FROM json_each(?)))
     ORDER BY is_default DESC, created_at ASC
     LIMIT 1`,
    op.organizationId,
    requestedId,
    allowedIds,
    allowedIds,
  );
}

interface TicketCustomerRow {
  readonly id: string;
  readonly email: string;
  readonly is_visible: number;
}

/** SQL for the id of the customer owning an email address; any identity beats a primary address. */
async function emailOwnerSql(
  { keyring, organizationId }: TicketOperation,
  email: string,
): Promise<SqlCondition> {
  const indexes = await emailIndexCandidates(keyring, organizationId, email);
  return {
    sql: `COALESCE(
      (SELECT customer_id FROM customer_identities
       WHERE organization_id = ? AND address_blind_idx IN (SELECT value FROM json_each(?))
       LIMIT 1),
      (SELECT id FROM customers
       WHERE organization_id = ? AND primary_email_blind_idx IN (SELECT value FROM json_each(?))
       LIMIT 1)
    )`,
    params: [organizationId, indexes.identities, organizationId, indexes.customers],
  };
}

/** The customer a new ticket names by id or by any of their email addresses. */
async function ticketCustomerQuery(op: TicketOperation, input: CreateTicketInput) {
  const customerId = input.customerId
    ? { sql: "?", params: [input.customerId] }
    : await emailOwnerSql(op, input.customerEmail ?? "");
  const visibility = buildCustomerInboxClause(op.principal, "c");
  return query<TicketCustomerRow>(
    op.d1,
    `SELECT c.id, c.email, ${visibility.sql} AS is_visible
     FROM customers c
     WHERE c.organization_id = ? AND c.id = ${customerId.sql}`,
    ...visibility.params,
    op.organizationId,
    ...customerId.params,
  );
}

/** Decrypts the address mail to a ticket's customer goes to. */
async function decryptCustomerEmail(
  { keyring, organizationId }: TicketOperation,
  row: { readonly id: string; readonly email: string },
): Promise<string> {
  return (await decryptRow(keyring, "customers", row, ["email"], { organizationId })).email;
}

/** A message row ready for `messages`, including the derived `normalized_search`. */
async function sealMessage(op: TicketOperation, message: MessageRecord): Promise<object> {
  const searchMode = resolveSearchEncryptionMode(op.ctx.env?.SEARCH_ENCRYPTION_MODE);
  return {
    ...(await sealFields(
      op.keyring,
      { organizationId: op.organizationId, tableName: "messages", rowId: message.id },
      message,
      ["bodyText", "bodyHtml"],
    )),
    normalizedSearch: formatNormalizedSearch(searchMode, [message.bodyText]),
  };
}

/** Hands a committed job to the mail queue; if that fails, cron picks the job up from D1. */
function dispatchOutboundJob(op: TicketOperation, job: { readonly id: string } | null): void {
  const queue = op.ctx.env?.OUTBOUND_MAIL_QUEUE;
  if (job && queue && op.ctx.waitUntil) {
    const { organizationId } = op;
    void runAfterCommit(
      op,
      "outbound_mail_queue_dispatch_failed",
      queue.send({ jobId: job.id, organizationId, generation: 1 }),
    );
  }
}

async function refreshSearch(op: TicketOperation, ...ticketIds: readonly string[]): Promise<void> {
  const { d1, keyring, organizationId, ctx } = op;
  await runAfterCommit(
    op,
    "ticket_search_refresh_failed",
    safeRefreshTicketSearchDocument(d1, keyring, ctx.env ?? {}, organizationId, ...ticketIds),
  );
}

interface NewTicket {
  readonly ticket: TicketRecord;
  readonly message: MessageRecord | null;
  readonly tags: readonly TagRef[];
  /** Addresses for mailing the message to the customer, or `null` if it is not to be sent. */
  readonly mail: Pick<OutboundMail, "inboxEmail" | "customerEmail"> | null;
}

/** Takes the next ticket number for good, whatever anybody else is creating at the same time. */
async function reserveTicketNumber({ d1, organizationId, nowMs }: TicketOperation) {
  const row = await query(
    d1,
    `UPDATE organizations
     SET next_ticket_number = next_ticket_number + 1, updated_at = ?
     WHERE id = ?
     RETURNING next_ticket_number - 1 AS number`,
    nowMs,
    organizationId,
  ).first<{ number: number }>();
  if (!row) {
    throw new NotFoundError("Organization not found.");
  }
  return row.number;
}

/**
 * Writes a planned ticket and everything that belongs to it in one atomic batch. Returns `null`,
 * with nothing written, if its number was neither reserved nor still the next one.
 */
async function insertNewTicket(
  op: TicketOperation,
  context: WriteContext,
  { ticket, message, tags, mail }: NewTicket,
  isNumberReserved: boolean,
) {
  const { d1, organizationId, nowMs } = op;
  const rows = new TicketRows();
  if (message) {
    rows.add("messages", ticket, await sealMessage(op, message));
  }
  const job =
    message && mail
      ? await buildOutboundJob(
          op.keyring,
          {
            ...mail,
            ticket,
            messageId: message.id,
            body: message,
            includeCsatPrompt: ticket.status === "resolved" && context.satisfactionEnabled,
            replyTokenSetting: op.ctx.env?.OUTBOUND_REPLY_TOKEN,
          },
          nowMs,
        )
      : null;
  if (job) {
    rows.add("outbound_mail_jobs", ticket, job);
  }
  for (const tag of tags) {
    rows.add("ticket_tags", ticket, { organizationId, ticketId: ticket.id, tagId: tag.id });
  }
  if (ticket.assignedUserId) {
    addAssignment(op, rows, ticket, ticket);
  }
  const { number, status, priority, inboxId } = ticket;
  const summary = { status, priority, inboxId };
  addActivity(op, rows, ticket, "ticket.created", { ticketNumber: number, ...summary });

  const stored = await sealTicket(op, ticket.id, ticket, [
    ticket.subject,
    ticket.lastMessagePreview,
    ...tags.map((tag) => tag.name),
  ]);
  const isCreated = "EXISTS (SELECT 1 FROM tickets WHERE id = ?)";
  const applied = await commitTicketWrite(op, context, {
    claims: [
      insertRows(d1, "tickets", [stored], {
        guard: {
          sql: `EXISTS (
            SELECT 1 FROM organizations
            WHERE id = ? AND next_ticket_number ${isNumberReserved ? ">" : "="} ?
          )`,
          params: [organizationId, number],
        },
        suffix: "RETURNING id",
      }),
    ],
    rows,
    guard: { sql: isCreated, params: [ticket.id] },
    statements: [
      query(
        d1,
        `UPDATE organizations
         SET next_ticket_number = MAX(next_ticket_number, ? + 1), updated_at = ?
         WHERE id = ? AND ${isCreated}`,
        number,
        nowMs,
        organizationId,
        ticket.id,
      ),
      query(
        d1,
        `UPDATE customers
         SET last_contacted_at = MAX(COALESCE(last_contacted_at, 0), ?), updated_at = ?
         WHERE organization_id = ? AND id = ? AND ${isCreated}`,
        nowMs,
        nowMs,
        organizationId,
        ticket.customerId,
        ticket.id,
      ),
    ],
    events: [ticketEvent(ticket, "ticket.created", summary)],
  });
  return applied.has(ticket.id) ? { ticket, job, storedSubject: stored.subject } : null;
}

/** Runs the workspace's rules on a new ticket; the ticket exists, so their failure is only logged. */
async function automateNewTicket(
  op: TicketOperation,
  ticket: TicketRecord,
  storedSubject: string,
  preloaded: PreloadedAutomationContext,
): Promise<TicketRecord> {
  try {
    const result = await applyAutomations(op.d1, op.keyring, {
      organizationId: op.organizationId,
      eventKey: `ticket.created:${ticket.id}`,
      ticket: { ...ticket, subject: storedSubject },
      nowMs: op.nowMs,
      env: op.ctx.env,
      selfHosts: op.ctx.selfHosts,
      waitUntil: op.ctx.waitUntil,
      requestId: op.ctx.requestId,
      preloaded,
    });
    return { ...result.ticket, subject: ticket.subject };
  } catch (err: unknown) {
    console.error(
      sanitizeLogPayload({
        event: "ticket_create_automations_failed",
        organizationId: op.organizationId,
        ticketId: ticket.id,
        error: err,
      }),
    );
    return ticket;
  }
}

/**
 * Creates a ticket, with its optional first message and outbound mail job, in one atomic batch:
 * number allocation, SLA targets, tags, assignment, webhooks and activity included. Automations run
 * on the committed ticket; they and the search index can no longer fail the request.
 */
export async function createTicket(
  d1: D1Database,
  keyring: Keyring,
  env: TicketRepoEnv,
  principal: Principal,
  input: CreateTicketInput,
  ctx: TicketMutationContext,
): Promise<{ readonly ticket: TicketRecord; readonly message: MessageRecord | null }> {
  const op = startOperation(d1, keyring, principal, { ...ctx, env });
  const { organizationId, nowMs } = op;
  const subject = validateSubject(input.subject);
  if (!input.customerId && !input.customerEmail) {
    throw new ValidationError("Either customerId or customerEmail is required.");
  }
  const hasBody = [input.body, input.bodyText, input.bodyHtml].some((text) => text?.trim());
  const body = hasBody ? normalizeMessageBody(input) : null;

  const tagIds = [...new Set(input.tagIds)].slice(0, 20);
  const rows = await queryAll(d1, {
    organizations: query<{ next_ticket_number: number }>(
      d1,
      "SELECT next_ticket_number FROM organizations WHERE id = ?",
      organizationId,
    ),
    inboxes: inboxQuery(op, input.inboxId ?? null),
    customers: await ticketCustomerQuery(op, input),
    tags: tagsQuery(d1, organizationId, tagIds),
    rules: automationRulesQuery(d1, organizationId),
    ...assigneeQueries(op, input),
    ...writeContextQueries(op),
  });
  const context = parseWriteContext(organizationId, rows);
  const [organization] = rows.organizations;
  const [inbox] = rows.inboxes;
  if (!organization) {
    throw new NotFoundError("Organization not found.");
  }
  if (!inbox && (input.inboxId || principal.inboxes.kind === "restricted")) {
    throw new NotFoundError(input.inboxId ? "Inbox not found." : "No accessible inbox found.");
  }
  assertAssignable(input, rows);
  const [existingCustomer] = rows.customers;
  // M2: a restricted API key must not learn of, or attach to, customers outside its inboxes.
  if (existingCustomer ? !existingCustomer.is_visible : input.customerId) {
    throw new NotFoundError("Customer not found.");
  }
  const tags = rows.tags.filter((tag) => tagIds.includes(tag.id));

  const authorType = input.authorType ?? "agent";
  const kind = input.kind ?? "message";
  const isMessage = body !== null && kind === "message";
  const isAgentReply = isMessage && authorType === "agent";
  const status = input.status ?? (isAgentReply ? "waiting_customer" : "open");
  const sendsMail = isAgentReply && input.sendEmail !== false && inbox !== undefined;

  const customer = existingCustomer
    ? {
        id: existingCustomer.id,
        email: sendsMail ? await decryptCustomerEmail(op, existingCustomer) : "",
      }
    : (
        await findOrCreateCustomerByEmail(d1, keyring, env, {
          organizationId,
          email: input.customerEmail ?? "",
          name: input.customerName,
          source: "manual",
          nowMs,
        })
      ).customer;

  const draft: TicketRecord = {
    id: generateId(ID_PREFIXES.ticket),
    organizationId,
    number: organization.next_ticket_number,
    customerId: customer.id,
    inboxId: inbox?.id ?? null,
    subject,
    status,
    priority: input.priority ?? "normal",
    assignedUserId: input.assignedUserId ?? null,
    assignedTeamId: input.assignedTeamId ?? null,
    // Internal notes stay out of everything shown outside the conversation.
    lastMessagePreview: isMessage ? buildMessagePreview(body.bodyText) : null,
    encKeyVersion: keyring.activeKeyId,
    messageCount: body ? 1 : 0,
    lastCustomerReplyAt: isMessage && authorType === "customer" ? nowMs : null,
    lastAgentReplyAt: isAgentReply ? nowMs : null,
    lastReplyAt: isMessage ? nowMs : null,
    ...computeStatusTimestamps(
      { status: "open", resolvedAt: null, closedAt: null, waitingSince: null },
      status,
      nowMs,
    ),
    version: 1,
    slaPolicyId: null,
    firstResponseDueAt: null,
    resolutionDueAt: null,
    firstResponseAt: isAgentReply ? nowMs : null,
    nextSlaDueAt: null,
    nextSlaKind: null,
    slaState: "none",
    slaBreachNotifiedAt: null,
    snoozedUntil: null,
    snoozeStartedAt: null,
    snoozeReason: null,
    snoozedTotalMs: 0,
    createdAt: nowMs,
    updatedAt: nowMs,
  };
  const planned = { ...draft, ...computeContextSlaTargets(context.sla, draft, nowMs) };
  const message: MessageRecord | null = body && {
    id: generateId(ID_PREFIXES.message),
    organizationId,
    ticketId: planned.id,
    authorType,
    authorUserId: authorType === "agent" ? principal.userId : null,
    authorCustomerId: authorType === "customer" ? customer.id : null,
    kind,
    ...body,
    encKeyVersion: keyring.activeKeyId,
    providerMessageId: null,
    clientMessageId: null,
    rfcMessageId: null,
    deliveryStatus: sendsMail ? "queued" : "received",
    createdAt: nowMs,
  };

  const plan: NewTicket = {
    ticket: planned,
    message,
    tags,
    mail: sendsMail ? { inboxEmail: inbox.email_address, customerEmail: customer.email } : null,
  };
  let created = await insertNewTicket(op, context, plan, false);
  if (!created) {
    // Another ticket took the number read above. Only then is it worth a round trip to reserve one.
    const number = await reserveTicketNumber(op);
    created = await insertNewTicket(op, context, { ...plan, ticket: { ...planned, number } }, true);
  }
  if (!created) {
    throw new ConflictError(ERROR_CODES.CONFLICT, "The ticket could not be created. Try again.");
  }
  const { ticket, job, storedSubject } = created;

  dispatchOutboundJob(op, job);
  const finalTicket = await automateNewTicket(op, ticket, storedSubject, {
    ...context,
    rules: rows.rules,
  });
  await refreshSearch(op, ticket.id);
  return { ticket: finalTicket, message };
}

/** Rows and webhook events shared by every way of changing an existing ticket. */
function recordChange(
  op: TicketOperation,
  rows: TicketRows,
  change: TicketChange,
  eventType: string,
): void {
  if (change.after.assignedUserId !== change.before.assignedUserId) {
    addAssignment(op, rows, change.before, change.after);
  }
  addActivity(op, rows, change.before, eventType, describeChange(change));
}

/**
 * Updates mutable ticket properties with optimistic locking (a stale `version` yields
 * `409 ticket_version_conflict`), canonical `planStatusChange`, and SLA refresh.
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
  const op = startOperation(d1, keyring, principal, { ...ctx, env });
  const change = await retryOnRace(async () => {
    const found = await queryAll(d1, {
      tickets: scopedTicketsQuery(d1, principal, [ticketId]),
      inboxes: input.inboxId ? inboxQuery(op, input.inboxId) : null,
      ...assigneeQueries(op, input),
      ...writeContextQueries(op),
    });
    const before = await requireTicket(keyring, principal, found.tickets[0]);
    assertVersion(before, input.version);

    const context = parseWriteContext(op.organizationId, found);
    const { status, priority, inboxId, assignedUserId, assignedTeamId } = input;
    const planned = planTicketChange(
      before,
      {
        ...(input.subject !== undefined ? { subject: validateSubject(input.subject) } : {}),
        ...(status !== undefined ? planStatusChange(before, status, op.nowMs) : {}),
        ...(priority !== undefined ? { priority } : {}),
        ...(inboxId !== undefined ? { inboxId } : {}),
        ...(assignedUserId !== undefined ? { assignedUserId } : {}),
        ...(assignedTeamId !== undefined ? { assignedTeamId } : {}),
      },
      context.sla,
      op.nowMs,
    );
    // Values that stay as they are need no check: the inbox or user may have been disabled since.
    assertAssignable(planned.columns, found);
    if (
      "inboxId" in planned.columns &&
      (inboxId ? found.inboxes.length === 0 : principal.inboxes.kind === "restricted")
    ) {
      throw new NotFoundError("Inbox not found.");
    }

    const rows = new TicketRows();
    const isStatusChange = planned.after.status !== before.status;
    recordChange(op, rows, planned, isStatusChange ? "ticket.status_changed" : "ticket.updated");
    const applied = await commitTicketWrite(op, context, {
      rows,
      changes: [planned],
      events: deriveTicketEvents(
        before,
        planned.after,
        "subject" in planned.columns ? ["subject"] : [],
      ),
    });
    return applied.has(ticketId) ? planned : null;
  });
  if ("subject" in change.columns) {
    await refreshSearch(op, ticketId);
  }
  return change.after;
}

/** Commits a change of a ticket's snooze state; `null` if the ticket changed meanwhile. */
async function commitSnoozeChange(
  op: TicketOperation,
  context: WriteContext,
  change: TicketChange,
  eventType: "ticket.snoozed" | "ticket.unsnoozed",
  metadata: Record<string, unknown>,
): Promise<TicketRecord | null> {
  const rows = new TicketRows();
  addActivity(op, rows, change.before, eventType, metadata);
  const applied = await commitTicketWrite(op, context, {
    rows,
    changes: [change],
    events: deriveTicketEvents(change.before, change.after),
  });
  return applied.has(change.before.id) ? change.after : null;
}

/**
 * Orthogonal snooze (`POST /tickets/:id/snooze`):
 * - Validates `now < until <= now + 365d`.
 * - Re-snoozing banks the elapsed pause into `snoozed_total_ms` (Bend 2 `applyWake` +
 *   `applySnooze`), which moves the SLA due dates by as much.
 */
export async function snoozeTicket(
  d1: D1Database,
  keyring: Keyring,
  principal: Principal,
  ticketId: string,
  input: SnoozeTicketInput,
  ctx: TicketMutationContext,
): Promise<TicketRecord> {
  const op = startOperation(d1, keyring, principal, ctx);
  const { until, reason } = input;
  if (
    !Number.isSafeInteger(until) ||
    until <= op.nowMs ||
    until > op.nowMs + MAX_SNOOZE_DURATION_MS
  ) {
    throw new ValidationError("Snooze until timestamp must be in the future and within 365 days.");
  }
  return retryOnRace(async () => {
    const found = await queryAll(d1, {
      tickets: scopedTicketsQuery(d1, principal, [ticketId]),
      ...writeContextQueries(op),
    });
    const before = await requireTicket(keyring, principal, found.tickets[0]);
    if (before.status === "resolved" || before.status === "closed") {
      throw new ValidationError("Cannot snooze a resolved or closed ticket.");
    }
    assertVersion(before, input.version);
    const context = parseWriteContext(op.organizationId, found);
    const change = planTicketChange(
      before,
      {
        ...planSnooze(before, until, op.nowMs),
        ...(reason !== undefined ? { snoozeReason: reason?.trim() || null } : {}),
      },
      null,
      op.nowMs,
    );
    return commitSnoozeChange(op, context, change, "ticket.snoozed", { snoozedUntil: until });
  });
}

/**
 * Atomic wake (`DELETE /tickets/:id/snooze`): banks the elapsed snooze into `snoozed_total_ms` and
 * recomputes the SLA targets from it. A ticket somebody else woke first is returned as it is, so
 * racing wakes log `ticket.unsnoozed` once.
 */
export async function wakeTicket(
  d1: D1Database,
  keyring: Keyring,
  principal: Principal,
  ticketId: string,
  input: WakeTicketInput,
  ctx: TicketMutationContext,
): Promise<{ readonly ticket: TicketRecord; readonly woke: boolean }> {
  const op = startOperation(d1, keyring, principal, ctx);
  return retryOnRace(async () => {
    const found = await queryAll(d1, {
      tickets: scopedTicketsQuery(d1, principal, [ticketId]),
      ...writeContextQueries(op),
    });
    const before = await requireTicket(keyring, principal, found.tickets[0]);
    assertVersion(before, input.version);
    if (before.snoozedUntil === null) {
      return { ticket: before, woke: false };
    }
    const context = parseWriteContext(op.organizationId, found);
    const change = planTicketChange(before, planWake(before, op.nowMs), context.sla, op.nowMs);
    const { snoozedTotalMs } = change.after;
    const ticket = await commitSnoozeChange(op, context, change, "ticket.unsnoozed", {
      snoozedTotalMs,
    });
    return ticket && { ticket, woke: true };
  });
}

/** The ticket's own inbox, customer and mail thread: what it takes to mail a reply. */
function replyMailQueries({ d1, organizationId }: TicketOperation, ticketId: string) {
  return {
    inboxes: query<{ email_address: string }>(
      d1,
      `SELECT email_address FROM inboxes
       WHERE organization_id = ?
         AND id = (SELECT inbox_id FROM tickets WHERE id = ?)
         AND disabled_at IS NULL`,
      organizationId,
      ticketId,
    ),
    customers: query<{ id: string; email: string }>(
      d1,
      `SELECT id, email FROM customers
       WHERE organization_id = ? AND id = (SELECT customer_id FROM tickets WHERE id = ?)`,
      organizationId,
      ticketId,
    ),
    thread: query<{ rfc_message_id: string }>(
      d1,
      `SELECT rfc_message_id FROM messages
       WHERE organization_id = ? AND ticket_id = ? AND rfc_message_id IS NOT NULL
       ORDER BY created_at DESC, id DESC
       LIMIT 10`,
      organizationId,
      ticketId,
    ),
  };
}

interface ClaimableAttachmentRow {
  readonly id: string;
  readonly object_key: string;
  readonly filename: string;
  readonly content_type: string;
  readonly size: number;
  readonly checksum: string;
  readonly enc_key_version: string;
}

/** Uploads of the caller on this ticket that are not part of a message yet. */
function claimableAttachments(
  { organizationId, principal }: TicketOperation,
  ticketId: string,
  attachmentIds: readonly string[],
): SqlCondition {
  return {
    sql: `organization_id = ?
      AND ticket_id = ?
      AND uploaded_by_user_id = ?
      AND message_id IS NULL
      AND cleanup_claimed_at IS NULL
      AND id IN (SELECT value FROM json_each(?))`,
    params: [organizationId, ticketId, principal.userId, JSON.stringify(attachmentIds)],
  };
}

function validateClientMessageId(raw: string | null | undefined): string | null {
  const clientMessageId = raw?.trim() ?? null;
  if (clientMessageId !== null && (clientMessageId.length < 8 || clientMessageId.length > 100)) {
    throw new ValidationError("clientMessageId must be between 8 and 100 characters.");
  }
  return clientMessageId;
}

/**
 * Appends a public agent reply or internal note (`POST /tickets/:id/messages`) in one atomic batch:
 * message, attachment claim, ticket update, outbound mail job, webhooks and activity all apply or
 * none does, so a reply that exists is always a reply that will be mailed.
 * - `clientMessageId` idempotency (`duplicate: true` on replay, whatever `version` says: the first
 *   attempt itself moved it on).
 * - Explicit `bodyFormat` (`plain` kept plain; `html` sanitized via `sanitizeHtml`).
 * - **`internal_note` NEVER mutates `first_response_at`, NEVER transitions status to `waiting_customer`,
 *   and NEVER enqueues `outbound_mail_jobs`.**
 * - A public reply stamps `first_response_at` if unset and moves `open`/`pending` tickets to
 *   `waiting_customer` unless a `status` is given.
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
  const op = startOperation(d1, keyring, principal, { ...ctx, env });
  const { organizationId, nowMs } = op;
  const kind = input.kind ?? "message";
  const isPublicReply = kind === "message";
  const sendsMail = isPublicReply && input.sendEmail !== false;
  const clientMessageId = validateClientMessageId(input.clientMessageId);
  const attachmentIds = [...new Set(input.attachmentIds?.filter((id) => id.trim().length > 0))];
  if (attachmentIds.length > 20) {
    throw new ValidationError("A single message can attach at most 20 files.");
  }
  const claimable = claimableAttachments(op, ticketId, attachmentIds);
  const mailQueries = replyMailQueries(op, ticketId);

  const { job, ...result } = await retryOnRace(async () => {
    const found = await queryAll(d1, {
      tickets: scopedTicketsQuery(d1, principal, [ticketId]),
      duplicates:
        clientMessageId !== null
          ? query<MessageRow>(
              d1,
              `SELECT ${MESSAGE_COLUMNS} FROM messages m
               WHERE m.organization_id = ? AND m.client_message_id = ?`,
              organizationId,
              clientMessageId,
            )
          : null,
      attachments:
        attachmentIds.length > 0
          ? query<ClaimableAttachmentRow>(
              d1,
              `SELECT id, object_key, filename, content_type, size, checksum, enc_key_version
               FROM attachments WHERE ${claimable.sql}`,
              ...claimable.params,
            )
          : null,
      inboxes: sendsMail ? mailQueries.inboxes : null,
      customers: sendsMail ? mailQueries.customers : null,
      thread: sendsMail ? mailQueries.thread : null,
      ...writeContextQueries(op),
    });
    const before = await requireTicket(keyring, principal, found.tickets[0]);
    const [duplicate] = found.duplicates;
    if (duplicate) {
      if (duplicate.ticket_id !== ticketId) {
        throw new ConflictError(
          ERROR_CODES.CONFLICT,
          "clientMessageId was already used on a different ticket.",
        );
      }
      const message = await toMessage(keyring, duplicate);
      return { message, ticket: before, duplicate: true, job: null };
    }
    assertVersion(before, input.version);
    const body = normalizeMessageBody(input);
    const [inbox] = found.inboxes;
    if (sendsMail && !inbox) {
      throw new AppError(
        ERROR_CODES.INVALID_INBOX_ID,
        before.inboxId === null
          ? "Cannot send a public reply because this ticket has no active inbox."
          : "Cannot send a public reply because the ticket inbox is disabled or unavailable.",
        422,
      );
    }
    if (found.attachments.length !== attachmentIds.length) {
      throw new NotFoundError("One or more attachments were not found or already attached.");
    }

    const context = parseWriteContext(organizationId, found);
    const isAwaitingAgent = before.status === "open" || before.status === "pending";
    const nextStatus = input.status ?? (isAwaitingAgent ? "waiting_customer" : before.status);
    const change = planTicketChange(
      before,
      {
        messageCount: before.messageCount + 1,
        ...(isPublicReply
          ? {
              lastMessagePreview: buildMessagePreview(body.bodyText),
              lastAgentReplyAt: nowMs,
              lastReplyAt: nowMs,
              firstResponseAt: before.firstResponseAt ?? nowMs,
              ...planStatusChange(before, nextStatus, nowMs),
            }
          : {}),
      },
      context.sla,
      nowMs,
    );
    const message: MessageRecord = {
      id: generateId(ID_PREFIXES.message),
      organizationId,
      ticketId,
      authorType: "agent",
      authorUserId: principal.userId,
      authorCustomerId: null,
      kind,
      ...body,
      encKeyVersion: keyring.activeKeyId,
      providerMessageId: null,
      clientMessageId,
      rfcMessageId: null,
      deliveryStatus: sendsMail ? "queued" : "received",
      createdAt: nowMs,
    };

    const rows = new TicketRows();
    const [customer] = found.customers;
    const job =
      inbox && customer
        ? await buildOutboundJob(
            keyring,
            {
              ticket: change.after,
              messageId: message.id,
              body,
              inboxEmail: inbox.email_address,
              customerEmail: await decryptCustomerEmail(op, customer),
              subjectPrefix: "Re: ",
              includeCsatPrompt: nextStatus === "resolved" && context.satisfactionEnabled,
              attachments: found.attachments.map(({ id, ...file }) => ({
                attachmentId: id,
                ...camelRow(file),
              })),
              headers: buildThreadHeaders(found.thread.map((row) => row.rfc_message_id)),
              replyTokenSetting: env.OUTBOUND_REPLY_TOKEN,
            },
            nowMs,
          )
        : null;
    if (job) {
      rows.add("outbound_mail_jobs", before, job);
    }
    addActivity(
      op,
      rows,
      before,
      isPublicReply ? "message.sent" : "note.added",
      {
        kind,
        bodyFormat: body.bodyFormat,
        attachmentCount: attachmentIds.length,
        ...describeChange(change),
      },
      message.id,
    );

    // The message row claims the client message id, the attachments and the ticket version at once:
    // everything after it only asks whether it is there.
    const isInserted: SqlCondition = {
      sql: "EXISTS (SELECT 1 FROM messages WHERE id = ?)",
      params: [message.id],
    };
    const claims = [
      insertRows(d1, "messages", [await sealMessage(op, message)], {
        tickets: [before],
        guard:
          attachmentIds.length > 0
            ? {
                sql: `${TICKET_UNCHANGED.sql}
                  AND (SELECT COUNT(*) FROM attachments WHERE ${claimable.sql}) = ?`,
                params: [...claimable.params, attachmentIds.length],
              }
            : TICKET_UNCHANGED,
        suffix: "ON CONFLICT DO NOTHING",
      }),
    ];
    if (attachmentIds.length > 0) {
      claims.push(
        query(
          d1,
          `UPDATE attachments SET message_id = ? WHERE ${claimable.sql} AND ${isInserted.sql}`,
          message.id,
          ...claimable.params,
          ...isInserted.params,
        ),
      );
    }
    const applied = await commitTicketWrite(op, context, {
      claims,
      rows,
      changes: [change],
      events: [
        ticketEvent(before, isPublicReply ? "message.created" : "note.created", {
          messageId: message.id,
          kind,
        }),
        ...deriveTicketEvents(before, change.after),
      ],
      guard: isInserted,
    });
    return applied.has(ticketId) ? { message, ticket: change.after, duplicate: false, job } : null;
  });

  if (!result.duplicate) {
    dispatchOutboundJob(op, job);
    await refreshSearch(op, ticketId);
  }
  return result;
}

/**
 * Canonical bulk ticket update (`POST /api/tickets/bulk` & `POST /api/v1/tickets/bulk`, cap 20),
 * with the same effects per ticket as a single update. References are validated once up front.
 * Tickets out of scope, at another version than expected, or changed meanwhile are skipped.
 */
export async function bulkUpdateTickets(
  d1: D1Database,
  keyring: Keyring,
  env: TicketRepoEnv,
  principal: Principal,
  input: BulkUpdateTicketsInput,
  ctx: TicketMutationContext,
): Promise<BulkUpdateTicketsResult> {
  const op = startOperation(d1, keyring, principal, { ...ctx, env });
  const { organizationId, nowMs } = op;
  const ticketIds = [...new Set(input.ticketIds.map((id) => id.trim()).filter(Boolean))];
  if (ticketIds.length === 0) {
    throw new ValidationError("ticketIds must contain at least 1 ticket ID.");
  }
  if (ticketIds.length > MAX_BULK_TICKET_IDS) {
    throw new ValidationError(
      `Bulk update supports at most ${MAX_BULK_TICKET_IDS} tickets per request.`,
    );
  }
  const { status, priority, assignedUserId, assignedTeamId, addTagId, removeTagId } = input;
  const mutations = [status, priority, assignedUserId, assignedTeamId, addTagId, removeTagId];
  if (mutations.every((value) => value === undefined)) {
    throw new ValidationError("At least one update field must be provided for bulk update.");
  }

  const tagIds = [addTagId, removeTagId].filter((id) => id !== undefined);
  const found = await queryAll(d1, {
    tickets: scopedTicketsQuery(d1, principal, ticketIds),
    tags: tagsQuery(d1, organizationId, tagIds),
    ...assigneeQueries(op, input),
    ...writeContextQueries(op),
  });
  assertAssignable(input, found);
  const isMissingTag = (id: string | undefined) =>
    id !== undefined && !found.tags.some((tag) => tag.id === id);
  if (isMissingTag(addTagId)) {
    throw new NotFoundError("Tag to add was not found.");
  }
  if (isMissingTag(removeTagId)) {
    throw new NotFoundError("Tag to remove was not found.");
  }

  const context = parseWriteContext(organizationId, found);
  const rows = new TicketRows();
  // Nothing encrypted is read or returned here, so the rows can stay sealed.
  const changes = found.tickets
    .map((row): TicketRecord => camelRow(row))
    .filter(({ id, version }) => (input.versions?.[id] ?? version) === version)
    .map((before) =>
      planTicketChange(
        before,
        {
          ...(status !== undefined ? planStatusChange(before, status, nowMs) : {}),
          ...(priority !== undefined ? { priority } : {}),
          ...(assignedUserId !== undefined ? { assignedUserId } : {}),
          ...(assignedTeamId !== undefined ? { assignedTeamId } : {}),
        },
        context.sla,
        nowMs,
      ),
    );
  for (const change of changes) {
    if (addTagId) {
      rows.add("ticket_tags", change.before, {
        organizationId,
        ticketId: change.before.id,
        tagId: addTagId,
      });
    }
    recordChange(op, rows, change, "ticket.bulk_updated");
  }
  const tagRemoval = query(
    d1,
    `DELETE FROM ticket_tags
     WHERE +organization_id = ?
       AND +tag_id = ?
       AND ticket_id IN (
         SELECT g.id FROM json_each(?) r
         INNER JOIN tickets g ON g.id = r.value ->> 0 AND g.version = r.value ->> 1
       )`,
    organizationId,
    removeTagId ?? null,
    JSON.stringify(changes.map(({ before }) => [before.id, before.version])),
  );
  const applied =
    changes.length > 0
      ? await commitTicketWrite(op, context, {
          rows,
          statements: removeTagId ? [tagRemoval] : [],
          changes,
          events: changes.flatMap(({ before, after }) =>
            deriveTicketEvents(before, after, tagIds.length > 0 ? ["tags"] : []),
          ),
        })
      : new Set<string>();

  const updatedIds = ticketIds.filter((id) => applied.has(id));
  if (tagIds.length > 0 && updatedIds.length > 0) {
    await refreshSearch(op, ...updatedIds);
  }
  return {
    updatedIds,
    skippedIds: ticketIds.filter((id) => !applied.has(id)),
    updatedCount: updatedIds.length,
  };
}

/** Announces and indexes a tag change, which unlike other changes leaves the ticket version alone. */
async function afterTagChange(
  op: TicketOperation,
  env: TicketRepoEnv,
  ticket: TicketRecord,
): Promise<void> {
  const { d1, keyring, organizationId, nowMs, ctx } = op;
  const event = ticketEvent(ticket, "ticket.updated", { changedFields: ["tags"] });
  await runAfterCommit(
    op,
    "ticket_webhook_emit_failed",
    emitWebhookEvent(d1, keyring, env, { ...ctx, ...event, organizationId, nowMs }),
  );
  await refreshSearch(op, ticket.id);
}

function ticketTagLink(organizationId: string, ticketId: string, tagId: string): SqlCondition {
  return {
    sql: "organization_id = ? AND ticket_id = ? AND tag_id = ?",
    params: [organizationId, ticketId, tagId],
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
  const op = startOperation(d1, keyring, principal, { ...ctx, env });
  const { organizationId } = op;
  const name = input.tagId ? null : normalizeTagName(input.name ?? "");
  const found = await queryAll(d1, {
    tickets: scopedTicketsQuery(d1, principal, [ticketId]),
    tags: tagsQuery(d1, organizationId, [input.tagId ?? name ?? ""]),
  });
  const ticket = await requireTicket(keyring, principal, found.tickets[0]);
  if (!input.tagId && !input.name) {
    throw new ValidationError("Either tagId or name is required.");
  }
  if (name !== null && (name.length === 0 || name.length > 64)) {
    throw new ValidationError("Tag name must be between 1 and 64 characters.");
  }
  const existing = found.tags.find((tag) =>
    name === null ? tag.id === input.tagId : tag.name === name,
  );
  if (!existing && name === null) {
    throw new NotFoundError("Tag not found.");
  }
  const { id, color, ...tag } =
    existing ??
    (await ensureTag(d1, organizationId, name ?? "", input.color ?? DEFAULT_TAG_COLOR, op.nowMs));

  const rows = new TicketRows();
  // First: the guard holds only until the tag is attached.
  addActivity(op, rows, ticket, "ticket.tag_added", { tagId: id });
  rows.add("ticket_tags", ticket, { organizationId, ticketId, tagId: id });
  const link = ticketTagLink(organizationId, ticketId, id);
  const [logged] = await d1.batch(
    rows.inserts(d1, {
      sql: `NOT EXISTS (SELECT 1 FROM ticket_tags WHERE ${link.sql})`,
      params: link.params,
    }),
  );
  if (getChangedRowCount(logged) > 0) {
    await afterTagChange(op, env, ticket);
  }
  return { id, name: tag.name, color };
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
  const op = startOperation(d1, keyring, principal, { ...ctx, env });
  const { organizationId } = op;
  const { results } = await scopedTicketsQuery(d1, principal, [ticketId]).all<TicketRow>();
  const ticket = await requireTicket(keyring, principal, results[0]);

  const link = ticketTagLink(organizationId, ticketId, tagId);
  const rows = new TicketRows();
  addActivity(op, rows, ticket, "ticket.tag_removed", { tagId });
  const [logged] = await d1.batch([
    ...rows.inserts(d1, {
      sql: `EXISTS (SELECT 1 FROM ticket_tags WHERE ${link.sql})`,
      params: link.params,
    }),
    query(d1, `DELETE FROM ticket_tags WHERE ${link.sql}`, ...link.params),
  ]);
  if (getChangedRowCount(logged) > 0) {
    await afterTagChange(op, env, ticket);
  }
  return { ticketId, tagId };
}
