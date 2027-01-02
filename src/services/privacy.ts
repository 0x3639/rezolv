// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import {
  filterDsarMessages,
  getRoleRank,
  intersectRoles,
  MAX_PRIVACY_ROWS,
  planTicketErasure,
  projectDsarAttachments,
  projectDsarCustomer,
  type LiveMembershipState,
} from "../core";
import { buildFinishTaskStatement, buildSearchRebuildStatement } from "../cron/task-statements";
import { CryptoIntegrityError, decryptField, decryptRow, type Keyring } from "../crypto";
import { camelRow, type DbRow } from "../db/rows";
import type { Env } from "../env";
import { readStagedMailAuthors } from "../mail";
import type { RequestWaitUntil, SessionRecord } from "../middleware";
import {
  buildTicketInboxClause,
  isCustomerVisibleToPrincipal,
  resolveActorLabel,
  resolveActorType,
} from "../repos";
import { sanitizeLogPayload } from "../security";
import { ForbiddenError, NotFoundError, ValidationError } from "../shared/errors";
import { generateId, ID_PREFIXES } from "../shared/ids";
import type { Principal } from "../shared/types";
import { buildActivityLogStatement, type ActivityLogInput } from "./primitives";

/** Tickets erased per request or maintenance slice. */
export const ERASURE_TASK_BATCH_SIZE = 20;
const ERASURE_ROW_LIMIT = 100;
const MAIL_ARRIVAL_MARGIN_MS = 60_000;
const DSAR_TICKET_CHUNK = 50;
const R2_DELETE_CHUNK_SIZE = 500;

export type DsarAudience = "customer" | "internal";

export interface PrivacyMutationContext {
  readonly session?: SessionRecord;
  readonly requestId?: string | null;
  readonly waitUntil?: RequestWaitUntil;
  readonly nowMs?: number;
  /** Needed by `eraseCustomer` to find undelivered inbound mail by the customer's addresses. */
  readonly keyring?: Keyring;
}

export interface DsarMessage {
  readonly id: string;
  readonly authorType: string;
  readonly kind: string;
  readonly bodyFormat: string;
  readonly bodyText: string;
  readonly bodyHtml: string | null;
  readonly createdAt: number;
}

export interface DsarAttachment {
  readonly id: string;
  readonly messageId: string | null;
  readonly filename: string;
  readonly contentType: string;
  readonly size: number;
  readonly createdAt: number;
}

export interface DsarCsat {
  readonly id: string;
  readonly rating: number | null;
  readonly comment: string | null;
  readonly sentAt: number;
  readonly respondedAt: number | null;
}

interface DsarTicketFields {
  readonly id: string;
  readonly number: number;
  readonly subject: string;
  readonly status: string;
  readonly priority: string;
  readonly createdAt: number;
  readonly updatedAt: number;
  readonly resolvedAt: number | null;
  readonly closedAt: number | null;
}

interface DsarIdentity {
  readonly id: string;
  readonly kind: string;
  readonly address: string;
  readonly isPrimary: boolean;
  readonly createdAt: number;
}

interface DsarCustomer {
  readonly id: string;
  readonly name: string;
  readonly email: string;
  readonly company: string | null;
  readonly phone: string | null;
  readonly notes?: string | null;
  readonly createdAt: number;
  readonly updatedAt: number;
}

export interface CustomerDsarExportPayload {
  readonly audience: DsarAudience;
  readonly exportedAt: number;
  readonly customer: DsarCustomer;
  readonly identities: readonly DsarIdentity[];
  readonly tags: readonly { readonly id: string; readonly name: string }[];
  readonly tickets: readonly (DsarTicketFields & {
    readonly messages: readonly DsarMessage[];
    readonly attachments: readonly DsarAttachment[];
    readonly csat: DsarCsat | null;
  })[];
  /** Messages the customer wrote on tickets that belong to somebody else. */
  readonly messagesOnOtherTickets: readonly (DsarMessage & {
    readonly ticketId: string;
    readonly ticketNumber: number;
    readonly attachments: readonly DsarAttachment[];
  })[];
}

export interface EraseTicketResult {
  readonly deleted: true;
  readonly ticketId: string;
  readonly deletedAttachments: number;
}

export type EraseCustomerResult =
  | {
      readonly status: "completed";
      readonly deleted: true;
      readonly customerId: string;
      readonly erasedTickets: number;
      readonly deletedAttachments: number;
    }
  | {
      readonly status: "scheduled";
      readonly taskId: string;
      readonly customerId: string;
      readonly erasedTickets: number;
      readonly remainingTickets: number;
      readonly deletedAttachments: number;
    };

export interface ErasureMaintenanceTaskRow {
  readonly id: string;
  readonly organization_id: string | null;
  readonly customer_id: string | null;
  readonly cursor?: string | null;
}

export interface ProcessErasureTaskOptions {
  /** Maximum tickets to erase in this invocation (default and ceiling `20`). */
  readonly maxTickets?: number;
  readonly keyring?: Keyring;
  /** Statements the caller can still spend; the task stays `pending` when they run short. */
  readonly remaining?: () => number;
}

export interface ProcessErasureTaskResult {
  readonly taskId: string;
  readonly status: "pending" | "completed";
  readonly erasedTickets: number;
  readonly deletedAttachments: number;
  readonly remainingTickets: number;
}

export type PrivacyEnv = Pick<Env, "MAINTENANCE_QUEUE">;

type MessageRow = DbRow<DsarMessage & { readonly ticketId: string }>;
type AttachmentRow = DbRow<
  DsarAttachment & { readonly ticketId: string; readonly objectKey: string }
>;

const MESSAGE_COLUMNS = `m.id, m.ticket_id, m.author_type, m.kind, m.body_format, m.body_text,
  m.body_html, m.created_at`;
const ATTACHMENT_COLUMNS = `id, ticket_id, message_id, object_key, filename, content_type, size,
  created_at`;

export function parseDsarAudience(raw: string | undefined): DsarAudience {
  if (raw === undefined || raw === "") {
    return "customer";
  }
  if (raw === "customer" || raw === "internal") {
    return raw;
  }
  throw new ValidationError("audience must be 'customer' or 'internal'.");
}

export async function deleteR2Keys(r2: R2Bucket, keys: readonly string[]): Promise<number> {
  for (let i = 0; i < keys.length; i += R2_DELETE_CHUNK_SIZE) {
    await r2.delete(keys.slice(i, i + R2_DELETE_CHUNK_SIZE));
  }
  return keys.length;
}

type AuditActor = Pick<
  ActivityLogInput,
  "organizationId" | "actorUserId" | "actorType" | "actorLabel" | "requestId" | "createdAt"
>;

function principalActor(
  principal: Principal,
  ctx: PrivacyMutationContext,
  nowMs: number,
): AuditActor {
  return {
    organizationId: principal.organizationId,
    actorUserId: principal.userId,
    actorType: resolveActorType(principal),
    actorLabel: resolveActorLabel(principal, ctx.session),
    requestId: ctx.requestId,
    createdAt: nowMs,
  };
}

/** PII-free audit entry; it has no `ticketId` because it must survive the erased ticket. */
function buildAuditStatement(
  d1: D1Database,
  actor: AuditActor,
  event: string,
  entityType: "customer" | "ticket",
  entityId: string,
  metadata: Record<string, unknown>,
): D1PreparedStatement {
  return buildActivityLogStatement(d1, {
    ...actor,
    eventType: `privacy.${event}`,
    entityType,
    entityId,
    metadata,
  }).statement;
}

/** Runs a Bend 2 projection in chunks of its row limit and returns the ids it lets through. */
function projectedIds<T>(
  rows: readonly T[],
  project: (chunk: readonly T[]) => readonly { readonly id: string }[],
): Set<string> {
  const ids = new Set<string>();
  for (let i = 0; i < rows.length; i += MAX_PRIVACY_ROWS) {
    for (const { id } of project(rows.slice(i, i + MAX_PRIVACY_ROWS))) {
      ids.add(id);
    }
  }
  return ids;
}

/**
 * Decrypts message rows and applies the audience rules to them and their attachments. The customer
 * never sees internal notes, files attached to them, or staff uploads that were never sent.
 */
async function toDsarRows(
  keyring: Keyring,
  organizationId: string,
  audience: DsarAudience,
  messageRows: readonly MessageRow[],
  attachmentRows: readonly AttachmentRow[],
) {
  const messages = await Promise.all(
    messageRows.map(async (row) =>
      camelRow(
        await decryptRow(keyring, "messages", row, ["body_text", "body_html"], { organizationId }),
      ),
    ),
  );
  // The R2 object key is internal, so it is dropped for every audience.
  const attachments = attachmentRows.map(({ object_key: _objectKey, ...row }) => camelRow(row));
  if (audience === "internal") {
    return { messages, attachments };
  }
  const messageIds = projectedIds(messages, (chunk) =>
    filterDsarMessages(
      chunk.map((m) => ({
        id: m.id,
        ticketId: m.ticketId,
        isInternalNote: m.kind !== "message",
        body: m.bodyText,
      })),
    ),
  );
  const sentAttachments = attachmentRows.flatMap(({ message_id: messageId, ...row }) =>
    messageId !== null && messageIds.has(messageId) ? [{ ...row, messageId }] : [],
  );
  const attachmentIds = projectedIds(sentAttachments, (chunk) =>
    projectDsarAttachments(
      chunk.map((a) => ({
        id: a.id,
        messageId: a.messageId,
        ticketId: a.ticket_id,
        r2ObjectKey: a.object_key,
      })),
    ),
  );
  return {
    messages: messages.filter((m) => messageIds.has(m.id)),
    attachments: attachments.filter((a) => attachmentIds.has(a.id)),
  };
}

function withoutTicketId<T extends { readonly ticketId: string }>(row: T): Omit<T, "ticketId"> {
  const { ticketId: _ticketId, ...rest } = row;
  return rest;
}

/**
 * Generates a DSAR JSON export for a customer.
 * - `audience = "customer"` (default): applies Bend 2 `projectDsarCustomer`,
 *   `filterDsarMessages`, and `projectDsarAttachments` — stripping ALL `internal_note`s,
 *   `customer.notes`, unsent uploads, R2 `object_key`s, and staff emails/IDs.
 * - `audience = "internal"`: strictly requires `owner` role (`403` for admin/agent!),
 *   includes internal notes and customer notes, and records a PII-scrubbed audit log.
 */
export async function exportCustomerDsar(
  d1: D1Database,
  keyring: Keyring,
  principal: Principal,
  liveMembership: LiveMembershipState,
  customerId: string,
  audience: DsarAudience = "customer",
  ctx: PrivacyMutationContext = {},
): Promise<CustomerDsarExportPayload> {
  if (audience === "internal") {
    const effectiveRole = liveMembership.isDisabled
      ? "disabled"
      : intersectRoles(principal.role, liveMembership.liveRole);
    if (getRoleRank(effectiveRole) < getRoleRank("owner")) {
      throw new ForbiddenError("Internal legal exports require the owner role.");
    }
  }

  const orgId = principal.organizationId;
  const nowMs = ctx.nowMs ?? Date.now();
  if (!(await isCustomerVisibleToPrincipal(d1, principal, customerId))) {
    throw new NotFoundError("Customer not found.");
  }

  const inboxClause = buildTicketInboxClause(principal, "t");
  const kindClause = audience === "customer" ? "AND m.kind = 'message'" : "";
  const query = <T>(sql: string, ...params: readonly (string | number)[]) =>
    d1
      .prepare(sql)
      .bind(...params)
      .all<T>();

  const [customers, identityRows, tags, ticketRows, foreignRows] = await Promise.all([
    query<DbRow<Required<DsarCustomer>>>(
      `SELECT id, name, email, company, phone, notes, created_at, updated_at
       FROM customers
       WHERE organization_id = ? AND id = ?`,
      orgId,
      customerId,
    ),
    query<DbRow<DsarIdentity>>(
      `SELECT id, kind, address, is_primary, created_at
       FROM customer_identities
       WHERE organization_id = ? AND customer_id = ?
       ORDER BY is_primary DESC, created_at ASC, id ASC`,
      orgId,
      customerId,
    ),
    query<{ id: string; name: string }>(
      `SELECT t.id, t.name
       FROM customer_tags ct
       INNER JOIN tags t ON t.id = ct.tag_id
       WHERE +ct.organization_id = ? AND ct.customer_id = ?
       ORDER BY t.name ASC`,
      orgId,
      customerId,
    ),
    query<DbRow<DsarTicketFields>>(
      `SELECT t.id, t.number, t.subject, t.status, t.priority,
              t.created_at, t.updated_at, t.resolved_at, t.closed_at
       FROM tickets t
       WHERE t.organization_id = ? AND t.customer_id = ? AND ${inboxClause.sql}
       ORDER BY +t.created_at ASC, t.id ASC`,
      orgId,
      customerId,
      ...inboxClause.params,
    ),
    query<MessageRow & { readonly ticket_number: number }>(
      `SELECT ${MESSAGE_COLUMNS}, t.number AS ticket_number
       FROM messages m
       INNER JOIN tickets t ON t.id = m.ticket_id
       WHERE m.organization_id = ? AND m.author_customer_id = ? AND t.customer_id <> ?
         AND ${inboxClause.sql} ${kindClause}
       ORDER BY m.created_at ASC, m.id ASC`,
      orgId,
      customerId,
      customerId,
      ...inboxClause.params,
    ),
  ]);

  const customerRow = customers.results[0];
  if (!customerRow) {
    throw new NotFoundError("Customer not found.");
  }
  const { notes, ...customer } = camelRow(
    await decryptRow(keyring, "customers", customerRow, ["name", "email", "phone", "notes"], {
      organizationId: orgId,
    }),
  );
  const identities = await Promise.all(
    identityRows.results.map(async (row) => ({
      ...camelRow(
        await decryptRow(keyring, "customer_identities", row, ["address"], {
          organizationId: orgId,
        }),
      ),
      isPrimary: row.is_primary === 1,
    })),
  );

  const tickets: CustomerDsarExportPayload["tickets"][number][] = [];
  for (let i = 0; i < ticketRows.results.length; i += DSAR_TICKET_CHUNK) {
    const chunk = ticketRows.results.slice(i, i + DSAR_TICKET_CHUNK);
    const ticketIds = JSON.stringify(chunk.map((t) => t.id));
    const [messageRows, attachmentRows, csatRows] = await Promise.all([
      query<MessageRow>(
        `SELECT ${MESSAGE_COLUMNS}
         FROM messages m
         WHERE m.organization_id = ? AND m.ticket_id IN (SELECT value FROM json_each(?))
           ${kindClause}
         ORDER BY m.created_at ASC, m.id ASC`,
        orgId,
        ticketIds,
      ),
      query<AttachmentRow>(
        `SELECT ${ATTACHMENT_COLUMNS}
         FROM attachments
         WHERE organization_id = ? AND ticket_id IN (SELECT value FROM json_each(?))
         ORDER BY created_at ASC, id ASC`,
        orgId,
        ticketIds,
      ),
      query<DbRow<DsarCsat & { readonly ticketId: string }>>(
        `SELECT id, ticket_id, rating, comment, sent_at, responded_at
         FROM csat_surveys
         WHERE +organization_id = ? AND ticket_id IN (SELECT value FROM json_each(?))`,
        orgId,
        ticketIds,
      ),
    ]);
    const { messages, attachments } = await toDsarRows(
      keyring,
      orgId,
      audience,
      messageRows.results,
      attachmentRows.results,
    );
    const surveys = await Promise.all(
      csatRows.results.map(async (row) =>
        camelRow(
          await decryptRow(keyring, "csat_surveys", row, ["comment"], { organizationId: orgId }),
        ),
      ),
    );
    for (const row of chunk) {
      const ofTicket = (child: { readonly ticketId: string }) => child.ticketId === row.id;
      const csat = surveys.find(ofTicket);
      tickets.push({
        ...camelRow(
          await decryptRow(keyring, "tickets", row, ["subject"], { organizationId: orgId }),
        ),
        messages: messages.filter(ofTicket).map(withoutTicketId),
        attachments: attachments.filter(ofTicket).map(withoutTicketId),
        csat: csat ? withoutTicketId(csat) : null,
      });
    }
  }

  const foreignAttachments = await query<AttachmentRow>(
    `SELECT ${ATTACHMENT_COLUMNS}
     FROM attachments
     WHERE +organization_id = ? AND message_id IN (SELECT value FROM json_each(?))
     ORDER BY created_at ASC, id ASC`,
    orgId,
    JSON.stringify(foreignRows.results.map((m) => m.id)),
  );
  const foreign = await toDsarRows(
    keyring,
    orgId,
    audience,
    foreignRows.results,
    foreignAttachments.results,
  );
  const ticketNumbers = new Map(foreignRows.results.map((m) => [m.ticket_id, m.ticket_number]));

  await buildAuditStatement(
    d1,
    principalActor(principal, ctx, nowMs),
    "customer_exported",
    "customer",
    customerId,
    { audience, ticketCount: tickets.length },
  ).run();

  return {
    audience,
    exportedAt: nowMs,
    customer:
      audience === "internal"
        ? { ...customer, notes }
        : {
            ...customer,
            ...projectDsarCustomer({
              id: customer.id,
              email: customer.email,
              internalNotes: notes,
            }),
          },
    identities,
    tags: tags.results,
    tickets,
    messagesOnOtherTickets: foreign.messages.map((m) => ({
      ...m,
      ticketNumber: ticketNumbers.get(m.ticketId)!,
      attachments: foreign.attachments.filter((a) => a.messageId === m.id).map(withoutTicketId),
    })),
  };
}

interface ErasableTicketRow {
  readonly ticket_id: string;
  readonly customer_id: string;
  readonly attachment_id: string | null;
  readonly message_id: string | null;
  readonly object_key: string | null;
}

/** One row per attachment (or one for a ticket without any), for `eraseTickets`. */
function erasableTicketsSql(where: string, extraColumns = ""): string {
  return `SELECT t.id AS ticket_id, t.customer_id, a.id AS attachment_id, a.message_id, a.object_key
         ${extraColumns}
       FROM tickets t
       LEFT JOIN attachments a ON a.organization_id = t.organization_id AND a.ticket_id = t.id
       WHERE +t.organization_id = ? AND ${where}`;
}

/** Bend 2 check that deleting the ticket and its dependants leaves no reference to it. */
function assertErasureIsComplete(ticketId: string, rows: readonly ErasableTicketRow[]): void {
  const customerId = rows[0]!.customer_id;
  const { remainingTicketRefs } = planTicketErasure(
    {
      customers: [{ id: customerId, email: "redacted", internalNotes: null }],
      identities: [],
      tickets: [{ id: ticketId, customerId }],
      messages: [],
      csatSurveys: [],
      automationRuns: [],
      attachments: rows
        .filter((row) => row.attachment_id !== null)
        .slice(0, MAX_PRIVACY_ROWS)
        .map((row) => ({
          id: row.attachment_id!,
          messageId: row.message_id ?? "__unattached__",
          ticketId,
          r2ObjectKey: row.object_key!,
        })),
      outboundJobs: [],
    },
    ticketId,
  );
  if (remainingTicketRefs !== 0) {
    throw new Error("Ticket erasure plan left dangling references.");
  }
}

/**
 * Erases tickets: first their R2 objects, then one atomic D1 batch in which `DELETE FROM tickets`
 * cascades to messages, attachments, outbound mail, surveys, tags, and the search row id map. If R2
 * fails, D1 is untouched and the erasure can simply be repeated. Costs 3 + `extraStatements`.
 */
async function eraseTickets(
  d1: D1Database,
  r2: R2Bucket,
  organizationId: string,
  rows: readonly ErasableTicketRow[],
  extraStatements: readonly D1PreparedStatement[] = [],
): Promise<void> {
  const ticketIds = [...new Set(rows.map((row) => row.ticket_id))];
  for (const ticketId of ticketIds) {
    assertErasureIsComplete(
      ticketId,
      rows.filter((row) => row.ticket_id === ticketId),
    );
  }
  await deleteR2Keys(r2, objectKeysOf(rows));
  const idsJson = JSON.stringify(ticketIds);
  const [unfinishedMail] = await d1.batch<{ object_key: string }>([
    // Mail whose attachments are still being stored would otherwise create the ticket again.
    d1
      .prepare(
        `DELETE FROM inbound_mail_events
         WHERE status <> 'completed' AND message_id IN (
           SELECT id FROM messages
           WHERE organization_id = ? AND ticket_id IN (SELECT value FROM json_each(?))
         )
         RETURNING staging_object_key AS object_key`,
      )
      .bind(organizationId, idsJson),
    buildSearchDeleteStatement(d1, organizationId, idsJson),
    d1
      .prepare(
        "DELETE FROM tickets WHERE +organization_id = ? AND id IN (SELECT value FROM json_each(?))",
      )
      .bind(organizationId, idsJson),
    ...extraStatements,
  ]);
  // If this fails, the sweep for raw mail without an event deletes the objects.
  await deleteR2Keys(r2, objectKeysOf(unfinishedMail?.results ?? []));
}

function objectKeysOf(rows: readonly { readonly object_key: string | null }[]): string[] {
  return rows.flatMap((row) => (row.object_key === null ? [] : [row.object_key]));
}

function buildSearchDeleteStatement(
  d1: D1Database,
  organizationId: string,
  ticketIdsJson: string,
): D1PreparedStatement {
  return d1
    .prepare(
      `DELETE FROM ticket_search_fts
       WHERE rowid IN (
         SELECT row_id FROM ticket_search_rowid_map
         WHERE organization_id = ? AND ticket_id IN (SELECT value FROM json_each(?))
       )`,
    )
    .bind(organizationId, ticketIdsJson);
}

/**
 * Permanently erases a single ticket after enforcing `organization_id` + `InboxLattice`, with a
 * PII-scrubbed audit log. Uses 1 read query + 1 atomic `d1.batch(...)` (5 statements total).
 */
export async function eraseTicket(
  d1: D1Database,
  r2: R2Bucket,
  principal: Principal,
  ticketId: string,
  ctx: PrivacyMutationContext = {},
): Promise<EraseTicketResult> {
  const orgId = principal.organizationId;
  const inboxClause = buildTicketInboxClause(principal, "t");
  const { results: rows } = await d1
    .prepare(erasableTicketsSql(`t.id = ? AND ${inboxClause.sql}`))
    .bind(orgId, ticketId, ...inboxClause.params)
    .all<ErasableTicketRow>();
  if (rows.length === 0) {
    throw new NotFoundError("Ticket not found.");
  }

  const deletedAttachments = objectKeysOf(rows).length;
  const actor = principalActor(principal, ctx, ctx.nowMs ?? Date.now());
  await eraseTickets(d1, r2, orgId, rows, [
    buildAuditStatement(d1, actor, "ticket_erased", "ticket", ticketId, { deletedAttachments }),
  ]);
  return { deleted: true, ticketId, deletedAttachments };
}

interface CustomerErasureScope {
  readonly organizationId: string;
  readonly customerId: string;
  readonly nowMs: number;
  readonly maxTickets: number;
  readonly keyring?: Keyring;
  readonly remaining?: () => number;
  /** `[created_at, id]` of the last inbound mail whose headers an earlier slice has read. */
  readonly mailCursor: string | null;
}

interface CustomerErasureProgress {
  readonly erasedTickets: number;
  readonly remainingTickets: number;
  readonly deletedAttachments: number;
  /** Everything that refers to the customer is gone; only the customer itself is left to delete. */
  readonly readyToDelete: boolean;
  readonly mailCursor: string | null;
}

/**
 * Erases the next slice of a customer's data: their tickets, then messages they wrote on tickets of
 * others, then their undelivered inbound mail. Every step only looks for what is left, so a slice
 * can be repeated after a failure or continued by the next call.
 */
async function advanceCustomerErasure(
  d1: D1Database,
  r2: R2Bucket,
  scope: CustomerErasureScope,
): Promise<CustomerErasureProgress> {
  const { organizationId: orgId, customerId, maxTickets } = scope;
  const remaining = scope.remaining ?? (() => Number.POSITIVE_INFINITY);

  const { results: rows } = await d1
    .prepare(
      erasableTicketsSql(
        `t.id IN (SELECT id FROM tickets WHERE organization_id = ? AND customer_id = ? LIMIT ?)`,
        `, (SELECT COUNT(*) FROM tickets WHERE organization_id = ? AND customer_id = ?) AS total`,
      ),
    )
    .bind(orgId, customerId, orgId, orgId, customerId, maxTickets)
    .all<ErasableTicketRow & { readonly total: number }>();
  if (rows.length > 0) {
    await eraseTickets(d1, r2, orgId, rows);
  }
  const erasedTickets = new Set(rows.map((row) => row.ticket_id)).size;
  const progress = {
    erasedTickets,
    remainingTickets: (rows[0]?.total ?? 0) - erasedTickets,
    deletedAttachments: objectKeysOf(rows).length,
    readyToDelete: false,
    mailCursor: scope.mailCursor,
  };

  // Each step runs only if its statements, plus one to save the task as pending, still fit.
  if (progress.remainingTickets > 0 || remaining() < 6) {
    return progress;
  }
  const foreign = await eraseForeignMessages(d1, r2, scope);
  progress.deletedAttachments += foreign.deletedAttachments;
  if (!foreign.done || remaining() < 7) {
    return progress;
  }
  const { done, mailCursor } = await eraseUndeliveredMail(d1, r2, scope);
  return { ...progress, readyToDelete: done && remaining() >= 4, mailCursor };
}

/** Erases messages the customer wrote on tickets that belong to others (at most 5 statements). */
async function eraseForeignMessages(
  d1: D1Database,
  r2: R2Bucket,
  { organizationId: orgId, customerId, nowMs }: CustomerErasureScope,
): Promise<{ readonly done: boolean; readonly deletedAttachments: number }> {
  const { results: rows } = await d1
    .prepare(
      `SELECT m.id, m.ticket_id, m.created_at, t.customer_id AS owner_id, a.object_key
       FROM messages m
       INNER JOIN tickets t ON t.id = m.ticket_id
       LEFT JOIN attachments a ON a.message_id = m.id
       WHERE m.id IN (
         SELECT id FROM messages WHERE organization_id = ? AND author_customer_id = ? LIMIT ?
       )`,
    )
    .bind(orgId, customerId, ERASURE_ROW_LIMIT)
    .all<{
      id: string;
      ticket_id: string;
      created_at: number;
      owner_id: string;
      object_key: string | null;
    }>();
  if (rows.length === 0) {
    return { done: true, deletedAttachments: 0 };
  }

  const messages = [...new Map(rows.map((row) => [row.id, row])).values()];
  const tickets = new Map<string, { id: string; removed: number; latest: number }>();
  for (const { ticket_id: id, created_at: createdAt } of messages) {
    const entry = tickets.get(id) ?? { id, removed: 0, latest: 0 };
    tickets.set(id, {
      id,
      removed: entry.removed + 1,
      latest: Math.max(entry.latest, createdAt),
    });
  }
  const deletedAttachments = await deleteR2Keys(r2, objectKeysOf(rows));
  const ownerIds = [...new Set(rows.map((row) => row.owner_id))];
  // The ticket preview copies the newest reply, so it may be a copy of an erased message.
  const previewIsNewer = `EXISTS(
    SELECT 1 FROM messages m
    WHERE m.organization_id = tickets.organization_id AND m.ticket_id = tickets.id
      AND m.created_at >= json_extract(j.value, '$.latest') AND m.kind = 'message'
  )`;
  await d1.batch([
    d1
      .prepare(
        "DELETE FROM messages WHERE +organization_id = ? AND id IN (SELECT value FROM json_each(?))",
      )
      .bind(orgId, JSON.stringify(messages.map((m) => m.id))),
    // `version` fences concurrent ticket edits, which would write the old preview back.
    d1
      .prepare(
        `UPDATE tickets
         SET message_count = MAX(0, message_count - json_extract(j.value, '$.removed')),
             last_message_preview = CASE WHEN ${previewIsNewer} THEN last_message_preview END,
             normalized_search = CASE WHEN ${previewIsNewer} THEN normalized_search ELSE '' END,
             version = version + 1
         FROM json_each(?) AS j
         WHERE tickets.id = json_extract(j.value, '$.id') AND +tickets.organization_id = ?`,
      )
      .bind(JSON.stringify([...tickets.values()]), orgId),
    buildSearchDeleteStatement(d1, orgId, JSON.stringify([...tickets.keys()])),
    buildSearchRebuildStatement(
      d1,
      ownerIds.map((ownerId) => ({ organizationId: orgId, customerId: ownerId })),
      nowMs,
    ),
  ]);
  return { done: messages.length < ERASURE_ROW_LIMIT, deletedAttachments };
}

/**
 * Erases a page of inbound mail that never became a message (at most 3 statements). Its raw copy in
 * R2 would otherwise outlive the customer by up to 30 days:
 * - failed or staged mail from the customer, by its envelope or else by its headers, which differ for
 *   mail sent through a bounce address;
 * - all suppressed mail of the organization. Nothing uses it any more, and it includes bounces, which
 *   quote the customer without being from them.
 */
async function eraseUndeliveredMail(
  d1: D1Database,
  r2: R2Bucket,
  { organizationId, customerId, keyring, nowMs, mailCursor }: CustomerErasureScope,
): Promise<{ readonly done: boolean; readonly mailCursor: string | null }> {
  if (!keyring) {
    return { done: true, mailCursor };
  }
  const { results: rows } = await d1
    .prepare(
      `SELECT 'customers' AS source, id, email AS address
       FROM customers WHERE organization_id = ?1 AND id = ?2
       UNION ALL
       SELECT 'customer_identities', id, address
       FROM customer_identities WHERE organization_id = ?1 AND customer_id = ?2`,
    )
    .bind(organizationId, customerId)
    .all<{ source: "customers" | "customer_identities"; id: string; address: string }>();
  const addresses = new Set<string>();
  for (const { source, id, address } of rows) {
    const columnName = source === "customers" ? "email" : "address";
    try {
      const plain = await decryptField(
        keyring,
        { organizationId, tableName: source, rowId: id, columnName },
        address,
      );
      addresses.add(plain.trim().toLowerCase());
    } catch (err: unknown) {
      // An unreadable address must not block the erasure; its failed mail ages out after 30 days.
      if (!(err instanceof CryptoIntegrityError)) {
        throw err;
      }
      console.error(
        sanitizeLogPayload({
          event: "erasure_address_unreadable",
          organizationId,
          table: source,
          rowId: id,
          error: err,
        }),
      );
    }
  }

  // Mail from a known address is looked for anew each time. The rest, whose headers must be read, is
  // searched once, in the order of its arrival.
  const [afterTime = 0, afterId = ""] = mailCursor
    ? (JSON.parse(mailCursor) as [number, string])
    : [];
  const { results: events } = await d1
    .prepare(
      `SELECT id, object_key, created_at, is_known, is_leased
       FROM (
         SELECT id, staging_object_key AS object_key, created_at,
                status = 'suppressed' OR (
                  envelope_from IS NOT NULL
                  AND lower(envelope_from) IN (SELECT value FROM json_each(?))
                ) AS is_known,
                status = 'processing' AND lease_until > ? AS is_leased
         FROM inbound_mail_events
         WHERE organization_id = ?
           AND status IN ('staged', 'processing', 'failed', 'suppressed')
       )
       WHERE is_known OR (created_at, id) > (?, ?)
       ORDER BY is_known DESC, created_at, id
       LIMIT ?`,
    )
    .bind(
      JSON.stringify([...addresses]),
      nowMs,
      organizationId,
      afterTime,
      afterId,
      ERASURE_ROW_LIMIT,
    )
    .all<{
      id: string;
      object_key: string;
      created_at: number;
      is_known: number;
      is_leased: number;
    }>();

  const readAuthors = (objectKey: string) =>
    readStagedMailAuthors(r2, keyring, organizationId, objectKey).catch((err: unknown) => {
      // Unreadable mail must not block the erasure either.
      console.error(
        sanitizeLogPayload({ event: "erasure_mail_unreadable", organizationId, error: err }),
      );
      return null;
    });
  const mails = await Promise.all(
    events.map(async (event) => {
      const authors = event.is_known ? null : await readAuthors(event.object_key);
      const isTheirs = event.is_known === 1 || authors?.some((a) => addresses.has(a)) === true;
      // Mail a worker is storing right now may still become a ticket, which the next slice erases.
      // It may also be too new to have been written to R2, and so to tell whose it is.
      const isWaiting = event.is_leased === 1 && (isTheirs || authors === null);
      return { ...event, isTheirs, isWaiting };
    }),
  );
  const erasable = mails.filter((mail) => mail.isTheirs && !mail.isWaiting);
  if (erasable.length > 0) {
    await deleteR2Keys(r2, objectKeysOf(erasable));
    await d1
      .prepare(
        `DELETE FROM inbound_mail_events
         WHERE +organization_id = ? AND id IN (SELECT value FROM json_each(?))`,
      )
      .bind(organizationId, JSON.stringify(erasable.map((mail) => mail.id)))
      .run();
  }

  // Stops short of the last minute, in which mail with an earlier time may still be registered.
  const searched = mails.filter((mail) => mail.is_known === 0);
  const end = searched.findIndex(
    (mail) => mail.isWaiting || mail.created_at > nowMs - MAIL_ARRIVAL_MARGIN_MS,
  );
  const last = (end === -1 ? searched : searched.slice(0, end)).at(-1);
  return {
    done: events.length < ERASURE_ROW_LIMIT && !mails.some((mail) => mail.isWaiting),
    mailCursor: last ? JSON.stringify([last.created_at, last.id]) : mailCursor,
  };
}

/** Final step. A survey left on a ticket that now belongs to somebody else would block the delete. */
function buildCustomerDeleteStatements(
  d1: D1Database,
  organizationId: string,
  customerId: string,
): D1PreparedStatement[] {
  return [
    d1
      .prepare("DELETE FROM csat_surveys WHERE organization_id = ? AND customer_id = ?")
      .bind(organizationId, customerId),
    d1
      .prepare("DELETE FROM customers WHERE organization_id = ? AND id = ?")
      .bind(organizationId, customerId),
  ];
}

/**
 * Permanently erases a customer and everything they wrote or sent. Work that does not fit into one
 * request (more than 20 tickets or 100 messages elsewhere) is left to a durable `maintenance_tasks`
 * row (`kind = 'erasure'`), returning `status: "scheduled"` (`202`).
 */
export async function eraseCustomer(
  d1: D1Database,
  r2: R2Bucket,
  env: PrivacyEnv,
  principal: Principal,
  customerId: string,
  ctx: PrivacyMutationContext = {},
): Promise<EraseCustomerResult> {
  const orgId = principal.organizationId;
  const nowMs = ctx.nowMs ?? Date.now();
  const customer = (await isCustomerVisibleToPrincipal(d1, principal, customerId))
    ? await d1
        .prepare("SELECT id FROM customers WHERE id = ? AND organization_id = ?")
        .bind(customerId, orgId)
        .first()
    : null;
  if (!customer) {
    throw new NotFoundError("Customer not found.");
  }

  const actor = principalActor(principal, ctx, nowMs);
  const { readyToDelete, erasedTickets, remainingTickets, deletedAttachments, mailCursor } =
    await advanceCustomerErasure(d1, r2, {
      organizationId: orgId,
      customerId,
      nowMs,
      maxTickets: ERASURE_TASK_BATCH_SIZE,
      keyring: ctx.keyring,
      mailCursor: null,
    });

  if (readyToDelete) {
    const metadata = { erasedTickets, deletedAttachments };
    await d1.batch([
      ...buildCustomerDeleteStatements(d1, orgId, customerId),
      buildAuditStatement(d1, actor, "customer_erased", "customer", customerId, metadata),
    ]);
    return { status: "completed", deleted: true, customerId, ...metadata };
  }

  const taskId = generateId(ID_PREFIXES.maintenanceTask);
  const scheduled = { taskId, erasedTickets, remainingTickets, deletedAttachments };
  await d1.batch([
    d1
      .prepare(
        `INSERT INTO maintenance_tasks (
           id, kind, organization_id, customer_id, cursor, generation, status, attempts,
           lease_until, dispatch_until, next_attempt_at, created_at, updated_at
         ) VALUES (?1, 'erasure', ?2, ?3, ?5, 1, 'pending', 0, 0, 0, ?4, ?4, ?4)`,
      )
      .bind(taskId, orgId, customerId, nowMs, mailCursor),
    buildAuditStatement(d1, actor, "customer_erasure_scheduled", "customer", customerId, scheduled),
  ]);

  if (env.MAINTENANCE_QUEUE) {
    // Best effort: cron dispatches the pending task if this message is lost.
    const dispatched = env.MAINTENANCE_QUEUE.send({
      taskId,
      kind: "erasure",
      organizationId: orgId,
      customerId,
    }).catch((err: unknown) => {
      console.error(
        sanitizeLogPayload({
          event: "erasure_maintenance_queue_send_failed",
          organizationId: orgId,
          taskId,
          error: err,
        }),
      );
    });
    if (ctx.waitUntil) {
      ctx.waitUntil(dispatched);
    } else {
      await dispatched;
    }
  }
  return { status: "scheduled", customerId, ...scheduled };
}

/**
 * Advances a durable `erasure` task by one slice (queue consumer and cron fallback), deleting the
 * customer and completing the task once nothing else is left. Needs at least 9 statements.
 */
export async function processErasureMaintenanceTask(
  d1: D1Database,
  r2: R2Bucket,
  task: ErasureMaintenanceTaskRow,
  nowMs: number = Date.now(),
  opts: ProcessErasureTaskOptions = {},
): Promise<ProcessErasureTaskResult> {
  const { organization_id: organizationId, customer_id: customerId } = task;
  if (!organizationId || !customerId) {
    await buildFinishTaskStatement(d1, task.id, "completed", nowMs).run();
    return {
      taskId: task.id,
      status: "completed",
      erasedTickets: 0,
      deletedAttachments: 0,
      remainingTickets: 0,
    };
  }

  const { readyToDelete, mailCursor, ...counts } = await advanceCustomerErasure(d1, r2, {
    organizationId,
    customerId,
    nowMs,
    maxTickets: Math.min(opts.maxTickets ?? ERASURE_TASK_BATCH_SIZE, ERASURE_TASK_BATCH_SIZE),
    keyring: opts.keyring,
    remaining: opts.remaining,
    mailCursor: task.cursor ?? null,
  });
  if (!readyToDelete) {
    await buildFinishTaskStatement(d1, task.id, "pending", nowMs, mailCursor).run();
    return { taskId: task.id, status: "pending", ...counts };
  }

  const results = await d1.batch([
    ...buildCustomerDeleteStatements(d1, organizationId, customerId),
    buildFinishTaskStatement(d1, task.id, "completed", nowMs),
  ]);
  // A task may run twice after a lost lease; only the run that deleted the customer is audited.
  if ((results[1]?.meta.changes ?? 0) > 0) {
    await buildAuditStatement(
      d1,
      {
        organizationId,
        actorUserId: null,
        actorType: "system",
        actorLabel: "System",
        createdAt: nowMs,
      },
      "customer_erased",
      "customer",
      customerId,
      {
        taskId: task.id,
        erasedInFinalBatch: counts.erasedTickets,
        deletedAttachments: counts.deletedAttachments,
      },
    ).run();
  }
  return { taskId: task.id, status: "completed", ...counts };
}
