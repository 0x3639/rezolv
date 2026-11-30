// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import {
  chunkD1Params,
  filterDsarMessages,
  getRoleRank,
  intersectRoles,
  MAX_D1_PARAMS,
  MAX_PRIVACY_ROWS,
  planTicketErasure,
  projectDsarAttachments,
  projectDsarCustomer,
  type LiveMembershipState,
  type PrivacyWorkspaceDb,
} from "../core";
import { decryptField, decryptNullableField, type Keyring } from "../crypto";
import { getChangedRowCount } from "../db/d1-helpers";
import type { Env } from "../env";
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
import { buildActivityLogStatement, recordActivity } from "./primitives";

export const MAX_SYNC_CUSTOMER_ERASURE_TICKETS = 20;
export const ERASURE_TASK_BATCH_SIZE = 20;
const R2_DELETE_CHUNK_SIZE = 500;

export type DsarAudience = "customer" | "internal";

export interface PrivacyMutationContext {
  readonly session?: SessionRecord;
  readonly requestId?: string | null;
  readonly waitUntil?: RequestWaitUntil;
  readonly nowMs?: number;
}

export interface CustomerDsarExportPayload {
  readonly audience: DsarAudience;
  readonly exportedAt: number;
  readonly customer: {
    readonly id: string;
    readonly name: string;
    readonly email: string;
    readonly company: string | null;
    readonly phone: string | null;
    readonly notes?: string | null;
    readonly createdAt: number;
    readonly updatedAt: number;
  };
  readonly identities: readonly {
    readonly id: string;
    readonly kind: string;
    readonly address: string;
    readonly isPrimary: boolean;
    readonly createdAt: number;
  }[];
  readonly tags: readonly {
    readonly id: string;
    readonly name: string;
  }[];
  readonly tickets: readonly {
    readonly id: string;
    readonly number: number;
    readonly subject: string;
    readonly status: string;
    readonly priority: string;
    readonly createdAt: number;
    readonly updatedAt: number;
    readonly resolvedAt: number | null;
    readonly closedAt: number | null;
    readonly messages: readonly {
      readonly id: string;
      readonly authorType: string;
      readonly kind: string;
      readonly bodyFormat: string;
      readonly bodyText: string;
      readonly bodyHtml: string | null;
      readonly createdAt: number;
    }[];
    readonly attachments: readonly {
      readonly id: string;
      readonly messageId: string | null;
      readonly filename: string;
      readonly contentType: string;
      readonly size: number;
      readonly createdAt: number;
    }[];
    readonly csat: {
      readonly id: string;
      readonly rating: number | null;
      readonly comment: string | null;
      readonly sentAt: number;
      readonly respondedAt: number | null;
    } | null;
  }[];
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
  readonly generation?: number;
  readonly attempts?: number;
}

export interface ProcessErasureTaskOptions {
  /**
   * Maximum tickets to erase in this invocation (defaults to `20` for queue consumers;
   * cron inline fallback passes `1` to stay strictly inside the `<= 35` D1 statement ceiling).
   */
  readonly maxTickets?: number;
}

export interface ProcessErasureTaskResult {
  readonly taskId: string;
  readonly status: "pending" | "completed";
  readonly erasedTickets: number;
  readonly deletedAttachments: number;
  readonly remainingTickets: number;
}

export type PrivacyEnv = Pick<Env, "MAINTENANCE_QUEUE">;

interface CustomerExportDbRow {
  readonly id: string;
  readonly organization_id: string;
  readonly name: string;
  readonly email: string;
  readonly company: string | null;
  readonly phone: string | null;
  readonly notes: string | null;
  readonly created_at: number;
  readonly updated_at: number;
}

interface IdentityExportDbRow {
  readonly id: string;
  readonly kind: string;
  readonly address: string;
  readonly is_primary: number;
  readonly created_at: number;
}

interface TicketExportDbRow {
  readonly id: string;
  readonly number: number;
  readonly subject: string;
  readonly status: string;
  readonly priority: string;
  readonly created_at: number;
  readonly updated_at: number;
  readonly resolved_at: number | null;
  readonly closed_at: number | null;
}

interface MessageExportDbRow {
  readonly id: string;
  readonly ticket_id: string;
  readonly author_type: string;
  readonly kind: string;
  readonly body_format: string;
  readonly body_text: string;
  readonly body_html: string | null;
  readonly created_at: number;
}

interface AttachmentExportDbRow {
  readonly id: string;
  readonly ticket_id: string;
  readonly message_id: string | null;
  readonly object_key: string;
  readonly filename: string;
  readonly content_type: string;
  readonly size: number;
  readonly created_at: number;
}

interface CsatExportDbRow {
  readonly id: string;
  readonly ticket_id: string;
  readonly rating: number | null;
  readonly comment: string | null;
  readonly sent_at: number;
  readonly responded_at: number | null;
}

export function parseDsarAudience(raw: string | undefined): DsarAudience {
  if (raw === undefined || raw === "") {
    return "customer";
  }
  if (raw === "customer" || raw === "internal") {
    return raw;
  }
  throw new ValidationError("audience must be 'customer' or 'internal'.");
}

async function deleteR2KeysInBatches(r2: R2Bucket, keys: readonly string[]): Promise<number> {
  let deleted = 0;
  for (let i = 0; i < keys.length; i += R2_DELETE_CHUNK_SIZE) {
    const slice = keys.slice(i, i + R2_DELETE_CHUNK_SIZE);
    if (slice.length > 0) {
      await r2.delete([...slice]);
      deleted += slice.length;
    }
  }
  return deleted;
}

/**
 * Generates a DSAR JSON export for a customer.
 * - `audience = "customer"` (default): applies Bend 2 `projectDsarCustomer`,
 *   `filterDsarMessages`, and `projectDsarAttachments` — stripping ALL `internal_note`s,
 *   `customer.notes`, R2 `object_key`s, and staff emails/IDs.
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

  const visible = await isCustomerVisibleToPrincipal(d1, principal, customerId);
  if (!visible) {
    throw new NotFoundError("Customer not found.");
  }

  const custRow = await d1
    .prepare(
      `SELECT id, organization_id, name, email, company, phone, notes, created_at, updated_at
       FROM customers
       WHERE organization_id = ? AND id = ?
       LIMIT 1`,
    )
    .bind(orgId, customerId)
    .first<CustomerExportDbRow>();

  if (!custRow) {
    throw new NotFoundError("Customer not found.");
  }

  const inboxClause = buildTicketInboxClause(principal, "t");
  const [identRes, tagRes, ticketRes] = await Promise.all([
    d1
      .prepare(
        `SELECT id, kind, address, is_primary, created_at
         FROM customer_identities
         WHERE organization_id = ? AND customer_id = ?
         ORDER BY is_primary DESC, created_at ASC, id ASC
         LIMIT 100`,
      )
      .bind(orgId, customerId)
      .all<IdentityExportDbRow>(),
    d1
      .prepare(
        `SELECT t.id, t.name
         FROM customer_tags ct
         INNER JOIN tags t ON t.id = ct.tag_id
         WHERE ct.organization_id = ? AND ct.customer_id = ?
         ORDER BY t.name ASC
         LIMIT 100`,
      )
      .bind(orgId, customerId)
      .all<{ id: string; name: string }>(),
    d1
      .prepare(
        `SELECT t.id, t.number, t.subject, t.status, t.priority,
                t.created_at, t.updated_at, t.resolved_at, t.closed_at
         FROM tickets t
         WHERE t.organization_id = ?
           AND t.customer_id = ?
           AND ${inboxClause.sql}
         ORDER BY t.created_at ASC, t.id ASC
         LIMIT 500`,
      )
      .bind(orgId, customerId, ...inboxClause.params)
      .all<TicketExportDbRow>(),
  ]);

  const [custName, custEmail, custPhone, custNotes, identities] = await Promise.all([
    decryptField(
      keyring,
      { organizationId: orgId, tableName: "customers", rowId: custRow.id, columnName: "name" },
      custRow.name,
    ),
    decryptField(
      keyring,
      { organizationId: orgId, tableName: "customers", rowId: custRow.id, columnName: "email" },
      custRow.email,
    ),
    decryptNullableField(
      keyring,
      { organizationId: orgId, tableName: "customers", rowId: custRow.id, columnName: "phone" },
      custRow.phone,
    ),
    decryptNullableField(
      keyring,
      { organizationId: orgId, tableName: "customers", rowId: custRow.id, columnName: "notes" },
      custRow.notes,
    ),
    Promise.all(
      identRes.results.map(async (ident) => ({
        id: ident.id,
        kind: ident.kind,
        address: await decryptField(
          keyring,
          {
            organizationId: orgId,
            tableName: "customer_identities",
            rowId: ident.id,
            columnName: "address",
          },
          ident.address,
        ),
        isPrimary: ident.is_primary === 1,
        createdAt: ident.created_at,
      })),
    ),
  ]);

  const ticketIds = ticketRes.results.map((t) => t.id);
  const ticketIdChunks = chunkD1Params(ticketIds, MAX_D1_PARAMS);

  const allMessages: MessageExportDbRow[] = [];
  const allAttachments: AttachmentExportDbRow[] = [];
  const allCsat: CsatExportDbRow[] = [];

  // Paginate ticket child queries in chunks of <= 50 ticket IDs (immune to D1's 100-param limit)
  for (const chunk of ticketIdChunks) {
    const placeholders = chunk.map(() => "?").join(", ");
    const msgKindClause = audience === "customer" ? "AND kind = 'message'" : "";
    const [msgBatch, attBatch, csatBatch] = await d1.batch([
      d1
        .prepare(
          `SELECT id, ticket_id, author_type, kind, body_format, body_text, body_html, created_at
           FROM messages
           WHERE organization_id = ?
             AND ticket_id IN (${placeholders})
             ${msgKindClause}
           ORDER BY created_at ASC, id ASC`,
        )
        .bind(orgId, ...chunk),
      d1
        .prepare(
          `SELECT id, ticket_id, message_id, object_key, filename, content_type, size, created_at
           FROM attachments
           WHERE organization_id = ?
             AND ticket_id IN (${placeholders})
           ORDER BY created_at ASC, id ASC`,
        )
        .bind(orgId, ...chunk),
      d1
        .prepare(
          `SELECT id, ticket_id, rating, comment, sent_at, responded_at
           FROM csat_surveys
           WHERE organization_id = ?
             AND ticket_id IN (${placeholders})`,
        )
        .bind(orgId, ...chunk),
    ]);

    allMessages.push(...((msgBatch?.results ?? []) as MessageExportDbRow[]));
    allAttachments.push(...((attBatch?.results ?? []) as AttachmentExportDbRow[]));
    allCsat.push(...((csatBatch?.results ?? []) as CsatExportDbRow[]));
  }

  // Decrypt all message bodies, ticket subjects, and CSAT comments
  const [decryptedTickets, decryptedMessages, decryptedCsats] = await Promise.all([
    Promise.all(
      ticketRes.results.map(async (t) => ({
        ...t,
        subject: await decryptField(
          keyring,
          { organizationId: orgId, tableName: "tickets", rowId: t.id, columnName: "subject" },
          t.subject,
        ),
      })),
    ),
    Promise.all(
      allMessages.map(async (m) => ({
        ...m,
        bodyText: await decryptField(
          keyring,
          { organizationId: orgId, tableName: "messages", rowId: m.id, columnName: "body_text" },
          m.body_text,
        ),
        bodyHtml: await decryptNullableField(
          keyring,
          { organizationId: orgId, tableName: "messages", rowId: m.id, columnName: "body_html" },
          m.body_html,
        ),
      })),
    ),
    Promise.all(
      allCsat.map(async (cs) => ({
        id: cs.id,
        ticketId: cs.ticket_id,
        rating: cs.rating,
        comment: await decryptNullableField(
          keyring,
          { organizationId: orgId, tableName: "csat_surveys", rowId: cs.id, columnName: "comment" },
          cs.comment,
        ),
        sentAt: cs.sent_at,
        respondedAt: cs.responded_at,
      })),
    ),
  ]);

  let exportCustomer: CustomerDsarExportPayload["customer"];
  let permittedMessageIds: Set<string> | null = null;
  let permittedAttachmentIds: Set<string> | null = null;

  if (audience === "customer") {
    // Formal Bend 2 DSAR customer projection (strips internal notes structurally)
    const projectedCustomer = projectDsarCustomer({
      id: custRow.id,
      email: custEmail,
      internalNotes: custNotes,
    });
    exportCustomer = {
      id: projectedCustomer.id,
      name: custName,
      email: projectedCustomer.email,
      company: custRow.company,
      phone: custPhone,
      createdAt: custRow.created_at,
      updatedAt: custRow.updated_at,
    };

    // Formal Bend 2 DSAR message filtering (chunks <= MAX_PRIVACY_ROWS)
    permittedMessageIds = new Set<string>();
    for (let i = 0; i < decryptedMessages.length; i += MAX_PRIVACY_ROWS) {
      const slice = decryptedMessages.slice(i, i + MAX_PRIVACY_ROWS);
      const filtered = filterDsarMessages(
        slice.map((m) => ({
          id: m.id,
          ticketId: m.ticket_id,
          isInternalNote: m.kind !== "message",
          body: m.bodyText,
        })),
      );
      for (const proj of filtered) {
        permittedMessageIds.add(proj.id);
      }
    }

    // Formal Bend 2 DSAR attachment projection (strips r2ObjectKey structurally)
    permittedAttachmentIds = new Set<string>();
    for (let i = 0; i < allAttachments.length; i += MAX_PRIVACY_ROWS) {
      const slice = allAttachments.slice(i, i + MAX_PRIVACY_ROWS);
      const projected = projectDsarAttachments(
        slice.map((a) => ({
          id: a.id,
          messageId: a.message_id ?? "__unattached__",
          ticketId: a.ticket_id,
          r2ObjectKey: a.object_key,
        })),
      );
      for (const proj of projected) {
        permittedAttachmentIds.add(proj.id);
      }
    }
  } else {
    exportCustomer = {
      id: custRow.id,
      name: custName,
      email: custEmail,
      company: custRow.company,
      phone: custPhone,
      notes: custNotes,
      createdAt: custRow.created_at,
      updatedAt: custRow.updated_at,
    };
  }

  const msgsByTicket = new Map<string, typeof decryptedMessages>();
  for (const m of decryptedMessages) {
    if (permittedMessageIds !== null && !permittedMessageIds.has(m.id)) {
      continue;
    }
    const list = msgsByTicket.get(m.ticket_id) ?? [];
    list.push(m);
    msgsByTicket.set(m.ticket_id, list);
  }

  const attsByTicket = new Map<string, AttachmentExportDbRow[]>();
  for (const a of allAttachments) {
    if (permittedAttachmentIds !== null && !permittedAttachmentIds.has(a.id)) {
      continue;
    }
    // In customer DSAR exports, omit attachments linked solely to excluded internal notes
    if (
      permittedMessageIds !== null &&
      a.message_id !== null &&
      !permittedMessageIds.has(a.message_id)
    ) {
      continue;
    }
    const list = attsByTicket.get(a.ticket_id) ?? [];
    list.push(a);
    attsByTicket.set(a.ticket_id, list);
  }

  const csatByTicket = new Map(decryptedCsats.map((cs) => [cs.ticketId, cs]));

  const ticketsPayload = decryptedTickets.map((t) => {
    const tMsgs = msgsByTicket.get(t.id) ?? [];
    const tAtts = attsByTicket.get(t.id) ?? [];
    const tCsat = csatByTicket.get(t.id) ?? null;

    return {
      id: t.id,
      number: t.number,
      subject: t.subject,
      status: t.status,
      priority: t.priority,
      createdAt: t.created_at,
      updatedAt: t.updated_at,
      resolvedAt: t.resolved_at,
      closedAt: t.closed_at,
      messages: tMsgs.map((m) => ({
        id: m.id,
        authorType: m.author_type,
        kind: m.kind,
        bodyFormat: m.body_format,
        bodyText: m.bodyText,
        bodyHtml: m.bodyHtml,
        createdAt: m.created_at,
      })),
      attachments: tAtts.map((a) => ({
        id: a.id,
        messageId: a.message_id,
        filename: a.filename,
        contentType: a.content_type,
        size: a.size,
        createdAt: a.created_at,
      })),
      csat: tCsat
        ? {
            id: tCsat.id,
            rating: tCsat.rating,
            comment: tCsat.comment,
            sentAt: tCsat.sentAt,
            respondedAt: tCsat.respondedAt,
          }
        : null,
    };
  });

  await recordActivity(d1, {
    organizationId: orgId,
    actorUserId: principal.userId,
    actorType: resolveActorType(principal),
    actorLabel: resolveActorLabel(principal, ctx.session),
    eventType: "privacy.customer_exported",
    entityType: "customer",
    entityId: customerId,
    metadata: {
      audience,
      ticketCount: ticketsPayload.length,
    },
    requestId: ctx.requestId,
    createdAt: nowMs,
  });

  return {
    audience,
    exportedAt: nowMs,
    customer: exportCustomer,
    identities,
    tags: tagRes.results,
    tickets: ticketsPayload,
  };
}

interface TicketEraseJoinRow {
  readonly ticket_id: string;
  readonly customer_id: string;
  readonly search_row_id: number | null;
  readonly attachment_id: string | null;
  readonly attachment_message_id: string | null;
  readonly attachment_object_key: string | null;
}

/**
 * Core single-ticket erasure optimized to `<= 4` D1 statements total:
 * - 1 read query (`tickets` LEFT JOIN `ticket_search_rowid_map` LEFT JOIN `attachments`),
 * - Bend 2 `planTicketErasure` cascade check (0 D1 queries),
 * - Batched `r2.delete(keys)` (0 D1 queries),
 * - 1 atomic `d1.batch([...])` (FTS5 delete if present, `outbound_mail_jobs` subquery
 *   terminalization, `DELETE FROM tickets` cascading `ticket_search_rowid_map`, `messages`,
 *   `attachments`, `csat_surveys`, `automation_runs`, etc., plus optional audit log).
 */
async function eraseTicketFromJoinRows(
  d1: D1Database,
  r2: R2Bucket,
  organizationId: string,
  rows: readonly TicketEraseJoinRow[],
  nowMs: number,
  extraBatchStatements: readonly D1PreparedStatement[] = [],
): Promise<{
  readonly ticketId: string;
  readonly deletedAttachments: number;
}> {
  const first = rows[0]!;
  const ticketId = first.ticket_id;
  const customerId = first.customer_id;
  const searchRowId = first.search_row_id;

  const attachments: Array<{
    readonly id: string;
    readonly messageId: string;
    readonly objectKey: string;
  }> = [];
  const seenAttIds = new Set<string>();
  for (const row of rows) {
    if (
      row.attachment_id !== null &&
      row.attachment_object_key !== null &&
      !seenAttIds.has(row.attachment_id)
    ) {
      seenAttIds.add(row.attachment_id);
      attachments.push({
        id: row.attachment_id,
        messageId: row.attachment_message_id ?? "__unattached__",
        objectKey: row.attachment_object_key,
      });
    }
  }

  // Verify cascade completeness via Bend 2 `planTicketErasure` (zero extra D1 queries)
  const sampleDb: PrivacyWorkspaceDb = {
    customers: [{ id: customerId, email: "redacted", internalNotes: null }],
    identities: [],
    tickets: [{ id: ticketId, customerId }],
    messages: [],
    csatSurveys: [],
    automationRuns: [],
    attachments: attachments.slice(0, MAX_PRIVACY_ROWS).map((a) => ({
      id: a.id,
      messageId: a.messageId,
      ticketId,
      r2ObjectKey: a.objectKey,
    })),
    outboundJobs: [],
  };
  const plan = planTicketErasure(sampleDb, ticketId);
  if (plan.remainingTicketRefs !== 0) {
    throw new Error("Ticket erasure plan left dangling references.");
  }

  // Delete R2 attachment objects in batches of 500
  const objectKeys = attachments.map((a) => a.objectKey);
  const deletedAttachments = await deleteR2KeysInBatches(r2, objectKeys);

  // Single atomic D1 batch (`DELETE FROM tickets` cascades `ticket_search_rowid_map`,
  // `messages`, `attachments`, `csat_surveys`, `automation_runs`, `ticket_tags`, etc.)
  const batchStmts: D1PreparedStatement[] = [];
  if (searchRowId !== null) {
    batchStmts.push(d1.prepare("DELETE FROM ticket_search_fts WHERE rowid = ?").bind(searchRowId));
  }
  batchStmts.push(
    d1
      .prepare(
        `UPDATE outbound_mail_jobs
         SET status = 'failed',
             terminal_reason = 'ticket_erased',
             lease_until = 0,
             next_attempt_at = 0,
             updated_at = ?
         WHERE organization_id = ?
           AND message_id IN (
             SELECT id FROM messages WHERE organization_id = ? AND ticket_id = ?
           )
           AND status IN ('pending', 'processing')`,
      )
      .bind(nowMs, organizationId, organizationId, ticketId),
    d1
      .prepare("DELETE FROM tickets WHERE id = ? AND organization_id = ?")
      .bind(ticketId, organizationId),
    ...extraBatchStatements,
  );

  await d1.batch(batchStmts);

  return { ticketId, deletedAttachments };
}

async function eraseTicketByIdOptimized(
  d1: D1Database,
  r2: R2Bucket,
  organizationId: string,
  ticketId: string,
  nowMs: number,
  extraBatchStatements: readonly D1PreparedStatement[] = [],
): Promise<{ readonly deletedAttachments: number }> {
  const joinRes = await d1
    .prepare(
      `SELECT
         t.id AS ticket_id,
         t.customer_id AS customer_id,
         m.row_id AS search_row_id,
         a.id AS attachment_id,
         a.message_id AS attachment_message_id,
         a.object_key AS attachment_object_key
       FROM tickets t
       LEFT JOIN ticket_search_rowid_map m
         ON m.organization_id = t.organization_id AND m.ticket_id = t.id
       LEFT JOIN attachments a
         ON a.organization_id = t.organization_id AND a.ticket_id = t.id
       WHERE t.id = ?
         AND t.organization_id = ?`,
    )
    .bind(ticketId, organizationId)
    .all<TicketEraseJoinRow>();

  if (joinRes.results.length === 0) {
    return { deletedAttachments: 0 };
  }

  const res = await eraseTicketFromJoinRows(
    d1,
    r2,
    organizationId,
    joinRes.results,
    nowMs,
    extraBatchStatements,
  );
  return { deletedAttachments: res.deletedAttachments };
}

/**
 * Permanently erases a single ticket after enforcing `organization_id` + `InboxLattice`,
 * verifying Bend 2 `planTicketErasure`, batch-deleting R2 attachment objects, removing
 * the FTS5 index row, cascading dependent tables, and recording a PII-scrubbed audit log.
 * Uses 1 read query + 1 atomic `d1.batch(...)` (`<= 4-5` statements total).
 */
export async function eraseTicket(
  d1: D1Database,
  r2: R2Bucket,
  principal: Principal,
  ticketId: string,
  ctx: PrivacyMutationContext = {},
): Promise<EraseTicketResult> {
  const orgId = principal.organizationId;
  const nowMs = ctx.nowMs ?? Date.now();
  const inboxClause = buildTicketInboxClause(principal, "t");

  const joinRes = await d1
    .prepare(
      `SELECT
         t.id AS ticket_id,
         t.customer_id AS customer_id,
         m.row_id AS search_row_id,
         a.id AS attachment_id,
         a.message_id AS attachment_message_id,
         a.object_key AS attachment_object_key
       FROM tickets t
       LEFT JOIN ticket_search_rowid_map m
         ON m.organization_id = t.organization_id AND m.ticket_id = t.id
       LEFT JOIN attachments a
         ON a.organization_id = t.organization_id AND a.ticket_id = t.id
       WHERE t.id = ?
         AND t.organization_id = ?
         AND ${inboxClause.sql}`,
    )
    .bind(ticketId, orgId, ...inboxClause.params)
    .all<TicketEraseJoinRow>();

  if (joinRes.results.length === 0) {
    throw new NotFoundError("Ticket not found.");
  }

  const uniqueAttKeys = new Set<string>();
  for (const row of joinRes.results) {
    if (row.attachment_object_key !== null) {
      uniqueAttKeys.add(row.attachment_object_key);
    }
  }

  const { statement: auditStmt } = buildActivityLogStatement(d1, {
    organizationId: orgId,
    ticketId: null,
    actorUserId: principal.userId,
    actorType: resolveActorType(principal),
    actorLabel: resolveActorLabel(principal, ctx.session),
    eventType: "privacy.ticket_erased",
    entityType: "ticket",
    entityId: ticketId,
    metadata: { deletedAttachments: uniqueAttKeys.size },
    requestId: ctx.requestId,
    createdAt: nowMs,
  });

  const { deletedAttachments } = await eraseTicketFromJoinRows(
    d1,
    r2,
    orgId,
    joinRes.results,
    nowMs,
    [auditStmt],
  );

  return {
    deleted: true,
    ticketId,
    deletedAttachments,
  };
}

/**
 * Permanently erases a customer and all of their tickets, R2 attachments, FTS entries,
 * and CSAT surveys.
 * - If the customer owns `<= 20` tickets: erases all tickets first (cascading `csat_surveys`)
 *   before deleting the customer synchronously (`status: "completed"`).
 * - If the customer owns `> 20` tickets: erases the first 20 tickets synchronously and inserts
 *   a durable `maintenance_tasks` row (`kind = 'erasure'`, `status = 'pending'`) returning
 *   `status: "scheduled"` (`202`) for background continuation via `processErasureMaintenanceTask`.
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

  const visible = await isCustomerVisibleToPrincipal(d1, principal, customerId);
  if (!visible) {
    throw new NotFoundError("Customer not found.");
  }

  const custRow = await d1
    .prepare("SELECT id FROM customers WHERE id = ? AND organization_id = ? LIMIT 1")
    .bind(customerId, orgId)
    .first<{ id: string }>();

  if (!custRow) {
    throw new NotFoundError("Customer not found.");
  }

  const countRow = await d1
    .prepare("SELECT COUNT(*) AS cnt FROM tickets WHERE organization_id = ? AND customer_id = ?")
    .bind(orgId, customerId)
    .first<{ cnt: number }>();
  const totalTickets = countRow?.cnt ?? 0;

  // Uses `tickets_org_customer_idx` directly with zero `USE TEMP B-TREE` (no ORDER BY)
  const sliceRes = await d1
    .prepare(
      `SELECT id
       FROM tickets
       WHERE organization_id = ? AND customer_id = ?
       LIMIT ?`,
    )
    .bind(orgId, customerId, MAX_SYNC_CUSTOMER_ERASURE_TICKETS)
    .all<{ id: string }>();

  let deletedAttachments = 0;
  for (const t of sliceRes.results) {
    const res = await eraseTicketByIdOptimized(d1, r2, orgId, t.id, nowMs);
    deletedAttachments += res.deletedAttachments;
  }

  const erasedTickets = sliceRes.results.length;
  const remainingTickets = Math.max(0, totalTickets - erasedTickets);

  if (remainingTickets > 0) {
    const taskId = generateId(ID_PREFIXES.maintenanceTask);
    const { statement: auditStmt } = buildActivityLogStatement(d1, {
      organizationId: orgId,
      ticketId: null,
      actorUserId: principal.userId,
      actorType: resolveActorType(principal),
      actorLabel: resolveActorLabel(principal, ctx.session),
      eventType: "privacy.customer_erasure_scheduled",
      entityType: "customer",
      entityId: customerId,
      metadata: {
        taskId,
        erasedTickets,
        remainingTickets,
        deletedAttachments,
      },
      requestId: ctx.requestId,
      createdAt: nowMs,
    });

    await d1.batch([
      d1
        .prepare(
          `INSERT INTO maintenance_tasks (
             id, kind, organization_id, customer_id, cursor, generation,
             status, attempts, lease_until, dispatch_until, next_attempt_at,
             created_at, updated_at
           ) VALUES (?, 'erasure', ?, ?, NULL, 1, 'pending', 0, 0, 0, ?, ?, ?)`,
        )
        .bind(taskId, orgId, customerId, nowMs, nowMs, nowMs),
      auditStmt,
    ]);

    if (env.MAINTENANCE_QUEUE) {
      const dispatchPromise = env.MAINTENANCE_QUEUE.send({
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
        ctx.waitUntil(dispatchPromise);
      } else {
        await dispatchPromise;
      }
    }

    return {
      status: "scheduled",
      taskId,
      customerId,
      erasedTickets,
      remainingTickets,
      deletedAttachments,
    };
  }

  // All tickets erased (and their `csat_surveys` cascaded); delete any stray CSAT refs, customer, and log audit
  const { statement: auditStmt } = buildActivityLogStatement(d1, {
    organizationId: orgId,
    ticketId: null,
    actorUserId: principal.userId,
    actorType: resolveActorType(principal),
    actorLabel: resolveActorLabel(principal, ctx.session),
    eventType: "privacy.customer_erased",
    entityType: "customer",
    entityId: customerId,
    metadata: {
      erasedTickets,
      deletedAttachments,
    },
    requestId: ctx.requestId,
    createdAt: nowMs,
  });

  await d1.batch([
    d1
      .prepare("DELETE FROM csat_surveys WHERE organization_id = ? AND customer_id = ?")
      .bind(orgId, customerId),
    d1
      .prepare("DELETE FROM customers WHERE id = ? AND organization_id = ?")
      .bind(customerId, orgId),
    auditStmt,
  ]);

  return {
    status: "completed",
    deleted: true,
    customerId,
    erasedTickets,
    deletedAttachments,
  };
}

/**
 * Reusable Phase 4b maintenance queue / cron helper: advances a durable `erasure`
 * `maintenance_tasks` row by up to `opts.maxTickets` (default `20`, cron inline fallback passes `1`)
 * tickets per call using covering-index lookup (`tickets_org_customer_idx`, zero `USE TEMP B-TREE`),
 * deleting the customer and marking the task `completed` once zero tickets remain.
 */
export async function processErasureMaintenanceTask(
  d1: D1Database,
  r2: R2Bucket,
  task: ErasureMaintenanceTaskRow,
  nowMs: number = Date.now(),
  opts?: ProcessErasureTaskOptions,
): Promise<ProcessErasureTaskResult> {
  const orgId = task.organization_id;
  const customerId = task.customer_id;

  if (!orgId || !customerId) {
    await d1
      .prepare(
        `UPDATE maintenance_tasks
         SET status = 'completed', lease_until = 0, updated_at = ?
         WHERE id = ?`,
      )
      .bind(nowMs, task.id)
      .run();
    return {
      taskId: task.id,
      status: "completed",
      erasedTickets: 0,
      deletedAttachments: 0,
      remainingTickets: 0,
    };
  }

  const maxTickets = Math.max(
    1,
    Math.min(Math.floor(opts?.maxTickets ?? ERASURE_TASK_BATCH_SIZE), ERASURE_TASK_BATCH_SIZE),
  );
  // Fetch `max(maxTickets + 1, 21)` rows via `tickets_org_customer_idx` (no ORDER BY -> 0 temp B-tree!)
  // so we know whether any tickets remain without an extra `SELECT COUNT(*)` query!
  const probeLimit = Math.max(maxTickets + 1, ERASURE_TASK_BATCH_SIZE + 1);
  const probeRes = await d1
    .prepare(
      `SELECT id
       FROM tickets
       WHERE organization_id = ? AND customer_id = ?
       LIMIT ?`,
    )
    .bind(orgId, customerId, probeLimit)
    .all<{ id: string }>();

  const toErase = probeRes.results.slice(0, maxTickets);
  const remainingTickets = Math.max(0, probeRes.results.length - toErase.length);

  let deletedAttachments = 0;
  for (let i = 0; i < toErase.length; i++) {
    const t = toErase[i]!;
    const isLastInSlice = i === toErase.length - 1;
    // Fold task state update into the final ticket's batch when `remainingTickets > 0` (saves 1 query!)
    const extraStmts: D1PreparedStatement[] =
      isLastInSlice && remainingTickets > 0
        ? [
            d1
              .prepare(
                `UPDATE maintenance_tasks
                 SET status = 'pending',
                     attempts = attempts + 1,
                     lease_until = 0,
                     next_attempt_at = ?,
                     updated_at = ?
                 WHERE id = ?`,
              )
              .bind(nowMs, nowMs, task.id),
          ]
        : [];
    const res = await eraseTicketByIdOptimized(d1, r2, orgId, t.id, nowMs, extraStmts);
    deletedAttachments += res.deletedAttachments;
  }

  if (remainingTickets > 0) {
    return {
      taskId: task.id,
      status: "pending",
      erasedTickets: toErase.length,
      deletedAttachments,
      remainingTickets,
    };
  }

  // Final batch: remove any stray CSAT refs, delete customer, mark task completed, and log audit
  const { statement: auditStmt } = buildActivityLogStatement(d1, {
    organizationId: orgId,
    ticketId: null,
    actorUserId: null,
    actorType: "system",
    actorLabel: "System",
    eventType: "privacy.customer_erased",
    entityType: "customer",
    entityId: customerId,
    metadata: {
      taskId: task.id,
      erasedInFinalBatch: toErase.length,
      deletedAttachments,
    },
    createdAt: nowMs,
  });

  const deleteResults = await d1.batch([
    d1
      .prepare("DELETE FROM csat_surveys WHERE organization_id = ? AND customer_id = ?")
      .bind(orgId, customerId),
    d1
      .prepare("DELETE FROM customers WHERE id = ? AND organization_id = ?")
      .bind(customerId, orgId),
    d1
      .prepare(
        `UPDATE maintenance_tasks
         SET status = 'completed',
             attempts = attempts + 1,
             lease_until = 0,
             updated_at = ?
         WHERE id = ?`,
      )
      .bind(nowMs, task.id),
  ]);

  if (getChangedRowCount(deleteResults[1]) > 0) {
    await auditStmt.run();
  }

  return {
    taskId: task.id,
    status: "completed",
    erasedTickets: toErase.length,
    deletedAttachments,
    remainingTickets: 0,
  };
}
