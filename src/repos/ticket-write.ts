// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

// Every ticket mutation has the same shape: one batch reads all it needs, the new state is planned in
// memory, and one atomic batch writes it. The write only takes effect on tickets still at the version
// it was planned on; whoever lost a race plans again.

import {
  encryptColumns,
  resolveSearchEncryptionMode,
  type FleRowContext,
  type Keyring,
} from "../crypto";
import { camelRow } from "../db/rows";
import type { Env } from "../env";
import type { RequestWaitUntil, SessionRecord } from "../middleware";
import { sanitizeLogPayload } from "../security";
import { buildActivityLogValues } from "../services/primitives";
import {
  parseSatisfactionEnabled,
  SATISFACTION_SETTING_KEY,
} from "../services/primitives/csat-claim";
import {
  columnName,
  query,
  TICKET_UNCHANGED,
  type SqlCondition,
  type SqlValue,
  type TicketRows,
  type TicketVersion,
} from "../services/primitives/batch";
import {
  breachNoticeSql,
  BUSINESS_HOURS_SETTING_KEY,
  computeContextSlaTargets,
  parseSlaContext,
  slaPoliciesQuery,
  type SlaContext,
} from "../services/primitives/sla-targets";
import {
  prepareWebhookDeliveries,
  sendWebhookDeliveries,
  webhookEndpointsQuery,
  type WebhookEndpointRow,
  type WebhookEvent,
} from "../services/primitives/webhook-emit";
import { ConflictError, ERROR_CODES } from "../shared/errors";
import { generateId, ID_PREFIXES } from "../shared/ids";
import type { Principal } from "../shared/types";
import { formatNormalizedSearch, resolveActorLabel, resolveActorType } from "./shared";
import type { TicketRecord } from "./tickets";

const MAX_WRITE_ATTEMPTS = 3;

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

export interface TicketMutationContext {
  readonly selfHosts: ReadonlySet<string> | readonly string[];
  /** Without it webhooks and queued mail stay durable in D1 for the cron sweeper to send. */
  readonly waitUntil?: RequestWaitUntil;
  /** Only for functions without an `env` parameter: lets them send webhooks without waiting for cron. */
  readonly env?: TicketRepoEnv;
  readonly session?: SessionRecord;
  readonly requestId?: string | null;
  readonly nowMs?: number;
}

/** Who changes tickets, when, and with what. */
export interface TicketOperation {
  readonly d1: D1Database;
  readonly keyring: Keyring;
  readonly principal: Principal;
  readonly organizationId: string;
  readonly ctx: TicketMutationContext;
  readonly nowMs: number;
}

export function startOperation(
  d1: D1Database,
  keyring: Keyring,
  principal: Principal,
  ctx: TicketMutationContext,
): TicketOperation {
  const { organizationId } = principal;
  return { d1, keyring, principal, organizationId, ctx, nowMs: ctx.nowMs ?? Date.now() };
}

/** Follow-up work whose outcome the response does not depend on: after it if possible, never failing it. */
export async function runAfterCommit(
  { ctx, organizationId }: TicketOperation,
  event: string,
  work: Promise<unknown>,
): Promise<void> {
  const settled = work.catch((err: unknown) => {
    console.error(sanitizeLogPayload({ event, organizationId, error: err }));
  });
  if (ctx.waitUntil) {
    ctx.waitUntil(settled);
  } else {
    await settled;
  }
}

/** Workspace configuration every ticket write depends on. */
export interface WriteContext {
  readonly sla: SlaContext;
  readonly satisfactionEnabled: boolean;
  readonly endpoints: readonly WebhookEndpointRow[];
}

export function writeContextQueries({ d1, organizationId }: TicketOperation) {
  return {
    settings: query<{ key: string; value: string }>(
      d1,
      "SELECT key, value FROM organization_settings WHERE organization_id = ? AND key IN (?, ?)",
      organizationId,
      BUSINESS_HOURS_SETTING_KEY,
      SATISFACTION_SETTING_KEY,
    ),
    policies: slaPoliciesQuery(d1, organizationId),
    endpoints: webhookEndpointsQuery(d1, organizationId),
  };
}

export function parseWriteContext(
  organizationId: string,
  rows: {
    readonly settings: readonly { readonly key: string; readonly value: string }[];
    readonly policies: Parameters<typeof parseSlaContext>[2];
    readonly endpoints: readonly WebhookEndpointRow[];
  },
): WriteContext {
  const settings = new Map(rows.settings.map(({ key, value }) => [key, value]));
  return {
    sla: parseSlaContext(organizationId, settings.get(BUSINESS_HOURS_SETTING_KEY), rows.policies),
    satisfactionEnabled: parseSatisfactionEnabled(settings.get(SATISFACTION_SETTING_KEY)),
    endpoints: rows.endpoints,
  };
}

export interface TicketChange {
  readonly before: TicketRecord;
  readonly after: TicketRecord;
  /** The fields to write: only what changed, so that nobody else's columns are overwritten. */
  readonly columns: Partial<TicketRecord>;
}

const SLA_INPUT_FIELDS: readonly (keyof TicketRecord)[] = [
  "status",
  "priority",
  "snoozedUntil",
  "snoozedTotalMs",
  "firstResponseAt",
];

/**
 * Plans moving a ticket to the desired field values. Its SLA targets are computed anew when they
 * depend on one of them, unless `sla` is `null`.
 */
export function planTicketChange(
  before: TicketRecord,
  desired: Partial<TicketRecord>,
  sla: SlaContext | null,
  nowMs: number,
): TicketChange {
  const changed: Partial<TicketRecord> = Object.fromEntries(
    Object.entries(desired).filter(
      ([field, value]) => value !== before[field as keyof TicketRecord],
    ),
  );
  const targets =
    sla && SLA_INPUT_FIELDS.some((field) => field in changed)
      ? computeContextSlaTargets(sla, { ...before, ...changed }, nowMs)
      : {};
  const columns = { ...changed, ...targets, version: before.version + 1, updatedAt: nowMs };
  return { before, after: { ...before, ...columns }, columns };
}

/** Returns a record ready to be stored, with the named fields encrypted where present. */
export async function sealFields<T extends object>(
  keyring: Keyring,
  ctx: FleRowContext,
  record: T,
  fields: readonly (keyof T & string)[],
): Promise<T> {
  const plain = Object.fromEntries(
    fields
      .filter((field) => field in record)
      .map((field) => [columnName(field), record[field] as string | null]),
  );
  return { ...record, ...camelRow(await encryptColumns(keyring, ctx, plain)) };
}

/** A ticket's fields as stored in `tickets`, including the derived `normalized_search`. */
export async function sealTicket<T extends Partial<TicketRecord>>(
  { keyring, organizationId, ctx }: TicketOperation,
  ticketId: string,
  fields: T,
  searchChunks: readonly (string | null)[],
): Promise<T> {
  const sealed = await sealFields<Partial<TicketRecord>>(
    keyring,
    { organizationId, tableName: "tickets", rowId: ticketId },
    fields,
    ["subject", "lastMessagePreview", "snoozeReason"],
  );
  const searchMode = resolveSearchEncryptionMode(ctx.env?.SEARCH_ENCRYPTION_MODE);
  return {
    ...fields,
    ...sealed,
    ...("subject" in fields
      ? { normalizedSearch: formatNormalizedSearch(searchMode, searchChunks) }
      : {}),
  };
}

/**
 * Versioned UPDATEs returning the ids they applied to. Tickets that change the same columns share
 * one statement, so a bulk update costs one or two however many tickets it touches.
 */
async function buildTicketUpdates(
  op: TicketOperation,
  changes: readonly TicketChange[],
  guard: SqlCondition,
): Promise<D1PreparedStatement[]> {
  const sealed = await Promise.all(
    changes.map(async ({ before, after, columns }) => ({
      before,
      columns: await sealTicket(op, before.id, columns, [after.subject, after.lastMessagePreview]),
    })),
  );
  const groups = Map.groupBy(sealed, ({ columns }) => Object.keys(columns).join());
  return [...groups.values()].map((group) => {
    const fields = Object.keys(group[0]?.columns ?? {});
    const valueOf = (field: string) => `u.value ->> ${fields.indexOf(field) + 2}`;
    const assignments = fields.map((field) =>
      field === "slaBreachNotifiedAt"
        ? `sla_breach_notified_at = ${breachNoticeSql(valueOf("slaState"), valueOf("nextSlaKind"))}`
        : `${columnName(field)} = ${valueOf(field)}`,
    );
    const payload = group.map(({ before, columns }) => [
      before.id,
      before.version,
      ...(Object.values(columns) as SqlValue[]),
    ]);
    return query<{ id: string }>(
      op.d1,
      // The unary plus keeps SQLite on the primary key instead of an organization index.
      `UPDATE tickets SET ${assignments.join(", ")}
       FROM json_each(?) u
       WHERE tickets.id = u.value ->> 0
         AND tickets.version = u.value ->> 1
         AND +tickets.organization_id = ?
         AND ${guard.sql}
       RETURNING tickets.id`,
      JSON.stringify(payload),
      op.organizationId,
      ...guard.params,
    );
  });
}

export interface TicketWrite {
  /** Statements that must come first. Inserting the ticket itself returns its id. */
  readonly claims?: readonly D1PreparedStatement[];
  readonly rows: TicketRows;
  readonly statements?: readonly D1PreparedStatement[];
  readonly changes?: readonly TicketChange[];
  readonly events: readonly WebhookEvent[];
  /** What everything after `claims` depends on, when the ticket versions alone do not settle it. */
  readonly guard?: SqlCondition;
}

/**
 * Commits a planned write in one atomic batch and then sends its webhooks. Returns the ids of the
 * tickets it applied to; for any other ticket nothing was written.
 */
export async function commitTicketWrite(
  op: TicketOperation,
  { endpoints }: WriteContext,
  { claims = [], rows, statements = [], changes = [], events, guard }: TicketWrite,
): Promise<ReadonlySet<string>> {
  const { d1, keyring, organizationId, nowMs } = op;
  const { env, waitUntil, selfHosts } = op.ctx;
  const versions = new Map(changes.map(({ before }) => [before.id, before.version]));
  const deliveries = await prepareWebhookDeliveries(
    keyring,
    endpoints,
    organizationId,
    events,
    nowMs,
    env !== undefined && waitUntil !== undefined,
  );
  for (const { row, ticketId = "" } of deliveries) {
    rows.add("webhook_deliveries", { id: ticketId, version: versions.get(ticketId) ?? 1 }, row);
  }

  // The ticket update comes last: until then the old version vouches for the other statements.
  const results = await d1.batch<{ id?: string }>([
    ...claims,
    ...rows.inserts(d1, guard ?? TICKET_UNCHANGED),
    ...statements,
    ...(await buildTicketUpdates(op, changes, guard ?? { sql: "1 = 1", params: [] })),
  ]);
  const applied = new Set(results.flatMap((result) => result.results.map((row) => row.id ?? "")));
  if (env && waitUntil) {
    const committed = deliveries.filter(({ ticketId = "" }) => applied.has(ticketId));
    waitUntil(sendWebhookDeliveries(d1, keyring, env, { selfHosts }, committed, nowMs));
  }
  return applied;
}

export function versionConflict(details?: Record<string, unknown>): ConflictError {
  return new ConflictError(
    ERROR_CODES.TICKET_VERSION_CONFLICT,
    "This ticket changed in another session. Refresh and try again.",
    details,
  );
}

/**
 * Repeats an optimistic write that returns `null` when somebody else changed the ticket meanwhile.
 * Every attempt reads the ticket again, so a caller that pinned a version gets its conflict there.
 */
export async function retryOnRace<T>(attempt: () => Promise<T | null>): Promise<T> {
  for (let i = 0; i < MAX_WRITE_ATTEMPTS; i++) {
    const result = await attempt();
    if (result !== null) {
      return result;
    }
  }
  throw versionConflict();
}

/** Adds an `activity_logs` row attributed to the caller. */
export function addActivity(
  op: TicketOperation,
  rows: TicketRows,
  ticket: TicketVersion,
  eventType: string,
  metadata: Record<string, unknown>,
  messageId?: string,
): void {
  rows.add(
    "activity_logs",
    ticket,
    buildActivityLogValues({
      organizationId: op.organizationId,
      ticketId: ticket.id,
      actorUserId: op.principal.userId,
      actorType: resolveActorType(op.principal),
      actorLabel: resolveActorLabel(op.principal, op.ctx.session),
      eventType,
      entityType: messageId !== undefined ? "message" : "ticket",
      entityId: messageId ?? ticket.id,
      metadata,
      requestId: op.ctx.requestId,
      createdAt: op.nowMs,
    }),
  );
}

/** Adds the assignment history entry and, unless agents assign themselves, the notification. */
export function addAssignment(
  op: TicketOperation,
  rows: TicketRows,
  ticket: TicketVersion,
  { number, assignedUserId }: Pick<TicketRecord, "number" | "assignedUserId">,
): void {
  const base = { organizationId: op.organizationId, ticketId: ticket.id, createdAt: op.nowMs };
  rows.add("ticket_assignments", ticket, {
    ...base,
    id: generateId(ID_PREFIXES.ticketAssignment),
    assignedToUserId: assignedUserId,
    assignedByUserId: op.principal.userId,
  });
  if (assignedUserId !== null && assignedUserId !== op.principal.userId) {
    rows.add("notifications", ticket, {
      ...base,
      id: generateId(ID_PREFIXES.notification),
      userId: assignedUserId,
      type: "ticket_assigned",
      title: `Ticket #${number} assigned to you`,
    });
  }
}

/** Activity metadata describing what changed between two states of a ticket. */
export function describeChange({ before, after }: Pick<TicketChange, "before" | "after">) {
  return {
    ...(after.status !== before.status
      ? { fromStatus: before.status, toStatus: after.status }
      : {}),
    ...(after.priority !== before.priority
      ? { fromPriority: before.priority, toPriority: after.priority }
      : {}),
    ...(after.assignedUserId !== before.assignedUserId
      ? { assignedUserId: after.assignedUserId }
      : {}),
  };
}
