// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import type * as z from "zod";
import { buildKeysetPage, resolveActorType, type KeysetCursor } from "../repos";
import type { PaginatedResponse, Principal } from "../shared/types";
import { buildActivityLogValues, type ActivityLogInput } from "./primitives";

/** The authenticated caller, as recorded with activity logs. */
export interface ServiceActor {
  readonly principal: Principal;
  readonly actorLabel: string;
  readonly requestId?: string | null;
}

type ActivityActor = Pick<
  ActivityLogInput,
  "organizationId" | "actorUserId" | "actorType" | "actorLabel" | "requestId"
>;

function toActivityActor({ principal, actorLabel, requestId }: ServiceActor): ActivityActor {
  return {
    organizationId: principal.organizationId,
    actorUserId: principal.userId,
    actorType: resolveActorType(principal),
    actorLabel,
    requestId,
  };
}

/**
 * Runs a write together with its activity entry as one atomic D1 trip and returns the rows of the
 * write's `RETURNING` clause. The entry is only inserted when the write (the last statement, if
 * several are given) changed a row, so a missing row or a lost version race leaves no false history.
 */
export async function auditedWrite<Row>(
  d1: D1Database,
  actor: ServiceActor | ActivityActor,
  write: D1PreparedStatement | readonly D1PreparedStatement[],
  entry: Omit<ActivityLogInput, "id" | keyof ActivityActor>,
): Promise<Row[]> {
  const log = buildActivityLogValues({
    ...entry,
    ...("principal" in actor ? toActivityActor(actor) : actor),
  });
  const logStmt = d1
    .prepare(
      `INSERT INTO activity_logs (
         id, organization_id, ticket_id, actor_user_id, actor_type, actor_label,
         event_type, entity_type, entity_id, metadata, request_id, created_at
       )
       SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
       WHERE changes() > 0`,
    )
    .bind(
      log.id,
      log.organizationId,
      log.ticketId,
      log.actorUserId,
      log.actorType,
      log.actorLabel,
      log.eventType,
      log.entityType,
      log.entityId,
      log.metadata,
      log.requestId,
      log.createdAt,
    );

  const results = await d1.batch<Row>([write, logStmt].flat());
  return results.at(-2)?.results ?? [];
}

/** Stores one `organization_settings` JSON value and its activity entry. */
export async function saveOrgSetting(
  d1: D1Database,
  actor: ServiceActor,
  key: string,
  value: unknown,
  eventType: string,
  metadata: Record<string, unknown>,
  nowMs: number,
): Promise<void> {
  const { organizationId, userId } = actor.principal;
  const upsert = d1
    .prepare(
      `INSERT INTO organization_settings (organization_id, key, value, updated_by_user_id, updated_at)
       VALUES (?, ?, ?, ?, ?)
       ON CONFLICT(organization_id, key) DO UPDATE SET
         value = excluded.value,
         updated_by_user_id = excluded.updated_by_user_id,
         updated_at = excluded.updated_at`,
    )
    .bind(organizationId, key, JSON.stringify(value), userId, nowMs);
  await auditedWrite(d1, actor, upsert, {
    eventType,
    entityType: "organization_settings",
    entityId: key,
    metadata,
    createdAt: nowMs,
  });
}

type SqlValue = string | number | null;

/**
 * `SET` list for the columns a PATCH carries. Columns left `undefined` are not written at all, so
 * they keep whatever another request stored since the row was read.
 */
export function assignColumns(values: Readonly<Record<string, SqlValue | undefined>>): {
  readonly sql: string;
  readonly params: readonly SqlValue[];
} {
  const entries = Object.entries(values).filter(
    (entry): entry is [string, SqlValue] => entry[1] !== undefined,
  );
  return {
    sql: entries.map(([column]) => `${column} = ?`).join(", "),
    params: entries.map(([, value]) => value),
  };
}

/** `(columns) SELECT values` for an INSERT; a `WHERE` may follow to make it conditional. */
export function insertColumns(values: Readonly<Record<string, SqlValue>>): {
  readonly sql: string;
  readonly params: readonly SqlValue[];
} {
  const columns = Object.keys(values);
  return {
    sql: `(${columns.join(", ")}) SELECT ${columns.map(() => "?").join(", ")}`,
    params: Object.values(values),
  };
}

/** Parses a stored JSON value; `undefined` when it is missing, malformed or no longer fits `schema`. */
export function parseStoredJson<T>(
  raw: string | null | undefined,
  schema: z.ZodType<T>,
): T | undefined {
  try {
    return schema.safeParse(JSON.parse(raw ?? "null")).data;
  } catch {
    return undefined;
  }
}

/** Turns `limit + 1` fetched rows into a keyset page. */
export function toKeysetPage<Row, Item>(
  rows: readonly Row[],
  limit: number,
  cursorOf: (row: Row) => KeysetCursor,
  toItem: (row: Row) => Item,
): PaginatedResponse<Item> {
  const { rows: page, ...rest } = buildKeysetPage(rows, limit, cursorOf);
  return { items: page.map(toItem), ...rest };
}
