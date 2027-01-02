// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { CryptoIntegrityError, type Keyring } from "../crypto";
import {
  CRON_QUERIES,
  ORPHAN_ATTACHMENT_AGE_MS,
  OUTBOX_RETENTION_MS,
  STAGING_CLEANUP_AGE_MS,
} from "../db/cron-queries";
import type { Env } from "../env";
import { refreshTicketSearchDocument, type SearchEnv } from "../repos";
import { sanitizeLogPayload } from "../security";
import { deleteR2Keys, processErasureMaintenanceTask } from "../services/privacy";
import type { MaintenanceTaskKind } from "../shared/types";
import { buildFinishTaskStatement } from "./task-statements";

export const MAINTENANCE_LEASE_MS = 5 * 60_000;
export const MAINTENANCE_DISPATCH_LEASE_MS = 5 * 60_000;
/** Statements an inline slice needs to make progress, including its claim and final update. */
export const MIN_INLINE_MAINTENANCE_STATEMENTS = 10;
const MAINTENANCE_BATCH_SIZE = 50;
const SEARCH_BATCH_SIZE = 20;
/** `refreshTicketSearchDocument`: 3 reads and 3 writes. */
const STATEMENTS_PER_SEARCH_TICKET = 6;
const STAGING_PREFIX = "_mail-staging/";

export type MaintenanceEnv = Pick<Env, "MAINTENANCE_QUEUE" | "SEARCH_ENCRYPTION_MODE">;

export interface MaintenanceTaskRow {
  readonly id: string;
  readonly kind: string;
  readonly organization_id: string | null;
  readonly customer_id: string | null;
  readonly cursor: string | null;
  readonly generation: number;
  readonly status?: string;
  readonly attempts: number;
}

export interface ProcessMaintenanceTaskOptions {
  /** Maximum tickets per `erasure` slice. */
  readonly maxTickets?: number;
  /** Statements the caller can still spend; slices end early instead of exceeding it. */
  readonly remaining?: () => number;
}

export interface ProcessMaintenanceTaskResult {
  readonly taskId: string;
  readonly kind: MaintenanceTaskKind | string;
  readonly status: "pending" | "completed" | "failed";
  readonly processed: number;
  readonly deletedObjects: number;
  readonly nextCursor: string | null;
}

export interface MaintenanceFallbackResult {
  readonly action: "idle" | "enqueued" | "inline";
  readonly taskId: string | null;
  readonly kind: string | null;
  readonly result?: ProcessMaintenanceTaskResult;
}

interface SliceContext {
  readonly env: SearchEnv;
  readonly d1: D1Database;
  readonly r2: R2Bucket;
  readonly keyring: Keyring;
  readonly task: MaintenanceTaskRow;
  readonly nowMs: number;
  readonly remaining: () => number;
}

interface SliceResult {
  readonly processed: number;
  readonly deletedObjects?: number;
  /** The task stays `pending` and continues with another slice. */
  readonly more?: boolean;
  readonly nextCursor?: string | null;
  /** Writes committed atomically with the task update. */
  readonly writes?: readonly D1PreparedStatement[];
}

/** Deletes uploads that were never attached to a message. */
async function cleanOrphanAttachments({ d1, r2, nowMs }: SliceContext): Promise<SliceResult> {
  // Claimed uploads can no longer be attached. Rows claimed by a run whose R2 delete failed are
  // claimed again, otherwise their objects would be kept forever.
  const { results: rows } = await d1
    .prepare(
      `UPDATE attachments
       SET cleanup_claimed_at = ?
       WHERE id IN (${CRON_QUERIES.selectOrphanAttachments.sql})
         AND message_id IS NULL
       RETURNING id, object_key`,
    )
    .bind(nowMs, nowMs - ORPHAN_ATTACHMENT_AGE_MS, MAINTENANCE_BATCH_SIZE)
    .all<{ id: string; object_key: string }>();
  return {
    processed: rows.length,
    deletedObjects: await deleteR2Keys(
      r2,
      rows.map((row) => row.object_key),
    ),
    more: rows.length === MAINTENANCE_BATCH_SIZE,
    writes: [
      d1
        .prepare(
          `DELETE FROM attachments
           WHERE id IN (SELECT value FROM json_each(?)) AND message_id IS NULL`,
        )
        .bind(JSON.stringify(rows.map((row) => row.id))),
    ],
  };
}

/** Deletes inbound mail events past their retention, then raw mail without an event. */
async function cleanMailStaging({ d1, r2, task, nowMs }: SliceContext): Promise<SliceResult> {
  // Rows go first: if R2 fails afterwards, the sweep below still finds the objects. That needs a
  // sweep from the start, so no rows are deleted once one has begun.
  const deletions = [
    d1
      .prepare(
        `DELETE FROM inbound_mail_events
         WHERE id IN (${CRON_QUERIES.selectCleanableInboundMailStaging.sql})
         RETURNING staging_object_key`,
      )
      .bind(nowMs - STAGING_CLEANUP_AGE_MS, MAINTENANCE_BATCH_SIZE),
    d1
      .prepare(
        `DELETE FROM inbound_mail_events
         WHERE id IN (${CRON_QUERIES.selectAgedFailedInboundMail.sql})
         RETURNING staging_object_key`,
      )
      .bind(nowMs - OUTBOX_RETENTION_MS, MAINTENANCE_BATCH_SIZE),
  ];
  const deleted = task.cursor ? [] : await d1.batch<{ staging_object_key: string }>(deletions);
  const keys = deleted
    .flatMap(({ results }) => results.map((row) => row.staging_object_key))
    .filter((key) => key.startsWith(STAGING_PREFIX));
  const deletedObjects = await deleteR2Keys(r2, keys);
  if (deleted.some(({ results }) => results.length === MAINTENANCE_BATCH_SIZE)) {
    return { processed: keys.length, deletedObjects, more: true, nextCursor: null };
  }

  const listed = await r2.list({
    prefix: STAGING_PREFIX,
    ...(task.cursor ? { cursor: task.cursor } : {}),
  });
  const oldKeys = listed.objects
    .filter((object) => object.uploaded.getTime() <= nowMs - STAGING_CLEANUP_AGE_MS)
    .map((object) => object.key);
  let orphanKeys: string[] = [];
  if (oldKeys.length > 0) {
    const { results: orphans } = await d1
      .prepare(
        `SELECT value AS object_key
         FROM json_each(?)
         WHERE NOT EXISTS (
           SELECT 1 FROM inbound_mail_events e WHERE e.staging_object_key = json_each.value
         )`,
      )
      .bind(JSON.stringify(oldKeys))
      .all<{ object_key: string }>();
    orphanKeys = orphans.map((row) => row.object_key);
  }
  return {
    processed: keys.length + orphanKeys.length,
    deletedObjects: deletedObjects + (await deleteR2Keys(r2, orphanKeys)),
    more: listed.truncated,
    nextCursor: listed.truncated ? listed.cursor : null,
  };
}

/** Deletes expired upload intents and the objects that were uploaded for them but never used. */
async function cleanExpiredUploads({ d1, r2, nowMs }: SliceContext): Promise<SliceResult> {
  const { results: rows } = await d1
    .prepare(CRON_QUERIES.selectExpiredUploadIntents.sql)
    .bind(nowMs, MAINTENANCE_BATCH_SIZE)
    .all<{ id: string; object_key: string; attached: number }>();
  return {
    processed: rows.length,
    deletedObjects: await deleteR2Keys(
      r2,
      rows.filter((row) => row.attached === 0).map((row) => row.object_key),
    ),
    more: rows.length === MAINTENANCE_BATCH_SIZE,
    writes: [
      d1
        .prepare(
          `DELETE FROM attachment_upload_intents
           WHERE id IN (SELECT value FROM json_each(?))
             AND consumed_at IS NULL
             AND expires_at <= ?`,
        )
        .bind(JSON.stringify(rows.map((row) => row.id)), nowMs),
    ],
  };
}

/** Rebuilds the search documents of an organization, or of one customer's tickets. */
async function rebuildSearch(ctx: SliceContext): Promise<SliceResult> {
  const { env, d1, keyring, task } = ctx;
  const { organization_id: organizationId, customer_id: customerId } = task;
  if (!organizationId) {
    return { processed: 0 };
  }
  // Keyset cursors on indexed columns: `tickets_org_customer_idx` (implicit trailing `rowid`)
  // and `tickets_org_number_uq`.
  const [column, filter] = customerId ? ["rowid", "AND customer_id = ?"] : ["number", ""];
  const { results: tickets } = await d1
    .prepare(
      `SELECT id, ${column} AS position
       FROM tickets
       WHERE organization_id = ? ${filter} AND ${column} > ?
       ORDER BY ${column} ASC
       LIMIT ?`,
    )
    .bind(
      organizationId,
      ...(customerId ? [customerId] : []),
      Number(task.cursor ?? 0),
      SEARCH_BATCH_SIZE,
    )
    .all<{ id: string; position: number }>();

  let processed = 0;
  for (const ticket of tickets) {
    if (ctx.remaining() <= STATEMENTS_PER_SEARCH_TICKET) {
      break;
    }
    try {
      await refreshTicketSearchDocument(d1, keyring, env, organizationId, ticket.id);
    } catch (err: unknown) {
      // An unreadable ticket keeps its old document; anything else is retried with the slice.
      if (!(err instanceof CryptoIntegrityError)) {
        throw err;
      }
      console.error(
        sanitizeLogPayload({
          event: "search_rebuild_ticket_unreadable",
          organizationId,
          ticketId: ticket.id,
          error: err,
        }),
      );
    }
    processed += 1;
  }
  const more = processed < tickets.length || tickets.length === SEARCH_BATCH_SIZE;
  const position = processed > 0 ? String(tickets[processed - 1]!.position) : task.cursor;
  return { processed, more, nextCursor: more ? position : null };
}

/** Deletes sent mail envelopes past their retention, in one organization or in all of them. */
async function pruneSentMail({ d1, task, nowMs }: SliceContext): Promise<SliceResult> {
  const cutoffMs = nowMs - OUTBOX_RETENTION_MS;
  const [candidates, params] = task.organization_id
    ? [
        `SELECT id FROM outbound_mail_jobs
         WHERE organization_id = ? AND status = 'sent' AND updated_at <= ?
         LIMIT ?`,
        [task.organization_id, cutoffMs],
      ]
    : [CRON_QUERIES.selectAgedSentOutboundMail.sql, [cutoffMs]];
  const { meta } = await d1
    .prepare(`DELETE FROM outbound_mail_jobs WHERE id IN (${candidates})`)
    .bind(...params, MAINTENANCE_BATCH_SIZE)
    .run();
  return { processed: meta.changes, more: meta.changes >= MAINTENANCE_BATCH_SIZE };
}

const SLICE_HANDLERS: Readonly<
  Record<Exclude<MaintenanceTaskKind, "erasure">, (ctx: SliceContext) => Promise<SliceResult>>
> = {
  attachments: cleanOrphanAttachments,
  staging: cleanMailStaging,
  uploads: cleanExpiredUploads,
  search: rebuildSearch,
  outbox: pruneSentMail,
};

/** Executes one bounded slice of a `maintenance_tasks` row and records its outcome. */
export async function processMaintenanceTask(
  env: SearchEnv,
  d1: D1Database,
  r2: R2Bucket,
  keyring: Keyring,
  task: MaintenanceTaskRow,
  nowMs: number = Date.now(),
  options: ProcessMaintenanceTaskOptions = {},
): Promise<ProcessMaintenanceTaskResult> {
  if (task.kind === "erasure") {
    const res = await processErasureMaintenanceTask(d1, r2, task, nowMs, { ...options, keyring });
    return {
      taskId: task.id,
      kind: task.kind,
      status: res.status,
      processed: res.erasedTickets,
      deletedObjects: res.deletedAttachments,
      nextCursor: null,
    };
  }

  if (!Object.hasOwn(SLICE_HANDLERS, task.kind)) {
    console.warn(
      sanitizeLogPayload({
        event: "maintenance_task_unknown_kind",
        taskId: task.id,
        kind: task.kind,
      }),
    );
    await buildFinishTaskStatement(d1, task.id, "failed", nowMs, task.cursor).run();
    return {
      taskId: task.id,
      kind: task.kind,
      status: "failed",
      processed: 0,
      deletedObjects: 0,
      nextCursor: null,
    };
  }

  const remaining = options.remaining ?? (() => Number.POSITIVE_INFINITY);
  const slice = await SLICE_HANDLERS[task.kind as keyof typeof SLICE_HANDLERS]({
    env,
    d1,
    r2,
    keyring,
    task,
    nowMs,
    remaining,
  });
  const status = slice.more ? "pending" : "completed";
  const nextCursor = slice.nextCursor ?? null;
  await d1.batch([
    ...(slice.writes ?? []),
    buildFinishTaskStatement(d1, task.id, status, nowMs, nextCursor),
  ]);
  return {
    taskId: task.id,
    kind: task.kind,
    status,
    processed: slice.processed,
    deletedObjects: slice.deletedObjects ?? 0,
    nextCursor,
  };
}

/**
 * Takes the due pending task that has waited longest. With `env.MAINTENANCE_QUEUE` bound it is
 * enqueued; otherwise one slice runs inline, so that GDPR erasure and cleanup also work on
 * deployments without Queues.
 */
export async function dispatchOrRunMaintenanceFallback(
  env: MaintenanceEnv,
  d1: D1Database,
  r2: R2Bucket,
  keyring: Keyring,
  nowMs: number = Date.now(),
  remaining: () => number = () => Number.POSITIVE_INFINITY,
): Promise<MaintenanceFallbackResult> {
  const idle = { action: "idle", taskId: null, kind: null } as const;

  if (env.MAINTENANCE_QUEUE) {
    const due = await d1
      .prepare(CRON_QUERIES.selectDueMaintenanceTasks.sql)
      .bind(nowMs, nowMs, 1)
      .first<{ id: string; kind: string; organization_id: string | null; generation: number }>();
    if (!due) {
      return idle;
    }
    await env.MAINTENANCE_QUEUE.send({
      taskId: due.id,
      kind: due.kind,
      organizationId: due.organization_id,
      generation: due.generation,
    });
    await d1
      .prepare(
        `UPDATE maintenance_tasks
         SET dispatch_until = ?, updated_at = ?
         WHERE id = ? AND status = 'pending'`,
      )
      .bind(nowMs + MAINTENANCE_DISPATCH_LEASE_MS, nowMs, due.id)
      .run();
    return { action: "enqueued", taskId: due.id, kind: due.kind };
  }

  if (remaining() < MIN_INLINE_MAINTENANCE_STATEMENTS) {
    return idle;
  }
  const claimed = await d1
    .prepare(
      `UPDATE maintenance_tasks
       SET lease_until = ?, updated_at = ?
       WHERE id = (SELECT id FROM (${CRON_QUERIES.selectDueMaintenanceTasks.sql}))
         AND lease_until <= ?
       RETURNING id, kind, organization_id, customer_id, cursor, generation, status, attempts`,
    )
    .bind(nowMs + MAINTENANCE_LEASE_MS, nowMs, nowMs, nowMs, 1, nowMs)
    .first<MaintenanceTaskRow>();
  if (!claimed) {
    return idle;
  }

  try {
    const result = await processMaintenanceTask(env, d1, r2, keyring, claimed, nowMs, {
      remaining,
    });
    return { action: "inline", taskId: claimed.id, kind: claimed.kind, result };
  } catch (err: unknown) {
    // Without budget for this update, the lease simply expires before the next tick.
    if (remaining() > 0) {
      await d1
        .prepare(
          `UPDATE maintenance_tasks
           SET lease_until = 0, attempts = attempts + 1, next_attempt_at = ?, updated_at = ?
           WHERE id = ? AND status = 'pending'`,
        )
        .bind(nowMs + 60_000, nowMs, claimed.id)
        .run();
    }
    throw err;
  }
}
