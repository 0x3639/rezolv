// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { decryptField, resolveSearchEncryptionMode, type Keyring } from "../crypto";
import { CRON_QUERIES } from "../db/cron-queries";
import type { Env } from "../env";
import { deleteTicketSearchIndex, upsertTicketSearchIndex, type SearchEnv } from "../repos";
import { sanitizeLogPayload } from "../security";
import { processErasureMaintenanceTask } from "../services/privacy";
import type { MaintenanceTaskKind } from "../shared/types";

export const MAINTENANCE_LEASE_MS = 5 * 60_000;
export const MAINTENANCE_DISPATCH_LEASE_MS = 5 * 60_000;
export const ORPHAN_ATTACHMENT_AGE_MS = 24 * 60 * 60_000; // 24 hours
export const STAGING_CLEANUP_AGE_MS = 60 * 60_000; // 1 hour
export const STAGING_RETENTION_MS = STAGING_CLEANUP_AGE_MS;
export const OUTBOX_RETENTION_MS = 30 * 24 * 60 * 60_000; // 30 days
export const WEBHOOK_DELIVERY_RETENTION_MS = 7 * 24 * 60 * 60_000; // 7 days
const R2_DELETE_CHUNK_SIZE = 500;
const DEFAULT_SEARCH_BATCH_SIZE = 20;
const DEFAULT_INLINE_SEARCH_BATCH_SIZE = 2;
const DEFAULT_QUEUE_ERASURE_TICKETS = 20;
const DEFAULT_INLINE_ERASURE_TICKETS = 1;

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
  readonly maxItems?: number;
  readonly maxTickets?: number;
  readonly remainingBudget?: number;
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

async function deleteR2KeysBatch(r2: R2Bucket, keys: readonly string[]): Promise<number> {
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

function buildFinishTaskStatement(
  d1: D1Database,
  taskId: string,
  status: "pending" | "completed" | "failed",
  cursor: string | null,
  nowMs: number,
): D1PreparedStatement {
  return d1
    .prepare(
      `UPDATE maintenance_tasks
       SET status = ?,
           cursor = ?,
           attempts = attempts + 1,
           lease_until = 0,
           dispatch_until = 0,
           next_attempt_at = ?,
           updated_at = ?
       WHERE id = ?`,
    )
    .bind(status, cursor, nowMs, nowMs, taskId);
}

function parseNonNegativeIntCursor(raw: string | null): number {
  if (!raw) {
    return 0;
  }
  const parsed = Number.parseInt(raw, 10);
  return Number.isSafeInteger(parsed) && parsed > 0 ? parsed : 0;
}

/**
 * Executes one bounded slice for any of the 6 `maintenance_tasks.kind` values:
 * `erasure`, `attachments`, `staging`, `uploads`, `search`, `outbox`.
 */
export async function processMaintenanceTask(
  env: SearchEnv,
  d1: D1Database,
  r2: R2Bucket,
  keyring: Keyring,
  task: MaintenanceTaskRow,
  nowMs: number = Date.now(),
  options: ProcessMaintenanceTaskOptions = {},
): Promise<ProcessMaintenanceTaskResult> {
  const maxItems = Math.max(1, Math.min(Math.floor(options.maxItems ?? 50), 50));

  switch (task.kind) {
    case "erasure": {
      const maxTickets = Math.max(
        1,
        Math.min(Math.floor(options.maxTickets ?? DEFAULT_QUEUE_ERASURE_TICKETS), 20),
      );
      const res = await processErasureMaintenanceTask(d1, r2, task, nowMs, { maxTickets });
      return {
        taskId: task.id,
        kind: "erasure",
        status: res.status,
        processed: res.erasedTickets,
        deletedObjects: res.deletedAttachments,
        nextCursor: null,
      };
    }

    case "attachments": {
      const cutoffMs = nowMs - ORPHAN_ATTACHMENT_AGE_MS;
      const candidates = await d1
        .prepare(CRON_QUERIES.selectOrphanAttachments.sql)
        .bind(cutoffMs, maxItems)
        .all<{ id: string; organization_id: string; object_key: string; created_at: number }>();

      if (candidates.results.length === 0) {
        await buildFinishTaskStatement(d1, task.id, "completed", null, nowMs).run();
        return {
          taskId: task.id,
          kind: "attachments",
          status: "completed",
          processed: 0,
          deletedObjects: 0,
          nextCursor: null,
        };
      }

      const candidateIds = candidates.results.map((r) => r.id);
      const claimed = await d1
        .prepare(
          `UPDATE attachments
           SET cleanup_claimed_at = ?
           WHERE id IN (SELECT value FROM json_each(?))
             AND message_id IS NULL
             AND cleanup_claimed_at IS NULL
           RETURNING id, object_key`,
        )
        .bind(nowMs, JSON.stringify(candidateIds))
        .all<{ id: string; object_key: string }>();

      const claimedRows = claimed.results;
      const deletedObjects = await deleteR2KeysBatch(
        r2,
        claimedRows.map((r) => r.object_key),
      );

      const hasMore = candidates.results.length >= maxItems;
      const nextStatus: "pending" | "completed" = hasMore ? "pending" : "completed";
      const batchStmts: D1PreparedStatement[] = [];
      if (claimedRows.length > 0) {
        batchStmts.push(
          d1
            .prepare(
              `DELETE FROM attachments
               WHERE id IN (SELECT value FROM json_each(?))
                 AND message_id IS NULL`,
            )
            .bind(JSON.stringify(claimedRows.map((r) => r.id))),
        );
      }
      batchStmts.push(buildFinishTaskStatement(d1, task.id, nextStatus, null, nowMs));
      await d1.batch(batchStmts);

      return {
        taskId: task.id,
        kind: "attachments",
        status: nextStatus,
        processed: claimedRows.length,
        deletedObjects,
        nextCursor: null,
      };
    }

    case "staging": {
      const cutoffMs = nowMs - STAGING_CLEANUP_AGE_MS;
      const cleanable = await d1
        .prepare(CRON_QUERIES.selectCleanableInboundMailStaging.sql)
        .bind(cutoffMs, maxItems)
        .all<{ id: string; staging_object_key: string; updated_at: number }>();

      let deletedObjects = 0;
      let processed = 0;

      if (cleanable.results.length > 0) {
        const keys = cleanable.results
          .map((r) => r.staging_object_key)
          .filter((k) => k.startsWith("_mail-staging/"));
        deletedObjects += await deleteR2KeysBatch(r2, keys);
        processed = cleanable.results.length;

        const hasMore = cleanable.results.length >= maxItems;
        const nextStatus: "pending" | "completed" = hasMore ? "pending" : "completed";
        await d1.batch([
          d1
            .prepare(
              `DELETE FROM inbound_mail_events
               WHERE id IN (SELECT value FROM json_each(?))
                 AND status IN ('completed', 'suppressed')`,
            )
            .bind(JSON.stringify(cleanable.results.map((r) => r.id))),
          buildFinishTaskStatement(d1, task.id, nextStatus, null, nowMs),
        ]);

        return {
          taskId: task.id,
          kind: "staging",
          status: nextStatus,
          processed,
          deletedObjects,
          nextCursor: null,
        };
      }

      // Sweep orphaned `_mail-staging/` R2 objects older than cutoff with no active D1 row.
      const listed = await r2.list({
        prefix: "_mail-staging/",
        limit: maxItems,
        ...(task.cursor ? { cursor: task.cursor } : {}),
      });
      const oldKeys = listed.objects
        .filter((obj) => obj.uploaded.getTime() <= cutoffMs)
        .map((obj) => obj.key);

      if (oldKeys.length > 0) {
        const activeRows = await d1
          .prepare(
            `SELECT staging_object_key
             FROM inbound_mail_events
             WHERE staging_object_key IN (SELECT value FROM json_each(?))`,
          )
          .bind(JSON.stringify(oldKeys))
          .all<{ staging_object_key: string }>();
        const referenced = new Set(activeRows.results.map((r) => r.staging_object_key));
        const orphanKeys = oldKeys.filter((k) => !referenced.has(k));
        deletedObjects += await deleteR2KeysBatch(r2, orphanKeys);
        processed += orphanKeys.length;
      }

      const nextCursor = listed.truncated ? listed.cursor : null;
      const nextStatus: "pending" | "completed" = nextCursor ? "pending" : "completed";
      await buildFinishTaskStatement(d1, task.id, nextStatus, nextCursor, nowMs).run();

      return {
        taskId: task.id,
        kind: "staging",
        status: nextStatus,
        processed,
        deletedObjects,
        nextCursor,
      };
    }

    case "uploads": {
      const expired = await d1
        .prepare(CRON_QUERIES.selectExpiredUploadIntents.sql)
        .bind(nowMs, maxItems)
        .all<{ id: string; organization_id: string; object_key: string; expires_at: number }>();

      if (expired.results.length === 0) {
        await buildFinishTaskStatement(d1, task.id, "completed", null, nowMs).run();
        return {
          taskId: task.id,
          kind: "uploads",
          status: "completed",
          processed: 0,
          deletedObjects: 0,
          nextCursor: null,
        };
      }

      const candidateKeys = expired.results.map((r) => r.object_key);
      const existingAtts = await d1
        .prepare(
          `SELECT object_key
           FROM attachments
           WHERE object_key IN (SELECT value FROM json_each(?))`,
        )
        .bind(JSON.stringify(candidateKeys))
        .all<{ object_key: string }>();
      const attachedKeys = new Set(existingAtts.results.map((r) => r.object_key));
      const orphanKeys = candidateKeys.filter((k) => !attachedKeys.has(k));
      const deletedObjects = await deleteR2KeysBatch(r2, orphanKeys);

      const hasMore = expired.results.length >= maxItems;
      const nextStatus: "pending" | "completed" = hasMore ? "pending" : "completed";
      await d1.batch([
        d1
          .prepare(
            `DELETE FROM attachment_upload_intents
             WHERE id IN (SELECT value FROM json_each(?))
               AND consumed_at IS NULL
               AND expires_at <= ?`,
          )
          .bind(JSON.stringify(expired.results.map((r) => r.id)), nowMs),
        buildFinishTaskStatement(d1, task.id, nextStatus, null, nowMs),
      ]);

      return {
        taskId: task.id,
        kind: "uploads",
        status: nextStatus,
        processed: expired.results.length,
        deletedObjects,
        nextCursor: null,
      };
    }

    case "search": {
      const orgId = task.organization_id;
      if (!orgId) {
        await buildFinishTaskStatement(d1, task.id, "completed", null, nowMs).run();
        return {
          taskId: task.id,
          kind: "search",
          status: "completed",
          processed: 0,
          deletedObjects: 0,
          nextCursor: null,
        };
      }

      const batchLimit = Math.min(maxItems, DEFAULT_SEARCH_BATCH_SIZE);
      const cursorNum = parseNonNegativeIntCursor(task.cursor);

      // B3: Use indexed keyset cursors with ZERO SCAN and ZERO USE TEMP B-TREE:
      // - Customer-scoped: `tickets_org_customer_idx` (implicit trailing `rowid`)
      // - Org-scoped: `tickets_org_number_uq` `(organization_id, number)`
      const ticketsRes = task.customer_id
        ? await d1
            .prepare(
              `SELECT rowid AS cursor_val, id, subject
               FROM tickets
               WHERE organization_id = ?
                 AND customer_id = ?
                 AND rowid > ?
               ORDER BY rowid ASC
               LIMIT ?`,
            )
            .bind(orgId, task.customer_id, cursorNum, batchLimit + 1)
            .all<{ cursor_val: number; id: string; subject: string }>()
        : await d1
            .prepare(
              `SELECT number AS cursor_val, id, subject
               FROM tickets
               WHERE organization_id = ?
                 AND number > ?
               ORDER BY number ASC
               LIMIT ?`,
            )
            .bind(orgId, cursorNum, batchLimit + 1)
            .all<{ cursor_val: number; id: string; subject: string }>();

      const hasMore = ticketsRes.results.length > batchLimit;
      const slice = hasMore ? ticketsRes.results.slice(0, batchLimit) : ticketsRes.results;

      if (slice.length === 0) {
        await buildFinishTaskStatement(d1, task.id, "completed", null, nowMs).run();
        return {
          taskId: task.id,
          kind: "search",
          status: "completed",
          processed: 0,
          deletedObjects: 0,
          nextCursor: null,
        };
      }

      const mode = resolveSearchEncryptionMode(env.SEARCH_ENCRYPTION_MODE);
      if (mode === "metadata_only") {
        for (const t of slice) {
          await deleteTicketSearchIndex(d1, orgId, t.id);
        }
      } else {
        const ticketIdsJson = JSON.stringify(slice.map((t) => t.id));
        // B3: Omit `ORDER BY` across multi-value `ticket_id IN (...)` (avoids TEMP B-TREE); sort in JS.
        const [msgBatch, tagBatch] = await d1.batch([
          d1
            .prepare(
              `SELECT id, ticket_id, body_text, created_at
               FROM messages
               WHERE organization_id = ?
                 AND ticket_id IN (SELECT value FROM json_each(?))
               LIMIT 400`,
            )
            .bind(orgId, ticketIdsJson),
          d1
            .prepare(
              `SELECT tt.ticket_id, t.name
               FROM ticket_tags tt
               INNER JOIN tags t ON t.id = tt.tag_id
               WHERE tt.organization_id = ?
                 AND tt.ticket_id IN (SELECT value FROM json_each(?))
               LIMIT 400`,
            )
            .bind(orgId, ticketIdsJson),
        ]);

        const messagesByTicket = new Map<
          string,
          Array<{ id: string; body_text: string; created_at: number }>
        >();
        for (const row of (msgBatch?.results ?? []) as Array<{
          id: string;
          ticket_id: string;
          body_text: string;
          created_at: number;
        }>) {
          const list = messagesByTicket.get(row.ticket_id) ?? [];
          list.push({ id: row.id, body_text: row.body_text, created_at: row.created_at });
          messagesByTicket.set(row.ticket_id, list);
        }

        const tagsByTicket = new Map<string, string[]>();
        for (const row of (tagBatch?.results ?? []) as Array<{ ticket_id: string; name: string }>) {
          const list = tagsByTicket.get(row.ticket_id) ?? [];
          list.push(row.name);
          tagsByTicket.set(row.ticket_id, list);
        }

        for (const t of slice) {
          const subject = await decryptField(
            keyring,
            { organizationId: orgId, tableName: "tickets", rowId: t.id, columnName: "subject" },
            t.subject,
          );
          const msgRows = (messagesByTicket.get(t.id) ?? []).sort(
            (a, b) => b.created_at - a.created_at || b.id.localeCompare(a.id),
          );
          const bodies = await Promise.all(
            msgRows.map((m) =>
              decryptField(
                keyring,
                {
                  organizationId: orgId,
                  tableName: "messages",
                  rowId: m.id,
                  columnName: "body_text",
                },
                m.body_text,
              ),
            ),
          );
          const tagNames = tagsByTicket.get(t.id) ?? [];
          await upsertTicketSearchIndex(d1, keyring, env, orgId, t.id, [
            subject,
            ...tagNames,
            ...bodies,
          ]);
        }
      }

      const lastCursorVal = slice[slice.length - 1]?.cursor_val ?? null;
      const nextCursor = hasMore && lastCursorVal !== null ? String(lastCursorVal) : null;
      const nextStatus: "pending" | "completed" = hasMore ? "pending" : "completed";
      await buildFinishTaskStatement(d1, task.id, nextStatus, nextCursor, nowMs).run();

      return {
        taskId: task.id,
        kind: "search",
        status: nextStatus,
        processed: slice.length,
        deletedObjects: 0,
        nextCursor,
      };
    }

    case "outbox": {
      const thirtyDaysAgo = nowMs - OUTBOX_RETENTION_MS;
      const sevenDaysAgo = nowMs - WEBHOOK_DELIVERY_RETENTION_MS;

      const sweepStatements: D1PreparedStatement[] = [
        d1
          .prepare(
            `DELETE FROM webhook_deliveries
             WHERE id IN (${CRON_QUERIES.selectPrunableWebhookDeliveries.sql})`,
          )
          .bind(sevenDaysAgo, maxItems),
        d1
          .prepare(
            `DELETE FROM system_mail_deliveries
             WHERE id IN (${CRON_QUERIES.selectExpiredSystemMailDeliveries.sql})`,
          )
          .bind(thirtyDaysAgo, maxItems),
        d1
          .prepare(
            `DELETE FROM provider_delivery_events
             WHERE id IN (${CRON_QUERIES.selectPrunableProviderDeliveryEvents.sql})`,
          )
          .bind(thirtyDaysAgo, maxItems),
        d1
          .prepare(
            `DELETE FROM mail_dlq_records
             WHERE id IN (${CRON_QUERIES.selectPrunableMailDlqRecords.sql})`,
          )
          .bind(thirtyDaysAgo, maxItems),
      ];

      // Sweep old sent `outbound_mail_jobs` (>30d) using `outbound_mail_jobs_org_status_idx` (0 SCAN!).
      if (task.organization_id) {
        sweepStatements.push(
          d1
            .prepare(
              `DELETE FROM outbound_mail_jobs
               WHERE id IN (
                 SELECT id
                 FROM outbound_mail_jobs
                 WHERE organization_id = ?
                   AND status = 'sent'
                   AND updated_at <= ?
                 ORDER BY updated_at ASC
                 LIMIT ?
               )`,
            )
            .bind(task.organization_id, thirtyDaysAgo, maxItems),
        );
      } else {
        sweepStatements.push(
          d1
            .prepare(
              `DELETE FROM outbound_mail_jobs
               WHERE id IN (
                 SELECT id
                 FROM outbound_mail_jobs
                 WHERE organization_id = (SELECT primary_org_id FROM system_state WHERE id = 1)
                   AND status = 'sent'
                   AND updated_at <= ?
                 ORDER BY updated_at ASC
                 LIMIT ?
               )`,
            )
            .bind(thirtyDaysAgo, maxItems),
        );
      }

      const results = await d1.batch([
        ...sweepStatements,
        buildFinishTaskStatement(d1, task.id, "completed", null, nowMs),
      ]);

      let totalDeleted = 0;
      for (let i = 0; i < sweepStatements.length; i++) {
        totalDeleted += results[i]?.meta?.changes ?? 0;
      }

      return {
        taskId: task.id,
        kind: "outbox",
        status: "completed",
        processed: totalDeleted,
        deletedObjects: 0,
        nextCursor: null,
      };
    }

    default: {
      console.warn(
        sanitizeLogPayload({
          event: "maintenance_task_unknown_kind",
          taskId: task.id,
          kind: task.kind,
        }),
      );
      await buildFinishTaskStatement(d1, task.id, "failed", task.cursor, nowMs).run();
      return {
        taskId: task.id,
        kind: task.kind,
        status: "failed",
        processed: 0,
        deletedObjects: 0,
        nextCursor: null,
      };
    }
  }
}

/**
 * Claims up to 1 due pending task from `maintenance_tasks` using `CRON_QUERIES.selectDueMaintenanceTasks`.
 * - If `env.MAINTENANCE_QUEUE` is bound: enqueues it and stamps `dispatch_until`.
 * - If `env.MAINTENANCE_QUEUE` is UNBOUND: executes 1 strictly bounded inline slice via `processMaintenanceTask`
 *   (`maxTickets: 1` for `erasure`, `<= 2` tickets for `search`, bounded slices for R2/outbox cleanup) so
 *   GDPR erasure & cleanup NEVER blackhole AND strictly stay within the `<= 35` D1 query/tick budget!
 */
export async function dispatchOrRunMaintenanceFallback(
  env: MaintenanceEnv,
  d1: D1Database,
  r2: R2Bucket,
  keyring: Keyring,
  nowMs: number = Date.now(),
  options: {
    readonly allowInlineExecution?: boolean;
    readonly inlineMaxItems?: number;
    readonly maxErasureTickets?: number;
    readonly remainingBudget?: number;
  } = {},
): Promise<MaintenanceFallbackResult> {
  const due = await d1
    .prepare(CRON_QUERIES.selectDueMaintenanceTasks.sql)
    .bind(nowMs, nowMs, 1)
    .first<{
      id: string;
      kind: string;
      organization_id: string | null;
      generation: number;
      next_attempt_at: number;
      dispatch_until: number;
    }>();

  if (!due) {
    return { action: "idle", taskId: null, kind: null };
  }

  if (env.MAINTENANCE_QUEUE) {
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

    return {
      action: "enqueued",
      taskId: due.id,
      kind: due.kind,
    };
  }

  if (options.allowInlineExecution === false) {
    return { action: "idle", taskId: null, kind: null };
  }

  // Ensure enough remaining D1 statements exist for a clean atomic inline slice without hitting budget limit.
  if (options.remainingBudget !== undefined) {
    const minRequired = due.kind === "erasure" ? 7 : due.kind === "search" ? 9 : 5;
    if (options.remainingBudget < minRequired) {
      return { action: "idle", taskId: null, kind: null };
    }
  }

  // Inline fallback when `MAINTENANCE_QUEUE` is unbound: atomically lease and execute 1 bounded slice.
  const claimed = await d1
    .prepare(
      `UPDATE maintenance_tasks
       SET lease_until = ?, updated_at = ?
       WHERE id = ?
         AND status = 'pending'
         AND lease_until <= ?
       RETURNING id, kind, organization_id, customer_id, cursor, generation, status, attempts`,
    )
    .bind(nowMs + MAINTENANCE_LEASE_MS, nowMs, due.id, nowMs)
    .first<MaintenanceTaskRow>();

  if (!claimed) {
    return { action: "idle", taskId: null, kind: null };
  }

  try {
    const inlineMaxItems =
      options.inlineMaxItems ??
      (claimed.kind === "search"
        ? options.remainingBudget !== undefined && options.remainingBudget < 14
          ? 1
          : DEFAULT_INLINE_SEARCH_BATCH_SIZE
        : 20);
    const maxTickets = options.maxErasureTickets ?? DEFAULT_INLINE_ERASURE_TICKETS;

    const result = await processMaintenanceTask(env, d1, r2, keyring, claimed, nowMs, {
      maxItems: inlineMaxItems,
      maxTickets,
      remainingBudget: options.remainingBudget,
    });
    return {
      action: "inline",
      taskId: claimed.id,
      kind: claimed.kind,
      result,
    };
  } catch (err: unknown) {
    // Release lease on failure so next tick can retry cleanly (only if D1 budget allows)
    await d1
      .prepare(
        `UPDATE maintenance_tasks
         SET lease_until = 0,
             attempts = attempts + 1,
             next_attempt_at = ?,
             updated_at = ?
         WHERE id = ? AND status = 'pending'`,
      )
      .bind(nowMs + 60_000, nowMs, claimed.id)
      .run()
      .catch(() => undefined);
    throw err;
  }
}
