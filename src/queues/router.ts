// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import {
  MAINTENANCE_DISPATCH_LEASE_MS,
  MAINTENANCE_LEASE_MS,
  processMaintenanceTask,
  type MaintenanceTaskRow,
} from "../cron/maintenance";
import { createKeyring } from "../crypto";
import type { Env } from "../env";
import { processEmailEventsBatch, processInboundMailEvent, processOutboundMailJob } from "../mail";
import { loadSelfHosts, type RequestWaitUntil } from "../middleware";
import { redactSensitiveText, sanitizeLogPayload } from "../security";
import { generateId, ID_PREFIXES } from "../shared/ids";

export const INBOUND_MAIL_QUEUE_NAME = "rezolv-mail-inbound";
export const OUTBOUND_MAIL_QUEUE_NAME = "rezolv-mail-outbound";
export const MAINTENANCE_QUEUE_NAME = "rezolv-maintenance";
export const DEFAULT_EMAIL_EVENTS_QUEUE_NAME = "rezolv-email-events";

const QUEUE_RETRY_DELAY_SECONDS = 60;
const MAX_QUEUE_RETRY_DELAY_SECONDS = 43_200; // Cloudflare Queues 12h max delaySeconds
const MAX_MAINTENANCE_ATTEMPTS = 10;

function createQueueWaitUntil(ctx: ExecutionContext, queueName: string): RequestWaitUntil {
  return (promise) => {
    ctx.waitUntil(
      promise.then(
        () => undefined,
        (err: unknown) => {
          console.error(
            sanitizeLogPayload({
              event: "queue_wait_until_failed",
              queue: queueName,
              error: err,
            }),
          );
        },
      ),
    );
  };
}

function clampQueueRetryDelaySeconds(delaySeconds: number | undefined): number {
  if (typeof delaySeconds !== "number" || !Number.isFinite(delaySeconds)) {
    return QUEUE_RETRY_DELAY_SECONDS;
  }
  return Math.max(1, Math.min(MAX_QUEUE_RETRY_DELAY_SECONDS, Math.ceil(delaySeconds)));
}

function asRecord(value: unknown): Record<string, unknown> | null {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return null;
  }
  return value as Record<string, unknown>;
}

function readNonEmptyString(obj: Record<string, unknown> | null, key: string): string | null {
  if (!obj) {
    return null;
  }
  const val = obj[key];
  return typeof val === "string" && val.trim().length > 0 ? val.trim() : null;
}

function resolveDlqKindAndReference(
  queueName: string,
  msg: Message<unknown>,
  emailEventsQueueName: string,
): { readonly kind: string; readonly reference: string } {
  const body = asRecord(msg.body);
  const nestedPayload = body ? asRecord(body.payload) : null;

  let kind = "unknown";
  let rawRef: string | null = null;
  const dynamicEmailEventsDlq = `${emailEventsQueueName}-dlq`;

  if (queueName === `${INBOUND_MAIL_QUEUE_NAME}-dlq`) {
    kind = "inbound";
    rawRef = readNonEmptyString(body, "eventId");
  } else if (queueName === `${OUTBOUND_MAIL_QUEUE_NAME}-dlq`) {
    kind = "outbound";
    rawRef = readNonEmptyString(body, "jobId");
  } else if (
    queueName === `${DEFAULT_EMAIL_EVENTS_QUEUE_NAME}-dlq` ||
    queueName === dynamicEmailEventsDlq
  ) {
    kind = "email_event";
    rawRef =
      readNonEmptyString(nestedPayload, "eventId") ??
      readNonEmptyString(nestedPayload, "messageId") ??
      readNonEmptyString(body, "eventId");
  } else if (queueName === `${MAINTENANCE_QUEUE_NAME}-dlq`) {
    kind = "maintenance";
    rawRef = readNonEmptyString(body, "taskId") ?? readNonEmptyString(body, "id");
  }

  const safeRef = redactSensitiveText(rawRef ?? msg.id).slice(0, 256);
  return { kind, reference: safeRef.length > 0 ? safeRef : msg.id };
}

async function handleDlqBatch(
  batch: MessageBatch<unknown>,
  d1: D1Database,
  emailEventsQueueName: string,
): Promise<void> {
  const nowMs = Date.now();
  for (const msg of batch.messages) {
    const { kind, reference } = resolveDlqKindAndReference(batch.queue, msg, emailEventsQueueName);
    const recordId = generateId(ID_PREFIXES.mailDlqRecord);
    try {
      await d1
        .prepare(
          `INSERT INTO mail_dlq_records (id, queue_name, kind, reference, created_at)
           VALUES (?, ?, ?, ?, ?)
           ON CONFLICT(queue_name, kind, reference) DO NOTHING`,
        )
        .bind(recordId, batch.queue, kind, reference, nowMs)
        .run();
      msg.ack();
    } catch (err: unknown) {
      console.error(
        sanitizeLogPayload({
          event: "dlq_record_insert_failed",
          queue: batch.queue,
          kind,
          queueMessageId: msg.id,
          error: err,
        }),
      );
      msg.retry();
    }
  }
}

async function handleInboundMailQueueBatch(
  batch: MessageBatch<unknown>,
  env: Env,
  waitUntil: RequestWaitUntil,
): Promise<void> {
  const keyring = createKeyring(env);
  const selfHosts = await loadSelfHosts(env.DB, env);

  for (const msg of batch.messages) {
    const body = asRecord(msg.body);
    const eventId = readNonEmptyString(body, "eventId");
    if (!eventId) {
      console.warn(
        sanitizeLogPayload({
          event: "inbound_queue_invalid_payload",
          queue: batch.queue,
          queueMessageId: msg.id,
        }),
      );
      msg.ack();
      continue;
    }

    try {
      const res = await processInboundMailEvent(env, env.DB, keyring, eventId, {
        selfHosts,
        waitUntil,
      });
      if (res.outcome === "retry_scheduled" || res.outcome === "leased_by_other") {
        msg.retry({ delaySeconds: QUEUE_RETRY_DELAY_SECONDS });
      } else {
        msg.ack();
      }
    } catch (err: unknown) {
      console.error(
        sanitizeLogPayload({
          event: "inbound_queue_processing_error",
          queue: batch.queue,
          eventId,
          error: err,
        }),
      );
      msg.retry({ delaySeconds: QUEUE_RETRY_DELAY_SECONDS });
    }
  }
}

interface OutboundQueueOutcomeShape {
  readonly outcome?: string;
  readonly status?: string;
  readonly nextAttemptAt?: number;
  readonly retryDelaySeconds?: number;
}

async function handleOutboundMailQueueBatch(batch: MessageBatch<unknown>, env: Env): Promise<void> {
  const keyring = createKeyring(env);
  const selfHosts = await loadSelfHosts(env.DB, env);

  for (const msg of batch.messages) {
    const body = asRecord(msg.body);
    const jobId = readNonEmptyString(body, "jobId");
    if (!jobId) {
      console.warn(
        sanitizeLogPayload({
          event: "outbound_queue_invalid_payload",
          queue: batch.queue,
          queueMessageId: msg.id,
        }),
      );
      msg.ack();
      continue;
    }

    const expectedGeneration =
      body && typeof body.generation === "number" && Number.isSafeInteger(body.generation)
        ? body.generation
        : undefined;

    try {
      const res = (await processOutboundMailJob(env, env.DB, keyring, jobId, {
        expectedGeneration,
        selfHosts,
      })) as OutboundQueueOutcomeShape;

      const state = res.status ?? res.outcome;
      const rawDelay = res.retryDelaySeconds;

      // M4: Honor backoff schedule (`deferred` / `retry_scheduled` / `retryable`) without burning attempts.
      if (state === "deferred") {
        const exceedsQueueMaxDelay =
          (typeof rawDelay === "number" && rawDelay > MAX_QUEUE_RETRY_DELAY_SECONDS) ||
          (typeof res.nextAttemptAt === "number" &&
            res.nextAttemptAt - Date.now() > MAX_QUEUE_RETRY_DELAY_SECONDS * 1_000);
        if (exceedsQueueMaxDelay) {
          // Exceeds Cloudflare Queues 12h delay ceiling; ack cleanly and let cron outbox sweeper re-enqueue when due.
          msg.ack();
        } else {
          msg.retry({ delaySeconds: clampQueueRetryDelaySeconds(rawDelay) });
        }
      } else if (
        state === "retry_scheduled" ||
        state === "retryable" ||
        state === "leased_by_other"
      ) {
        msg.retry({ delaySeconds: clampQueueRetryDelaySeconds(rawDelay) });
      } else {
        msg.ack();
      }
    } catch (err: unknown) {
      console.error(
        sanitizeLogPayload({
          event: "outbound_queue_processing_error",
          queue: batch.queue,
          jobId,
          error: err,
        }),
      );
      msg.retry({ delaySeconds: QUEUE_RETRY_DELAY_SECONDS });
    }
  }
}

async function handleMaintenanceQueueBatch(batch: MessageBatch<unknown>, env: Env): Promise<void> {
  const keyring = createKeyring(env);

  for (const msg of batch.messages) {
    const body = asRecord(msg.body);
    const taskId = readNonEmptyString(body, "taskId") ?? readNonEmptyString(body, "id");
    if (!taskId) {
      console.warn(
        sanitizeLogPayload({
          event: "maintenance_queue_invalid_payload",
          queue: batch.queue,
          queueMessageId: msg.id,
        }),
      );
      msg.ack();
      continue;
    }

    const nowMs = Date.now();
    try {
      const claimed = await env.DB.prepare(
        `UPDATE maintenance_tasks
         SET lease_until = ?, updated_at = ?
         WHERE id = ?
           AND status = 'pending'
           AND lease_until <= ?
         RETURNING id, kind, organization_id, customer_id, cursor, generation, status, attempts`,
      )
        .bind(nowMs + MAINTENANCE_LEASE_MS, nowMs, taskId, nowMs)
        .first<MaintenanceTaskRow>();

      if (!claimed) {
        const existing = await env.DB.prepare(
          `SELECT id, status, lease_until
           FROM maintenance_tasks
           WHERE id = ?
           LIMIT 1`,
        )
          .bind(taskId)
          .first<{ id: string; status: string; lease_until: number }>();

        if (!existing || existing.status === "completed" || existing.status === "failed") {
          msg.ack();
        } else {
          msg.retry({ delaySeconds: QUEUE_RETRY_DELAY_SECONDS });
        }
        continue;
      }

      const result = await processMaintenanceTask(
        env,
        env.DB,
        env.ATTACHMENTS,
        keyring,
        claimed,
        nowMs,
      );

      if (result.status === "pending" && env.MAINTENANCE_QUEUE) {
        // Multi-batch continuation: enqueue a fresh message rather than burning Queue `max_retries`.
        try {
          await env.MAINTENANCE_QUEUE.send({
            taskId: claimed.id,
            kind: claimed.kind,
            organizationId: claimed.organization_id,
            generation: claimed.generation,
          });
          await env.DB.prepare(
            `UPDATE maintenance_tasks
             SET dispatch_until = ?, updated_at = ?
             WHERE id = ? AND status = 'pending'`,
          )
            .bind(nowMs + MAINTENANCE_DISPATCH_LEASE_MS, nowMs, claimed.id)
            .run();
        } catch (enqueueErr: unknown) {
          console.error(
            sanitizeLogPayload({
              event: "maintenance_continuation_enqueue_failed",
              taskId: claimed.id,
              kind: claimed.kind,
              error: enqueueErr,
            }),
          );
        }
      }

      msg.ack();
    } catch (err: unknown) {
      console.error(
        sanitizeLogPayload({
          event: "maintenance_queue_processing_error",
          queue: batch.queue,
          taskId,
          error: err,
        }),
      );
      try {
        const updated = await env.DB.prepare(
          `UPDATE maintenance_tasks
           SET lease_until = 0,
               attempts = attempts + 1,
               status = CASE WHEN attempts + 1 >= ? THEN 'failed' ELSE 'pending' END,
               next_attempt_at = ?,
               updated_at = ?
           WHERE id = ? AND status = 'pending'
           RETURNING status`,
        )
          .bind(MAX_MAINTENANCE_ATTEMPTS, nowMs + QUEUE_RETRY_DELAY_SECONDS * 1_000, nowMs, taskId)
          .first<{ status: string }>();

        if (updated?.status === "failed") {
          msg.ack();
          continue;
        }
      } catch {
        // Best-effort lease release; still retry message below.
      }
      msg.retry({ delaySeconds: QUEUE_RETRY_DELAY_SECONDS });
    }
  }
}

/**
 * Unified Cloudflare Queues consumer router handling:
 * - All `*-dlq` dead-letter queues (including dynamic `${env.EMAIL_EVENTS_QUEUE_NAME}-dlq`)
 * - `rezolv-email-events` / `env.EMAIL_EVENTS_QUEUE_NAME`
 * - `rezolv-mail-inbound`
 * - `rezolv-mail-outbound`
 * - `rezolv-maintenance`
 * - Unknown queues (fail-closed `batch.retryAll()`)
 */
export async function routeQueueBatch(
  batch: MessageBatch<unknown>,
  env: Env,
  ctx: ExecutionContext,
): Promise<void> {
  const queueName = batch.queue;
  const emailEventsQueue = env.EMAIL_EVENTS_QUEUE_NAME?.trim() || DEFAULT_EMAIL_EVENTS_QUEUE_NAME;

  if (queueName.endsWith("-dlq")) {
    await handleDlqBatch(batch, env.DB, emailEventsQueue);
    return;
  }

  if (queueName === emailEventsQueue || queueName === DEFAULT_EMAIL_EVENTS_QUEUE_NAME) {
    const keyring = createKeyring(env);
    await processEmailEventsBatch(env, env.DB, keyring, batch.messages);
    return;
  }

  const waitUntil = createQueueWaitUntil(ctx, queueName);

  if (queueName === INBOUND_MAIL_QUEUE_NAME) {
    await handleInboundMailQueueBatch(batch, env, waitUntil);
    return;
  }

  if (queueName === OUTBOUND_MAIL_QUEUE_NAME) {
    await handleOutboundMailQueueBatch(batch, env);
    return;
  }

  if (queueName === MAINTENANCE_QUEUE_NAME) {
    await handleMaintenanceQueueBatch(batch, env);
    return;
  }

  // Fail closed for unrecognized queues so messages are never silently acknowledged/dropped.
  batch.retryAll();
}
