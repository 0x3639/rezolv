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

const DLQ_SUFFIX = "-dlq";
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

function asRecord(value: unknown): Readonly<Record<string, unknown>> {
  return typeof value === "object" && value !== null ? { ...value } : {};
}

/** Returns the first non-empty string among the named fields of a queue message body. */
function readId(body: unknown, ...keys: readonly string[]): string | null {
  const record = asRecord(body);
  const values = keys.map((key) => record[key]);
  return values.find((v): v is string => typeof v === "string" && v.trim() !== "")?.trim() ?? null;
}

/** What the consumer does with a message: `null` acks it, a number retries it after that delay. */
type RetryDelaySeconds = number | null;

/**
 * Runs `handle` for every message on its own: a body without an id is acked with a warning, and an
 * error only retries the message that caused it.
 */
async function consumeMessages(
  batch: MessageBatch<unknown>,
  kind: "inbound" | "outbound" | "maintenance",
  idKeys: readonly string[],
  handle: (id: string, msg: Message<unknown>) => Promise<RetryDelaySeconds>,
): Promise<void> {
  for (const msg of batch.messages) {
    const id = readId(msg.body, ...idKeys);
    let retryDelay: RetryDelaySeconds = null;
    if (id === null) {
      console.warn(
        sanitizeLogPayload({
          event: `${kind}_queue_invalid_payload`,
          queue: batch.queue,
          queueMessageId: msg.id,
        }),
      );
    } else {
      try {
        retryDelay = await handle(id, msg);
      } catch (error: unknown) {
        retryDelay = QUEUE_RETRY_DELAY_SECONDS;
        console.error(
          sanitizeLogPayload({
            event: `${kind}_queue_processing_error`,
            queue: batch.queue,
            entityId: id,
            error,
          }),
        );
      }
    }
    if (retryDelay === null) {
      msg.ack();
    } else {
      msg.retry({ delaySeconds: Math.max(1, Math.ceil(retryDelay)) });
    }
  }
}

/**
 * Honours the backoff stored in D1. A delay beyond the 12 h limit of Cloudflare Queues is acked:
 * the cron outbox sweeper enqueues the row again when it is due.
 */
function toRetryDelay(result: {
  readonly outcome: string;
  readonly retryDelaySeconds?: number;
}): RetryDelaySeconds {
  if (!["deferred", "retry_scheduled", "leased_by_other"].includes(result.outcome)) {
    return null;
  }
  const delay = result.retryDelaySeconds ?? QUEUE_RETRY_DELAY_SECONDS;
  return delay < MAX_QUEUE_RETRY_DELAY_SECONDS ? delay : null;
}

function resolveDlqKindAndReference(
  queueName: string,
  msg: Message<unknown>,
  emailEventsQueueName: string,
): { readonly kind: string; readonly reference: string } {
  const { body } = msg;
  const { payload } = asRecord(body);
  const emailEventRef = readId(payload, "eventId", "messageId") ?? readId(body, "eventId");
  const kinds: ReadonlyMap<string, readonly [kind: string, reference: string | null]> = new Map([
    [INBOUND_MAIL_QUEUE_NAME, ["inbound", readId(body, "eventId")]],
    [OUTBOUND_MAIL_QUEUE_NAME, ["outbound", readId(body, "jobId")]],
    [DEFAULT_EMAIL_EVENTS_QUEUE_NAME, ["email_event", emailEventRef]],
    [emailEventsQueueName, ["email_event", emailEventRef]],
    [MAINTENANCE_QUEUE_NAME, ["maintenance", readId(body, "taskId", "id")]],
  ]);
  const [kind, rawRef] = kinds.get(queueName.slice(0, -DLQ_SUFFIX.length)) ?? ["unknown", null];
  return { kind, reference: redactSensitiveText(rawRef ?? msg.id).slice(0, 256) || msg.id };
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
  // Messages sent by older versions may still carry an unused `generation`.
  await consumeMessages(batch, "inbound", ["eventId"], async (eventId) =>
    toRetryDelay(
      await processInboundMailEvent(env, env.DB, keyring, eventId, { selfHosts, waitUntil }),
    ),
  );
}

async function handleOutboundMailQueueBatch(batch: MessageBatch<unknown>, env: Env): Promise<void> {
  const keyring = createKeyring(env);
  const selfHosts = await loadSelfHosts(env.DB, env);
  await consumeMessages(batch, "outbound", ["jobId"], async (jobId, msg) => {
    const { generation } = asRecord(msg.body);
    const expectedGeneration = Number.isSafeInteger(generation) ? Number(generation) : undefined;
    return toRetryDelay(
      await processOutboundMailJob(env, env.DB, keyring, jobId, { expectedGeneration, selfHosts }),
    );
  });
}

/** Multi-batch continuation: a fresh message does not use up the `max_retries` of the queue. */
async function enqueueMaintenanceContinuation(
  d1: D1Database,
  queue: Queue,
  task: MaintenanceTaskRow,
  nowMs: number,
  delaySeconds: number,
): Promise<void> {
  try {
    await queue.send(
      {
        taskId: task.id,
        kind: task.kind,
        organizationId: task.organization_id,
        generation: task.generation,
      },
      { delaySeconds },
    );
    await d1
      .prepare(
        `UPDATE maintenance_tasks
       SET dispatch_until = ?, updated_at = ?
       WHERE id = ? AND status = 'pending'`,
      )
      .bind(nowMs + MAINTENANCE_DISPATCH_LEASE_MS, nowMs, task.id)
      .run();
  } catch (error: unknown) {
    console.error(
      sanitizeLogPayload({
        event: "maintenance_continuation_enqueue_failed",
        taskId: task.id,
        kind: task.kind,
        error,
      }),
    );
  }
}

/** Releases a task whose batch failed; returns `true` when it has no attempts left. */
async function releaseFailedMaintenanceTask(
  d1: D1Database,
  taskId: string,
  nowMs: number,
): Promise<boolean> {
  const updated = await d1
    .prepare(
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
  return updated?.status === "failed";
}

async function handleMaintenanceQueueBatch(batch: MessageBatch<unknown>, env: Env): Promise<void> {
  const keyring = createKeyring(env);
  await consumeMessages(batch, "maintenance", ["taskId", "id"], async (taskId) => {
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
        const leased = await env.DB.prepare(
          "SELECT 1 FROM maintenance_tasks WHERE id = ? AND status NOT IN ('completed', 'failed')",
        )
          .bind(taskId)
          .first();
        return leased ? QUEUE_RETRY_DELAY_SECONDS : null;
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
        // An erasure that got nowhere waits for mail another worker is storing.
        const isWaiting =
          claimed.kind === "erasure" && result.processed + result.deletedObjects === 0;
        await enqueueMaintenanceContinuation(
          env.DB,
          env.MAINTENANCE_QUEUE,
          claimed,
          nowMs,
          isWaiting ? QUEUE_RETRY_DELAY_SECONDS : 0,
        );
      }
      return null;
    } catch (err: unknown) {
      const exhausted = await releaseFailedMaintenanceTask(env.DB, taskId, nowMs).catch(
        () => false,
      );
      if (exhausted) {
        console.error(
          sanitizeLogPayload({ event: "maintenance_task_exhausted", taskId, error: err }),
        );
        return null;
      }
      throw err;
    }
  });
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

  if (queueName.endsWith(DLQ_SUFFIX)) {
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
