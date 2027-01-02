// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { Hono, type Context } from "hono";
import * as z from "zod";
import { stepMailDelivery } from "../core";
import { assertSingleRowChanged } from "../db/d1-helpers";
import { camelRow, type DbRow } from "../db/rows";
import type { Env } from "../env";
import {
  checkDeploymentReadiness,
  jobRowToBendDeliveryStatus,
  resolveMailTransport,
} from "../mail";
import { requirePrincipal, requireRole, requireSessionAuth, type AppEnv } from "../middleware";
import { sanitizeLogPayload } from "../security";
import { buildActivityLogStatement } from "../services/primitives";
import { ConflictError, ERROR_CODES, NotFoundError, ValidationError } from "../shared/errors";
import { parseJsonObject } from "../shared/json";

export interface MailRecoveryRoutesDeps {
  readonly nowMs?: () => number;
}

export interface ReadinessAndDevMailRoutesDeps {
  readonly fetchFn?: typeof fetch;
  readonly nowMs?: () => number;
}

const outboundRetryBodySchema = z
  .object({
    ack_duplicate_risk: z.boolean().optional(),
    acknowledgeDuplicateRisk: z.boolean().optional(),
    generation: z.number().int().positive().optional(),
  })
  .strict();

const inboundRetryBodySchema = z
  .object({
    generation: z.number().int().positive().optional(),
  })
  .strict();

const devMailListQuerySchema = z.object({
  limit: z.coerce.number().int().min(1).max(50).default(30),
});

const OUTBOUND_COLUMNS = `id, message_id, status, attempts, next_attempt_at, provider_message_id,
  last_error, terminal_reason, generation, send_attempted_at, created_at, updated_at`;
const INBOUND_COLUMNS = `id, inbox_id, status, attempts, next_attempt_at, provider_message_id,
  last_error, terminal_reason, generation, attachment_cursor, created_at, updated_at`;

interface RecoveryRecord {
  readonly id: string;
  readonly status: string;
  readonly attempts: number;
  readonly nextAttemptAt: number;
  readonly providerMessageId: string | null;
  readonly lastError: string | null;
  readonly terminalReason: string | null;
  readonly generation: number;
  readonly createdAt: number;
  readonly updatedAt: number;
}

type OutboundRecoveryRow = DbRow<
  RecoveryRecord & { readonly messageId: string; readonly sendAttemptedAt: number | null }
>;
type InboundRecoveryRow = DbRow<
  RecoveryRecord & { readonly inboxId: string | null; readonly attachmentCursor: number }
>;

/** Failures that the provider reported after it had accepted the mail: it did not arrive. */
const REPORTED_UNDELIVERED = ["provider_bounced", "provider_rejected", "provider_failed"];

/** `true` while an attempt under the current idempotency key may have been delivered. */
function isDeliveryInDoubt(job: OutboundRecoveryRow): boolean {
  return (
    job.terminal_reason === "delivery_uncertain" ||
    (job.send_attempted_at !== null && !REPORTED_UNDELIVERED.includes(job.terminal_reason ?? ""))
  );
}

function isSingleTenant(env: Env): boolean {
  return !["invite_only", "multi_tenant"].includes(env.DEPLOYMENT_MODE?.trim() ?? "");
}

async function parseOptionalJsonBody<T>(req: Request, schema: z.ZodType<T>): Promise<T> {
  const raw = await req.text();
  let parsed: unknown;
  try {
    parsed = raw.trim().length === 0 ? {} : JSON.parse(raw);
  } catch {
    throw new ValidationError("Request body must be valid JSON.");
  }
  return schema.parse(parsed);
}

interface RetryCommit {
  readonly label: "Outbound mail job" | "Inbound mail event";
  readonly eventType: "mail.outbound_retried" | "mail.inbound_retried";
  readonly entityType: "outbound_mail_job" | "inbound_mail_event";
  readonly row: OutboundRecoveryRow | InboundRecoveryRow;
  /** Re-opens the row, fenced by the generation the operator has seen. */
  readonly reopen: D1PreparedStatement;
  readonly related?: readonly D1PreparedStatement[];
  readonly metadata?: Readonly<Record<string, unknown>>;
  readonly enqueue: () => Promise<unknown>;
}

/** Re-opens a job or event, writes the audit entry and enqueues the row. */
async function commitRetry(
  c: Context<AppEnv>,
  nowMs: number,
  { label, eventType, entityType, row, reopen, related, metadata, enqueue }: RetryCommit,
): Promise<number> {
  const principal = requirePrincipal(c);
  const d1 = c.env.DB;
  const generation = row.generation + 1;
  assertSingleRowChanged(
    await reopen.run(),
    () => new ConflictError(ERROR_CODES.CONFLICT, `${label} changed concurrently during retry.`),
  );
  await d1.batch([
    ...(related ?? []),
    buildActivityLogStatement(d1, {
      organizationId: principal.organizationId,
      actorUserId: principal.userId,
      actorType: "user",
      actorLabel: "Admin",
      eventType,
      entityType,
      entityId: row.id,
      metadata: { previousGeneration: row.generation, generation, ...metadata },
      requestId: c.get("requestId"),
      createdAt: nowMs,
    }).statement,
  ]);
  try {
    await enqueue();
  } catch (error: unknown) {
    // The row is due in D1, so cron dispatches it when the queue is unavailable.
    console.error(
      sanitizeLogPayload({ event: "mail_retry_enqueue_failed", entityType, id: row.id, error }),
    );
  }
  return generation;
}

function assertGeneration(label: string, row: { generation: number }, expected?: number): void {
  if (expected !== undefined && expected !== row.generation) {
    throw new ConflictError(
      ERROR_CODES.CONFLICT,
      `${label} generation changed concurrently. Refresh and try again.`,
    );
  }
}

/**
 * Mail Recovery Admin Routes (mount at `/api/mail-recovery`):
 * - `GET /`: lists failed/uncertain outbound jobs, failed inbound events, and `mail_dlq_records` (admin)
 * - `POST /outbound/:id/retry`: Bend 2 `stepMailDelivery` enforcing `ack_duplicate_risk: true` for
 *   deliveries in doubt, rejecting immutable `complained`/`suppressed`, incrementing `generation`,
 *   clearing `terminal_reason`, and enqueuing `OUTBOUND_MAIL_QUEUE` (admin)
 * - `POST /inbound/:id/retry`: increments `generation`, resets `status = 'staged'`, enqueues `INBOUND_MAIL_QUEUE` (admin)
 */
export function createMailRecoveryRoutes(deps: MailRecoveryRoutesDeps = {}): Hono<AppEnv> {
  const router = new Hono<AppEnv>();
  const getNowMs = deps.nowMs ?? (() => Date.now());

  router.use("*", requireSessionAuth);
  router.use("*", requireRole("admin"));

  // GET /api/mail-recovery
  router.get("/", async (c) => {
    const { organizationId } = requirePrincipal(c);
    const d1 = c.env.DB;
    const failedRows = (table: string, columns: string) =>
      d1
        .prepare(
          // Mail that is arriving right now is `processing` and counts as failed until it is stored.
          `SELECT ${columns} FROM ${table}
           WHERE organization_id = ?
             AND (status = 'failed' OR (terminal_reason IS NOT NULL AND status <> 'processing'))
           ORDER BY updated_at DESC, id DESC
           LIMIT 50`,
        )
        .bind(organizationId);

    const [outbound, inbound, dlq] = await d1.batch([
      failedRows("outbound_mail_jobs", OUTBOUND_COLUMNS),
      failedRows("inbound_mail_events", INBOUND_COLUMNS),
      // Dead letters have no organization of their own: with several tenants, show only those that
      // refer to a job or event of this one.
      d1
        .prepare(
          `SELECT id, queue_name, kind, reference, created_at
           FROM mail_dlq_records
           WHERE ?1
              OR EXISTS (SELECT 1 FROM outbound_mail_jobs
                         WHERE id = reference AND organization_id = ?2)
              OR EXISTS (SELECT 1 FROM inbound_mail_events
                         WHERE id = reference AND organization_id = ?2)
           ORDER BY created_at DESC, id DESC
           LIMIT 50`,
        )
        .bind(isSingleTenant(c.env) ? 1 : 0, organizationId),
    ]);

    return c.json(
      {
        outboundJobs: ((outbound?.results ?? []) as OutboundRecoveryRow[]).map((row) => ({
          ...camelRow(row),
          requiresDuplicateRiskAck: isDeliveryInDoubt(row),
        })),
        inboundEvents: ((inbound?.results ?? []) as InboundRecoveryRow[]).map(camelRow),
        dlqRecords: (dlq?.results ?? []).map((row) => camelRow(row as object)),
      },
      200,
    );
  });

  // POST /api/mail-recovery/outbound/:id/retry
  router.post("/outbound/:id/retry", async (c) => {
    const { organizationId } = requirePrincipal(c);
    const body = await parseOptionalJsonBody(c.req.raw, outboundRetryBodySchema);
    const ackDuplicateRisk =
      body.ack_duplicate_risk === true || body.acknowledgeDuplicateRisk === true;
    const nowMs = getNowMs();
    const d1 = c.env.DB;

    const job = await d1
      .prepare(
        `SELECT ${OUTBOUND_COLUMNS} FROM outbound_mail_jobs WHERE id = ? AND organization_id = ?`,
      )
      .bind(c.req.param("id"), organizationId)
      .first<OutboundRecoveryRow>();
    if (!job) {
      throw new NotFoundError("Outbound mail job not found.");
    }
    assertGeneration("Outbound mail job", job, body.generation);

    const current = jobRowToBendDeliveryStatus(job);
    const isRetryableDoubt =
      current.status === "failed_terminal" &&
      current.reason !== "complained" &&
      current.reason !== "suppressed" &&
      isDeliveryInDoubt(job);
    const { next } = stepMailDelivery(
      isRetryableDoubt ? { status: "send_uncertain", gen: job.generation } : current,
      { type: "operator_manual_retry", ackDuplicateRisk },
    );
    if (next.status === "send_uncertain") {
      throw new ConflictError(
        ERROR_CODES.CONFLICT,
        "Duplicate-delivery risk acknowledgment (ack_duplicate_risk: true) is required to retry an uncertain delivery.",
        { requiresAckDuplicateRisk: true, generation: job.generation },
      );
    }
    if (next.status === "failed_terminal") {
      throw new ConflictError(
        ERROR_CODES.CONFLICT,
        `Outbound mail job cannot be retried from terminal state "${next.reason}".`,
        { terminalReason: next.reason },
      );
    }
    if (next.status !== "queued") {
      throw new ConflictError(
        ERROR_CODES.CONFLICT,
        next.status === "sent"
          ? "Outbound mail job has already been sent."
          : `Outbound mail job in status "${job.status}" is not eligible for manual retry.`,
      );
    }

    // M10: A provider answers a known idempotency key with the old result and sends nothing, so a
    // mail that certainly did not arrive needs a new key. In doubt the key stays: if the first
    // attempt did arrive, the provider then recognises the repetition.
    const idempotencyKey = isDeliveryInDoubt(job) ? null : `idem_${job.id}_${job.generation + 1}`;
    const generation = await commitRetry(c, nowMs, {
      label: "Outbound mail job",
      eventType: "mail.outbound_retried",
      entityType: "outbound_mail_job",
      row: job,
      metadata: { ackDuplicateRisk },
      reopen: d1
        .prepare(
          `UPDATE outbound_mail_jobs
           SET status = 'pending', generation = generation + 1, attempts = 0,
               terminal_reason = NULL, last_error = NULL,
               first_attempt_at = NULL, send_attempted_at = NULL, lease_until = 0,
               idempotency_key = COALESCE(?1, idempotency_key),
               next_attempt_at = ?2, updated_at = ?2
           WHERE id = ?3 AND organization_id = ?4 AND generation = ?5
             AND status = ?6 AND COALESCE(terminal_reason, '') = ?7`,
        )
        .bind(
          idempotencyKey,
          nowMs,
          job.id,
          organizationId,
          job.generation,
          job.status,
          job.terminal_reason ?? "",
        ),
      related: [
        d1
          .prepare(
            `UPDATE messages SET delivery_status = 'queued' WHERE id = ? AND organization_id = ?`,
          )
          .bind(job.message_id, organizationId),
      ],
      enqueue: () =>
        c.env.OUTBOUND_MAIL_QUEUE.send({ jobId: job.id, generation: job.generation + 1 }),
    });
    return c.json({ id: job.id, status: "pending", generation }, 200);
  });

  // POST /api/mail-recovery/inbound/:id/retry
  router.post("/inbound/:id/retry", async (c) => {
    const { organizationId } = requirePrincipal(c);
    const body = await parseOptionalJsonBody(c.req.raw, inboundRetryBodySchema);
    const nowMs = getNowMs();
    const d1 = c.env.DB;

    const event = await d1
      .prepare(
        `SELECT ${INBOUND_COLUMNS}, lease_until FROM inbound_mail_events
         WHERE id = ? AND organization_id = ?`,
      )
      .bind(c.req.param("id"), organizationId)
      .first<InboundRecoveryRow & { readonly lease_until: number }>();
    if (!event) {
      throw new NotFoundError("Inbound mail event not found.");
    }
    assertGeneration("Inbound mail event", event, body.generation);

    if (event.status === "completed" || event.status === "suppressed") {
      throw new ConflictError(
        ERROR_CODES.CONFLICT,
        `Inbound mail event in status "${event.status}" cannot be retried.`,
      );
    }
    if (event.terminal_reason === "staging_failed") {
      throw new ConflictError(
        ERROR_CODES.CONFLICT,
        "Inbound mail event failed during R2 staging and has no staged MIME object to retry.",
      );
    }
    if (event.status === "processing" && event.lease_until > nowMs) {
      throw new ConflictError(
        ERROR_CODES.CONFLICT,
        "Inbound mail event is being processed right now. Try again in a minute.",
      );
    }

    const generation = await commitRetry(c, nowMs, {
      label: "Inbound mail event",
      eventType: "mail.inbound_retried",
      entityType: "inbound_mail_event",
      row: event,
      reopen: d1
        .prepare(
          `UPDATE inbound_mail_events
           SET status = 'staged', generation = generation + 1, attempts = 0,
               terminal_reason = NULL, last_error = NULL, lease_until = 0,
               next_attempt_at = ?1, updated_at = ?1
           WHERE id = ?2 AND organization_id = ?3 AND generation = ?4
             AND status NOT IN ('completed', 'suppressed')
             AND NOT (status = 'processing' AND lease_until > ?1)`,
        )
        .bind(nowMs, event.id, organizationId, event.generation),
      enqueue: () => c.env.INBOUND_MAIL_QUEUE.send({ eventId: event.id }),
    });
    return c.json({ id: event.id, status: "staged", generation }, 200);
  });

  return router;
}

/** A misconfigured provider counts as "not capturing". */
function isCaptureTransportActive(env: Env): boolean {
  try {
    return resolveMailTransport(env, env.DB)?.id === "capture";
  } catch {
    return false;
  }
}

/**
 * Operations Readiness & Dev-Mail Capture Routes (mount at `/api/operations`):
 * - `GET /readiness`: admin-only deployment security, FLE, transport & provider-aware DNS check
 * - `GET /dev-mail`: admin-only captured-mail list; strictly returns `404` unless
 *   `resolveMailTransport(env, d1)?.id === "capture"` and restricts `organization_id IS NULL`
 *   system mail strictly to `owner` in `single_tenant` mode (M1)!
 */
export function createReadinessAndDevMailRoutes(
  deps: ReadinessAndDevMailRoutesDeps = {},
): Hono<AppEnv> {
  const router = new Hono<AppEnv>();
  const getNowMs = deps.nowMs ?? (() => Date.now());

  router.get("/readiness", requireSessionAuth, requireRole("admin"), async (c) => {
    const principal = requirePrincipal(c);
    const report = await checkDeploymentReadiness(c.env, c.env.DB, principal.organizationId, {
      fetchFn: deps.fetchFn,
      nowMs: getNowMs(),
    });
    return c.json(report, 200);
  });

  router.get("/dev-mail", requireSessionAuth, requireRole("admin"), async (c) => {
    const principal = requirePrincipal(c);

    // Spec 05 §1.4: strictly gate on active resolved transport === "capture"
    if (!isCaptureTransportActive(c.env)) {
      throw new NotFoundError("Dev mail capture endpoint is only available in capture mode.");
    }

    const query = devMailListQuerySchema.parse({
      limit: c.req.query("limit") ?? 30,
    });

    // M1: Never expose `organization_id IS NULL` system mail rows (e.g. owner password-reset tokens)
    // to non-owner admins or outside `single_tenant` mode!
    const canViewSystemCaptures = principal.role === "owner" && isSingleTenant(c.env);
    const rows = await c.env.DB.prepare(
      `SELECT id, organization_id, to_address AS "to", from_address AS "from", subject, text, html,
              headers, created_at
       FROM mail_captures
       WHERE organization_id = ?1 OR (?2 AND organization_id IS NULL)
       ORDER BY created_at DESC, id DESC
       LIMIT ?3`,
    )
      .bind(principal.organizationId, canViewSystemCaptures ? 1 : 0, query.limit)
      .all<{ readonly headers: string }>();

    const items = rows.results.map((row) => ({
      ...camelRow(row),
      headers: parseJsonObject(row.headers) ?? {},
    }));
    return c.json({ items }, 200);
  });

  return router;
}
