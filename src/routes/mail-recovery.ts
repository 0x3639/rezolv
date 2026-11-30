// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { Hono } from "hono";
import * as z from "zod";
import { stepMailDelivery } from "../core";
import { assertSingleRowChanged } from "../db/d1-helpers";
import {
  checkDeploymentReadiness,
  jobRowToBendDeliveryStatus,
  resolveMailTransport,
  type OutgoingMailTransport,
} from "../mail";
import { requirePrincipal, requireRole, requireSessionAuth, type AppEnv } from "../middleware";
import { recordActivity } from "../services/primitives";
import { ConflictError, ERROR_CODES, NotFoundError, ValidationError } from "../shared/errors";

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

interface OutboundRecoveryRow {
  readonly id: string;
  readonly message_id: string;
  readonly status: string;
  readonly attempts: number;
  readonly next_attempt_at: number;
  readonly provider_message_id: string | null;
  readonly last_error: string | null;
  readonly terminal_reason: string | null;
  readonly generation: number;
  readonly send_attempted_at: number | null;
  readonly created_at: number;
  readonly updated_at: number;
}

interface InboundRecoveryRow {
  readonly id: string;
  readonly inbox_id: string | null;
  readonly status: string;
  readonly attempts: number;
  readonly next_attempt_at: number;
  readonly provider_message_id: string | null;
  readonly last_error: string | null;
  readonly terminal_reason: string | null;
  readonly generation: number;
  readonly attachment_cursor: number;
  readonly created_at: number;
  readonly updated_at: number;
}

interface DlqRecordRow {
  readonly id: string;
  readonly queue_name: string;
  readonly kind: string;
  readonly reference: string;
  readonly created_at: number;
}

interface MailCaptureRow {
  readonly id: string;
  readonly organization_id: string | null;
  readonly to_address: string;
  readonly from_address: string;
  readonly subject: string;
  readonly text: string;
  readonly html: string | null;
  readonly headers: string;
  readonly created_at: number;
}

async function parseOptionalJsonBody<T>(req: Request, schema: z.ZodType<T>): Promise<T> {
  const raw = await req.text();
  if (raw.trim().length === 0) {
    return schema.parse({});
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new ValidationError("Request body must be valid JSON.");
  }
  return schema.parse(parsed);
}

/**
 * Mail Recovery Admin Routes (mount at `/api/mail-recovery`):
 * - `GET /`: lists failed/uncertain outbound jobs, failed inbound events, and `mail_dlq_records` (admin)
 * - `POST /outbound/:id/retry`: Bend 2 `stepMailDelivery` enforcing `ack_duplicate_risk: true` for
 *   `delivery_uncertain`, rejecting immutable `complained`/`suppressed`, incrementing `generation`,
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
    const principal = requirePrincipal(c);
    const d1 = c.env.DB;

    const [outboundRes, inboundRes, dlqRes] = await d1.batch([
      d1
        .prepare(
          `SELECT id, message_id, status, attempts, next_attempt_at, provider_message_id,
                  last_error, terminal_reason, generation, send_attempted_at, created_at, updated_at
           FROM outbound_mail_jobs
           WHERE organization_id = ?
             AND (status = 'failed' OR terminal_reason IS NOT NULL)
           ORDER BY updated_at DESC, id DESC
           LIMIT 50`,
        )
        .bind(principal.organizationId),
      d1
        .prepare(
          `SELECT id, inbox_id, status, attempts, next_attempt_at, provider_message_id,
                  last_error, terminal_reason, generation, attachment_cursor, created_at, updated_at
           FROM inbound_mail_events
           WHERE organization_id = ?
             AND (status = 'failed' OR terminal_reason IS NOT NULL)
           ORDER BY updated_at DESC, id DESC
           LIMIT 50`,
        )
        .bind(principal.organizationId),
      d1.prepare(
        `SELECT id, queue_name, kind, reference, created_at
         FROM mail_dlq_records
         ORDER BY created_at DESC, id DESC
         LIMIT 50`,
      ),
    ]);

    const outboundJobs = ((outboundRes?.results ?? []) as OutboundRecoveryRow[]).map((row) => ({
      id: row.id,
      messageId: row.message_id,
      status: row.status,
      attempts: row.attempts,
      nextAttemptAt: row.next_attempt_at,
      providerMessageId: row.provider_message_id,
      lastError: row.last_error,
      terminalReason: row.terminal_reason,
      generation: row.generation,
      sendAttemptedAt: row.send_attempted_at,
      requiresDuplicateRiskAck:
        row.terminal_reason === "delivery_uncertain" || row.send_attempted_at !== null,
      createdAt: row.created_at,
      updatedAt: row.updated_at,
    }));

    const inboundEvents = ((inboundRes?.results ?? []) as InboundRecoveryRow[]).map((row) => ({
      id: row.id,
      inboxId: row.inbox_id,
      status: row.status,
      attempts: row.attempts,
      nextAttemptAt: row.next_attempt_at,
      providerMessageId: row.provider_message_id,
      lastError: row.last_error,
      terminalReason: row.terminal_reason,
      generation: row.generation,
      attachmentCursor: row.attachment_cursor,
      createdAt: row.created_at,
      updatedAt: row.updated_at,
    }));

    const dlqRecords = ((dlqRes?.results ?? []) as DlqRecordRow[]).map((row) => ({
      id: row.id,
      queueName: row.queue_name,
      kind: row.kind,
      reference: row.reference,
      createdAt: row.created_at,
    }));

    return c.json({ outboundJobs, inboundEvents, dlqRecords }, 200);
  });

  // POST /api/mail-recovery/outbound/:id/retry
  router.post("/outbound/:id/retry", async (c) => {
    const principal = requirePrincipal(c);
    const jobId = c.req.param("id");
    const body = await parseOptionalJsonBody(c.req.raw, outboundRetryBodySchema);
    const ackDuplicateRisk =
      body.ack_duplicate_risk === true || body.acknowledgeDuplicateRisk === true;
    const nowMs = getNowMs();
    const d1 = c.env.DB;

    const job = await d1
      .prepare(
        `SELECT id, message_id, status, attempts, next_attempt_at, provider_message_id,
                last_error, terminal_reason, generation, send_attempted_at, created_at, updated_at
         FROM outbound_mail_jobs
         WHERE id = ? AND organization_id = ?
         LIMIT 1`,
      )
      .bind(jobId, principal.organizationId)
      .first<OutboundRecoveryRow>();

    if (!job) {
      throw new NotFoundError("Outbound mail job not found.");
    }

    if (body.generation !== undefined && body.generation !== job.generation) {
      throw new ConflictError(
        ERROR_CODES.CONFLICT,
        "Outbound mail job generation changed concurrently. Refresh and try again.",
      );
    }

    const currentBendStatus = jobRowToBendDeliveryStatus(job);
    const retryStep = stepMailDelivery(currentBendStatus, {
      type: "operator_manual_retry",
      ackDuplicateRisk,
    });

    if (retryStep.next.status === "send_uncertain") {
      throw new ConflictError(
        ERROR_CODES.CONFLICT,
        "Duplicate-delivery risk acknowledgment (ack_duplicate_risk: true) is required to retry an uncertain delivery.",
        { requiresAckDuplicateRisk: true, generation: job.generation },
      );
    }

    if (retryStep.next.status === "failed_terminal") {
      throw new ConflictError(
        ERROR_CODES.CONFLICT,
        `Outbound mail job cannot be retried from terminal state "${retryStep.next.reason}".`,
        { terminalReason: retryStep.next.reason },
      );
    }

    if (retryStep.next.status === "sent") {
      throw new ConflictError(ERROR_CODES.CONFLICT, "Outbound mail job has already been sent.");
    }

    if (retryStep.next.status !== "queued") {
      throw new ConflictError(
        ERROR_CODES.CONFLICT,
        `Outbound mail job in status "${job.status}" is not eligible for manual retry.`,
      );
    }

    const nextGeneration = job.generation + 1;
    const updateRes = await d1
      .prepare(
        `UPDATE outbound_mail_jobs
         SET status = 'pending',
             generation = ?,
             terminal_reason = NULL,
             last_error = NULL,
             send_attempted_at = NULL,
             lease_until = 0,
             next_attempt_at = ?,
             attempts = 0,
             updated_at = ?
         WHERE id = ?
           AND organization_id = ?
           AND generation = ?`,
      )
      .bind(nextGeneration, nowMs, nowMs, job.id, principal.organizationId, job.generation)
      .run();

    assertSingleRowChanged(
      updateRes,
      () =>
        new ConflictError(
          ERROR_CODES.CONFLICT,
          "Outbound mail job changed concurrently during retry.",
        ),
    );

    await d1
      .prepare(
        `UPDATE messages SET delivery_status = 'queued'
         WHERE id = ? AND organization_id = ?`,
      )
      .bind(job.message_id, principal.organizationId)
      .run();

    await c.env.OUTBOUND_MAIL_QUEUE.send({
      jobId: job.id,
      generation: nextGeneration,
    });

    await recordActivity(d1, {
      organizationId: principal.organizationId,
      actorUserId: principal.userId,
      actorType: "user",
      actorLabel: "Admin",
      eventType: "mail.outbound_retried",
      entityType: "outbound_mail_job",
      entityId: job.id,
      metadata: {
        previousGeneration: job.generation,
        generation: nextGeneration,
        ackDuplicateRisk,
      },
      requestId: c.get("requestId"),
      createdAt: nowMs,
    });

    return c.json(
      {
        id: job.id,
        status: "pending",
        generation: nextGeneration,
      },
      200,
    );
  });

  // POST /api/mail-recovery/inbound/:id/retry
  router.post("/inbound/:id/retry", async (c) => {
    const principal = requirePrincipal(c);
    const eventId = c.req.param("id");
    const body = await parseOptionalJsonBody(c.req.raw, inboundRetryBodySchema);
    const nowMs = getNowMs();
    const d1 = c.env.DB;

    const event = await d1
      .prepare(
        `SELECT id, inbox_id, status, attempts, next_attempt_at, provider_message_id,
                last_error, terminal_reason, generation, attachment_cursor, created_at, updated_at
         FROM inbound_mail_events
         WHERE id = ? AND organization_id = ?
         LIMIT 1`,
      )
      .bind(eventId, principal.organizationId)
      .first<InboundRecoveryRow>();

    if (!event) {
      throw new NotFoundError("Inbound mail event not found.");
    }

    if (body.generation !== undefined && body.generation !== event.generation) {
      throw new ConflictError(
        ERROR_CODES.CONFLICT,
        "Inbound mail event generation changed concurrently. Refresh and try again.",
      );
    }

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

    const nextGeneration = event.generation + 1;
    const updateRes = await d1
      .prepare(
        `UPDATE inbound_mail_events
         SET status = 'staged',
             generation = ?,
             terminal_reason = NULL,
             last_error = NULL,
             lease_until = 0,
             next_attempt_at = ?,
             attempts = 0,
             updated_at = ?
         WHERE id = ?
           AND organization_id = ?
           AND generation = ?`,
      )
      .bind(nextGeneration, nowMs, nowMs, event.id, principal.organizationId, event.generation)
      .run();

    assertSingleRowChanged(
      updateRes,
      () =>
        new ConflictError(
          ERROR_CODES.CONFLICT,
          "Inbound mail event changed concurrently during retry.",
        ),
    );

    await c.env.INBOUND_MAIL_QUEUE.send({
      eventId: event.id,
      generation: nextGeneration,
    });

    await recordActivity(d1, {
      organizationId: principal.organizationId,
      actorUserId: principal.userId,
      actorType: "user",
      actorLabel: "Admin",
      eventType: "mail.inbound_retried",
      entityType: "inbound_mail_event",
      entityId: event.id,
      metadata: {
        previousGeneration: event.generation,
        generation: nextGeneration,
      },
      requestId: c.get("requestId"),
      createdAt: nowMs,
    });

    return c.json(
      {
        id: event.id,
        status: "staged",
        generation: nextGeneration,
      },
      200,
    );
  });

  return router;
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

    let activeTransport: OutgoingMailTransport | null = null;
    try {
      activeTransport = resolveMailTransport(c.env, c.env.DB, {
        organizationId: principal.organizationId,
      });
    } catch {
      activeTransport = null;
    }

    // Spec 05 §1.4: strictly gate on active resolved transport === "capture"
    if (activeTransport?.id !== "capture") {
      throw new NotFoundError("Dev mail capture endpoint is only available in capture mode.");
    }

    const query = devMailListQuerySchema.parse({
      limit: c.req.query("limit") ?? 30,
    });

    // M1: Never expose `organization_id IS NULL` system mail rows (e.g. owner password-reset tokens)
    // to non-owner admins or outside `single_tenant` mode!
    const rawMode = c.env.DEPLOYMENT_MODE?.trim();
    const deploymentMode =
      rawMode === "invite_only" || rawMode === "multi_tenant" || rawMode === "single_tenant"
        ? rawMode
        : "single_tenant";
    const canViewSystemCaptures = principal.role === "owner" && deploymentMode === "single_tenant";

    const rows = canViewSystemCaptures
      ? await c.env.DB.prepare(
          `SELECT id, organization_id, to_address, from_address, subject, text, html, headers, created_at
           FROM mail_captures
           WHERE organization_id = ? OR organization_id IS NULL
           ORDER BY created_at DESC, id DESC
           LIMIT ?`,
        )
          .bind(principal.organizationId, query.limit)
          .all<MailCaptureRow>()
      : await c.env.DB.prepare(
          `SELECT id, organization_id, to_address, from_address, subject, text, html, headers, created_at
           FROM mail_captures
           WHERE organization_id = ?
           ORDER BY created_at DESC, id DESC
           LIMIT ?`,
        )
          .bind(principal.organizationId, query.limit)
          .all<MailCaptureRow>();

    const items = rows.results.map((row) => {
      let headers: Record<string, unknown> = {};
      try {
        const parsed: unknown = JSON.parse(row.headers);
        if (parsed !== null && typeof parsed === "object" && !Array.isArray(parsed)) {
          headers = parsed as Record<string, unknown>;
        }
      } catch {
        headers = {};
      }
      return {
        id: row.id,
        organizationId: row.organization_id,
        to: row.to_address,
        from: row.from_address,
        subject: row.subject,
        text: row.text,
        html: row.html,
        headers,
        createdAt: row.created_at,
      };
    });

    return c.json({ items }, 200);
  });

  return router;
}
