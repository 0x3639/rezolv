// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import * as z from "zod";
import { decryptRow, type Keyring } from "../crypto";
import type { Env } from "../env";
import { sanitizeLogPayload } from "../security";
import { generateId, ID_PREFIXES } from "../shared/ids";
import type { MailProviderId } from "../shared/types";
import { batchRows, computeMailSuppressionBlindIndex, normalizeMessageId } from "./utils";

const DELIVERY_KINDS = [
  "delivered",
  "bounced",
  "failed",
  "rejected",
  "complained",
  "deferred",
] as const;
export type NormalizedDeliveryKind = (typeof DELIVERY_KINDS)[number];

const CLOUDFLARE_EVENT_PREFIX = "cf.email.sending.message.";
const UNMATCHED_RETRY_DELAY_SECONDS = 60;
/** Webhook and consumer clocks may differ slightly when stored events are matched to a send. */
const PENDING_EVENT_CLOCK_SLACK_MS = 5 * 60_000;

/** Kinds that end a delivery, with the `terminal_reason` they leave on the outbound job. */
const TERMINAL_REASON_BY_KIND: Partial<Readonly<Record<NormalizedDeliveryKind, string>>> = {
  complained: "complained",
  bounced: "provider_bounced",
  rejected: "provider_rejected",
  failed: "provider_failed",
};

export interface NormalizedDeliveryEvent {
  readonly provider: MailProviderId;
  readonly externalEventId: string;
  readonly eventType: string;
  readonly kind: NormalizedDeliveryKind;
  readonly providerMessageId: string;
  readonly smtpCode: string | null;
  readonly category: string | null;
  readonly isHardBounce: boolean;
  readonly timestamp: string | number | null;
}

export interface ApplyDeliveryEventResult {
  readonly deduplicated: boolean;
  readonly matched: boolean;
  readonly target: "outbound_mail_jobs" | "system_mail_deliveries" | "none";
  readonly suppressionRecorded: boolean;
}

export interface ProcessEmailEventsBatchResult {
  readonly acked: number;
  readonly retried: number;
  readonly deduplicated: number;
  readonly matchedOutbound: number;
  readonly matchedSystemMail: number;
  readonly invalid: number;
}

const UNMATCHED: ApplyDeliveryEventResult = {
  deduplicated: false,
  matched: false,
  target: "none",
  suppressionRecorded: false,
};

const timestampSchema = z.union([z.string(), z.number()]).optional();

const cloudflareEmailEventSchema = z.object({
  type: z.string().startsWith(CLOUDFLARE_EVENT_PREFIX),
  timestamp: timestampSchema,
  payload: z.object({
    eventId: z.string().min(1).max(256),
    messageId: z.string().min(1).max(998),
    timestamp: timestampSchema,
    delivery: z
      .object({
        status: z.string().max(64).optional(),
        category: z.string().max(64).optional(),
        smtpStatusCode: z.union([z.number().int(), z.string().max(16)]).optional(),
        smtpEnhancedStatusCode: z.string().max(32).optional(),
      })
      .optional(),
  }),
});

/** Payload stored while an event waits for its message (`pending` is removed once applied). */
const pendingPayloadSchema = z.object({
  eventType: z.string(),
  providerMessageId: z.string(),
  smtpCode: z.string().nullable(),
  category: z.string().nullable(),
  timestamp: z.union([z.string(), z.number()]).nullable(),
  pending: z.object({ kind: z.enum(DELIVERY_KINDS), isHardBounce: z.boolean() }),
});

interface OutboundMatchRow {
  readonly id: string;
  readonly organization_id: string;
  readonly envelope: string;
}

export interface PendingDeliveryEventRow {
  readonly provider: string;
  readonly external_event_id: string;
  readonly payload: string;
}

function formatSafeSmtpCode(
  statusCode: number | string | undefined,
  enhancedCode: string | undefined,
): string | null {
  const status = String(statusCode ?? "").trim();
  const enhanced = (enhancedCode ?? "").trim();
  const parts = [
    /^\d{3}$/.test(status) ? status : "",
    /^\d\.\d{1,3}\.\d{1,3}$/.test(enhanced) ? enhanced : "",
  ].filter((part) => part.length > 0);
  return parts.length > 0 ? parts.join(" ") : null;
}

/**
 * Only a permanent failure may suppress a customer for good: soft / transient categories and 4xx
 * SMTP codes are temporary, while a bounce without any detail counts as permanent.
 */
export function isHardBounceSignal(
  kind: NormalizedDeliveryKind,
  smtpCode: string | null,
  category: string | null,
): boolean {
  if (kind !== "bounced" || /soft|transient|temp|undetermined/i.test(category ?? "")) {
    return false;
  }
  return /hard|permanent/i.test(category ?? "") || !smtpCode?.startsWith("4");
}

/** Accepts only one code-like token or `550 5.7.1`, so free-text diagnostics (PII) are never stored. */
function sanitizeSmtpCode(raw: string | null): string | null {
  const trimmed = raw?.trim() ?? "";
  return /^(?:[\w.-]{1,40}|\d{3} \d\.\d{1,3}\.\d{1,3})$/.test(trimmed) ? trimmed : null;
}

function buildSafeDeliveryError(eventType: string, smtpCode: string | null): string {
  const safeType = eventType.replace(/[^\w.-]/g, "").slice(0, 80);
  return smtpCode ? `${safeType} (SMTP ${smtpCode})` : safeType;
}

/**
 * Mirrors a finished outbound job onto its message. A job that waits for a (re)send has no
 * `terminal_reason`, so its message keeps its `queued` state.
 */
export function syncMessageDeliveryStatus(d1: D1Database, jobId: string): D1PreparedStatement {
  return d1
    .prepare(
      `UPDATE messages
       SET delivery_status = CASE j.status WHEN 'sent' THEN 'sent' ELSE 'failed' END
       FROM outbound_mail_jobs j
       WHERE j.id = ?
         AND messages.id = j.message_id
         AND messages.organization_id = j.organization_id
         AND (j.status = 'sent' OR j.terminal_reason IS NOT NULL)`,
    )
    .bind(jobId);
}

function buildOutboundJobUpdate(
  d1: D1Database,
  jobId: string,
  kind: NormalizedDeliveryKind,
  safeError: string,
  nowMs: number,
): D1PreparedStatement {
  const terminalReason = TERMINAL_REASON_BY_KIND[kind];
  if (terminalReason) {
    // The first terminal reason stays and a job queued for a resend is not touched by events of
    // the previous email. Only a spam complaint overrides both: that customer gets no more mail.
    return d1
      .prepare(
        `UPDATE outbound_mail_jobs
         SET status = 'failed', terminal_reason = ?1, last_error = ?2, updated_at = ?3
         WHERE id = ?4 AND (status = 'sent' OR ?1 = 'complained')`,
      )
      .bind(terminalReason, safeError, nowMs, jobId);
  }
  // Events arrive out of order: a late `delivered` / `deferred` never revives a bounced job.
  return d1
    .prepare(
      `UPDATE outbound_mail_jobs
       SET terminal_reason = NULL, last_error = ?, updated_at = ?
       WHERE id = ? AND status = 'sent'`,
    )
    .bind(kind === "delivered" ? null : safeError, nowMs, jobId);
}

async function buildSuppressionInsert(
  d1: D1Database,
  keyring: Keyring,
  job: OutboundMatchRow,
  reason: "complained" | "hard_bounced",
  recordId: string,
  nowMs: number,
): Promise<D1PreparedStatement | null> {
  const { envelope } = await decryptRow(keyring, "outbound_mail_jobs", job, ["envelope"]);
  const { to } = JSON.parse(envelope) as { readonly to?: unknown };
  if (typeof to !== "string" || !to.includes("@")) {
    return null;
  }
  const blindIdx = await computeMailSuppressionBlindIndex(keyring, job.organization_id, to);
  // `complained` upgrades a lower reason and is never downgraded by a hard bounce.
  return d1
    .prepare(
      `INSERT INTO mail_suppressions (
         id, organization_id, address_blind_idx, reason, source_event_id, created_at
       ) VALUES (?, ?, ?, ?, ?, ?)
       ON CONFLICT(organization_id, address_blind_idx) DO UPDATE
       SET reason = excluded.reason, source_event_id = excluded.source_event_id
       WHERE excluded.reason = 'complained'`,
    )
    .bind(
      generateId(ID_PREFIXES.mailSuppression),
      job.organization_id,
      blindIdx,
      reason,
      recordId,
      nowMs,
    );
}

/**
 * Applies a normalized delivery telemetry event (shared by Cloudflare `rezolv-email-events`
 * queue consumer and signed inbound HTTP webhooks):
 * - Deduplicates on `(provider, external_event_id)` in `provider_delivery_events` storing ONLY
 *   a strict PII-redacted JSON subset (`eventType`, `providerMessageId`, `smtpCode`, `category`, `timestamp`).
 * - Matches `outbound_mail_jobs` OR `system_mail_deliveries` by normalized `<providerMessageId>`.
 *   An event without a match stays stored and is applied when the send commits that id
 *   (`applyPendingDeliveryEvents`).
 * - Records permanent `mail_suppressions` on `complained` or hard `bounced`, keeping `complained` immutable!
 */
export async function applyNormalizedDeliveryEvent(
  d1: D1Database,
  keyring: Keyring,
  event: NormalizedDeliveryEvent,
  nowMs: number = Date.now(),
): Promise<ApplyDeliveryEventResult> {
  const providerMessageId = normalizeMessageId(event.providerMessageId);
  if (!providerMessageId) {
    return UNMATCHED;
  }
  const { kind, isHardBounce } = event;
  const smtpCode = sanitizeSmtpCode(event.smtpCode);
  const payload = JSON.stringify({
    eventType: event.eventType,
    providerMessageId,
    smtpCode,
    category: event.category,
    timestamp: event.timestamp,
    pending: { kind, isHardBounce },
  });

  // Insert before looking for the message: the send commits its provider id and reads the stored
  // events in one transaction too, so one of the two sides always sees the other.
  const [, recordRes, jobRes, systemMailRes] = await d1.batch([
    d1
      .prepare(
        `INSERT INTO provider_delivery_events (
           id, provider, external_event_id, event_type, payload, processed_at, created_at
         ) VALUES (?, ?, ?, ?, ?, NULL, ?)
         ON CONFLICT(provider, external_event_id) DO NOTHING`,
      )
      .bind(
        generateId(ID_PREFIXES.providerDeliveryEvent),
        event.provider,
        event.externalEventId,
        event.eventType,
        payload,
        nowMs,
      ),
    d1
      .prepare(
        `SELECT id, processed_at FROM provider_delivery_events
         WHERE provider = ? AND external_event_id = ?`,
      )
      .bind(event.provider, event.externalEventId),
    d1
      .prepare(
        `SELECT id, organization_id, envelope FROM outbound_mail_jobs
         WHERE provider_message_id = ? LIMIT 1`,
      )
      .bind(providerMessageId),
    d1
      .prepare("SELECT id FROM system_mail_deliveries WHERE provider_message_id = ?")
      .bind(providerMessageId),
  ]);

  const record = batchRows<{ id: string; processed_at: number | null }>(recordRes)[0];
  if (!record || record.processed_at !== null) {
    return { deduplicated: true, matched: true, target: "none", suppressionRecorded: false };
  }
  const markProcessed = d1
    .prepare(
      `UPDATE provider_delivery_events
       SET processed_at = ?, payload = json_remove(payload, '$.pending')
       WHERE id = ?`,
    )
    .bind(nowMs, record.id);
  const safeError = buildSafeDeliveryError(event.eventType, smtpCode);

  const job = batchRows<OutboundMatchRow>(jobRes)[0];
  if (job) {
    const statusUpdates = [
      buildOutboundJobUpdate(d1, job.id, kind, safeError, nowMs),
      syncMessageDeliveryStatus(d1, job.id),
    ];
    let suppression: D1PreparedStatement | null = null;
    if (kind === "complained" || isHardBounce) {
      const reason = kind === "complained" ? "complained" : "hard_bounced";
      try {
        suppression = await buildSuppressionInsert(d1, keyring, job, reason, record.id, nowMs);
      } catch (err: unknown) {
        // Without its suppression the event is not done: show the failure to agents, but leave the
        // event unprocessed so that the provider or the queue delivers it again.
        console.error(
          sanitizeLogPayload({
            event: "mail_suppression_record_failed",
            jobId: job.id,
            organizationId: job.organization_id,
            error: err,
          }),
        );
        await d1.batch(statusUpdates);
        throw err;
      }
    }
    await d1.batch([...statusUpdates, ...(suppression ? [suppression] : []), markProcessed]);
    return {
      deduplicated: false,
      matched: true,
      target: "outbound_mail_jobs",
      suppressionRecorded: suppression !== null,
    };
  }

  const systemMail = batchRows<{ id: string }>(systemMailRes)[0];
  if (!systemMail) {
    return UNMATCHED;
  }
  const replaceable = TERMINAL_REASON_BY_KIND[kind]
    ? "status != 'complained'"
    : "status IN ('sent', 'deferred')";
  await d1.batch([
    d1
      .prepare(
        `UPDATE system_mail_deliveries
         SET status = ?, last_error = ?, updated_at = ?
         WHERE id = ? AND ${replaceable}`,
      )
      .bind(kind, kind === "delivered" ? null : safeError, nowMs, systemMail.id),
    markProcessed,
  ]);
  return {
    deduplicated: false,
    matched: true,
    target: "system_mail_deliveries",
    suppressionRecorded: false,
  };
}

/**
 * Selects stored events for a provider message id. Run it in the same `d1.batch()` as the commit of
 * that id (after it) and pass the rows to `applyPendingDeliveryEvents`.
 */
export function selectPendingDeliveryEvents(
  d1: D1Database,
  providerMessageId: string,
  sentSinceMs: number,
): D1PreparedStatement {
  return d1
    .prepare(
      `SELECT provider, external_event_id, payload
       FROM provider_delivery_events
       WHERE created_at >= ?
         AND processed_at IS NULL
         AND json_extract(payload, '$.providerMessageId') = ?
       ORDER BY created_at ASC
       LIMIT 20`,
    )
    .bind(sentSinceMs - PENDING_EVENT_CLOCK_SLACK_MS, providerMessageId);
}

/**
 * Applies events that a provider reported before the send was committed. Never throws: the mail is
 * already out, so a failure here must not be mistaken for a failed send.
 */
export async function applyPendingDeliveryEvents(
  d1: D1Database,
  keyring: Keyring,
  rows: readonly PendingDeliveryEventRow[],
  nowMs: number,
): Promise<void> {
  for (const row of rows) {
    try {
      const { pending, ...stored } = pendingPayloadSchema.parse(JSON.parse(row.payload));
      await applyNormalizedDeliveryEvent(
        d1,
        keyring,
        {
          ...stored,
          ...pending,
          provider: row.provider as MailProviderId,
          externalEventId: row.external_event_id,
        },
        nowMs,
      );
    } catch (err: unknown) {
      console.error(
        sanitizeLogPayload({
          event: "pending_delivery_event_failed",
          provider: row.provider,
          error: err,
        }),
      );
    }
  }
}

/**
 * Parses a Cloudflare `rezolv-email-events` message payload into a `NormalizedDeliveryEvent`.
 * Returns `null` if the payload does not conform to `cf.email.sending.message.*`.
 */
function parseCloudflareEmailEvent(body: unknown): NormalizedDeliveryEvent | null {
  const parsed = cloudflareEmailEventSchema.safeParse(body);
  if (!parsed.success) {
    return null;
  }
  const { type, payload, timestamp } = parsed.data;
  const kind = DELIVERY_KINDS.find((known) => type === `${CLOUDFLARE_EVENT_PREFIX}${known}`);
  const providerMessageId = normalizeMessageId(payload.messageId);
  if (!kind || !providerMessageId) {
    return null;
  }
  const { delivery } = payload;
  const smtpCode = formatSafeSmtpCode(delivery?.smtpStatusCode, delivery?.smtpEnhancedStatusCode);
  const category = delivery?.category ?? delivery?.status ?? null;
  return {
    provider: "cloudflare",
    externalEventId: payload.eventId,
    eventType: type,
    kind,
    providerMessageId,
    smtpCode,
    category,
    isHardBounce: isHardBounceSignal(kind, smtpCode, category),
    timestamp: payload.timestamp ?? timestamp ?? null,
  };
}

/**
 * Consumes a batch of Cloudflare Email Sending delivery events from `rezolv-email-events`.
 * - Acks matched `outbound_mail_jobs` and `system_mail_deliveries` immediately (zero DLQ storm!).
 * - Deduplicates on `(provider, external_event_id)`.
 * - Retries unmatched and failed events with 60s delay, each message on its own.
 * - Acks malformed/unrecognized payloads cleanly after sanitized logging.
 */
export async function processEmailEventsBatch(
  _env: Partial<Env>,
  d1: D1Database,
  keyring: Keyring,
  messages: readonly Message<unknown>[],
  opts: { readonly nowMs?: number } = {},
): Promise<ProcessEmailEventsBatchResult> {
  const nowMs = opts.nowMs ?? Date.now();
  const counts = {
    acked: 0,
    retried: 0,
    deduplicated: 0,
    matchedOutbound: 0,
    matchedSystemMail: 0,
    invalid: 0,
  };

  for (const msg of messages) {
    const normalized = parseCloudflareEmailEvent(msg.body);
    let handled = true;
    if (!normalized) {
      counts.invalid += 1;
      console.warn(
        sanitizeLogPayload({ event: "email_event_invalid_payload", queueMessageId: msg.id }),
      );
    } else {
      try {
        const res = await applyNormalizedDeliveryEvent(d1, keyring, normalized, nowMs);
        handled = res.matched;
        counts.deduplicated += res.deduplicated ? 1 : 0;
        counts.matchedOutbound += res.target === "outbound_mail_jobs" ? 1 : 0;
        counts.matchedSystemMail += res.target === "system_mail_deliveries" ? 1 : 0;
      } catch (err: unknown) {
        handled = false;
        console.error(
          sanitizeLogPayload({
            event: "email_event_processing_error",
            queueMessageId: msg.id,
            error: err,
          }),
        );
      }
    }

    if (handled) {
      msg.ack();
      counts.acked += 1;
    } else {
      msg.retry({ delaySeconds: UNMATCHED_RETRY_DELAY_SECONDS });
      counts.retried += 1;
    }
  }
  return counts;
}
