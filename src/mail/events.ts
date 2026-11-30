// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import * as z from "zod";
import { decryptField, type Keyring } from "../crypto";
import type { Env } from "../env";
import { sanitizeLogPayload } from "../security";
import { generateId, ID_PREFIXES } from "../shared/ids";
import type { MailProviderId, SystemMailStatus } from "../shared/types";
import { computeMailSuppressionBlindIndex, normalizeMessageId } from "./utils";

export const CLOUDFLARE_EMAIL_EVENT_TYPES = [
  "cf.email.sending.message.delivered",
  "cf.email.sending.message.bounced",
  "cf.email.sending.message.failed",
  "cf.email.sending.message.rejected",
  "cf.email.sending.message.complained",
  "cf.email.sending.message.deferred",
] as const;

export type CloudflareEmailEventType = (typeof CLOUDFLARE_EMAIL_EVENT_TYPES)[number];

export type NormalizedDeliveryKind =
  "delivered" | "bounced" | "failed" | "rejected" | "complained" | "deferred";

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

const cloudflareEmailEventSchema = z.object({
  type: z.enum(CLOUDFLARE_EMAIL_EVENT_TYPES),
  timestamp: z.union([z.string(), z.number()]).optional(),
  payload: z.object({
    eventId: z.string().min(1).max(256),
    messageId: z.string().min(1).max(998),
    timestamp: z.union([z.string(), z.number()]).optional(),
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

interface OutboundMatchRow {
  readonly id: string;
  readonly organization_id: string;
  readonly message_id: string;
  readonly terminal_reason: string | null;
  readonly envelope: string;
}

interface SystemMailMatchRow {
  readonly id: string;
  readonly status: string;
}

function formatSafeSmtpCode(
  smtpStatusCode: number | string | undefined,
  smtpEnhancedStatusCode: string | undefined,
): string | null {
  const parts: string[] = [];
  if (smtpStatusCode !== undefined && String(smtpStatusCode).trim().length > 0) {
    const codeStr = String(smtpStatusCode).trim();
    if (/^\d{3}$/.test(codeStr)) {
      parts.push(codeStr);
    }
  }
  if (smtpEnhancedStatusCode && /^\d\.\d{1,3}\.\d{1,3}$/.test(smtpEnhancedStatusCode.trim())) {
    parts.push(smtpEnhancedStatusCode.trim());
  }
  return parts.length > 0 ? parts.join(" ") : null;
}

function isHardBounceSignal(
  kind: NormalizedDeliveryKind,
  smtpCode: string | null,
  category: string | null,
): boolean {
  if (kind !== "bounced") {
    return false;
  }
  const catLower = (category ?? "").toLowerCase();
  if (catLower.includes("soft") || catLower.includes("transient") || catLower.includes("temp")) {
    return false;
  }
  if (catLower.includes("hard") || catLower.includes("permanent")) {
    return true;
  }
  if (smtpCode) {
    if (smtpCode.startsWith("4")) {
      return false;
    }
    if (smtpCode.startsWith("5")) {
      return true;
    }
  }
  return true;
}

const SAFE_SMTP_CODE_RE = /^[A-Za-z0-9 ._-]{1,40}$/;

function sanitizeSmtpCodeValue(raw: string | null | undefined): string | null {
  if (typeof raw !== "string") {
    return null;
  }
  const trimmed = raw.trim();
  return SAFE_SMTP_CODE_RE.test(trimmed) ? trimmed : null;
}

function buildSafeDeliveryError(eventType: string, smtpCode: string | null): string {
  const sanitizedEvent = eventType.replace(/[^\w.-]/g, "").slice(0, 80);
  const safeSmtp = sanitizeSmtpCodeValue(smtpCode);
  if (safeSmtp) {
    return `${sanitizedEvent} (SMTP ${safeSmtp})`;
  }
  return sanitizedEvent;
}

function kindToSystemMailStatus(kind: NormalizedDeliveryKind): SystemMailStatus {
  switch (kind) {
    case "delivered":
      return "delivered";
    case "bounced":
      return "bounced";
    case "failed":
      return "failed";
    case "rejected":
      return "rejected";
    case "complained":
      return "complained";
    case "deferred":
      return "deferred";
  }
}

/**
 * Applies a normalized delivery telemetry event (shared by Cloudflare `rezolv-email-events`
 * queue consumer and signed inbound HTTP webhooks):
 * - Deduplicates on `(provider, external_event_id)` in `provider_delivery_events` storing ONLY
 *   a strict PII-redacted JSON subset (`eventType`, `providerMessageId`, `smtpCode`, `category`, `timestamp`).
 * - Matches `outbound_mail_jobs` OR `system_mail_deliveries` by normalized `<providerMessageId>`.
 * - Records permanent `mail_suppressions` on `complained` or hard `bounced`, keeping `complained` immutable!
 */
export async function applyNormalizedDeliveryEvent(
  d1: D1Database,
  keyring: Keyring,
  event: NormalizedDeliveryEvent,
  nowMs: number = Date.now(),
): Promise<ApplyDeliveryEventResult> {
  const normalizedMsgId = normalizeMessageId(event.providerMessageId);
  if (!normalizedMsgId) {
    return { deduplicated: false, matched: false, target: "none", suppressionRecorded: false };
  }

  // Strictly PII-redacted subset — ZERO recipient, subject, or raw smtpResponse!
  const safeSmtpCode = sanitizeSmtpCodeValue(event.smtpCode);
  const redactedPayloadJson = JSON.stringify({
    eventType: event.eventType,
    providerMessageId: normalizedMsgId,
    smtpCode: safeSmtpCode,
    category: event.category,
    timestamp: event.timestamp,
  });

  const pdeId = generateId(ID_PREFIXES.providerDeliveryEvent);
  const inserted = await d1
    .prepare(
      `INSERT INTO provider_delivery_events (
         id, provider, external_event_id, event_type, payload, processed_at, created_at
       ) VALUES (?, ?, ?, ?, ?, NULL, ?)
       ON CONFLICT(provider, external_event_id) DO NOTHING
       RETURNING id`,
    )
    .bind(pdeId, event.provider, event.externalEventId, event.eventType, redactedPayloadJson, nowMs)
    .first<{ id: string }>();

  let recordId = inserted?.id ?? null;

  if (!recordId) {
    const existing = await d1
      .prepare(
        `SELECT id, processed_at
         FROM provider_delivery_events
         WHERE provider = ? AND external_event_id = ?
         LIMIT 1`,
      )
      .bind(event.provider, event.externalEventId)
      .first<{ id: string; processed_at: number | null }>();

    if (!existing || existing.processed_at !== null) {
      return { deduplicated: true, matched: true, target: "none", suppressionRecorded: false };
    }
    recordId = existing.id;
  }

  // 1. Try matching ticket outbound_mail_jobs
  const outboundJob = await d1
    .prepare(
      `SELECT id, organization_id, message_id, terminal_reason, envelope
       FROM outbound_mail_jobs
       WHERE provider_message_id = ?
       LIMIT 1`,
    )
    .bind(normalizedMsgId)
    .first<OutboundMatchRow>();

  if (outboundJob) {
    const safeError = buildSafeDeliveryError(event.eventType, event.smtpCode);
    const statements: D1PreparedStatement[] = [];
    let suppressionRecorded = false;

    if (event.kind === "complained") {
      // Immutable spam complaint state
      statements.push(
        d1
          .prepare(
            `UPDATE outbound_mail_jobs
             SET status = 'failed',
                 terminal_reason = 'complained',
                 last_error = ?,
                 updated_at = ?
             WHERE id = ?`,
          )
          .bind(safeError, nowMs, outboundJob.id),
        d1
          .prepare(
            `UPDATE messages SET delivery_status = 'failed'
             WHERE id = ? AND organization_id = ?`,
          )
          .bind(outboundJob.message_id, outboundJob.organization_id),
      );
    } else if (event.kind === "bounced" || event.kind === "failed" || event.kind === "rejected") {
      const terminalReason =
        event.kind === "bounced"
          ? "provider_bounced"
          : event.kind === "rejected"
            ? "provider_rejected"
            : "provider_failed";

      // Never overwrite an immutable `complained` terminal reason!
      statements.push(
        d1
          .prepare(
            `UPDATE outbound_mail_jobs
             SET status = 'failed',
                 terminal_reason = ?,
                 last_error = ?,
                 updated_at = ?
             WHERE id = ? AND COALESCE(terminal_reason, '') != 'complained'`,
          )
          .bind(terminalReason, safeError, nowMs, outboundJob.id),
        d1
          .prepare(
            `UPDATE messages SET delivery_status = 'failed'
             WHERE id = ? AND organization_id = ?`,
          )
          .bind(outboundJob.message_id, outboundJob.organization_id),
      );
    } else if (event.kind === "deferred") {
      statements.push(
        d1
          .prepare(
            `UPDATE outbound_mail_jobs
             SET last_error = ?, updated_at = ?
             WHERE id = ? AND COALESCE(terminal_reason, '') != 'complained'`,
          )
          .bind(safeError, nowMs, outboundJob.id),
      );
    } else if (event.kind === "delivered") {
      statements.push(
        d1
          .prepare(
            `UPDATE outbound_mail_jobs
             SET status = 'sent', terminal_reason = NULL, last_error = NULL, updated_at = ?
             WHERE id = ? AND COALESCE(terminal_reason, '') != 'complained'`,
          )
          .bind(nowMs, outboundJob.id),
        d1
          .prepare(
            `UPDATE messages SET delivery_status = 'sent'
             WHERE id = ? AND organization_id = ?
               AND EXISTS (
                 SELECT 1 FROM outbound_mail_jobs
                 WHERE id = ? AND COALESCE(terminal_reason, '') != 'complained'
               )`,
          )
          .bind(outboundJob.message_id, outboundJob.organization_id, outboundJob.id),
      );
    }

    // Record permanent mail_suppressions on complained or hard bounced
    if (event.kind === "complained" || event.isHardBounce) {
      try {
        const plainEnvelopeJson = await decryptField(
          keyring,
          {
            organizationId: outboundJob.organization_id,
            tableName: "outbound_mail_jobs",
            rowId: outboundJob.id,
            columnName: "envelope",
          },
          outboundJob.envelope,
        );
        const parsedEnv = JSON.parse(plainEnvelopeJson) as { readonly to?: unknown };
        if (typeof parsedEnv.to === "string" && parsedEnv.to.includes("@")) {
          const blindIdx = await computeMailSuppressionBlindIndex(
            keyring,
            outboundJob.organization_id,
            parsedEnv.to,
          );
          const supId = generateId(ID_PREFIXES.mailSuppression);
          if (event.kind === "complained") {
            // Complained upgrades any lower suppression reason and stays immutable
            statements.push(
              d1
                .prepare(
                  `INSERT INTO mail_suppressions (
                     id, organization_id, address_blind_idx, reason, source_event_id, created_at
                   ) VALUES (?, ?, ?, 'complained', ?, ?)
                   ON CONFLICT(organization_id, address_blind_idx) DO UPDATE
                   SET reason = 'complained', source_event_id = excluded.source_event_id`,
                )
                .bind(supId, outboundJob.organization_id, blindIdx, recordId, nowMs),
            );
          } else {
            // Hard bounce NEVER downgrades an existing `complained` suppression!
            statements.push(
              d1
                .prepare(
                  `INSERT INTO mail_suppressions (
                     id, organization_id, address_blind_idx, reason, source_event_id, created_at
                   ) VALUES (?, ?, ?, 'hard_bounced', ?, ?)
                   ON CONFLICT(organization_id, address_blind_idx) DO NOTHING`,
                )
                .bind(supId, outboundJob.organization_id, blindIdx, recordId, nowMs),
            );
          }
          suppressionRecorded = true;
        }
      } catch (err: unknown) {
        console.error(
          sanitizeLogPayload({
            event: "mail_suppression_record_failed",
            jobId: outboundJob.id,
            organizationId: outboundJob.organization_id,
            error: err,
          }),
        );
      }
    }

    statements.push(
      d1
        .prepare("UPDATE provider_delivery_events SET processed_at = ? WHERE id = ?")
        .bind(nowMs, recordId),
    );

    await d1.batch(statements);
    return {
      deduplicated: false,
      matched: true,
      target: "outbound_mail_jobs",
      suppressionRecorded,
    };
  }

  // 2. Try matching system_mail_deliveries (password reset / invitation mail — zero DLQ retries!)
  const sysMail = await d1
    .prepare(
      `SELECT id, status
       FROM system_mail_deliveries
       WHERE provider_message_id = ?
       LIMIT 1`,
    )
    .bind(normalizedMsgId)
    .first<SystemMailMatchRow>();

  if (sysMail) {
    const nextStatus = kindToSystemMailStatus(event.kind);
    const safeError =
      event.kind === "delivered" ? null : buildSafeDeliveryError(event.eventType, event.smtpCode);

    await d1.batch([
      d1
        .prepare(
          `UPDATE system_mail_deliveries
           SET status = ?,
               last_error = ?,
               updated_at = ?
           WHERE id = ? AND status != 'complained'`,
        )
        .bind(nextStatus, safeError, nowMs, sysMail.id),
      d1
        .prepare("UPDATE provider_delivery_events SET processed_at = ? WHERE id = ?")
        .bind(nowMs, recordId),
    ]);

    return {
      deduplicated: false,
      matched: true,
      target: "system_mail_deliveries",
      suppressionRecorded: false,
    };
  }

  return { deduplicated: false, matched: false, target: "none", suppressionRecorded: false };
}

/**
 * Parses a Cloudflare `rezolv-email-events` message payload into a `NormalizedDeliveryEvent`.
 * Returns `null` if the payload does not conform to `cf.email.sending.message.*`.
 */
export function parseCloudflareEmailEvent(body: unknown): NormalizedDeliveryEvent | null {
  const parsed = cloudflareEmailEventSchema.safeParse(body);
  if (!parsed.success) {
    return null;
  }

  const { type, payload, timestamp } = parsed.data;
  const kindSuffix = type.slice("cf.email.sending.message.".length) as NormalizedDeliveryKind;
  const normalizedMsgId = normalizeMessageId(payload.messageId);
  if (!normalizedMsgId) {
    return null;
  }

  const smtpCode = formatSafeSmtpCode(
    payload.delivery?.smtpStatusCode,
    payload.delivery?.smtpEnhancedStatusCode,
  );
  const category = payload.delivery?.category ?? payload.delivery?.status ?? null;

  return {
    provider: "cloudflare",
    externalEventId: payload.eventId,
    eventType: type,
    kind: kindSuffix,
    providerMessageId: normalizedMsgId,
    smtpCode,
    category,
    isHardBounce: isHardBounceSignal(kindSuffix, smtpCode, category),
    timestamp: payload.timestamp ?? timestamp ?? null,
  };
}

/**
 * Consumes a batch of Cloudflare Email Sending delivery events from `rezolv-email-events`.
 * - Acks matched `outbound_mail_jobs` and `system_mail_deliveries` immediately (zero DLQ storm!).
 * - Deduplicates on `(provider, external_event_id)`.
 * - Retries unmatched events with 60s delay (covering narrow pre-commit race).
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
  let acked = 0;
  let retried = 0;
  let deduplicated = 0;
  let matchedOutbound = 0;
  let matchedSystemMail = 0;
  let invalid = 0;

  for (const msg of messages) {
    const normalized = parseCloudflareEmailEvent(msg.body);
    if (!normalized) {
      invalid += 1;
      console.warn(
        sanitizeLogPayload({
          event: "email_event_invalid_payload",
          queueMessageId: msg.id,
        }),
      );
      msg.ack();
      acked += 1;
      continue;
    }

    const res = await applyNormalizedDeliveryEvent(d1, keyring, normalized, nowMs);
    if (res.deduplicated) {
      deduplicated += 1;
      msg.ack();
      acked += 1;
    } else if (res.matched) {
      if (res.target === "outbound_mail_jobs") {
        matchedOutbound += 1;
      } else if (res.target === "system_mail_deliveries") {
        matchedSystemMail += 1;
      }
      msg.ack();
      acked += 1;
    } else {
      msg.retry({ delaySeconds: 60 });
      retried += 1;
    }
  }

  return {
    acked,
    retried,
    deduplicated,
    matchedOutbound,
    matchedSystemMail,
    invalid,
  };
}
