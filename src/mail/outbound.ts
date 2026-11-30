// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import * as z from "zod";
import {
  buildThreadReferences,
  escapePlainText,
  sanitizeHtml,
  stepMailDelivery,
  type DeliveryJobStatus,
  type ProviderIdempotency,
  type TerminalReason,
} from "../core";
import {
  decryptField,
  deriveR2SsecKey,
  encryptField,
  isR2SsecEnabled,
  signReplyToTag,
  type Keyring,
} from "../crypto";
import { getChangedRowCount } from "../db/d1-helpers";
import type { Env } from "../env";
import { sanitizeLogPayload } from "../security";
import {
  markCsatSurveySent,
  reserveCsatSurveyForSend,
  rollbackUnsentCsatSurvey,
  type ReserveCsatSurveyResult,
} from "../services/primitives";
import {
  OutgoingMailTransportError,
  resolveMailTransport,
  type MailTransportEnv,
  type OutgoingMailAttachment,
  type OutgoingMailFailureClass,
  type OutgoingMailMessage,
  type OutgoingMailTransport,
} from "./transports";
import {
  canonicalizeRecipientAddress,
  computeMailRetryBackoffMs,
  computeMailSuppressionBlindIndexCandidates,
  extractDomainFromEmail,
  formatSignedReplyToAddress,
  normalizeMessageId,
  sha256Hex,
} from "./utils";

export const OUTBOUND_MAX_ATTEMPTS = 6;
export const OUTBOUND_MAX_RETRY_WINDOW_MS = 23 * 60 * 60 * 1_000; // 23 hours
export const OUTBOUND_LEASE_MS = 60_000;
export const PLAIN_R2_ENC_VERSION = "plain";
const MAX_QUEUE_RETRY_DELAY_SECONDS = 43_200; // 12h Cloudflare Queues delay ceiling

export const outboundMailEnvelopeAttachmentSchema = z
  .object({
    attachmentId: z.string().min(1).max(128).optional(),
    objectKey: z.string().min(1).max(512),
    filename: z.string().min(1).max(255),
    contentType: z.string().min(1).max(255),
    size: z.number().int().min(0),
    checksum: z.string().min(1).max(128),
    encKeyVersion: z.string().min(1).max(64).optional(),
  })
  .strict();

export const outboundMailEnvelopeSchema = z
  .object({
    from: z.string().min(3).max(320),
    to: z.string().min(3).max(320),
    subject: z.string().min(1).max(998),
    text: z.string(),
    html: z.string().nullable().optional(),
    replyTo: z.string().max(320).nullable().optional(),
    inboxEmail: z.string().max(320).nullable().optional(),
    ticketId: z.string().max(128).nullable().optional(),
    ticketNumber: z.number().int().positive().nullable().optional(),
    customerId: z.string().max(128).nullable().optional(),
    wantsCsat: z.boolean().optional(),
    includeCsatPrompt: z.boolean().optional(),
    attachments: z.array(outboundMailEnvelopeAttachmentSchema).max(32).optional(),
    headers: z.record(z.string(), z.string()).optional(),
  })
  .strict();

export type OutboundMailEnvelopeAttachmentRef = z.infer<
  typeof outboundMailEnvelopeAttachmentSchema
>;
export type OutboundMailEnvelope = z.infer<typeof outboundMailEnvelopeSchema>;

/**
 * Encrypts a validated `OutboundMailEnvelope` JSON string under canonical 6-field FLE AAD
 * for `outbound_mail_jobs.envelope`.
 */
export async function encryptOutboundEnvelope(
  keyring: Keyring,
  organizationId: string,
  jobId: string,
  envelope: OutboundMailEnvelope,
): Promise<string> {
  const valid = outboundMailEnvelopeSchema.parse(envelope);
  return encryptField(
    keyring,
    {
      organizationId,
      tableName: "outbound_mail_jobs",
      rowId: jobId,
      columnName: "envelope",
    },
    JSON.stringify(valid),
  );
}

export type OutboundMailEnv = MailTransportEnv &
  Partial<Pick<Env, "ATTACHMENTS" | "R2_SSEC_ENABLED" | "OUTBOUND_REPLY_TOKEN">>;

export interface ProcessOutboundMailJobOptions {
  readonly transport?: OutgoingMailTransport;
  readonly expectedGeneration?: number;
  readonly nowMs?: number;
  readonly selfHosts?: ReadonlySet<string> | readonly string[];
  readonly fetchFn?: typeof fetch;
  readonly dohFetchFn?: typeof fetch;
  readonly allowTestDomains?: boolean;
}

export interface ProcessOutboundMailJobResult {
  readonly jobId: string;
  readonly outcome:
    | "sent"
    | "deferred"
    | "retry_scheduled"
    | "failed_terminal"
    | "delivery_uncertain"
    | "suppressed"
    | "already_sent"
    | "already_terminal"
    | "not_found"
    | "leased_by_other"
    | "generation_mismatch";
  /** Convenience queue-consumer signal aligned with `outcome` ("deferred" | "retryable"). */
  readonly status?: "deferred" | "retryable";
  readonly retryDelaySeconds?: number;
  readonly providerMessageId?: string | null;
  readonly rfcMessageId?: string | null;
  readonly failureClass?: OutgoingMailFailureClass;
  readonly terminalReason?: string | null;
  readonly symbolicCode?: string;
  readonly nextAttemptAt?: number;
}

interface OutboundJobDbRow {
  readonly id: string;
  readonly organization_id: string;
  readonly message_id: string;
  readonly idempotency_key: string;
  readonly status: string;
  readonly attempts: number;
  readonly next_attempt_at: number;
  readonly provider_message_id: string | null;
  readonly last_error: string | null;
  readonly lease_until: number;
  readonly dispatch_until: number;
  readonly terminal_reason: string | null;
  readonly generation: number;
  readonly first_attempt_at: number | null;
  readonly send_attempted_at: number | null;
  readonly envelope: string;
  readonly enc_key_version: string;
  readonly sent_at: number | null;
}

interface MessageTicketDbRow {
  readonly ticket_id: string;
  readonly ticket_number: number;
  readonly inbox_email: string | null;
  readonly customer_id: string;
  readonly existing_rfc_message_id: string | null;
}

interface AttachmentDbRow {
  readonly id: string;
  readonly object_key: string;
  readonly filename: string;
  readonly content_type: string;
  readonly size: number;
  readonly checksum: string;
  readonly enc_key_version: string;
}

function clampRetryDelaySeconds(delayMs: number): number {
  return Math.max(1, Math.min(MAX_QUEUE_RETRY_DELAY_SECONDS, Math.ceil(delayMs / 1_000)));
}

/**
 * Maps a D1 `outbound_mail_jobs` terminal_reason string to the canonical Bend 2 `TerminalReason`.
 */
export function mapDbTerminalReasonToBend(reason: string | null): TerminalReason {
  switch (reason) {
    case "complained":
      return "complained";
    case "suppressed":
      return "suppressed";
    case "staging_failed":
      return "staging_failed";
    case "max_retries_exhausted":
      return "max_retries_exhausted";
    default:
      return "permanent_provider_error";
  }
}

/**
 * Maps a D1 `outbound_mail_jobs` row snapshot to its canonical Bend 2 `DeliveryJobStatus`.
 */
export function jobRowToBendDeliveryStatus(job: {
  readonly status: string;
  readonly generation: number;
  readonly attempts: number;
  readonly terminal_reason: string | null;
  readonly send_attempted_at: number | null;
}): DeliveryJobStatus {
  if (job.status === "sent") {
    return { status: "sent" };
  }
  if (job.terminal_reason === "delivery_uncertain") {
    return { status: "send_uncertain", gen: job.generation };
  }
  if (job.terminal_reason !== null) {
    return { status: "failed_terminal", reason: mapDbTerminalReasonToBend(job.terminal_reason) };
  }
  if (job.status === "processing") {
    return {
      status: "leased",
      gen: job.generation,
      sendAttempted: job.send_attempted_at !== null,
    };
  }
  if (job.send_attempted_at !== null) {
    return { status: "send_uncertain", gen: job.generation };
  }
  if (job.attempts > 0) {
    return { status: "retry_wait", attempts: job.attempts };
  }
  return { status: "queued" };
}

function buildSanitizedCsatHtmlFooter(urls: {
  readonly 1: string;
  readonly 3: string;
  readonly 5: string;
}): string {
  const rawHtml =
    `<p><strong>How did we do?</strong></p>` +
    `<p>` +
    `<a href="${urls[5]}">Great</a> · ` +
    `<a href="${urls[3]}">Okay</a> · ` +
    `<a href="${urls[1]}">Needs improvement</a>` +
    `</p>`;
  return sanitizeHtml(rawHtml);
}

function appendCsatLinksToOutgoingMessage(
  msg: OutgoingMailMessage,
  urls: { readonly 1: string; readonly 3: string; readonly 5: string },
): OutgoingMailMessage {
  const alreadyHasTextLink = msg.text.includes("/rate/");
  const textFooter = `\n\n---\nHow did we do?\nGreat: ${urls[5]}\nOkay: ${urls[3]}\nNeeds improvement: ${urls[1]}`;
  const nextText = alreadyHasTextLink ? msg.text : `${msg.text}${textFooter}`;

  const csatHtmlFooter = buildSanitizedCsatHtmlFooter(urls);
  let nextHtml: string;
  if (typeof msg.html === "string" && msg.html.trim().length > 0) {
    const cleanExistingHtml = sanitizeHtml(msg.html);
    nextHtml = cleanExistingHtml.includes("/rate/")
      ? cleanExistingHtml
      : `${cleanExistingHtml}${csatHtmlFooter}`;
  } else {
    const baseHtml = `<p>${escapePlainText(msg.text).replace(/\r?\n/g, "<br />")}</p>`;
    nextHtml = `${sanitizeHtml(baseHtml)}${csatHtmlFooter}`;
  }

  return {
    ...msg,
    text: nextText,
    html: nextHtml,
  };
}

function buildDeterministicRfcMessageId(messageId: string, fromAddress: string): string {
  const domain = extractDomainFromEmail(fromAddress) ?? "rezolv.local";
  return `<${messageId}@${domain}>`;
}

async function resolveOutboundAttachments(
  env: OutboundMailEnv,
  d1: D1Database,
  keyring: Keyring,
  job: OutboundJobDbRow,
  envelope: OutboundMailEnvelope,
  maxRawAttachmentBytes: number,
): Promise<OutgoingMailAttachment[]> {
  let manifest: readonly OutboundMailEnvelopeAttachmentRef[];

  if (envelope.attachments && envelope.attachments.length > 0) {
    manifest = envelope.attachments;
  } else {
    const dbAtts = await d1
      .prepare(
        `SELECT id, object_key, filename, content_type, size, checksum, enc_key_version
         FROM attachments
         WHERE organization_id = ? AND message_id = ?
         ORDER BY created_at ASC, id ASC
         LIMIT 33`,
      )
      .bind(job.organization_id, job.message_id)
      .all<AttachmentDbRow>();

    manifest = dbAtts.results.map((row) => ({
      attachmentId: row.id,
      objectKey: row.object_key,
      filename: row.filename,
      contentType: row.content_type,
      size: row.size,
      checksum: row.checksum,
      encKeyVersion: row.enc_key_version,
    }));
  }

  if (manifest.length === 0) {
    return [];
  }

  if (manifest.length > 32) {
    throw new OutgoingMailTransportError(
      "permanent_rejected",
      "attachments_too_large",
      "Outbound attachment count exceeds limit of 32.",
    );
  }

  // Up-front manifest size check before reading bytes into isolate memory
  let declaredBytes = 0;
  for (const ref of manifest) {
    declaredBytes += ref.size;
    if (declaredBytes > maxRawAttachmentBytes) {
      throw new OutgoingMailTransportError(
        "permanent_rejected",
        "attachments_too_large",
        `Outbound attachments exceed the ${maxRawAttachmentBytes}-byte transport ceiling.`,
      );
    }
  }

  if (!env.ATTACHMENTS) {
    throw new OutgoingMailTransportError(
      "permanent_rejected",
      "attachments_bucket_missing",
      "R2 ATTACHMENTS binding is unavailable.",
    );
  }

  const resolved: OutgoingMailAttachment[] = [];
  let actualTotalBytes = 0;

  for (const ref of manifest) {
    // M8: Read R2 SSE-C strictly based on the object's recorded `encKeyVersion` (never gated
    // on current `env.R2_SSEC_ENABLED` when `encKeyVersion` is present!).
    let r2Object: R2ObjectBody | null;
    const hasExplicitKeyVersion =
      typeof ref.encKeyVersion === "string" && ref.encKeyVersion.trim().length > 0;
    const useSsec = hasExplicitKeyVersion
      ? ref.encKeyVersion !== PLAIN_R2_ENC_VERSION
      : isR2SsecEnabled(env.R2_SSEC_ENABLED);

    if (useSsec) {
      const keyId = hasExplicitKeyVersion ? ref.encKeyVersion! : keyring.activeKeyId;
      const ssecKey = await deriveR2SsecKey(keyring, keyId, job.organization_id);
      r2Object = await env.ATTACHMENTS.get(ref.objectKey, { ssecKey: ssecKey.buffer });
    } else {
      r2Object = await env.ATTACHMENTS.get(ref.objectKey);
    }

    if (!r2Object) {
      throw new OutgoingMailTransportError(
        "permanent_rejected",
        "attachment_missing",
        "Referenced outbound attachment object is missing from R2.",
      );
    }

    const bytes = new Uint8Array(await r2Object.arrayBuffer());
    actualTotalBytes += bytes.byteLength;
    if (actualTotalBytes > maxRawAttachmentBytes) {
      throw new OutgoingMailTransportError(
        "permanent_rejected",
        "attachments_too_large",
        `Resolved outbound attachment bytes exceed ${maxRawAttachmentBytes}-byte ceiling.`,
      );
    }

    if (ref.size > 0 && bytes.byteLength !== ref.size) {
      throw new OutgoingMailTransportError(
        "permanent_rejected",
        "attachment_integrity_mismatch",
        "Resolved attachment byte length does not match frozen manifest.",
      );
    }

    if (ref.checksum && ref.checksum.length > 0) {
      const actualDigest = await sha256Hex(bytes);
      if (actualDigest.toLowerCase() !== ref.checksum.toLowerCase()) {
        throw new OutgoingMailTransportError(
          "permanent_rejected",
          "attachment_integrity_mismatch",
          "Resolved attachment SHA-256 digest does not match frozen manifest.",
        );
      }
    }

    resolved.push({
      filename: ref.filename,
      contentType: ref.contentType,
      content: bytes,
      checksumSha256: ref.checksum,
    });
  }

  return resolved;
}

async function resolveThreadHeaders(
  d1: D1Database,
  organizationId: string,
  ticketId: string,
  currentMessageId: string,
): Promise<{ readonly inReplyTo?: string; readonly references?: readonly string[] }> {
  // Query up to 20 prior customer OR agent messages on the ticket so agent-initiated
  // threads and consecutive agent replies maintain complete RFC 5322 References chains.
  const priorRows = await d1
    .prepare(
      `SELECT rfc_message_id
       FROM messages
       WHERE organization_id = ?
         AND ticket_id = ?
         AND id != ?
         AND kind = 'message'
         AND rfc_message_id IS NOT NULL
       ORDER BY created_at DESC, id DESC
       LIMIT 20`,
    )
    .bind(organizationId, ticketId, currentMessageId)
    .all<{ rfc_message_id: string }>();

  const chronological: string[] = [];
  const seen = new Set<string>();
  for (let i = priorRows.results.length - 1; i >= 0; i -= 1) {
    const normalized = normalizeMessageId(priorRows.results[i]?.rfc_message_id);
    if (normalized && !seen.has(normalized)) {
      seen.add(normalized);
      chronological.push(normalized);
    }
  }

  if (chronological.length === 0) {
    return {};
  }

  const lastMessageId = chronological[chronological.length - 1]!;
  const previousReferences = chronological.slice(0, -1);
  const built = buildThreadReferences(previousReferences, lastMessageId);

  return {
    ...(built.inReplyTo !== null ? { inReplyTo: built.inReplyTo } : {}),
    ...(built.references.length > 0 ? { references: built.references } : {}),
  };
}

async function markJobDeliveryUncertain(
  d1: D1Database,
  job: OutboundJobDbRow,
  nowMs: number,
  symbolicCode: string,
): Promise<ProcessOutboundMailJobResult> {
  await d1.batch([
    d1
      .prepare(
        `UPDATE outbound_mail_jobs
         SET status = 'failed', lease_until = 0, terminal_reason = 'delivery_uncertain',
             last_error = ?, updated_at = ?
         WHERE id = ? AND generation = ?`,
      )
      .bind(symbolicCode, nowMs, job.id, job.generation),
    d1
      .prepare(
        `UPDATE messages SET delivery_status = 'failed'
         WHERE id = ? AND organization_id = ?`,
      )
      .bind(job.message_id, job.organization_id),
  ]);
  return {
    jobId: job.id,
    outcome: "delivery_uncertain",
    failureClass: "delivery_uncertain",
    terminalReason: "delivery_uncertain",
    symbolicCode,
  };
}

/**
 * Processes a single durable `outbound_mail_jobs` entry:
 * - Honors `next_attempt_at` backoff (`outcome: "deferred"`, `status: "deferred"`, `retryDelaySeconds`) without burning an attempt.
 * - Drives state transitions & generation fencing through Bend 2 `stepMailDelivery`.
 * - Checks expired-lease uncertainty BEFORE resolving transport or clearing `send_attempted_at`.
 * - Decrypts FLE `envelope` and checks `mail_suppressions` via blind index BEFORE hitting provider.
 * - Resolves R2 attachments strictly by `encKeyVersion` (`!== "plain"`) and runs `transport.precheck` BEFORE setting `send_attempted_at`.
 * - Reserves CSAT (`sent_at = 0`), embeds rating links in BOTH `text` and sanitized `html`, stamps `sent_at` ONLY after send succeeds, and rolls back unsent rows on terminal pre-send failure.
 * - Honors `OUTBOUND_REPLY_TOKEN=disabled` (forces bare inbox address even if `envelope.replyTo` had a plus-tag).
 * - Emits & persists deterministic RFC `Message-ID` on non-assigning HTTP transports (`!transport.assignsMessageId`) and provider wire `Message-ID` on assigning transports (`cloudflare`).
 */
export async function processOutboundMailJob(
  env: OutboundMailEnv,
  d1: D1Database,
  keyring: Keyring,
  jobId: string,
  opts: ProcessOutboundMailJobOptions = {},
): Promise<ProcessOutboundMailJobResult> {
  const nowMs = opts.nowMs ?? Date.now();

  const job = await d1
    .prepare(
      `SELECT id, organization_id, message_id, idempotency_key, status, attempts,
              next_attempt_at, provider_message_id, last_error, lease_until, dispatch_until,
              terminal_reason, generation, first_attempt_at, send_attempted_at,
              envelope, enc_key_version, sent_at
       FROM outbound_mail_jobs
       WHERE id = ?
       LIMIT 1`,
    )
    .bind(jobId)
    .first<OutboundJobDbRow>();

  if (!job) {
    return { jobId, outcome: "not_found" };
  }

  if (job.status === "sent") {
    return { jobId, outcome: "already_sent", providerMessageId: job.provider_message_id };
  }

  if (job.terminal_reason !== null) {
    return { jobId, outcome: "already_terminal", terminalReason: job.terminal_reason };
  }

  if (opts.expectedGeneration !== undefined && job.generation !== opts.expectedGeneration) {
    return { jobId, outcome: "generation_mismatch" };
  }

  if (job.status === "processing" && job.lease_until > nowMs) {
    return {
      jobId,
      outcome: "leased_by_other",
      retryDelaySeconds: clampRetryDelaySeconds(Math.max(1_000, job.lease_until - nowMs)),
    };
  }

  // M4: Honor scheduled `next_attempt_at` backoff BEFORE leasing or consuming an attempt!
  if (job.next_attempt_at > 0 && nowMs < job.next_attempt_at) {
    return {
      jobId,
      outcome: "deferred",
      status: "deferred",
      nextAttemptAt: job.next_attempt_at,
      retryDelaySeconds: clampRetryDelaySeconds(job.next_attempt_at - nowMs),
    };
  }

  // Resolve transport without touching DB yet so we can run expired-lease uncertainty checks FIRST!
  let transport: OutgoingMailTransport | null = null;
  let transportResolveError: unknown = null;
  try {
    transport =
      opts.transport ??
      resolveMailTransport(env, d1, {
        organizationId: job.organization_id,
        selfHosts: opts.selfHosts,
        fetchFn: opts.fetchFn,
        dohFetchFn: opts.dohFetchFn,
        allowTestDomains: opts.allowTestDomains,
      });
  } catch (err: unknown) {
    transportResolveError = err;
  }

  // Fail-closed: treat missing/misconfigured transport as non_idempotent when checking prior send_attempted_at!
  const providerKind: ProviderIdempotency = transport?.supportsIdempotencyKey
    ? "idempotent"
    : "non_idempotent";
  const firstAttemptAt = job.first_attempt_at ?? nowMs;
  const retriesLeftForExpiry =
    job.attempts + 1 < OUTBOUND_MAX_ATTEMPTS &&
    nowMs - firstAttemptAt < OUTBOUND_MAX_RETRY_WINDOW_MS;

  // Evaluate expired lease or pre-existing send_attempted_at barrier via Bend 2 FIRST
  // (NEVER clear send_attempted_at on provider_misconfigured/provider_missing/invalid_envelope!)
  let bendState: DeliveryJobStatus = jobRowToBendDeliveryStatus(job);
  if (bendState.status === "leased") {
    const expiryStep = stepMailDelivery(bendState, {
      type: "lease_expired",
      provider: providerKind,
      retriesLeft: retriesLeftForExpiry,
    });
    bendState = expiryStep.next;
  }

  if (bendState.status === "send_uncertain") {
    return markJobDeliveryUncertain(d1, job, nowMs, "send_already_attempted");
  }

  if (bendState.status === "failed_terminal") {
    await d1.batch([
      d1
        .prepare(
          `UPDATE outbound_mail_jobs
           SET status = 'failed', lease_until = 0, terminal_reason = ?, last_error = ?, updated_at = ?
           WHERE id = ? AND generation = ?`,
        )
        .bind(bendState.reason, bendState.reason, nowMs, job.id, job.generation),
      d1
        .prepare(
          `UPDATE messages SET delivery_status = 'failed'
           WHERE id = ? AND organization_id = ?`,
        )
        .bind(job.message_id, job.organization_id),
    ]);
    return {
      jobId,
      outcome: "failed_terminal",
      terminalReason: bendState.reason,
      symbolicCode: bendState.reason,
    };
  }

  if (transportResolveError !== null) {
    const code = "provider_misconfigured";
    await d1.batch([
      d1
        .prepare(
          `UPDATE outbound_mail_jobs
           SET status = 'failed', lease_until = 0,
               terminal_reason = ?, last_error = ?, updated_at = ?
           WHERE id = ? AND generation = ?`,
        )
        .bind(code, code, nowMs, job.id, job.generation),
      d1
        .prepare(
          `UPDATE messages SET delivery_status = 'failed'
           WHERE id = ? AND organization_id = ?`,
        )
        .bind(job.message_id, job.organization_id),
    ]);
    console.error(
      sanitizeLogPayload({
        event: "outbound_transport_misconfigured",
        jobId,
        error: transportResolveError,
      }),
    );
    return {
      jobId,
      outcome: "failed_terminal",
      failureClass: "permanent_rejected",
      terminalReason: code,
      symbolicCode: code,
    };
  }

  if (!transport) {
    const code = "provider_missing";
    await d1.batch([
      d1
        .prepare(
          `UPDATE outbound_mail_jobs
           SET status = 'failed', lease_until = 0,
               terminal_reason = ?, last_error = ?, updated_at = ?
           WHERE id = ? AND generation = ?`,
        )
        .bind(code, code, nowMs, job.id, job.generation),
      d1
        .prepare(
          `UPDATE messages SET delivery_status = 'failed'
           WHERE id = ? AND organization_id = ?`,
        )
        .bind(job.message_id, job.organization_id),
    ]);
    return {
      jobId,
      outcome: "failed_terminal",
      failureClass: "permanent_rejected",
      terminalReason: code,
      symbolicCode: code,
    };
  }

  // Decrypt FLE envelope and validate schema (never clearing send_attempted_at on failure)
  let envelope: OutboundMailEnvelope;
  try {
    const plainJson = await decryptField(
      keyring,
      {
        organizationId: job.organization_id,
        tableName: "outbound_mail_jobs",
        rowId: job.id,
        columnName: "envelope",
      },
      job.envelope,
    );
    envelope = outboundMailEnvelopeSchema.parse(JSON.parse(plainJson));
  } catch (err: unknown) {
    const code = "invalid_envelope";
    await d1.batch([
      d1
        .prepare(
          `UPDATE outbound_mail_jobs
           SET status = 'failed', lease_until = 0,
               terminal_reason = ?, last_error = ?, updated_at = ?
           WHERE id = ? AND generation = ?`,
        )
        .bind(code, code, nowMs, job.id, job.generation),
      d1
        .prepare(
          `UPDATE messages SET delivery_status = 'failed'
           WHERE id = ? AND organization_id = ?`,
        )
        .bind(job.message_id, job.organization_id),
    ]);
    console.error(
      sanitizeLogPayload({ event: "outbound_envelope_decrypt_failed", jobId, error: err }),
    );
    return {
      jobId,
      outcome: "failed_terminal",
      failureClass: "permanent_rejected",
      terminalReason: code,
      symbolicCode: code,
    };
  }

  // Pre-send mail_suppressions lookup via blind index across active + retired keys
  const suppressionCandidates = await computeMailSuppressionBlindIndexCandidates(
    keyring,
    job.organization_id,
    envelope.to,
  );
  const placeholders = suppressionCandidates.map(() => "?").join(", ");
  const suppRes = await d1
    .prepare(
      `SELECT reason
       FROM mail_suppressions
       WHERE organization_id = ?
         AND address_blind_idx IN (${placeholders})
       LIMIT 10`,
    )
    .bind(job.organization_id, ...suppressionCandidates)
    .all<{ reason: string }>();

  const isComplained = suppRes.results.some((r) => r.reason === "complained");
  const isSuppressed = !isComplained && suppRes.results.length > 0;
  const wantsCsat = envelope.includeCsatPrompt === true || envelope.wantsCsat === true;

  // Step Bend 2 FSM: acquire_and_precheck
  const acquireStep = stepMailDelivery(bendState, {
    type: "acquire_and_precheck",
    reqGen: job.generation,
    isComplained,
    isSuppressed,
    wantsCsat,
  });

  if (acquireStep.next.status === "failed_terminal") {
    const reason = acquireStep.next.reason;
    await d1.batch([
      d1
        .prepare(
          `UPDATE outbound_mail_jobs
           SET status = 'failed', lease_until = 0, send_attempted_at = NULL,
               terminal_reason = ?, last_error = ?, updated_at = ?
           WHERE id = ? AND generation = ?`,
        )
        .bind(reason, reason, nowMs, job.id, job.generation),
      d1
        .prepare(
          `UPDATE messages SET delivery_status = 'failed'
           WHERE id = ? AND organization_id = ?`,
        )
        .bind(job.message_id, job.organization_id),
    ]);
    return {
      jobId,
      outcome: "suppressed",
      terminalReason: reason,
      symbolicCode: reason,
    };
  }

  // Atomically claim lease in D1 fenced by generation
  const leaseUntil = nowMs + OUTBOUND_LEASE_MS;
  const leaseClaim = await d1
    .prepare(
      `UPDATE outbound_mail_jobs
       SET status = 'processing',
           lease_until = ?,
           first_attempt_at = COALESCE(first_attempt_at, ?),
           updated_at = ?
       WHERE id = ?
         AND generation = ?
         AND terminal_reason IS NULL
         AND (status IN ('pending', 'failed') OR (status = 'processing' AND lease_until <= ?))`,
    )
    .bind(leaseUntil, nowMs, nowMs, job.id, job.generation, nowMs)
    .run();

  if (getChangedRowCount(leaseClaim) !== 1) {
    return {
      jobId,
      outcome: "leased_by_other",
      retryDelaySeconds: clampRetryDelaySeconds(OUTBOUND_LEASE_MS),
    };
  }

  let currentBendState: DeliveryJobStatus = acquireStep.next;

  // Load ticket/inbox metadata for threading + signed Reply-To + deferred CSAT
  const msgMeta = await d1
    .prepare(
      `SELECT t.id AS ticket_id,
              t.number AS ticket_number,
              t.customer_id AS customer_id,
              i.email_address AS inbox_email,
              m.rfc_message_id AS existing_rfc_message_id
       FROM messages m
       INNER JOIN tickets t ON t.id = m.ticket_id AND t.organization_id = m.organization_id
       LEFT JOIN inboxes i ON i.id = t.inbox_id AND i.organization_id = t.organization_id
       WHERE m.id = ? AND m.organization_id = ?
       LIMIT 1`,
    )
    .bind(job.message_id, job.organization_id)
    .first<MessageTicketDbRow>();

  const ticketId = envelope.ticketId ?? msgMeta?.ticket_id ?? null;
  const ticketNumber = envelope.ticketNumber ?? msgMeta?.ticket_number ?? null;
  const customerId = envelope.customerId ?? msgMeta?.customer_id ?? null;
  const inboxEmail = envelope.inboxEmail ?? msgMeta?.inbox_email ?? null;

  let threading: { readonly inReplyTo?: string; readonly references?: readonly string[] } = {};
  if (ticketId) {
    threading = await resolveThreadHeaders(d1, job.organization_id, ticketId, job.message_id);
  }

  // M12: Strictly honor OUTBOUND_REPLY_TOKEN=disabled — force bare inbox address even if envelope.replyTo had a plus-tag!
  const replyTokenDisabled = env.OUTBOUND_REPLY_TOKEN?.trim().toLowerCase() === "disabled";
  let replyTo: string | undefined;
  if (replyTokenDisabled) {
    const bareInbox = inboxEmail ? canonicalizeRecipientAddress(inboxEmail)?.bare : null;
    const bareFromEnv = envelope.replyTo
      ? canonicalizeRecipientAddress(envelope.replyTo)?.bare
      : null;
    replyTo = bareInbox ?? bareFromEnv ?? undefined;
  } else if (envelope.replyTo) {
    replyTo = envelope.replyTo;
  } else if (inboxEmail) {
    if (ticketId && ticketNumber !== null) {
      const tag = await signReplyToTag(keyring, job.organization_id, ticketId);
      replyTo = formatSignedReplyToAddress(inboxEmail, ticketNumber, tag);
    } else {
      replyTo = inboxEmail;
    }
  }

  // Non-assigning HTTP transports: generate deterministic RFC-compliant Message-ID so Tier-1 threading works!
  const generatedRfcMessageId = !transport.assignsMessageId
    ? (normalizeMessageId(msgMeta?.existing_rfc_message_id) ??
      buildDeterministicRfcMessageId(job.message_id, envelope.from))
    : null;

  const rollbackReservedCsatIfNeeded = async (): Promise<void> => {
    // Clean up any unsent CSAT reservation (`sent_at = 0`, including from an earlier throttled attempt!)
    // `rollbackUnsentCsatSurvey` guards `sent_at = 0 AND responded_at IS NULL AND consumed_at IS NULL`.
    if (ticketId && (reservedCsat?.enabled || wantsCsat)) {
      await rollbackUnsentCsatSurvey(d1, job.organization_id, ticketId);
    }
  };

  // Deduplicate In-Reply-To / References / Message-ID case-insensitively against envelope.headers
  let cleanedEnvelopeHeaders: Record<string, string> | undefined;
  if (envelope.headers) {
    const deduped: Record<string, string> = {};
    for (const [k, v] of Object.entries(envelope.headers)) {
      const lower = k.trim().toLowerCase();
      if (
        (lower === "in-reply-to" && threading.inReplyTo) ||
        (lower === "references" && threading.references && threading.references.length > 0) ||
        (lower === "message-id" && generatedRfcMessageId)
      ) {
        continue;
      }
      deduped[k] = v;
    }
    if (Object.keys(deduped).length > 0) {
      cleanedEnvelopeHeaders = deduped;
    }
  }

  // Pre-send stage: load R2 attachments & run transport.precheck BEFORE setting send_attempted_at
  let outgoingMessage: OutgoingMailMessage;
  let reservedCsat: ReserveCsatSurveyResult | null = null;
  try {
    const resolvedAttachments = await resolveOutboundAttachments(
      env,
      d1,
      keyring,
      job,
      envelope,
      transport.maxRawAttachmentBytes,
    );

    outgoingMessage = {
      from: envelope.from,
      to: envelope.to,
      subject: envelope.subject,
      text: envelope.text,
      ...(envelope.html ? { html: envelope.html } : {}),
      ...(replyTo ? { replyTo } : {}),
      ...(generatedRfcMessageId ? { messageId: generatedRfcMessageId } : {}),
      ...(threading.inReplyTo ? { inReplyTo: threading.inReplyTo } : {}),
      ...(threading.references && threading.references.length > 0
        ? { references: threading.references }
        : {}),
      ...(cleanedEnvelopeHeaders ? { headers: cleanedEnvelopeHeaders } : {}),
      ...(resolvedAttachments.length > 0 ? { attachments: resolvedAttachments } : {}),
    };

    transport.precheck(outgoingMessage);
  } catch (err: unknown) {
    const transportErr =
      err instanceof OutgoingMailTransportError
        ? err
        : new OutgoingMailTransportError(
            "permanent_rejected",
            "precheck_failed",
            "Outbound message failed pre-send validation.",
          );

    stepMailDelivery(currentBendState, {
      type: "provider_permanent_err",
      reqGen: job.generation,
    });

    await rollbackReservedCsatIfNeeded();

    await d1.batch([
      d1
        .prepare(
          `UPDATE outbound_mail_jobs
           SET status = 'failed',
               attempts = attempts + 1,
               lease_until = 0,
               send_attempted_at = NULL,
               terminal_reason = ?,
               last_error = ?,
               updated_at = ?
           WHERE id = ? AND generation = ?`,
        )
        .bind(transportErr.symbolicCode, transportErr.symbolicCode, nowMs, job.id, job.generation),
      d1
        .prepare(
          `UPDATE messages SET delivery_status = 'failed'
           WHERE id = ? AND organization_id = ?`,
        )
        .bind(job.message_id, job.organization_id),
    ]);

    return {
      jobId,
      outcome: "failed_terminal",
      failureClass: "permanent_rejected",
      terminalReason: transportErr.symbolicCode,
      symbolicCode: transportErr.symbolicCode,
    };
  }

  // M10: Deferred CSAT reservation AFTER attachment resolution & precheck succeed, BEFORE send!
  // Stamps `sent_at = 0` (CSAT_UNSENT_SENTINEL), embeds rating links into BOTH text AND sanitized HTML,
  // marks `sent_at` ONLY after transport.send() succeeds, and rolls back on terminal pre-send failure!
  if (acquireStep.effect.type === "claim_csat_and_dispatch" && ticketId && customerId) {
    reservedCsat = await reserveCsatSurveyForSend(d1, keyring, {
      organizationId: job.organization_id,
      ticketId,
      customerId,
      messageId: job.message_id,
      appUrl: env.APP_URL ?? "https://rezolv.help",
      nowMs,
    });
    if (reservedCsat.enabled && !reservedCsat.alreadyConsumed && reservedCsat.urls) {
      outgoingMessage = appendCsatLinksToOutgoingMessage(outgoingMessage, reservedCsat.urls);
    }
  }

  // Non-idempotent atomic send attempt barrier (fenced by generation)
  if (!transport.supportsIdempotencyKey) {
    const markStep = stepMailDelivery(currentBendState, {
      type: "mark_send_attempted",
      reqGen: job.generation,
    });
    currentBendState = markStep.next;

    const barrierRes = await d1
      .prepare(
        `UPDATE outbound_mail_jobs
         SET send_attempted_at = ?, updated_at = ?
         WHERE id = ? AND generation = ? AND send_attempted_at IS NULL`,
      )
      .bind(nowMs, nowMs, job.id, job.generation)
      .run();

    if (getChangedRowCount(barrierRes) !== 1) {
      await rollbackReservedCsatIfNeeded();
      return markJobDeliveryUncertain(d1, job, nowMs, "send_already_attempted");
    }
  } else {
    const markStep = stepMailDelivery(currentBendState, {
      type: "mark_send_attempted",
      reqGen: job.generation,
    });
    currentBendState = markStep.next;
  }

  // Dispatch to transport
  try {
    const result = await transport.send(outgoingMessage, {
      idempotencyKey: job.idempotency_key,
      organizationId: job.organization_id,
    });

    stepMailDelivery(currentBendState, {
      type: "provider_ack",
      reqGen: job.generation,
    });

    const normalizedProviderId =
      normalizeMessageId(result.providerMessageId) ?? `<${result.providerMessageId}>`;
    const persistedRfcMessageId = transport.assignsMessageId
      ? normalizedProviderId
      : (generatedRfcMessageId ?? normalizedProviderId);

    await d1.batch([
      d1
        .prepare(
          `UPDATE outbound_mail_jobs
           SET status = 'sent',
               attempts = attempts + 1,
               provider_message_id = ?,
               last_error = NULL,
               lease_until = 0,
               terminal_reason = NULL,
               sent_at = ?,
               updated_at = ?
           WHERE id = ? AND generation = ?`,
        )
        .bind(normalizedProviderId, nowMs, nowMs, job.id, job.generation),
      d1
        .prepare(
          `UPDATE messages
           SET provider_message_id = ?, rfc_message_id = ?, delivery_status = 'sent'
           WHERE id = ? AND organization_id = ?`,
        )
        .bind(normalizedProviderId, persistedRfcMessageId, job.message_id, job.organization_id),
    ]);

    // M10: Stamp CSAT sent_at ONLY AFTER transport.send() succeeds!
    // Wrapped in its own non-fatal try/catch so a post-send D1 hiccup NEVER flips a sent job to failed/uncertain!
    if (reservedCsat?.enabled && !reservedCsat.alreadyConsumed && ticketId) {
      try {
        await markCsatSurveySent(d1, job.organization_id, ticketId, nowMs);
      } catch (csatErr: unknown) {
        console.error(
          sanitizeLogPayload({
            event: "csat_mark_sent_failed",
            jobId,
            organizationId: job.organization_id,
            ticketId,
            error: csatErr,
          }),
        );
      }
    }

    return {
      jobId,
      outcome: "sent",
      providerMessageId: normalizedProviderId,
      rfcMessageId: persistedRfcMessageId,
    };
  } catch (err: unknown) {
    const transportErr =
      err instanceof OutgoingMailTransportError
        ? err
        : new OutgoingMailTransportError(
            "delivery_uncertain",
            "unknown_transport_error",
            "Outbound transport threw an unclassified error.",
          );

    const nextAttempts = job.attempts + 1;
    const withinWindow = nowMs - firstAttemptAt < OUTBOUND_MAX_RETRY_WINDOW_MS;
    const retriesLeft = nextAttempts < OUTBOUND_MAX_ATTEMPTS && withinWindow;

    if (transportErr.failureClass === "retryable_throttle") {
      const step = stepMailDelivery(currentBendState, {
        type: "provider_pre_send_throttle",
        reqGen: job.generation,
        retriesLeft,
      });

      if (step.next.status === "retry_wait") {
        const backoffMs = computeMailRetryBackoffMs(nextAttempts);
        const nextAttemptAt = nowMs + backoffMs;
        const retryDelaySeconds = clampRetryDelaySeconds(backoffMs);
        // CRITICAL: Clear send_attempted_at = NULL so next retry is NOT killed as delivery_uncertain,
        // and KEEP messages.delivery_status = 'queued' while automatic retries remain in flight!
        await d1
          .prepare(
            `UPDATE outbound_mail_jobs
             SET status = 'failed',
                 attempts = ?,
                 next_attempt_at = ?,
                 lease_until = 0,
                 send_attempted_at = NULL,
                 terminal_reason = NULL,
                 last_error = ?,
                 updated_at = ?
             WHERE id = ? AND generation = ?`,
          )
          .bind(
            nextAttempts,
            nextAttemptAt,
            transportErr.symbolicCode,
            nowMs,
            job.id,
            job.generation,
          )
          .run();

        return {
          jobId,
          outcome: "retry_scheduled",
          status: "retryable",
          failureClass: "retryable_throttle",
          symbolicCode: transportErr.symbolicCode,
          nextAttemptAt,
          retryDelaySeconds,
        };
      }

      // Max retries exhausted on pre-send throttle -> rollback unsent CSAT reservation!
      await rollbackReservedCsatIfNeeded();

      await d1.batch([
        d1
          .prepare(
            `UPDATE outbound_mail_jobs
             SET status = 'failed',
                 attempts = ?,
                 lease_until = 0,
                 send_attempted_at = NULL,
                 terminal_reason = 'max_retries_exhausted',
                 last_error = ?,
                 updated_at = ?
             WHERE id = ? AND generation = ?`,
          )
          .bind(nextAttempts, transportErr.symbolicCode, nowMs, job.id, job.generation),
        d1
          .prepare(
            `UPDATE messages SET delivery_status = 'failed'
             WHERE id = ? AND organization_id = ?`,
          )
          .bind(job.message_id, job.organization_id),
      ]);

      return {
        jobId,
        outcome: "failed_terminal",
        failureClass: "retryable_throttle",
        terminalReason: "max_retries_exhausted",
        symbolicCode: transportErr.symbolicCode,
      };
    }

    if (transportErr.failureClass === "permanent_rejected") {
      stepMailDelivery(currentBendState, {
        type: "provider_permanent_err",
        reqGen: job.generation,
      });

      // Terminal pre-send rejection -> roll back unsent CSAT reservation so retries/metrics stay clean!
      await rollbackReservedCsatIfNeeded();

      await d1.batch([
        d1
          .prepare(
            `UPDATE outbound_mail_jobs
             SET status = 'failed',
                 attempts = ?,
                 lease_until = 0,
                 send_attempted_at = NULL,
                 terminal_reason = ?,
                 last_error = ?,
                 updated_at = ?
             WHERE id = ? AND generation = ?`,
          )
          .bind(
            nextAttempts,
            transportErr.symbolicCode,
            transportErr.symbolicCode,
            nowMs,
            job.id,
            job.generation,
          ),
        d1
          .prepare(
            `UPDATE messages SET delivery_status = 'failed'
             WHERE id = ? AND organization_id = ?`,
          )
          .bind(job.message_id, job.organization_id),
      ]);

      return {
        jobId,
        outcome: "failed_terminal",
        failureClass: "permanent_rejected",
        terminalReason: transportErr.symbolicCode,
        symbolicCode: transportErr.symbolicCode,
      };
    }

    // delivery_uncertain
    const step = stepMailDelivery(currentBendState, {
      type: "provider_transient_err",
      reqGen: job.generation,
      provider: providerKind,
      retriesLeft,
    });

    if (step.next.status === "send_uncertain") {
      // Non-idempotent transport: KEEP send_attempted_at set; require operator ack_duplicate_risk!
      await d1.batch([
        d1
          .prepare(
            `UPDATE outbound_mail_jobs
             SET status = 'failed',
                 attempts = ?,
                 lease_until = 0,
                 terminal_reason = 'delivery_uncertain',
                 last_error = ?,
                 updated_at = ?
             WHERE id = ? AND generation = ?`,
          )
          .bind(nextAttempts, transportErr.symbolicCode, nowMs, job.id, job.generation),
        d1
          .prepare(
            `UPDATE messages SET delivery_status = 'failed'
             WHERE id = ? AND organization_id = ?`,
          )
          .bind(job.message_id, job.organization_id),
      ]);

      return {
        jobId,
        outcome: "delivery_uncertain",
        failureClass: "delivery_uncertain",
        terminalReason: "delivery_uncertain",
        symbolicCode: transportErr.symbolicCode,
      };
    }

    if (step.next.status === "retry_wait") {
      // Idempotent transport (e.g., Resend with Idempotency-Key): safe to schedule automatic retry
      const backoffMs = computeMailRetryBackoffMs(nextAttempts);
      const nextAttemptAt = nowMs + backoffMs;
      const retryDelaySeconds = clampRetryDelaySeconds(backoffMs);
      await d1
        .prepare(
          `UPDATE outbound_mail_jobs
           SET status = 'failed',
               attempts = ?,
               next_attempt_at = ?,
               lease_until = 0,
               terminal_reason = NULL,
               last_error = ?,
               updated_at = ?
           WHERE id = ? AND generation = ?`,
        )
        .bind(nextAttempts, nextAttemptAt, transportErr.symbolicCode, nowMs, job.id, job.generation)
        .run();

      return {
        jobId,
        outcome: "retry_scheduled",
        status: "retryable",
        failureClass: "delivery_uncertain",
        symbolicCode: transportErr.symbolicCode,
        nextAttemptAt,
        retryDelaySeconds,
      };
    }

    await rollbackReservedCsatIfNeeded();

    await d1.batch([
      d1
        .prepare(
          `UPDATE outbound_mail_jobs
           SET status = 'failed',
               attempts = ?,
               lease_until = 0,
               terminal_reason = 'max_retries_exhausted',
               last_error = ?,
               updated_at = ?
           WHERE id = ? AND generation = ?`,
        )
        .bind(nextAttempts, transportErr.symbolicCode, nowMs, job.id, job.generation),
      d1
        .prepare(
          `UPDATE messages SET delivery_status = 'failed'
           WHERE id = ? AND organization_id = ?`,
        )
        .bind(job.message_id, job.organization_id),
    ]);

    return {
      jobId,
      outcome: "failed_terminal",
      failureClass: "delivery_uncertain",
      terminalReason: "max_retries_exhausted",
      symbolicCode: transportErr.symbolicCode,
    };
  }
}
