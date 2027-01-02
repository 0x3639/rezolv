// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import * as z from "zod";
import {
  buildThreadReferences,
  escapePlainText,
  sanitizeHtml,
  stepMailDelivery,
  TERMINAL_REASONS,
  type DeliveryEvent,
  type DeliveryJobStatus,
} from "../core";
import {
  decryptRow,
  deriveR2SsecKey,
  encryptColumns,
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
  SATISFACTION_SETTING_KEY,
} from "../services/primitives";
import {
  applyPendingDeliveryEvents,
  selectPendingDeliveryEvents,
  syncMessageDeliveryStatus,
  type PendingDeliveryEventRow,
} from "./events";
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
  batchRows,
  canonicalizeRecipientAddress,
  cleanHeaderText,
  computeMailRetryBackoffMs,
  computeMailSuppressionBlindIndexCandidates,
  extractDomainFromEmail,
  formatSignedReplyToAddress,
  normalizeMessageId,
  sha256Hex,
} from "./utils";

const OUTBOUND_MAX_ATTEMPTS = 6;
/** Stays below the 24 h after which providers forget an idempotency key. */
const OUTBOUND_MAX_RETRY_WINDOW_MS = 23 * 60 * 60 * 1_000;
const OUTBOUND_LEASE_MS = 60_000;
const OUTBOUND_MAX_ATTACHMENTS = 32;
export const PLAIN_R2_ENC_VERSION = "plain";
const MAX_QUEUE_RETRY_DELAY_SECONDS = 43_200; // 12h Cloudflare Queues delay ceiling
/** `last_error` of a running attempt: after a crash it tells which provider may have the mail. */
const SENDING_MARKER = "sending:";
const DEFAULT_CSAT_QUESTION = "How did we do?";

const outboundMailEnvelopeAttachmentSchema = z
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

/**
 * The exact content of an attempt that may already be delivered. Providers reject a reused
 * idempotency key whose payload differs, and thread headers, Reply-To and survey links can all
 * change until the retry, so the retry repeats this content.
 */
const renderedContentSchema = z
  .object({
    idempotencyKey: z.string(),
    hasSurvey: z.boolean(),
    content: z
      .object({
        text: z.string(),
        html: z.string().optional(),
        replyTo: z.string().optional(),
        messageId: z.string().optional(),
        inReplyTo: z.string().optional(),
        references: z.array(z.string()).optional(),
      })
      .strict(),
  })
  .strict();

const outboundMailEnvelopeSchema = z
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
    attachments: z
      .array(outboundMailEnvelopeAttachmentSchema)
      .max(OUTBOUND_MAX_ATTACHMENTS)
      .optional(),
    headers: z.record(z.string(), z.string()).optional(),
    /** Provider of an attempt that may already be delivered. */
    attemptedProvider: z.string().optional(),
    rendered: renderedContentSchema.optional(),
  })
  .strict();

export type OutboundMailEnvelopeAttachmentRef = z.infer<
  typeof outboundMailEnvelopeAttachmentSchema
>;
export type OutboundMailEnvelope = z.infer<typeof outboundMailEnvelopeSchema>;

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

interface OutboundJobRow {
  readonly id: string;
  readonly organization_id: string;
  readonly message_id: string;
  readonly idempotency_key: string;
  readonly status: string;
  readonly attempts: number;
  readonly next_attempt_at: number;
  readonly provider_message_id: string | null;
  readonly lease_until: number;
  readonly last_error: string | null;
  readonly terminal_reason: string | null;
  readonly generation: number;
  readonly first_attempt_at: number | null;
  readonly send_attempted_at: number | null;
  readonly envelope: string;
  readonly created_at: number;
}

interface MessageMetaRow {
  readonly ticket_id: string;
  readonly ticket_number: number;
  readonly customer_id: string;
  readonly inbox_email: string | null;
  readonly rfc_message_id: string | null;
}

interface AttachmentRow {
  readonly object_key: string;
  readonly filename: string;
  readonly content_type: string;
  readonly size: number;
  readonly checksum: string;
  readonly enc_key_version: string;
}

/** Everything one send needs from D1, read in one round trip. */
interface JobSnapshot {
  readonly job: OutboundJobRow;
  readonly meta: MessageMetaRow | undefined;
  /** RFC Message-IDs of the earlier messages of the ticket, newest first. */
  readonly priorRfcIds: readonly string[];
  readonly attachments: readonly AttachmentRow[];
  readonly csatQuestion: string;
}

/** State of one processing run; `leaseUntil` fences its writes against a competing worker. */
interface JobRun {
  readonly d1: D1Database;
  readonly job: OutboundJobRow;
  readonly nowMs: number;
  readonly leaseUntil: number;
}

/** A claimed job with everything that is needed to send it. */
interface SendRun extends JobRun {
  readonly env: OutboundMailEnv;
  readonly keyring: Keyring;
  readonly transport: OutgoingMailTransport;
  readonly envelope: OutboundMailEnvelope;
  readonly snapshot: JobSnapshot;
  readonly ticketId: string | undefined;
  readonly wantsCsat: boolean;
}

function clampRetryDelaySeconds(delayMs: number): number {
  return Math.max(1, Math.min(MAX_QUEUE_RETRY_DELAY_SECONDS, Math.ceil(delayMs / 1_000)));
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
    const reason = TERMINAL_REASONS.find((known) => known === job.terminal_reason);
    return { status: "failed_terminal", reason: reason ?? "permanent_provider_error" };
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

/** Reads the question agents configured for the satisfaction survey. */
function parseCsatQuestion(settingJson: string | undefined): string {
  try {
    const setting = JSON.parse(settingJson ?? "{}") as Readonly<Record<string, unknown>> | null;
    const configured = [setting?.question, setting?.promptText].find(
      (text): text is string => typeof text === "string" && text.trim().length > 0,
    );
    return configured?.trim() ?? DEFAULT_CSAT_QUESTION;
  } catch {
    return DEFAULT_CSAT_QUESTION;
  }
}

function appendCsatLinks(
  msg: OutgoingMailMessage,
  urls: { readonly 1: string; readonly 3: string; readonly 5: string },
  question: string,
): OutgoingMailMessage {
  const textFooter = `\n\n---\n${question}\nGreat: ${urls[5]}\nOkay: ${urls[3]}\nNeeds improvement: ${urls[1]}`;
  const htmlFooter = sanitizeHtml(
    `<p><strong>${escapePlainText(question)}</strong></p>` +
      `<p>` +
      `<a href="${urls[5]}">Great</a> · ` +
      `<a href="${urls[3]}">Okay</a> · ` +
      `<a href="${urls[1]}">Needs improvement</a>` +
      `</p>`,
  );
  const ownHtml = msg.html?.trim() ? sanitizeHtml(msg.html) : null;
  const html =
    ownHtml ?? sanitizeHtml(`<p>${escapePlainText(msg.text).replace(/\r?\n/g, "<br />")}</p>`);
  return {
    ...msg,
    text: msg.text.includes("/rate/") ? msg.text : `${msg.text}${textFooter}`,
    html: ownHtml?.includes("/rate/") ? ownHtml : `${html}${htmlFooter}`,
  };
}

async function loadJobSnapshot(d1: D1Database, jobId: string): Promise<JobSnapshot | null> {
  const [jobRes, metaRes, priorRes, attachmentRes, settingRes] = await d1.batch([
    d1
      .prepare(
        `SELECT id, organization_id, message_id, idempotency_key, status, attempts,
                next_attempt_at, provider_message_id, lease_until, last_error, terminal_reason,
                generation, first_attempt_at, send_attempted_at, envelope, created_at
         FROM outbound_mail_jobs
         WHERE id = ?`,
      )
      .bind(jobId),
    d1
      .prepare(
        `SELECT t.id AS ticket_id, t.number AS ticket_number, t.customer_id,
                i.email_address AS inbox_email, m.rfc_message_id
         FROM outbound_mail_jobs j
         JOIN messages m ON m.id = j.message_id AND m.organization_id = j.organization_id
         JOIN tickets t ON t.id = m.ticket_id AND t.organization_id = m.organization_id
         LEFT JOIN inboxes i ON i.id = t.inbox_id AND i.organization_id = t.organization_id
         WHERE j.id = ?`,
      )
      .bind(jobId),
    // Customer AND agent messages, so consecutive agent replies keep complete RFC 5322 chains.
    d1
      .prepare(
        `SELECT p.rfc_message_id
         FROM outbound_mail_jobs j
         JOIN messages m ON m.id = j.message_id AND m.organization_id = j.organization_id
         JOIN messages p ON p.ticket_id = m.ticket_id AND p.organization_id = m.organization_id
         WHERE j.id = ?
           AND p.kind = 'message'
           AND p.rfc_message_id IS NOT NULL
           AND (p.created_at, p.id) < (m.created_at, m.id)
         ORDER BY p.created_at DESC, p.id DESC
         LIMIT 20`,
      )
      .bind(jobId),
    d1
      .prepare(
        `SELECT a.object_key, a.filename, a.content_type, a.size, a.checksum, a.enc_key_version
         FROM outbound_mail_jobs j
         JOIN attachments a
           ON a.message_id = j.message_id AND a.organization_id = j.organization_id
         WHERE j.id = ?
         ORDER BY a.created_at ASC, a.id ASC
         LIMIT ${OUTBOUND_MAX_ATTACHMENTS + 1}`,
      )
      .bind(jobId),
    d1
      .prepare(
        `SELECT s.value
         FROM outbound_mail_jobs j
         JOIN organization_settings s ON s.organization_id = j.organization_id AND s.key = ?
         WHERE j.id = ?`,
      )
      .bind(SATISFACTION_SETTING_KEY, jobId),
  ]);
  const job = batchRows<OutboundJobRow>(jobRes)[0];
  if (!job) {
    return null;
  }
  return {
    job,
    meta: batchRows<MessageMetaRow>(metaRes)[0],
    priorRfcIds: batchRows<{ rfc_message_id: string }>(priorRes).map((row) => row.rfc_message_id),
    attachments: batchRows<AttachmentRow>(attachmentRes),
    csatQuestion: parseCsatQuestion(batchRows<{ value: string }>(settingRes)[0]?.value),
  };
}

/** Returns the answer for a job that must not be processed now, or `null` when it is due. */
function checkNotDue(
  job: OutboundJobRow,
  expectedGeneration: number | undefined,
  nowMs: number,
): ProcessOutboundMailJobResult | null {
  const jobId = job.id;
  if (job.status === "sent") {
    return { jobId, outcome: "already_sent", providerMessageId: job.provider_message_id };
  }
  if (job.terminal_reason !== null) {
    return { jobId, outcome: "already_terminal", terminalReason: job.terminal_reason };
  }
  if (expectedGeneration !== undefined && job.generation !== expectedGeneration) {
    return { jobId, outcome: "generation_mismatch" };
  }
  if (job.status === "processing" && job.lease_until > nowMs) {
    const retryDelaySeconds = clampRetryDelaySeconds(job.lease_until - nowMs);
    return { jobId, outcome: "leased_by_other", retryDelaySeconds };
  }
  // M4: Honor scheduled `next_attempt_at` backoff BEFORE leasing or consuming an attempt!
  if (nowMs < job.next_attempt_at) {
    return {
      jobId,
      outcome: "deferred",
      status: "deferred",
      nextAttemptAt: job.next_attempt_at,
      retryDelaySeconds: clampRetryDelaySeconds(job.next_attempt_at - nowMs),
    };
  }
  return null;
}

async function openEnvelope(
  keyring: Keyring,
  job: OutboundJobRow,
): Promise<OutboundMailEnvelope | null> {
  try {
    const { envelope } = await decryptRow(keyring, "outbound_mail_jobs", job, ["envelope"]);
    return outboundMailEnvelopeSchema.parse(JSON.parse(envelope));
  } catch (err: unknown) {
    console.error(
      sanitizeLogPayload({ event: "outbound_envelope_decrypt_failed", jobId: job.id, error: err }),
    );
    return null;
  }
}

function rejectAttachment(symbolicCode: string, message: string): never {
  throw new OutgoingMailTransportError("permanent_rejected", symbolicCode, message);
}

/**
 * Loads the attachment bytes. Only a broken manifest or a missing object is permanent; any other
 * error (an R2 outage, a key rotation between two reads) leaves here as is and is retried.
 */
async function loadAttachments(run: SendRun): Promise<OutgoingMailAttachment[]> {
  const { env, keyring, job, envelope } = run;
  const rows = run.snapshot.attachments;
  const { maxRawAttachmentBytes } = run.transport;
  // The envelope is frozen when the reply is queued. Key rotation re-encrypts the objects later,
  // so the key version always comes from the attachment row.
  const keyVersions = new Map(rows.map((row) => [row.object_key, row.enc_key_version]));
  const manifest: readonly OutboundMailEnvelopeAttachmentRef[] = envelope.attachments?.length
    ? envelope.attachments
    : rows.map((row) => ({
        objectKey: row.object_key,
        filename: row.filename,
        contentType: row.content_type,
        size: row.size,
        checksum: row.checksum,
      }));
  if (manifest.length === 0) {
    return [];
  }

  // Up-front manifest size check before reading bytes into isolate memory
  const declaredBytes = manifest.reduce((sum, ref) => sum + ref.size, 0);
  if (manifest.length > OUTBOUND_MAX_ATTACHMENTS || declaredBytes > maxRawAttachmentBytes) {
    rejectAttachment(
      "attachments_too_large",
      `Outbound attachments exceed ${OUTBOUND_MAX_ATTACHMENTS} files or ${maxRawAttachmentBytes} bytes.`,
    );
  }
  const bucket = env.ATTACHMENTS;
  if (!bucket) {
    return rejectAttachment("attachments_bucket_missing", "R2 ATTACHMENTS binding is unavailable.");
  }

  return Promise.all(
    manifest.map(async (ref) => {
      // M8: SSE-C follows the recorded key version; R2_SSEC_ENABLED only decides when there is none.
      const keyVersion =
        keyVersions.get(ref.objectKey) ??
        ref.encKeyVersion ??
        (isR2SsecEnabled(env.R2_SSEC_ENABLED) ? keyring.activeKeyId : PLAIN_R2_ENC_VERSION);
      const object =
        keyVersion === PLAIN_R2_ENC_VERSION
          ? await bucket.get(ref.objectKey)
          : await bucket.get(ref.objectKey, {
              ssecKey: (await deriveR2SsecKey(keyring, keyVersion, job.organization_id)).buffer,
            });
      if (!object) {
        return rejectAttachment("attachment_missing", "Outbound attachment is missing from R2.");
      }
      const content = new Uint8Array(await object.arrayBuffer());
      if (
        (ref.size > 0 && content.byteLength !== ref.size) ||
        (await sha256Hex(content)) !== ref.checksum.toLowerCase()
      ) {
        rejectAttachment(
          "attachment_integrity_mismatch",
          "Attachment length or SHA-256 digest does not match the frozen manifest.",
        );
      }
      return {
        filename: ref.filename,
        contentType: ref.contentType,
        content,
        checksumSha256: ref.checksum,
      };
    }),
  );
}

function resolveThreadHeaders(
  priorRfcIds: readonly string[],
): Pick<OutgoingMailMessage, "inReplyTo" | "references"> {
  const chronological = [
    ...new Set(
      priorRfcIds
        .map(normalizeMessageId)
        .filter((id) => id !== null)
        .reverse(),
    ),
  ];
  const last = chronological.pop();
  if (!last) {
    return {};
  }
  const built = buildThreadReferences(chronological, last);
  return {
    ...(built.inReplyTo !== null ? { inReplyTo: built.inReplyTo } : {}),
    ...(built.references.length > 0 ? { references: built.references } : {}),
  };
}

async function resolveReplyTo(run: SendRun): Promise<string | undefined> {
  const { env, envelope, ticketId } = run;
  const { meta } = run.snapshot;
  const inboxEmail = envelope.inboxEmail ?? meta?.inbox_email;
  // M12: Strictly honor OUTBOUND_REPLY_TOKEN=disabled — force bare inbox address even if envelope.replyTo had a plus-tag!
  if (env.OUTBOUND_REPLY_TOKEN?.trim().toLowerCase() === "disabled") {
    const bare = canonicalizeRecipientAddress(inboxEmail);
    return (bare ?? canonicalizeRecipientAddress(envelope.replyTo))?.bare;
  }
  const ticketNumber = envelope.ticketNumber ?? meta?.ticket_number;
  if (envelope.replyTo || !inboxEmail || !ticketId || !ticketNumber) {
    return envelope.replyTo || inboxEmail || undefined;
  }
  const tag = await signReplyToTag(run.keyring, run.job.organization_id, ticketId);
  return formatSignedReplyToAddress(inboxEmail, ticketNumber, tag);
}

interface PreparedMessage {
  readonly message: OutgoingMailMessage;
  /** `true` when the mail carries links of a survey reservation that is stamped after the send. */
  readonly hasSurvey: boolean;
}

/** `true` when an earlier attempt with this provider and key has fixed the content. */
function hasFrozenContent({ envelope, transport, job }: SendRun): boolean {
  return (
    envelope.attemptedProvider === transport.id &&
    envelope.rendered?.idempotencyKey === job.idempotency_key
  );
}

/** Builds and validates the complete mail. Nothing has left the Worker when this fails. */
async function prepareMessage(run: SendRun): Promise<PreparedMessage> {
  const { job, transport, envelope, snapshot, ticketId } = run;
  const attachments = await loadAttachments(run);
  // The Message-ID is never taken from stored headers: the transport or the platform sets it.
  const headers = Object.entries(envelope.headers ?? {}).filter(
    ([name]) => name.trim().toLowerCase() !== "message-id",
  );
  const frozen = {
    from: envelope.from,
    to: envelope.to,
    // Subjects of older tickets may still hold the TAB of a folded header.
    subject: cleanHeaderText(envelope.subject),
    ...(headers.length > 0 ? { headers: Object.fromEntries(headers) } : {}),
    ...(attachments.length > 0 ? { attachments } : {}),
  };

  if (hasFrozenContent(run)) {
    const { hasSurvey, content } = envelope.rendered!;
    const message = { ...frozen, ...content };
    transport.precheck(message);
    return { message, hasSurvey };
  }

  const replyTo = await resolveReplyTo(run);
  // Non-assigning HTTP transports get a deterministic Message-ID, so replies thread by it (Tier 1).
  const fromDomain = extractDomainFromEmail(envelope.from) ?? "rezolv.local";
  const messageId = transport.assignsMessageId
    ? null
    : (normalizeMessageId(snapshot.meta?.rfc_message_id) ?? `<${job.message_id}@${fromDomain}>`);
  const message: OutgoingMailMessage = {
    ...frozen,
    text: envelope.text,
    ...(envelope.html ? { html: envelope.html } : {}),
    ...(replyTo ? { replyTo } : {}),
    ...(messageId ? { messageId } : {}),
    ...resolveThreadHeaders(snapshot.priorRfcIds),
  };
  transport.precheck(message);

  // M10: Reserve the survey (`sent_at = 0`) only for a mail that passed every check; `sent_at` is
  // stamped after the send, and a terminal failure rolls the reservation back.
  const customerId = envelope.customerId ?? snapshot.meta?.customer_id;
  if (!run.wantsCsat || !ticketId || !customerId) {
    return { message, hasSurvey: false };
  }
  const survey = await reserveCsatSurveyForSend(run.d1, run.keyring, {
    organizationId: job.organization_id,
    ticketId,
    customerId,
    messageId: job.message_id,
    appUrl: run.env.APP_URL ?? "https://rezolv.help",
    nowMs: run.nowMs,
  });
  return survey.enabled && !survey.alreadyConsumed && survey.urls
    ? { message: appendCsatLinks(message, survey.urls, snapshot.csatQuestion), hasSurvey: true }
    : { message, hasSurvey: false };
}

interface FailureRecord {
  readonly outcome: "retry_scheduled" | "failed_terminal" | "delivery_uncertain" | "suppressed";
  readonly code: string;
  /** `null` keeps the job alive for an automatic retry at `nextAttemptAt`. */
  readonly terminalReason: string | null;
  readonly failureClass?: OutgoingMailFailureClass;
  readonly countAttempt: boolean;
  readonly nextAttemptAt?: number;
  /** Set when an earlier or this attempt may have been delivered. */
  readonly keepSendAttempt: boolean;
  /** After `send()` only the operator's generation fences: this run alone knows the outcome. */
  readonly afterSend: boolean;
  /** Re-encrypted envelope (and its key) that freezes the content for the retry. */
  readonly frozen?: { readonly envelope: string; readonly keyId: string };
}

/** Writes a failed attempt to the job and, once it is final, to its message. */
async function recordFailure(
  run: JobRun,
  failure: FailureRecord,
): Promise<ProcessOutboundMailJobResult> {
  const { d1, job, nowMs } = run;
  const { outcome, code, terminalReason, failureClass, nextAttemptAt, frozen } = failure;
  const [updated] = await d1.batch([
    d1
      .prepare(
        `UPDATE outbound_mail_jobs
         SET status = 'failed',
             lease_until = 0,
             attempts = attempts + ?,
             next_attempt_at = COALESCE(?, next_attempt_at),
             send_attempted_at = CASE WHEN ? THEN send_attempted_at ELSE NULL END,
             terminal_reason = ?,
             last_error = ?,
             envelope = COALESCE(?, envelope),
             enc_key_version = COALESCE(?, enc_key_version),
             updated_at = ?
         WHERE id = ?
           AND generation = ?
           AND status != 'sent'
           AND COALESCE(terminal_reason, '') != 'complained'
           AND (? OR lease_until = ?)`,
      )
      .bind(
        failure.countAttempt ? 1 : 0,
        nextAttemptAt ?? null,
        failure.keepSendAttempt ? 1 : 0,
        terminalReason,
        code,
        frozen?.envelope ?? null,
        frozen?.keyId ?? null,
        nowMs,
        job.id,
        job.generation,
        failure.afterSend ? 1 : 0,
        run.leaseUntil,
      ),
    syncMessageDeliveryStatus(d1, job.id),
  ]);
  if (!updated || getChangedRowCount(updated) !== 1) {
    return leasedByOther(job.id);
  }
  return {
    jobId: job.id,
    outcome,
    symbolicCode: code,
    ...(failureClass ? { failureClass } : {}),
    ...(terminalReason !== null ? { terminalReason } : {}),
    ...(nextAttemptAt !== undefined
      ? {
          status: "retryable",
          nextAttemptAt,
          retryDelaySeconds: clampRetryDelaySeconds(nextAttemptAt - nowMs),
        }
      : {}),
  };
}

function leasedByOther(jobId: string): ProcessOutboundMailJobResult {
  const retryDelaySeconds = clampRetryDelaySeconds(OUTBOUND_LEASE_MS);
  return { jobId, outcome: "leased_by_other", retryDelaySeconds };
}

/** Ends a job that cannot even start; `send_attempted_at` stays, so no doubt is ever erased. */
function failUnstarted(
  run: JobRun,
  outcome: "failed_terminal" | "delivery_uncertain",
  terminalReason: string,
  code = terminalReason,
): Promise<ProcessOutboundMailJobResult> {
  return recordFailure(run, {
    outcome,
    code,
    terminalReason,
    failureClass: outcome === "delivery_uncertain" ? "delivery_uncertain" : "permanent_rejected",
    countAttempt: false,
    keepSendAttempt: true,
    afterSend: false,
  });
}

function isWithinRetryWindow(job: OutboundJobRow, nowMs: number): boolean {
  return nowMs - (job.first_attempt_at ?? nowMs) < OUTBOUND_MAX_RETRY_WINDOW_MS;
}

/** Encrypts provider and content of a doubtful attempt into the envelope for the retry. */
async function freezeAttempt(
  { keyring, job, envelope, transport }: SendRun,
  prepared: PreparedMessage | null,
): Promise<FailureRecord["frozen"]> {
  const frozen: OutboundMailEnvelope = {
    ...envelope,
    attemptedProvider: transport.id,
    rendered: undefined,
  };
  if (prepared) {
    const { text, html, replyTo, messageId, inReplyTo, references } = prepared.message;
    frozen.rendered = {
      idempotencyKey: job.idempotency_key,
      hasSurvey: prepared.hasSurvey,
      content: {
        ...{ text, html, replyTo, messageId, inReplyTo },
        references: references ? [...references] : undefined,
      },
    };
  }
  const encrypted = await encryptColumns(
    keyring,
    { organizationId: job.organization_id, tableName: "outbound_mail_jobs", rowId: job.id },
    { envelope: JSON.stringify(frozen) },
  );
  return { envelope: encrypted.envelope, keyId: keyring.activeKeyId };
}

function toTransportError(err: unknown, jobId: string, afterSend: boolean) {
  if (err instanceof OutgoingMailTransportError) {
    return err;
  }
  console.error(
    sanitizeLogPayload({ event: "outbound_attempt_error", jobId, afterSend, error: err }),
  );
  return afterSend
    ? new OutgoingMailTransportError(
        "delivery_uncertain",
        "unknown_transport_error",
        "Outbound transport threw an unclassified error.",
      )
    : new OutgoingMailTransportError(
        "retryable_throttle",
        "pre_send_error",
        "Outbound message could not be prepared.",
      );
}

/**
 * Turns an error of the claimed attempt into the next job state via Bend 2 `stepMailDelivery`:
 * automatic retry with backoff, operator decision (`delivery_uncertain`) or terminal failure.
 * `sent` is the message that was handed to the transport, `null` when nothing left the Worker.
 */
async function handleAttemptError(
  run: SendRun,
  sent: PreparedMessage | null,
  err: unknown,
): Promise<ProcessOutboundMailJobResult> {
  const { job, transport, nowMs } = run;
  const afterSend = sent !== null;
  const error = toTransportError(err, job.id, afterSend);
  const { failureClass, symbolicCode: code } = error;
  const attempts = job.attempts + 1;
  const reqGen = job.generation;
  const retriesLeft = attempts < OUTBOUND_MAX_ATTEMPTS && isWithinRetryWindow(job, nowMs);
  const provider = transport.supportsIdempotencyKey ? "idempotent" : "non_idempotent";
  const events: Readonly<Record<OutgoingMailFailureClass, DeliveryEvent>> = {
    permanent_rejected: { type: "provider_permanent_err", reqGen },
    retryable_throttle: { type: "provider_pre_send_throttle", reqGen, retriesLeft },
    delivery_uncertain: { type: "provider_transient_err", reqGen, provider, retriesLeft },
  };
  const leased = { status: "leased", gen: reqGen, sendAttempted: afterSend } as const;
  const { next } = stepMailDelivery(leased, events[failureClass]);

  // An unknown outcome or a 5xx may hide a delivered mail. The retry must repeat this content
  // under the same key, and no other provider may take over without an operator's consent.
  const maybeDelivered =
    afterSend && (failureClass === "delivery_uncertain" || (error.statusCode ?? 0) >= 500);
  // The doubt about an earlier attempt outlives a later one that certainly failed.
  const isInDoubt = maybeDelivered || job.send_attempted_at !== null;
  const mustFreeze = isInDoubt && transport.supportsIdempotencyKey && !hasFrozenContent(run);
  const shared = {
    code,
    failureClass,
    countAttempt: true,
    keepSendAttempt: isInDoubt,
    afterSend,
    frozen: mustFreeze ? await freezeAttempt(run, maybeDelivered ? sent : null) : undefined,
  };

  if (next.status === "retry_wait") {
    // messages.delivery_status stays 'queued' while automatic retries remain in flight.
    return recordFailure(run, {
      ...shared,
      outcome: "retry_scheduled",
      terminalReason: null,
      nextAttemptAt: nowMs + computeMailRetryBackoffMs(attempts),
    });
  }
  if (next.status === "send_uncertain") {
    // Non-idempotent transport: an operator must accept the duplicate risk before any retry.
    return recordFailure(run, {
      ...shared,
      outcome: "delivery_uncertain",
      terminalReason: "delivery_uncertain",
    });
  }
  const result = await recordFailure(run, {
    ...shared,
    outcome: "failed_terminal",
    terminalReason: failureClass === "permanent_rejected" ? code : "max_retries_exhausted",
  });
  if (result.outcome === "failed_terminal" && run.wantsCsat && run.ticketId) {
    // Also removes a reservation left by an earlier throttled attempt; sent surveys are kept.
    await rollbackUnsentCsatSurvey(run.d1, job.organization_id, run.ticketId);
  }
  return result;
}

/** Stores a confirmed send and picks up delivery events that were reported before this commit. */
async function commitSent(
  run: SendRun,
  message: OutgoingMailMessage,
  rawProviderMessageId: string,
): Promise<{
  readonly result: ProcessOutboundMailJobResult;
  readonly pendingEvents: readonly PendingDeliveryEventRow[];
}> {
  const { d1, job, nowMs } = run;
  const providerMessageId = normalizeMessageId(rawProviderMessageId) ?? `<${rawProviderMessageId}>`;
  const rfcMessageId = message.messageId ?? providerMessageId;
  const results = await d1.batch([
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
         WHERE id = ? AND generation = ? AND COALESCE(terminal_reason, '') != 'complained'`,
      )
      .bind(providerMessageId, nowMs, nowMs, job.id, job.generation),
    d1
      .prepare(
        `UPDATE messages SET provider_message_id = ?, rfc_message_id = ?
         WHERE id = ? AND organization_id = ?`,
      )
      .bind(providerMessageId, rfcMessageId, job.message_id, job.organization_id),
    syncMessageDeliveryStatus(d1, job.id),
    selectPendingDeliveryEvents(d1, providerMessageId, job.created_at),
  ]);
  return {
    result: { jobId: job.id, outcome: "sent", providerMessageId, rfcMessageId },
    pendingEvents: batchRows<PendingDeliveryEventRow>(results[3]),
  };
}

/** Stamps the survey as sent. Non-fatal: the mail is out, so a D1 hiccup must not undo `sent`. */
async function stampSurvey({ d1, job, nowMs }: SendRun, ticketId: string): Promise<void> {
  try {
    await markCsatSurveySent(d1, job.organization_id, ticketId, nowMs);
  } catch (error: unknown) {
    console.error(
      sanitizeLogPayload({
        event: "csat_mark_sent_failed",
        jobId: job.id,
        organizationId: job.organization_id,
        ticketId,
        error,
      }),
    );
  }
}

/**
 * Processes a single durable `outbound_mail_jobs` entry:
 * - Honors `next_attempt_at` backoff (`outcome: "deferred"`, `status: "deferred"`, `retryDelaySeconds`) without burning an attempt.
 * - Drives state transitions & generation fencing through Bend 2 `stepMailDelivery`.
 * - Settles an interrupted or doubtful earlier attempt BEFORE anything else.
 * - Checks `mail_suppressions` via blind index together with the lease claim, BEFORE hitting the provider.
 * - Resolves R2 attachments by their current key version and runs `transport.precheck` BEFORE the send barrier.
 * - Reserves CSAT (`sent_at = 0`), embeds rating links in BOTH `text` and sanitized `html`, stamps `sent_at` ONLY after send succeeds, and rolls back unsent rows on terminal failure.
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
  const snapshot = await loadJobSnapshot(d1, jobId);
  if (!snapshot) {
    return { jobId, outcome: "not_found" };
  }
  const { job } = snapshot;
  const notDue = checkNotDue(job, opts.expectedGeneration, nowMs);
  if (notDue) {
    return notDue;
  }

  const unclaimed: JobRun = { d1, job, nowMs, leaseUntil: job.lease_until };
  let transport: OutgoingMailTransport | null = null;
  let transportCode = "provider_missing";
  try {
    transport =
      opts.transport ??
      resolveMailTransport(env, d1, { ...opts, organizationId: job.organization_id });
  } catch (error: unknown) {
    transportCode = "provider_misconfigured";
    console.error(sanitizeLogPayload({ event: "outbound_transport_misconfigured", jobId, error }));
  }
  const envelope = await openEnvelope(keyring, job);

  let state = jobRowToBendDeliveryStatus(job);
  if (job.status === "processing" || job.send_attempted_at !== null) {
    // The last attempt crashed or ended in doubt. Only the same provider can recognise its
    // idempotency key; with any other (or none) the mail could go out twice, so fail closed.
    const attemptedProvider = job.last_error?.startsWith(SENDING_MARKER)
      ? job.last_error.slice(SENDING_MARKER.length)
      : envelope?.attemptedProvider;
    const sameProvider = (attemptedProvider ?? transport?.id) === transport?.id;
    const attemptsUsed = job.attempts + (job.status === "processing" ? 1 : 0);
    const expired = stepMailDelivery(
      { status: "leased", gen: job.generation, sendAttempted: job.send_attempted_at !== null },
      {
        type: "lease_expired",
        provider:
          transport?.supportsIdempotencyKey && sameProvider ? "idempotent" : "non_idempotent",
        retriesLeft: attemptsUsed < OUTBOUND_MAX_ATTEMPTS && isWithinRetryWindow(job, nowMs),
      },
    );
    state = expired.next;
  }
  if (state.status === "send_uncertain") {
    return failUnstarted(
      unclaimed,
      "delivery_uncertain",
      "delivery_uncertain",
      "send_already_attempted",
    );
  }
  if (state.status === "failed_terminal") {
    return failUnstarted(unclaimed, "failed_terminal", state.reason);
  }
  if (!transport) {
    return failUnstarted(unclaimed, "failed_terminal", transportCode);
  }
  if (!envelope) {
    return failUnstarted(unclaimed, "failed_terminal", "invalid_envelope");
  }

  // Claim the lease and look up suppressions across active + retired blind index keys in one trip.
  // A provider with idempotency keys needs no separate barrier: the attempt is marked right here.
  const leaseUntil = nowMs + OUTBOUND_LEASE_MS;
  const [claimRes, suppressionRes] = await d1.batch([
    d1
      .prepare(
        `UPDATE outbound_mail_jobs
         SET status = 'processing',
             lease_until = ?,
             first_attempt_at = COALESCE(first_attempt_at, ?),
             send_attempted_at = COALESCE(?, send_attempted_at),
             last_error = ?,
             updated_at = ?
         WHERE id = ?
           AND generation = ?
           AND terminal_reason IS NULL
           AND (status IN ('pending', 'failed') OR (status = 'processing' AND lease_until <= ?))`,
      )
      .bind(
        leaseUntil,
        nowMs,
        transport.supportsIdempotencyKey ? nowMs : null,
        `${SENDING_MARKER}${transport.id}`,
        nowMs,
        job.id,
        job.generation,
        nowMs,
      ),
    d1
      .prepare(
        `SELECT reason FROM mail_suppressions
         WHERE organization_id = ?
           AND address_blind_idx IN (SELECT value FROM json_each(?))`,
      )
      .bind(
        job.organization_id,
        JSON.stringify(
          await computeMailSuppressionBlindIndexCandidates(
            keyring,
            job.organization_id,
            envelope.to,
          ),
        ),
      ),
  ]);
  if (!claimRes || getChangedRowCount(claimRes) !== 1) {
    return leasedByOther(jobId);
  }

  const suppressions = batchRows<{ reason: string }>(suppressionRes);
  const isComplained = suppressions.some((row) => row.reason === "complained");
  const acquired = stepMailDelivery(state, {
    type: "acquire_and_precheck",
    reqGen: job.generation,
    isComplained,
    isSuppressed: !isComplained && suppressions.length > 0,
    wantsCsat: envelope.includeCsatPrompt === true || envelope.wantsCsat === true,
  });
  if (acquired.next.status === "failed_terminal") {
    return recordFailure(
      { ...unclaimed, leaseUntil },
      {
        outcome: "suppressed",
        code: acquired.next.reason,
        terminalReason: acquired.next.reason,
        countAttempt: false,
        keepSendAttempt: job.send_attempted_at !== null,
        afterSend: false,
      },
    );
  }

  const run: SendRun = {
    ...{ env, d1, keyring, job, nowMs, leaseUntil, transport, envelope, snapshot },
    ticketId: envelope.ticketId ?? snapshot.meta?.ticket_id,
    wantsCsat: acquired.effect.type === "claim_csat_and_dispatch",
  };
  let sent: PreparedMessage | null = null;
  let committed: Awaited<ReturnType<typeof commitSent>>;
  try {
    const prepared = await prepareMessage(run);
    if (!transport.supportsIdempotencyKey && !(await passSendBarrier(run))) {
      return leasedByOther(jobId);
    }
    sent = prepared;
    const { providerMessageId } = await transport.send(prepared.message, {
      idempotencyKey: job.idempotency_key,
      organizationId: job.organization_id,
    });
    committed = await commitSent(run, prepared.message, providerMessageId);
  } catch (err: unknown) {
    return handleAttemptError(run, sent, err);
  }

  if (sent.hasSurvey && run.ticketId) {
    await stampSurvey(run, run.ticketId);
  }
  await applyPendingDeliveryEvents(d1, keyring, committed.pendingEvents, nowMs);
  return committed.result;
}

/**
 * Marks the one allowed attempt of a provider without idempotency keys. Only the worker that still
 * holds the lease passes; whoever finds the mark later treats the delivery as uncertain.
 */
async function passSendBarrier({ d1, job, nowMs, leaseUntil }: SendRun): Promise<boolean> {
  const marked = await d1
    .prepare(
      `UPDATE outbound_mail_jobs
       SET send_attempted_at = ?, updated_at = ?
       WHERE id = ?
         AND generation = ?
         AND status = 'processing'
         AND lease_until = ?
         AND send_attempted_at IS NULL`,
    )
    .bind(nowMs, nowMs, job.id, job.generation, leaseUntil)
    .run();
  return getChangedRowCount(marked) === 1;
}
