// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import type { Email as ParsedPostalEmail, Header as PostalHeader } from "postal-mime";
import {
  classifyInboundMail,
  extractPlainText,
  processInboundChunk,
  triggersReopen,
  type AutoSubmittedHeader,
  type InboundMailSignals,
  type PrecedenceHeader,
} from "../core";
import {
  computeBlindIndex,
  computeBlindIndexCandidates,
  createKeyring,
  deriveR2SsecKey,
  encryptField,
  indexSearchContent,
  isR2SsecEnabled,
  resolveSearchEncryptionMode,
  utf8Encode,
  verifyReplyToTag,
  type Keyring,
} from "../crypto";
import { getChangedRowCount } from "../db/d1-helpers";
import type { Env } from "../env";
import { loadSelfHosts, type RequestWaitUntil } from "../middleware";
import { sanitizeLogPayload } from "../security";
import {
  applyAutomations,
  attemptWebhookDelivery,
  buildActivityLogStatement,
  computeStatusTimestamps,
  refreshTicketTargets,
  WEBHOOK_DELIVERY_LEASE_MS,
  type WebhookDeliveryRow,
  type WebhookEndpointRow,
} from "../services/primitives";
import { generateId, ID_PREFIXES } from "../shared/ids";
import type { TicketPriority, TicketStatus } from "../shared/types";
import { PLAIN_R2_ENC_VERSION } from "./outbound";
import {
  canonicalizeRecipientAddress,
  computeMailRetryBackoffMs,
  extractSubjectTicketNumber,
  isSafeInboundAttachment,
  MAX_HEADER_REFERENCES,
  normalizeMessageId,
  parseMessageIdList,
  parseSignedReplyPlusTag,
  readStreamWithLimit,
  sanitizeAttachmentFilename,
  sha256Hex,
} from "./utils";

export const INBOUND_MAX_RAW_BYTES = 25 * 1024 * 1024; // 25 MiB Cloudflare Email Routing cap
export const INBOUND_MAX_ATTACHMENT_BYTES = 15 * 1024 * 1024; // 15 MiB per file
export const INBOUND_ATTACHMENT_CHUNK_SIZE = 5;
export const INBOUND_MAX_ATTEMPTS = 6;
export const INBOUND_LEASE_MS = 60_000;
export const INBOUND_MIME_MAX_HEADERS_SIZE = 256 * 1024;
export const INBOUND_MIME_MAX_NESTING_DEPTH = 20;
const CHUNK1_POST_STEPS_PENDING_CURSOR = -1;
const MAX_PLAIN_BODY_CHARS = 100_000;
const MAX_SUBJECT_CHARS = 500;
const MAX_PREVIEW_CHARS = 240;

export interface HandleInboundEmailResult {
  readonly accepted: boolean;
  readonly eventId?: string;
  readonly stagingObjectKey?: string;
  readonly rejectReason?: string;
}

export type HandleInboundEmailEnv = Pick<Env, "DB" | "ATTACHMENTS" | "INBOUND_MAIL_QUEUE"> &
  Partial<Pick<Env, "R2_SSEC_ENABLED" | "AUTH_SECRET" | "ENCRYPTION_KEYS">>;

export type InboundWorkerEnv = Pick<
  Env,
  "DB" | "ATTACHMENTS" | "INBOUND_MAIL_QUEUE" | "SEARCH_ENCRYPTION_MODE" | "R2_SSEC_ENABLED"
> &
  Partial<
    Pick<
      Env,
      "APP_URL" | "APP_ENV" | "ADDITIONAL_SELF_HOSTS" | "ALLOW_LOCAL_WEBHOOKS" | "SYSTEM_MAIL_FROM"
    >
  >;

export interface ProcessInboundMailEventOptions {
  readonly nowMs?: number;
  readonly selfHosts?: ReadonlySet<string> | readonly string[];
  readonly waitUntil?: RequestWaitUntil;
  readonly fetchFn?: typeof fetch;
  readonly dohFetchFn?: typeof fetch;
  readonly allowTestDomains?: boolean;
}

export interface ProcessInboundMailEventResult {
  readonly eventId: string;
  readonly outcome:
    | "completed"
    | "chunk_paused"
    | "suppressed"
    | "duplicate"
    | "retry_scheduled"
    | "failed_terminal"
    | "not_found"
    | "already_completed"
    | "already_suppressed"
    | "already_terminal"
    | "leased_by_other";
  readonly ticketId?: string;
  readonly messageId?: string;
  readonly isNewTicket?: boolean;
  readonly attachmentCursor?: number;
  readonly totalAttachments?: number;
  readonly emittedChunk1SideEffects?: boolean;
  readonly terminalReason?: string;
}

interface ActiveInboxRow {
  readonly id: string;
  readonly organization_id: string;
  readonly email_address: string;
}

interface InboundEventDbRow {
  readonly id: string;
  readonly inbox_id: string | null;
  readonly organization_id: string;
  readonly staging_object_key: string;
  readonly provider_message_id: string | null;
  readonly envelope_from: string | null;
  readonly envelope_to: string;
  readonly status: string;
  readonly message_id: string | null;
  readonly attachment_cursor: number;
  readonly attempts: number;
  readonly lease_until: number;
  readonly dispatch_until: number;
  readonly next_attempt_at: number;
  readonly generation: number;
  readonly terminal_reason: string | null;
  readonly last_error: string | null;
}

interface TicketDbRow {
  readonly id: string;
  readonly organization_id: string;
  readonly number: number;
  readonly customer_id: string;
  readonly inbox_id: string | null;
  readonly subject: string;
  readonly status: string;
  readonly priority: string;
  readonly assigned_user_id: string | null;
  readonly assigned_team_id: string | null;
  readonly created_at: number;
  readonly resolved_at: number | null;
  readonly closed_at: number | null;
  readonly waiting_since: number | null;
  readonly snoozed_until: number | null;
  readonly snooze_started_at: number | null;
  readonly snoozed_total_ms: number;
  readonly first_response_at: number | null;
  readonly first_response_due_at: number | null;
  readonly resolution_due_at: number | null;
  readonly next_sla_due_at: number | null;
  readonly sla_breach_notified_at: number | null;
  readonly version: number;
}

interface PreparedWebhookBatchEntry {
  readonly statement: D1PreparedStatement;
  readonly delivery: WebhookDeliveryRow;
  readonly endpoint: WebhookEndpointRow;
}

function parseEndpointEvents(raw: string): string[] {
  try {
    const parsed: unknown = JSON.parse(raw);
    if (!Array.isArray(parsed)) {
      return [];
    }
    return parsed.filter((e): e is string => typeof e === "string");
  } catch {
    return [];
  }
}

async function prepareAtomicWebhookDeliveryStatements(
  d1: D1Database,
  keyring: Keyring,
  organizationId: string,
  eventName: string,
  payload: Record<string, unknown>,
  nowMs: number,
): Promise<PreparedWebhookBatchEntry[]> {
  const endpointsRes = await d1
    .prepare(
      `SELECT id, organization_id, kind, url, secret, config, enc_key_version, events,
              enabled, failure_count, disabled_at
       FROM webhook_endpoints
       WHERE organization_id = ?
         AND enabled = 1
         AND disabled_at IS NULL
       LIMIT 20`,
    )
    .bind(organizationId)
    .all<WebhookEndpointRow>();

  const matching = endpointsRes.results.filter((ep) =>
    parseEndpointEvents(ep.events).includes(eventName),
  );
  if (matching.length === 0) {
    return [];
  }

  const prepared: PreparedWebhookBatchEntry[] = [];
  for (const endpoint of matching) {
    const deliveryId = generateId(ID_PREFIXES.webhookDelivery);
    const envelopeJson = JSON.stringify({
      id: deliveryId,
      event: eventName,
      organizationId,
      createdAt: nowMs,
      data: payload,
    });
    const encryptedPayload = await encryptField(
      keyring,
      {
        organizationId,
        tableName: "webhook_deliveries",
        rowId: deliveryId,
        columnName: "payload",
      },
      envelopeJson,
    );

    const statement = d1
      .prepare(
        `INSERT INTO webhook_deliveries (
           id, organization_id, endpoint_id, event, payload, enc_key_version,
           status, attempts, lease_until, next_attempt_at, response_code, last_error,
           created_at, updated_at
         ) VALUES (?, ?, ?, ?, ?, ?, 'pending', 0, 0, ?, NULL, NULL, ?, ?)`,
      )
      .bind(
        deliveryId,
        organizationId,
        endpoint.id,
        eventName,
        encryptedPayload,
        keyring.activeKeyId,
        nowMs,
        nowMs,
        nowMs,
      );

    prepared.push({
      statement,
      endpoint,
      delivery: {
        id: deliveryId,
        organization_id: organizationId,
        endpoint_id: endpoint.id,
        event: eventName,
        payload: encryptedPayload,
        enc_key_version: keyring.activeKeyId,
        status: "pending",
        attempts: 0,
        lease_until: 0,
        next_attempt_at: nowMs,
      },
    });
  }

  return prepared;
}

async function schedulePreparedWebhooksViaWaitUntil(
  d1: D1Database,
  keyring: Keyring,
  env: InboundWorkerEnv,
  organizationId: string,
  entries: readonly PreparedWebhookBatchEntry[],
  selfHosts: ReadonlySet<string> | readonly string[],
  waitUntil: RequestWaitUntil | undefined,
  opts: ProcessInboundMailEventOptions,
  nowMs: number,
): Promise<void> {
  if (!waitUntil || entries.length === 0) {
    return;
  }

  const leaseUntil = nowMs + WEBHOOK_DELIVERY_LEASE_MS;
  const leaseStatements = entries.map((item) =>
    d1
      .prepare(
        `UPDATE webhook_deliveries
         SET status = 'processing', lease_until = ?, updated_at = ?
         WHERE id = ? AND organization_id = ? AND status = 'pending'`,
      )
      .bind(leaseUntil, nowMs, item.delivery.id, organizationId),
  );
  const leaseResults = await d1.batch(leaseStatements);

  const leasedItems = entries.filter((_, idx) => {
    const res = leaseResults[idx];
    return res !== undefined && getChangedRowCount(res) === 1;
  });

  if (leasedItems.length === 0) {
    return;
  }

  waitUntil(
    Promise.allSettled(
      leasedItems.map((item) =>
        attemptWebhookDelivery(d1, keyring, env, {
          deliveryId: item.delivery.id,
          organizationId,
          selfHosts,
          fetchFn: opts.fetchFn,
          dohFetchFn: opts.dohFetchFn,
          allowTestDomains: opts.allowTestDomains,
          nowMs,
          preloadedDelivery: {
            ...item.delivery,
            status: "processing",
            lease_until: leaseUntil,
          },
          preloadedEndpoint: item.endpoint,
        }),
      ),
    ),
  );
}

/**
 * Reads a staged `_mail-staging/<eventId>.eml` object from R2:
 * - Tries SSE-C decryption with `keyring.activeKeyId` first, then any `retiredKeyIds()`.
 * - Falls back to unencrypted read ONLY when SSE-C reads did not succeed (objects staged
 *   with `R2_SSEC_ENABLED="false"`).
 */
async function readStagedEmailObject(
  bucket: R2Bucket,
  stagingObjectKey: string,
  keyring: Keyring,
  organizationId: string,
): Promise<R2ObjectBody | null> {
  const orderedKeyIds = [keyring.activeKeyId, ...keyring.retiredKeyIds()];
  for (const keyId of orderedKeyIds) {
    try {
      const ssecKey = await deriveR2SsecKey(keyring, keyId, organizationId);
      const obj = await bucket.get(stagingObjectKey, { ssecKey: ssecKey.buffer });
      if (obj !== null) {
        return obj;
      }
    } catch {
      // Mismatched SSE-C key or unencrypted object — try next key / plaintext fallback
    }
  }

  try {
    return await bucket.get(stagingObjectKey);
  } catch {
    return null;
  }
}

/**
 * Cloudflare Email Routing `email()` handler entry:
 * 1. Rejects messages exceeding 25 MiB (`rawSize`) or targeting unknown/disabled inboxes.
 * 2. Registers a durable `inbound_mail_events` row BEFORE streaming raw MIME to R2 `_mail-staging/<eventId>.eml`.
 * 3. When `R2_SSEC_ENABLED` is enabled (default), encrypts staged `_mail-staging/<eventId>.eml` at rest
 *    with `deriveR2SsecKey(keyring, keyring.activeKeyId, inbox.organization_id)` (M8).
 * 4. On R2 staging failure, persists `status = 'failed', terminal_reason = 'staging_failed'` BEFORE rethrowing
 *    so cron dispatch never enters a 6-attempt retry storm against a missing object.
 * 5. Marks `status = 'staged'` and enqueues `{ eventId, generation: 1 }` onto `INBOUND_MAIL_QUEUE`.
 */
export async function handleInboundEmail(
  message: ForwardableEmailMessage,
  env: HandleInboundEmailEnv,
  _ctx: ExecutionContext,
  opts: { readonly nowMs?: number; readonly keyring?: Keyring } = {},
): Promise<HandleInboundEmailResult> {
  if (typeof message.rawSize === "number" && message.rawSize > INBOUND_MAX_RAW_BYTES) {
    const reason = "Message exceeds 25 MiB size limit.";
    message.setReject(reason);
    return { accepted: false, rejectReason: reason };
  }

  const canonicalTo = canonicalizeRecipientAddress(message.to);
  if (!canonicalTo) {
    const reason = "Invalid recipient address.";
    message.setReject(reason);
    return { accepted: false, rejectReason: reason };
  }

  const inbox = await env.DB.prepare(
    `SELECT id, organization_id, email_address
     FROM inboxes
     WHERE lower(email_address) = ?
       AND disabled_at IS NULL
     LIMIT 1`,
  )
    .bind(canonicalTo.bare)
    .first<ActiveInboxRow>();

  if (!inbox) {
    const reason = "No active inbox configured for recipient.";
    message.setReject(reason);
    return { accepted: false, rejectReason: reason };
  }

  const nowMs = opts.nowMs ?? Date.now();
  const eventId = generateId(ID_PREFIXES.inboundMailEvent);
  const stagingObjectKey = `_mail-staging/${eventId}.eml`;
  const envelopeFrom = typeof message.from === "string" ? message.from.trim() : "";

  // Register durable ledger row BEFORE streaming bytes to R2 (Spec 01 §3.3)
  await env.DB.prepare(
    `INSERT INTO inbound_mail_events (
       id, inbox_id, organization_id, staging_object_key, provider_message_id,
       envelope_from, envelope_to, status, message_id, attachment_cursor,
       attempts, lease_until, dispatch_until, next_attempt_at, generation,
       terminal_reason, last_error, completed_at, created_at, updated_at
     ) VALUES (?, ?, ?, ?, NULL, ?, ?, 'processing', NULL, 0, 0, ?, 0, ?, 1, NULL, NULL, NULL, ?, ?)`,
  )
    .bind(
      eventId,
      inbox.id,
      inbox.organization_id,
      stagingObjectKey,
      envelopeFrom,
      canonicalTo.raw,
      nowMs + INBOUND_LEASE_MS,
      nowMs,
      nowMs,
      nowMs,
    )
    .run();

  try {
    const readRes = await readStreamWithLimit(message.raw, INBOUND_MAX_RAW_BYTES);
    if (readRes.exceeded) {
      await env.DB.prepare(
        `UPDATE inbound_mail_events
         SET status = 'failed',
             terminal_reason = 'staging_failed',
             lease_until = 0,
             last_error = 'message_too_large',
             envelope_from = NULL,
             updated_at = ?
         WHERE id = ?`,
      )
        .bind(nowMs, eventId)
        .run();
      const reason = "Message exceeds 25 MiB size limit.";
      message.setReject(reason);
      return { accepted: false, eventId, stagingObjectKey, rejectReason: reason };
    }

    // M8: Encrypt staged raw MIME at rest via R2 SSE-C whenever R2_SSEC_ENABLED is true!
    const ssecEnabled = isR2SsecEnabled(env.R2_SSEC_ENABLED);
    let stagingSsecKey: Uint8Array<ArrayBuffer> | null = null;
    if (ssecEnabled) {
      const keyring =
        opts.keyring ?? (env.AUTH_SECRET && env.ENCRYPTION_KEYS ? createKeyring(env) : null);
      if (keyring) {
        stagingSsecKey = await deriveR2SsecKey(keyring, keyring.activeKeyId, inbox.organization_id);
      }
    }

    await env.ATTACHMENTS.put(stagingObjectKey, readRes.bytes, {
      httpMetadata: { contentType: "message/rfc822" },
      ...(stagingSsecKey ? { ssecKey: stagingSsecKey.buffer } : {}),
    });
  } catch (err: unknown) {
    // Write terminal_reason = 'staging_failed' BEFORE rethrowing so cron ignores unstaged rows!
    await env.DB.prepare(
      `UPDATE inbound_mail_events
       SET status = 'failed',
           terminal_reason = 'staging_failed',
           lease_until = 0,
           last_error = 'staging_failed',
           updated_at = ?
       WHERE id = ?`,
    )
      .bind(nowMs, eventId)
      .run();

    console.error(
      sanitizeLogPayload({
        event: "inbound_mail_staging_failed",
        eventId,
        organizationId: inbox.organization_id,
        error: err,
      }),
    );
    throw err;
  }

  await env.DB.prepare(
    `UPDATE inbound_mail_events
     SET status = 'staged',
         lease_until = 0,
         next_attempt_at = ?,
         updated_at = ?
     WHERE id = ?`,
  )
    .bind(nowMs, nowMs, eventId)
    .run();

  try {
    await env.INBOUND_MAIL_QUEUE.send({ eventId, generation: 1 });
  } catch (err: unknown) {
    // Row is durably staged in D1; cron dispatch will recover if immediate queue publish fails.
    console.error(
      sanitizeLogPayload({
        event: "inbound_mail_enqueue_failed",
        eventId,
        organizationId: inbox.organization_id,
        error: err,
      }),
    );
  }

  return { accepted: true, eventId, stagingObjectKey };
}

function getHeaderValue(headers: readonly PostalHeader[], name: string): string | null {
  const target = name.toLowerCase();
  for (const h of headers) {
    if (h.key.toLowerCase() === target) {
      return h.value;
    }
  }
  return null;
}

function parseAutoSubmittedHeader(raw: string | null): AutoSubmittedHeader {
  if (!raw) {
    return "no";
  }
  const normalized = raw.split(";")[0]?.trim().toLowerCase() ?? "";
  if (normalized === "" || normalized === "no") {
    return "no";
  }
  if (normalized === "auto-replied") {
    return "auto_replied";
  }
  if (normalized === "auto-notified") {
    return "auto_notified";
  }
  return "auto_generated";
}

function parsePrecedenceHeader(raw: string | null): PrecedenceHeader {
  if (!raw) {
    return "normal";
  }
  const normalized = raw.trim().toLowerCase();
  if (normalized === "bulk") {
    return "bulk";
  }
  if (normalized === "junk") {
    return "junk";
  }
  if (normalized === "list") {
    return "list";
  }
  if (normalized === "auto_reply" || normalized === "auto-reply") {
    return "auto_reply";
  }
  return "normal";
}

function extractPrimaryMailbox(
  parsed: ParsedPostalEmail,
  fallbackEnvelopeFrom: string | null,
): { readonly email: string; readonly name: string } | null {
  if (parsed.from) {
    if (
      "address" in parsed.from &&
      typeof parsed.from.address === "string" &&
      parsed.from.address
    ) {
      const canonical = canonicalizeRecipientAddress(parsed.from.address);
      if (canonical) {
        return { email: canonical.raw, name: parsed.from.name?.trim() ?? "" };
      }
    } else if ("group" in parsed.from && Array.isArray(parsed.from.group)) {
      const first = parsed.from.group[0];
      if (first?.address) {
        const canonical = canonicalizeRecipientAddress(first.address);
        if (canonical) {
          return { email: canonical.raw, name: first.name?.trim() ?? "" };
        }
      }
    }
  }
  if (fallbackEnvelopeFrom) {
    const canonical = canonicalizeRecipientAddress(fallbackEnvelopeFrom);
    if (canonical) {
      return { email: canonical.raw, name: "" };
    }
  }
  return null;
}

function extractReplyToEmails(parsed: ParsedPostalEmail): string[] {
  const out: string[] = [];
  if (!parsed.replyTo) {
    return out;
  }
  for (const entry of parsed.replyTo) {
    if ("address" in entry && typeof entry.address === "string") {
      const canonical = canonicalizeRecipientAddress(entry.address);
      if (canonical) {
        out.push(canonical.raw);
      }
    } else if ("group" in entry && Array.isArray(entry.group)) {
      for (const m of entry.group) {
        const canonical = canonicalizeRecipientAddress(m.address);
        if (canonical) {
          out.push(canonical.raw);
        }
      }
    }
  }
  return out;
}

function isSystemBounceSender(email: string | null): boolean {
  if (!email) {
    return false;
  }
  const canonical = canonicalizeRecipientAddress(email);
  if (!canonical) {
    return false;
  }
  return canonical.bareLocalPart === "mailer-daemon" || canonical.bareLocalPart === "postmaster";
}

function buildInboundSignals(
  parsed: ParsedPostalEmail,
  envelopeFrom: string | null,
  fromEmail: string | null,
  ownInboxAddresses: ReadonlySet<string>,
  existingTicketClosed: boolean,
): InboundMailSignals {
  const returnPathHeader = (
    parsed.returnPath ??
    getHeaderValue(parsed.headers, "return-path") ??
    ""
  ).trim();
  const returnPathNull = envelopeFrom === "" || envelopeFrom === "<>" || returnPathHeader === "<>";

  const contentType = (getHeaderValue(parsed.headers, "content-type") ?? "").toLowerCase();
  const isMultipartReport = contentType.includes("multipart/report");

  const xAutoSuppress = (getHeaderValue(parsed.headers, "x-auto-response-suppress") ?? "").trim();
  const xAutoreply = (getHeaderValue(parsed.headers, "x-autoreply") ?? "").trim().toLowerCase();
  const xAutoResponseSuppress =
    xAutoSuppress.length > 0 || xAutoreply === "yes" || xAutoreply === "true";

  const hasListId = (getHeaderValue(parsed.headers, "list-id") ?? "").trim().length > 0;

  const envFromCanonical = canonicalizeRecipientAddress(envelopeFrom);
  const fromCanonical = canonicalizeRecipientAddress(fromEmail);
  const senderIsOwnInbox =
    (envFromCanonical !== null && ownInboxAddresses.has(envFromCanonical.bare)) ||
    (fromCanonical !== null && ownInboxAddresses.has(fromCanonical.bare));

  return {
    autoSubmitted: parseAutoSubmittedHeader(getHeaderValue(parsed.headers, "auto-submitted")),
    precedence: parsePrecedenceHeader(getHeaderValue(parsed.headers, "precedence")),
    returnPathNull,
    isMultipartReport,
    isMailerDaemon: isSystemBounceSender(fromEmail) || isSystemBounceSender(envelopeFrom),
    senderIsOwnInbox,
    xAutoResponseSuppress,
    hasListId,
    existingTicketClosed,
  };
}

async function lookupCustomerIdByEmail(
  d1: D1Database,
  keyring: Keyring,
  organizationId: string,
  email: string,
): Promise<string | null> {
  const candidates = await computeBlindIndexCandidates(keyring, {
    organizationId,
    tableName: "customer_identities",
    columnName: "address",
    value: email,
  });
  const placeholders = candidates.map(() => "?").join(", ");
  const row = await d1
    .prepare(
      `SELECT customer_id
       FROM customer_identities
       WHERE organization_id = ?
         AND address_blind_idx IN (${placeholders})
       LIMIT 1`,
    )
    .bind(organizationId, ...candidates)
    .first<{ customer_id: string }>();

  return row?.customer_id ?? null;
}

async function findOrCreateCustomerByEmail(
  d1: D1Database,
  keyring: Keyring,
  organizationId: string,
  email: string,
  displayName: string,
  searchMode: string | undefined,
  nowMs: number,
): Promise<string> {
  const existingId = await lookupCustomerIdByEmail(d1, keyring, organizationId, email);
  if (existingId) {
    return existingId;
  }

  // Also check customers.primary_email_blind_idx across active + retired keys
  const primaryCandidates = await computeBlindIndexCandidates(keyring, {
    organizationId,
    tableName: "customers",
    columnName: "email",
    value: email,
  });
  const primaryPlaceholders = primaryCandidates.map(() => "?").join(", ");
  const existingCustomer = await d1
    .prepare(
      `SELECT id
       FROM customers
       WHERE organization_id = ?
         AND primary_email_blind_idx IN (${primaryPlaceholders})
       LIMIT 1`,
    )
    .bind(organizationId, ...primaryCandidates)
    .first<{ id: string }>();

  if (existingCustomer) {
    return existingCustomer.id;
  }

  const canonical = canonicalizeRecipientAddress(email);
  const normalizedEmail = canonical ? canonical.raw : email.trim().toLowerCase();
  const safeName =
    displayName.trim().length > 0
      ? displayName.trim().slice(0, 200)
      : (canonical?.bareLocalPart ?? normalizedEmail.split("@")[0] ?? "Customer");

  const customerId = generateId(ID_PREFIXES.customer);
  const identityId = generateId(ID_PREFIXES.customerIdentity);

  const [encName, encEmail, encIdentityAddr, primaryBlindIdx, identityBlindIdx] = await Promise.all(
    [
      encryptField(
        keyring,
        { organizationId, tableName: "customers", rowId: customerId, columnName: "name" },
        safeName,
      ),
      encryptField(
        keyring,
        { organizationId, tableName: "customers", rowId: customerId, columnName: "email" },
        normalizedEmail,
      ),
      encryptField(
        keyring,
        {
          organizationId,
          tableName: "customer_identities",
          rowId: identityId,
          columnName: "address",
        },
        normalizedEmail,
      ),
      computeBlindIndex(keyring, {
        organizationId,
        tableName: "customers",
        columnName: "email",
        value: normalizedEmail,
      }),
      computeBlindIndex(keyring, {
        organizationId,
        tableName: "customer_identities",
        columnName: "address",
        value: normalizedEmail,
      }),
    ],
  );

  const resolvedSearchMode = resolveSearchEncryptionMode(searchMode);
  const normalizedSearch =
    resolvedSearchMode === "plaintext_fts" ? `${safeName} ${normalizedEmail}`.toLowerCase() : "";

  // Race-safe INSERT ... ON CONFLICT DO NOTHING + re-select (Spec 01 §3.3)
  await d1
    .prepare(
      `INSERT INTO customers (
         id, organization_id, name, email, primary_email_blind_idx, company, phone, notes,
         normalized_search, enc_key_version, last_contacted_at, created_at, updated_at
       ) VALUES (?, ?, ?, ?, ?, NULL, NULL, NULL, ?, ?, ?, ?, ?)
       ON CONFLICT(organization_id, primary_email_blind_idx) DO NOTHING`,
    )
    .bind(
      customerId,
      organizationId,
      encName,
      encEmail,
      primaryBlindIdx,
      normalizedSearch,
      keyring.activeKeyId,
      nowMs,
      nowMs,
      nowMs,
    )
    .run();

  const resolvedCustomer = await d1
    .prepare(
      `SELECT id
       FROM customers
       WHERE organization_id = ? AND primary_email_blind_idx = ?
       LIMIT 1`,
    )
    .bind(organizationId, primaryBlindIdx)
    .first<{ id: string }>();

  const finalCustomerId = resolvedCustomer?.id ?? customerId;

  await d1
    .prepare(
      `INSERT INTO customer_identities (
         id, organization_id, customer_id, kind, address, address_blind_idx,
         is_primary, source, enc_key_version, created_at, updated_at
       ) VALUES (?, ?, ?, 'email', ?, ?, 1, 'inbound_from', ?, ?, ?)
       ON CONFLICT(organization_id, address_blind_idx) DO NOTHING`,
    )
    .bind(
      identityId,
      organizationId,
      finalCustomerId,
      encIdentityAddr,
      identityBlindIdx,
      keyring.activeKeyId,
      nowMs,
      nowMs,
    )
    .run();

  const resolvedIdentity = await lookupCustomerIdByEmail(
    d1,
    keyring,
    organizationId,
    normalizedEmail,
  );
  return resolvedIdentity ?? finalCustomerId;
}

async function loadTicketRowById(
  d1: D1Database,
  organizationId: string,
  ticketId: string,
): Promise<TicketDbRow | null> {
  return d1
    .prepare(
      `SELECT id, organization_id, number, customer_id, inbox_id, subject, status, priority,
              assigned_user_id, assigned_team_id, created_at, resolved_at, closed_at,
              waiting_since, snoozed_until, snooze_started_at, snoozed_total_ms,
              first_response_at, first_response_due_at, resolution_due_at, next_sla_due_at,
              sla_breach_notified_at, version
       FROM tickets
       WHERE organization_id = ? AND id = ?
       LIMIT 1`,
    )
    .bind(organizationId, ticketId)
    .first<TicketDbRow>();
}

async function resolveThreadedTicket(
  d1: D1Database,
  keyring: Keyring,
  organizationId: string,
  envelopeTo: string,
  parsed: ParsedPostalEmail,
  fromCustomerId: string | null,
  replyToCustomerIds: readonly string[],
): Promise<TicketDbRow | null> {
  // Tier 1: In-Reply-To / References matching messages.rfc_message_id or messages.provider_message_id
  // M3: Strictly bind Tier-1 threading to an existing customer identity of the matched ticket!
  // Unknown senders carrying only an In-Reply-To header MUST NOT append to another customer's ticket.
  const inReplyToIds = parseMessageIdList(parsed.inReplyTo);
  const referenceIds = parseMessageIdList(parsed.references);
  const combinedRefs: string[] = [];
  const seenRefs = new Set<string>();
  for (const id of inReplyToIds) {
    if (!seenRefs.has(id) && combinedRefs.length < MAX_HEADER_REFERENCES) {
      seenRefs.add(id);
      combinedRefs.push(id);
    }
  }
  for (
    let i = referenceIds.length - 1;
    i >= 0 && combinedRefs.length < MAX_HEADER_REFERENCES;
    i -= 1
  ) {
    const id = referenceIds[i]!;
    if (!seenRefs.has(id)) {
      seenRefs.add(id);
      combinedRefs.push(id);
    }
  }

  const allowedCustomerIds = new Set<string>();
  if (fromCustomerId) {
    allowedCustomerIds.add(fromCustomerId);
  }
  for (const cid of replyToCustomerIds) {
    allowedCustomerIds.add(cid);
  }

  if (combinedRefs.length > 0 && allowedCustomerIds.size > 0) {
    const placeholders = combinedRefs.map(() => "?").join(", ");
    const matchedMsg = await d1
      .prepare(
        `SELECT m.ticket_id, t.customer_id
         FROM messages m
         INNER JOIN tickets t ON t.id = m.ticket_id AND t.organization_id = m.organization_id
         WHERE m.organization_id = ?
           AND (m.rfc_message_id IN (${placeholders}) OR m.provider_message_id IN (${placeholders}))
         ORDER BY m.created_at DESC
         LIMIT 5`,
      )
      .bind(organizationId, ...combinedRefs, ...combinedRefs)
      .all<{ ticket_id: string; customer_id: string }>();

    for (const row of matchedMsg.results) {
      if (allowedCustomerIds.has(row.customer_id)) {
        const ticket = await loadTicketRowById(d1, organizationId, row.ticket_id);
        if (ticket) {
          return ticket;
        }
      }
    }
  }

  // Tier 2: Signed Reply-To plus-address tag (`support+t<num>.<sig>@domain`) verified via verifyReplyToTag
  // Cryptographically authorizes alias/forwarding replies without exposing other tickets.
  const canonicalTo = canonicalizeRecipientAddress(envelopeTo);
  const parsedTag = parseSignedReplyPlusTag(canonicalTo?.plusTag);
  if (parsedTag) {
    const candidateTicket = await d1
      .prepare(
        `SELECT id, organization_id, number, customer_id, inbox_id, subject, status, priority,
                assigned_user_id, assigned_team_id, created_at, resolved_at, closed_at,
                waiting_since, snoozed_until, snooze_started_at, snoozed_total_ms,
                first_response_at, first_response_due_at, resolution_due_at, next_sla_due_at,
                sla_breach_notified_at, version
         FROM tickets
         WHERE organization_id = ? AND number = ?
         LIMIT 1`,
      )
      .bind(organizationId, parsedTag.ticketNumber)
      .first<TicketDbRow>();

    if (candidateTicket) {
      const sigOk = await verifyReplyToTag(
        keyring,
        organizationId,
        candidateTicket.id,
        parsedTag.signature,
      );
      if (sigOk) {
        return candidateTicket;
      }
    }
  }

  // Tier 3: `[#<num>]` subject tag strictly restricted to verified `fromCustomerId` (ignoring Reply-To)
  if (fromCustomerId) {
    const subjectTicketNum = extractSubjectTicketNumber(parsed.subject);
    if (subjectTicketNum !== null) {
      const subjectTicket = await d1
        .prepare(
          `SELECT id, organization_id, number, customer_id, inbox_id, subject, status, priority,
                  assigned_user_id, assigned_team_id, created_at, resolved_at, closed_at,
                  waiting_since, snoozed_until, snooze_started_at, snoozed_total_ms,
                  first_response_at, first_response_due_at, resolution_due_at, next_sla_due_at,
                  sla_breach_notified_at, version
           FROM tickets
           WHERE organization_id = ? AND number = ? AND customer_id = ?
           LIMIT 1`,
        )
        .bind(organizationId, subjectTicketNum, fromCustomerId)
        .first<TicketDbRow>();

      if (subjectTicket) {
        return subjectTicket;
      }
    }
  }

  return null;
}

async function upsertTicketFtsIndex(
  d1: D1Database,
  keyring: Keyring,
  searchMode: string | undefined,
  organizationId: string,
  ticketId: string,
  texts: readonly string[],
): Promise<void> {
  const mode = resolveSearchEncryptionMode(searchMode);
  await d1
    .prepare(
      `INSERT INTO ticket_search_rowid_map (organization_id, ticket_id)
       VALUES (?, ?)
       ON CONFLICT(organization_id, ticket_id) DO NOTHING`,
    )
    .bind(organizationId, ticketId)
    .run();

  const mapRow = await d1
    .prepare(
      `SELECT row_id FROM ticket_search_rowid_map
       WHERE organization_id = ? AND ticket_id = ?
       LIMIT 1`,
    )
    .bind(organizationId, ticketId)
    .first<{ row_id: number }>();

  if (!mapRow) {
    return;
  }

  const indexedContent = await indexSearchContent(keyring, mode, organizationId, texts);

  await d1.batch([
    d1.prepare("DELETE FROM ticket_search_fts WHERE rowid = ?").bind(mapRow.row_id),
    ...(indexedContent.length > 0
      ? [
          d1
            .prepare(
              `INSERT INTO ticket_search_fts (rowid, organization_id, ticket_id, content)
               VALUES (?, ?, ?, ?)`,
            )
            .bind(mapRow.row_id, organizationId, ticketId, indexedContent),
        ]
      : []),
  ]);
}

function normalizePostalAttachmentBytes(
  content: ArrayBuffer | Uint8Array | string,
): Uint8Array<ArrayBuffer> {
  if (content instanceof Uint8Array) {
    const out = new Uint8Array(new ArrayBuffer(content.byteLength));
    out.set(content);
    return out;
  }
  if (content instanceof ArrayBuffer) {
    const out = new Uint8Array(new ArrayBuffer(content.byteLength));
    out.set(new Uint8Array(content));
    return out;
  }
  return utf8Encode(content);
}

function extractBodyAndSubject(parsed: ParsedPostalEmail): {
  readonly bodyText: string;
  readonly subjectPlain: string;
  readonly previewPlain: string;
} {
  const rawPlainText =
    typeof parsed.text === "string" && parsed.text.trim().length > 0
      ? parsed.text.trim().slice(0, MAX_PLAIN_BODY_CHARS)
      : typeof parsed.html === "string" && parsed.html.trim().length > 0
        ? extractPlainText(parsed.html)
        : "";
  const bodyText = rawPlainText.length > 0 ? rawPlainText : "(Empty message)";
  const subjectPlain = (parsed.subject?.trim() || "(No subject)").slice(0, MAX_SUBJECT_CHARS);
  const previewPlain = bodyText.replace(/\s+/g, " ").trim().slice(0, MAX_PREVIEW_CHARS);
  return { bodyText, subjectPlain, previewPlain };
}

/**
 * Processes a staged `inbound_mail_events` record:
 * - Reads R2 `_mail-staging/<eventId>.eml` trying SSE-C keys (`activeKeyId` then retired) before unencrypted fallback (M8).
 * - Lazy-imports `postal-mime` (`maxHeadersSize: 256 KiB`, `maxNestingDepth: 20`).
 * - Classifies RFC 3834 auto-responders/bounces & self-inbox loops via Bend 2 `classifyInboundMail`.
 * - Runs 3-tier tenant-safe threading (Tier 1 strictly bound to customer's blind-indexed identities per M3).
 * - B2 Atomic & Retry-Safe Chunk-1 Gate:
 *   - Persists ticket + message + customer update + assignee notification + `activity_logs` + FLE `webhook_deliveries`
 *     + `inbound_mail_events(message_id, attachment_cursor = -1)` inside ONE atomic `d1.batch()`.
 *   - While `attachment_cursor < 0` (including on retries after transient post-batch failures), runs idempotent
 *     FTS5 search index upsert, `refreshTicketTargets`, `applyAutomations` (deduped via `automation_runs`),
 *     and optional `waitUntil` webhook dispatch, then atomically flips `attachment_cursor = 0`.
 * - Streams inbound attachments in 5-attachment chunks to R2 `<orgId>/mail/<eventId>/<idx>` (<= 15 MiB, SSE-C
 *   with `enc_key_version = ssecEnabled ? activeKeyId : "plain"` per M8), cleans up staging, and sets `envelope_from = NULL`.
 */
export async function processInboundMailEvent(
  env: InboundWorkerEnv,
  d1: D1Database,
  keyring: Keyring,
  eventId: string,
  opts: ProcessInboundMailEventOptions = {},
): Promise<ProcessInboundMailEventResult> {
  const nowMs = opts.nowMs ?? Date.now();

  const event = await d1
    .prepare(
      `SELECT id, inbox_id, organization_id, staging_object_key, provider_message_id,
              envelope_from, envelope_to, status, message_id, attachment_cursor,
              attempts, lease_until, dispatch_until, next_attempt_at, generation,
              terminal_reason, last_error
       FROM inbound_mail_events
       WHERE id = ?
       LIMIT 1`,
    )
    .bind(eventId)
    .first<InboundEventDbRow>();

  if (!event) {
    return { eventId, outcome: "not_found" };
  }
  if (event.status === "completed") {
    return { eventId, outcome: "already_completed", messageId: event.message_id ?? undefined };
  }
  if (event.status === "suppressed") {
    return { eventId, outcome: "already_suppressed" };
  }
  if (event.terminal_reason !== null) {
    return { eventId, outcome: "already_terminal", terminalReason: event.terminal_reason };
  }
  if (event.status === "processing" && event.lease_until > nowMs) {
    return { eventId, outcome: "leased_by_other" };
  }

  // Atomically claim lease
  const leaseClaim = await d1
    .prepare(
      `UPDATE inbound_mail_events
       SET status = 'processing', lease_until = ?, updated_at = ?
       WHERE id = ?
         AND generation = ?
         AND terminal_reason IS NULL
         AND (status IN ('staged', 'failed') OR (status = 'processing' AND lease_until <= ?))`,
    )
    .bind(nowMs + INBOUND_LEASE_MS, nowMs, event.id, event.generation, nowMs)
    .run();

  if (getChangedRowCount(leaseClaim) !== 1) {
    return { eventId, outcome: "leased_by_other" };
  }

  try {
    const stagedObject = await readStagedEmailObject(
      env.ATTACHMENTS,
      event.staging_object_key,
      keyring,
      event.organization_id,
    );
    if (!stagedObject) {
      await d1
        .prepare(
          `UPDATE inbound_mail_events
           SET status = 'failed',
               terminal_reason = 'staging_failed',
               lease_until = 0,
               last_error = 'staging_object_missing',
               updated_at = ?
           WHERE id = ?`,
        )
        .bind(nowMs, event.id)
        .run();
      return { eventId, outcome: "failed_terminal", terminalReason: "staging_failed" };
    }

    const rawBuffer = await stagedObject.arrayBuffer();

    // Lazy dynamic import so HTTP cold starts exclude MIME parsing weight (Spec 01 §1.3)
    const { default: PostalMime } = await import("postal-mime");
    const parser = new PostalMime({
      maxHeadersSize: INBOUND_MIME_MAX_HEADERS_SIZE,
      maxNestingDepth: INBOUND_MIME_MAX_NESTING_DEPTH,
    });
    const parsed = await parser.parse(rawBuffer);

    const providerMessageId = normalizeMessageId(parsed.messageId);
    const totalAttachments = parsed.attachments.length;
    const { bodyText, subjectPlain, previewPlain } = extractBodyAndSubject(parsed);

    let ticketId: string;
    let messageId: string;
    let isNewTicket = false;
    let emittedChunk1SideEffects = false;
    let currentCursor = event.attachment_cursor;
    let preparedWebhooks: PreparedWebhookBatchEntry[] = [];

    // Chunk-1 post-step ticket snapshot (populated either during Chunk-1 batch OR reloaded during Chunk-1 recovery!)
    let postStepTicket: {
      readonly id: string;
      readonly inboxId: string | null;
      readonly customerId: string;
      readonly subject: string;
      readonly status: TicketStatus;
      readonly priority: TicketPriority;
      readonly assignedUserId: string | null;
      readonly assignedTeamId: string | null;
      readonly createdAt: number;
      readonly resolvedAt: number | null;
      readonly closedAt: number | null;
      readonly waitingSince: number | null;
      readonly snoozedTotalMs: number;
      readonly firstResponseAt: number | null;
      readonly version: number;
    } | null = null;

    if (event.message_id === null) {
      // Chunk 1: deduplication, RFC 3834 classification, 3-tier threading, atomic FLE ticket/message/activity/webhook batch
      if (event.inbox_id && providerMessageId) {
        const dup = await d1
          .prepare(
            `SELECT id FROM inbound_mail_events
             WHERE inbox_id = ? AND provider_message_id = ? AND id != ?
             LIMIT 1`,
          )
          .bind(event.inbox_id, providerMessageId, event.id)
          .first<{ id: string }>();

        if (dup) {
          await env.ATTACHMENTS.delete(event.staging_object_key).catch(() => {});
          await d1
            .prepare(
              `UPDATE inbound_mail_events
               SET status = 'completed',
                   envelope_from = NULL,
                   lease_until = 0,
                   completed_at = ?,
                   updated_at = ?
               WHERE id = ?`,
            )
            .bind(nowMs, nowMs, event.id)
            .run();
          return { eventId, outcome: "duplicate" };
        }
      }

      // Collect all active workspace inbox addresses + SYSTEM_MAIL_FROM for self-loop prevention
      const orgInboxes = await d1
        .prepare(
          `SELECT email_address FROM inboxes
           WHERE organization_id = ? AND disabled_at IS NULL
           LIMIT 100`,
        )
        .bind(event.organization_id)
        .all<{ email_address: string }>();

      const ownAddresses = new Set<string>();
      for (const row of orgInboxes.results) {
        const c = canonicalizeRecipientAddress(row.email_address);
        if (c) {
          ownAddresses.add(c.bare);
        }
      }
      const sysFromCanonical = canonicalizeRecipientAddress(env.SYSTEM_MAIL_FROM);
      if (sysFromCanonical) {
        ownAddresses.add(sysFromCanonical.bare);
      }

      const senderMailbox = extractPrimaryMailbox(parsed, event.envelope_from);
      const replyToEmails = extractReplyToEmails(parsed);

      const fromCustomerId = senderMailbox
        ? await lookupCustomerIdByEmail(d1, keyring, event.organization_id, senderMailbox.email)
        : null;
      const replyToCustomerIds: string[] = [];
      for (const rtEmail of replyToEmails) {
        const cid = await lookupCustomerIdByEmail(d1, keyring, event.organization_id, rtEmail);
        if (cid) {
          replyToCustomerIds.push(cid);
        }
      }

      const existingTicket = await resolveThreadedTicket(
        d1,
        keyring,
        event.organization_id,
        event.envelope_to,
        parsed,
        fromCustomerId,
        replyToCustomerIds,
      );

      const existingTicketClosed =
        existingTicket !== null &&
        (existingTicket.status === "closed" || existingTicket.status === "resolved");

      const signals = buildInboundSignals(
        parsed,
        event.envelope_from,
        senderMailbox?.email ?? null,
        ownAddresses,
        existingTicketClosed,
      );

      // Run Bend 2 RFC 3834 loop/bounce & self-inbox classifier
      const disposition = classifyInboundMail(signals);

      if (disposition.disposition !== "deliver_human" || !senderMailbox) {
        // Hard suppress: mark status = 'suppressed', NULL envelope_from, NEVER reopen or auto-reply!
        await d1
          .prepare(
            `UPDATE inbound_mail_events
             SET status = 'suppressed',
                 envelope_from = NULL,
                 provider_message_id = ?,
                 lease_until = 0,
                 completed_at = ?,
                 updated_at = ?
             WHERE id = ?`,
          )
          .bind(providerMessageId, nowMs, nowMs, event.id)
          .run();

        return { eventId, outcome: "suppressed" };
      }

      // Chunk-1 single-emission gate via Bend 2 `processInboundChunk`
      isNewTicket = existingTicket === null;
      const chunkStep = processInboundChunk({
        state: "awaiting_first_chunk",
        isNewTicket,
      });

      const customerId =
        fromCustomerId ??
        (await findOrCreateCustomerByEmail(
          d1,
          keyring,
          event.organization_id,
          senderMailbox.email,
          senderMailbox.name,
          env.SEARCH_ENCRYPTION_MODE,
          nowMs,
        ));

      const resolvedSearchMode = resolveSearchEncryptionMode(env.SEARCH_ENCRYPTION_MODE);
      const ticketNormalizedSearch =
        resolvedSearchMode === "plaintext_fts" ? subjectPlain.toLowerCase() : "";
      const msgNormalizedSearch =
        resolvedSearchMode === "plaintext_fts" ? bodyText.slice(0, 4096).toLowerCase() : "";

      messageId = generateId(ID_PREFIXES.message);
      let finalTicketStatus: TicketStatus;
      let finalTicketPriority: TicketPriority;
      let finalTicketVersion: number;
      let finalTicketNumber: number;
      let finalTicketCreatedAt: number;
      let finalTicketResolvedAt: number | null;
      let finalTicketClosedAt: number | null;
      let finalTicketWaitingSince: number | null;
      let finalTicketSnoozedTotalMs: number;
      let finalTicketFirstResponseAt: number | null;
      let finalTicketAssignedUserId: string | null;
      let finalTicketAssignedTeamId: string | null;
      let finalTicketInboxId: string | null;
      let finalTicketSubjectForAuto: string;

      const batchStmts: D1PreparedStatement[] = [];

      if (existingTicket === null) {
        ticketId = generateId(ID_PREFIXES.ticket);
        const numRow = await d1
          .prepare(
            `UPDATE organizations
             SET next_ticket_number = next_ticket_number + 1, updated_at = ?
             WHERE id = ?
             RETURNING next_ticket_number - 1 AS ticket_number`,
          )
          .bind(nowMs, event.organization_id)
          .first<{ ticket_number: number }>();

        finalTicketNumber = numRow?.ticket_number ?? 1001;
        finalTicketStatus = "open";
        finalTicketPriority = "normal";
        finalTicketVersion = 1;
        finalTicketCreatedAt = nowMs;
        finalTicketResolvedAt = null;
        finalTicketClosedAt = null;
        finalTicketWaitingSince = null;
        finalTicketSnoozedTotalMs = 0;
        finalTicketFirstResponseAt = null;
        finalTicketAssignedUserId = null;
        finalTicketAssignedTeamId = null;
        finalTicketInboxId = event.inbox_id;
        finalTicketSubjectForAuto = subjectPlain;

        const [encSubject, encPreview, encBodyText] = await Promise.all([
          encryptField(
            keyring,
            {
              organizationId: event.organization_id,
              tableName: "tickets",
              rowId: ticketId,
              columnName: "subject",
            },
            subjectPlain,
          ),
          encryptField(
            keyring,
            {
              organizationId: event.organization_id,
              tableName: "tickets",
              rowId: ticketId,
              columnName: "last_message_preview",
            },
            previewPlain,
          ),
          encryptField(
            keyring,
            {
              organizationId: event.organization_id,
              tableName: "messages",
              rowId: messageId,
              columnName: "body_text",
            },
            bodyText,
          ),
        ]);

        batchStmts.push(
          d1
            .prepare(
              `INSERT INTO tickets (
                 id, organization_id, number, customer_id, inbox_id, subject, status, priority,
                 assigned_user_id, assigned_team_id, normalized_search, last_message_preview,
                 enc_key_version, message_count, last_customer_reply_at, last_agent_reply_at,
                 last_reply_at, waiting_since, resolved_at, closed_at, version, sla_policy_id,
                 first_response_due_at, resolution_due_at, first_response_at, next_sla_due_at,
                 next_sla_kind, sla_state, sla_breach_notified_at, snoozed_until, snooze_started_at,
                 snooze_reason, snoozed_total_ms, created_at, updated_at
               ) VALUES (?, ?, ?, ?, ?, ?, 'open', 'normal', NULL, NULL, ?, ?, ?, 1, ?, NULL, ?, NULL, NULL, NULL, 1, NULL, NULL, NULL, NULL, NULL, NULL, 'none', NULL, NULL, NULL, NULL, 0, ?, ?)`,
            )
            .bind(
              ticketId,
              event.organization_id,
              finalTicketNumber,
              customerId,
              event.inbox_id,
              encSubject,
              ticketNormalizedSearch,
              encPreview,
              keyring.activeKeyId,
              nowMs,
              nowMs,
              nowMs,
              nowMs,
            ),
          d1
            .prepare(
              `INSERT INTO messages (
                 id, organization_id, ticket_id, author_type, author_user_id, author_customer_id,
                 kind, body_format, body_text, body_html, normalized_search, enc_key_version,
                 provider_message_id, client_message_id, rfc_message_id, delivery_status, created_at
               ) VALUES (?, ?, ?, 'customer', NULL, ?, 'message', 'plain', ?, NULL, ?, ?, ?, NULL, ?, 'received', ?)`,
            )
            .bind(
              messageId,
              event.organization_id,
              ticketId,
              customerId,
              encBodyText,
              msgNormalizedSearch,
              keyring.activeKeyId,
              providerMessageId,
              providerMessageId,
              nowMs,
            ),
          d1
            .prepare(
              `UPDATE customers SET last_contacted_at = ?, updated_at = ?
               WHERE organization_id = ? AND id = ?`,
            )
            .bind(nowMs, nowMs, event.organization_id, customerId),
        );
      } else {
        ticketId = existingTicket.id;
        finalTicketNumber = existingTicket.number;
        finalTicketPriority = existingTicket.priority as TicketPriority;
        finalTicketCreatedAt = existingTicket.created_at;
        finalTicketFirstResponseAt = existingTicket.first_response_at;
        finalTicketAssignedUserId = existingTicket.assigned_user_id;
        finalTicketAssignedTeamId = existingTicket.assigned_team_id;
        finalTicketInboxId = existingTicket.inbox_id;
        finalTicketSubjectForAuto = existingTicket.subject;

        const prevStatus = existingTicket.status as TicketStatus;
        const shouldReopen = triggersReopen(disposition) && prevStatus !== "open";
        finalTicketStatus = shouldReopen ? "open" : prevStatus;

        const timestamps = computeStatusTimestamps(
          {
            status: prevStatus,
            resolvedAt: existingTicket.resolved_at,
            closedAt: existingTicket.closed_at,
            waitingSince: existingTicket.waiting_since,
          },
          finalTicketStatus,
          nowMs,
        );
        finalTicketResolvedAt = timestamps.resolvedAt;
        finalTicketClosedAt = timestamps.closedAt;
        finalTicketWaitingSince = timestamps.waitingSince;

        // Atomic snooze wake on human customer reply (Spec 01 §3.1)
        const wasSnoozed = existingTicket.snoozed_until !== null;
        const bankedSnoozeMs =
          wasSnoozed && existingTicket.snooze_started_at !== null
            ? Math.max(0, nowMs - existingTicket.snooze_started_at)
            : 0;
        finalTicketSnoozedTotalMs = existingTicket.snoozed_total_ms + bankedSnoozeMs;
        finalTicketVersion = existingTicket.version + 1;

        const shiftedFrtDue =
          existingTicket.first_response_due_at !== null
            ? existingTicket.first_response_due_at + bankedSnoozeMs
            : null;
        const shiftedResDue =
          existingTicket.resolution_due_at !== null
            ? existingTicket.resolution_due_at + bankedSnoozeMs
            : null;
        const shiftedNextDue =
          existingTicket.next_sla_due_at !== null
            ? existingTicket.next_sla_due_at + bankedSnoozeMs
            : null;

        const [encPreview, encBodyText] = await Promise.all([
          encryptField(
            keyring,
            {
              organizationId: event.organization_id,
              tableName: "tickets",
              rowId: ticketId,
              columnName: "last_message_preview",
            },
            previewPlain,
          ),
          encryptField(
            keyring,
            {
              organizationId: event.organization_id,
              tableName: "messages",
              rowId: messageId,
              columnName: "body_text",
            },
            bodyText,
          ),
        ]);

        batchStmts.push(
          d1
            .prepare(
              `INSERT INTO messages (
                 id, organization_id, ticket_id, author_type, author_user_id, author_customer_id,
                 kind, body_format, body_text, body_html, normalized_search, enc_key_version,
                 provider_message_id, client_message_id, rfc_message_id, delivery_status, created_at
               ) VALUES (?, ?, ?, 'customer', NULL, ?, 'message', 'plain', ?, NULL, ?, ?, ?, NULL, ?, 'received', ?)`,
            )
            .bind(
              messageId,
              event.organization_id,
              ticketId,
              customerId,
              encBodyText,
              msgNormalizedSearch,
              keyring.activeKeyId,
              providerMessageId,
              providerMessageId,
              nowMs,
            ),
          d1
            .prepare(
              `UPDATE tickets
               SET status = ?,
                   resolved_at = ?,
                   closed_at = ?,
                   waiting_since = ?,
                   last_message_preview = ?,
                   message_count = message_count + 1,
                   last_customer_reply_at = ?,
                   last_reply_at = ?,
                   snoozed_until = NULL,
                   snooze_started_at = NULL,
                   snooze_reason = NULL,
                   snoozed_total_ms = ?,
                   first_response_due_at = ?,
                   resolution_due_at = ?,
                   next_sla_due_at = ?,
                   version = version + 1,
                   updated_at = ?
               WHERE organization_id = ? AND id = ?`,
            )
            .bind(
              finalTicketStatus,
              finalTicketResolvedAt,
              finalTicketClosedAt,
              finalTicketWaitingSince,
              encPreview,
              nowMs,
              nowMs,
              finalTicketSnoozedTotalMs,
              shiftedFrtDue,
              shiftedResDue,
              shiftedNextDue,
              nowMs,
              event.organization_id,
              ticketId,
            ),
          d1
            .prepare(
              `UPDATE customers SET last_contacted_at = ?, updated_at = ?
               WHERE organization_id = ? AND id = ?`,
            )
            .bind(nowMs, nowMs, event.organization_id, customerId),
        );

        // Single assignee notification on Chunk 1 ONLY!
        if (existingTicket.assigned_user_id && chunkStep.effect !== "none") {
          const notifId = generateId(ID_PREFIXES.notification);
          batchStmts.push(
            d1
              .prepare(
                `INSERT INTO notifications (
                   id, organization_id, user_id, ticket_id, type, title, read_at, created_at
                 ) VALUES (?, ?, ?, ?, 'customer_reply', ?, NULL, ?)`,
              )
              .bind(
                notifId,
                event.organization_id,
                existingTicket.assigned_user_id,
                ticketId,
                `New customer reply on ticket #${finalTicketNumber}`,
                nowMs,
              ),
          );
        }
      }

      // B2: Include activity_logs AND FLE webhook_deliveries INSIDE the atomic Chunk-1 batch!
      const eventName =
        chunkStep.effect === "emit_ticket_created_and_notify"
          ? "ticket.created"
          : "message.received";

      if (chunkStep.effect !== "none") {
        const { statement: activityStmt } = buildActivityLogStatement(d1, {
          organizationId: event.organization_id,
          ticketId,
          actorType: "customer",
          actorLabel: "Customer",
          eventType: eventName,
          entityType: chunkStep.effect === "emit_ticket_created_and_notify" ? "ticket" : "message",
          entityId: chunkStep.effect === "emit_ticket_created_and_notify" ? ticketId : messageId,
          metadata: {
            ticketNumber: finalTicketNumber,
            channel: "email",
            inboundEventId: event.id,
          },
          createdAt: nowMs,
        });
        batchStmts.push(activityStmt);

        preparedWebhooks = await prepareAtomicWebhookDeliveryStatements(
          d1,
          keyring,
          event.organization_id,
          eventName,
          {
            ticketId,
            ticketNumber: finalTicketNumber,
            messageId,
            status: finalTicketStatus,
            priority: finalTicketPriority,
          },
          nowMs,
        );
        for (const entry of preparedWebhooks) {
          batchStmts.push(entry.statement);
        }
      }

      // B2: Set `attachment_cursor = -1` inside the atomic Chunk-1 batch to mark post-batch
      // idempotent Chunk-1 steps (FTS5, SLA targets, automations) as pending until they finish!
      const nextChunk1Cursor = chunkStep.effect !== "none" ? CHUNK1_POST_STEPS_PENDING_CURSOR : 0;
      batchStmts.push(
        d1
          .prepare(
            `UPDATE inbound_mail_events
             SET message_id = ?,
                 provider_message_id = ?,
                 attachment_cursor = ?,
                 updated_at = ?
             WHERE id = ?`,
          )
          .bind(messageId, providerMessageId, nextChunk1Cursor, nowMs, event.id),
      );

      await d1.batch(batchStmts);
      currentCursor = nextChunk1Cursor;

      if (chunkStep.effect !== "none") {
        postStepTicket = {
          id: ticketId,
          inboxId: finalTicketInboxId,
          customerId,
          subject: finalTicketSubjectForAuto,
          status: finalTicketStatus,
          priority: finalTicketPriority,
          assignedUserId: finalTicketAssignedUserId,
          assignedTeamId: finalTicketAssignedTeamId,
          createdAt: finalTicketCreatedAt,
          resolvedAt: finalTicketResolvedAt,
          closedAt: finalTicketClosedAt,
          waitingSince: finalTicketWaitingSince,
          snoozedTotalMs: finalTicketSnoozedTotalMs,
          firstResponseAt: finalTicketFirstResponseAt,
          version: finalTicketVersion,
        };
      }
    } else if (event.attachment_cursor < 0) {
      // B2 Recovery Path: Chunk-1 atomic batch already committed ticket + message + activity_logs
      // + webhook_deliveries, but a transient failure interrupted post-batch Chunk-1 steps!
      // Re-run idempotent FTS5, refreshTicketTargets, and applyAutomations before flipping cursor = 0.
      messageId = event.message_id;
      const msgRow = await d1
        .prepare("SELECT ticket_id FROM messages WHERE id = ? AND organization_id = ? LIMIT 1")
        .bind(messageId, event.organization_id)
        .first<{ ticket_id: string }>();

      if (!msgRow) {
        throw new Error("Referenced Chunk-1 message row not found.");
      }
      ticketId = msgRow.ticket_id;

      const loadedTicket = await loadTicketRowById(d1, event.organization_id, ticketId);
      if (!loadedTicket) {
        throw new Error("Referenced Chunk-1 ticket row not found.");
      }
      postStepTicket = {
        id: loadedTicket.id,
        inboxId: loadedTicket.inbox_id,
        customerId: loadedTicket.customer_id,
        subject: loadedTicket.subject,
        status: loadedTicket.status as TicketStatus,
        priority: loadedTicket.priority as TicketPriority,
        assignedUserId: loadedTicket.assigned_user_id,
        assignedTeamId: loadedTicket.assigned_team_id,
        createdAt: loadedTicket.created_at,
        resolvedAt: loadedTicket.resolved_at,
        closedAt: loadedTicket.closed_at,
        waitingSince: loadedTicket.waiting_since,
        snoozedTotalMs: loadedTicket.snoozed_total_ms,
        firstResponseAt: loadedTicket.first_response_at,
        version: loadedTicket.version,
      };
    } else {
      // Chunk 2+ (`message_id !== null && attachment_cursor >= 0`):
      // Verify Bend 2 `streaming_remaining_chunks` emits ZERO side effects!
      const chunkStep = processInboundChunk({ state: "streaming_remaining_chunks" });
      if (chunkStep.effect !== "none") {
        throw new Error("Chunk 2+ unexpectedly requested side effects.");
      }

      messageId = event.message_id;
      const msgRow = await d1
        .prepare("SELECT ticket_id FROM messages WHERE id = ? AND organization_id = ? LIMIT 1")
        .bind(messageId, event.organization_id)
        .first<{ ticket_id: string }>();

      if (!msgRow) {
        throw new Error("Referenced Chunk-1 message row not found.");
      }
      ticketId = msgRow.ticket_id;
    }

    // B2: Run idempotent Chunk-1 post-batch steps while `currentCursor < 0`, then atomically flip cursor = 0!
    if (currentCursor < 0 && postStepTicket !== null) {
      emittedChunk1SideEffects = true;

      // 1. FTS5 search index update (guarded so non-fatal search issues log cleanly; transient DB failures can retry)
      try {
        await upsertTicketFtsIndex(
          d1,
          keyring,
          env.SEARCH_ENCRYPTION_MODE,
          event.organization_id,
          postStepTicket.id,
          [subjectPlain, bodyText],
        );
      } catch (ftsErr: unknown) {
        console.error(
          sanitizeLogPayload({
            event: "inbound_fts_upsert_failed",
            eventId: event.id,
            ticketId: postStepTicket.id,
            error: ftsErr,
          }),
        );
      }

      // 2. Idempotent SLA target refresh
      await refreshTicketTargets(
        d1,
        event.organization_id,
        {
          id: postStepTicket.id,
          priority: postStepTicket.priority,
          status: postStepTicket.status,
          createdAt: postStepTicket.createdAt,
          snoozedTotalMs: postStepTicket.snoozedTotalMs,
          snoozedUntil: null,
          firstResponseAt: postStepTicket.firstResponseAt,
          resolvedAt: postStepTicket.resolvedAt,
          slaBreachNotifiedAt: null,
        },
        nowMs,
      );

      const selfHosts =
        opts.selfHosts ??
        (await loadSelfHosts(d1, {
          APP_URL: env.APP_URL,
          ADDITIONAL_SELF_HOSTS: env.ADDITIONAL_SELF_HOSTS,
        }));

      // 3. Idempotent automation execution (deduped by `automation_runs` UNIQUE(org, event_key, rule_id))
      await applyAutomations(d1, keyring, {
        organizationId: event.organization_id,
        eventKey: `inbound:${event.id}`,
        ticket: {
          id: postStepTicket.id,
          inboxId: postStepTicket.inboxId,
          customerId: postStepTicket.customerId,
          subject: postStepTicket.subject,
          status: postStepTicket.status,
          priority: postStepTicket.priority,
          assignedUserId: postStepTicket.assignedUserId,
          assignedTeamId: postStepTicket.assignedTeamId,
          createdAt: postStepTicket.createdAt,
          resolvedAt: postStepTicket.resolvedAt,
          closedAt: postStepTicket.closedAt,
          waitingSince: postStepTicket.waitingSince,
          snoozedUntil: null,
          snoozeStartedAt: null,
          snoozedTotalMs: postStepTicket.snoozedTotalMs,
          firstResponseAt: postStepTicket.firstResponseAt,
          slaBreachNotifiedAt: null,
          version: postStepTicket.version,
        },
        nowMs,
        env,
        selfHosts,
        waitUntil: opts.waitUntil,
      });

      // 4. Optional best-effort immediate webhook dispatch via waitUntil (durable pending rows already committed!)
      await schedulePreparedWebhooksViaWaitUntil(
        d1,
        keyring,
        env,
        event.organization_id,
        preparedWebhooks,
        selfHosts,
        opts.waitUntil,
        opts,
        nowMs,
      );

      // 5. Atomically mark Chunk-1 post-batch side effects complete (flip cursor -1 -> 0)
      await d1
        .prepare(
          `UPDATE inbound_mail_events
           SET attachment_cursor = 0, updated_at = ?
           WHERE id = ? AND attachment_cursor < 0`,
        )
        .bind(nowMs, event.id)
        .run();
      currentCursor = 0;
    }

    // Stream inbound attachments in chunks of 5 to R2 `<orgId>/mail/<eventId>/<idx>`
    const startCursor = Math.max(0, currentCursor);
    const endCursor = Math.min(startCursor + INBOUND_ATTACHMENT_CHUNK_SIZE, totalAttachments);
    const ssecEnabled = isR2SsecEnabled(env.R2_SSEC_ENABLED);
    const ssecKey =
      ssecEnabled && startCursor < endCursor
        ? await deriveR2SsecKey(keyring, keyring.activeKeyId, event.organization_id)
        : null;
    // M8: Never stamp `activeKeyId` onto plaintext R2 objects!
    const attachmentEncKeyVersion = ssecEnabled ? keyring.activeKeyId : PLAIN_R2_ENC_VERSION;

    for (let idx = startCursor; idx < endCursor; idx += 1) {
      const att = parsed.attachments[idx];
      if (!att) {
        continue;
      }
      const bytes = normalizePostalAttachmentBytes(att.content);
      const filename = sanitizeAttachmentFilename(att.filename, idx);
      const contentType = att.mimeType?.trim().toLowerCase() || "application/octet-stream";

      if (bytes.byteLength > INBOUND_MAX_ATTACHMENT_BYTES) {
        console.warn(
          sanitizeLogPayload({
            event: "inbound_attachment_skipped_oversize",
            eventId: event.id,
            index: idx,
            size: bytes.byteLength,
          }),
        );
        continue;
      }

      if (!isSafeInboundAttachment(contentType, filename, bytes)) {
        console.warn(
          sanitizeLogPayload({
            event: "inbound_attachment_skipped_unsafe_type",
            eventId: event.id,
            index: idx,
            contentType,
          }),
        );
        continue;
      }

      const objectKey = `${event.organization_id}/mail/${event.id}/${idx}`;
      const checksum = await sha256Hex(bytes);

      await env.ATTACHMENTS.put(objectKey, bytes, {
        httpMetadata: { contentType },
        ...(ssecKey ? { ssecKey: ssecKey.buffer } : {}),
      });

      const attachmentId = generateId(ID_PREFIXES.attachment);
      await d1
        .prepare(
          `INSERT INTO attachments (
             id, organization_id, ticket_id, message_id, object_key, filename,
             content_type, size, checksum, enc_key_version, uploaded_by_user_id,
             cleanup_claimed_at, created_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, ?)
           ON CONFLICT(object_key) DO NOTHING`,
        )
        .bind(
          attachmentId,
          event.organization_id,
          ticketId,
          messageId,
          objectKey,
          filename,
          contentType,
          bytes.byteLength,
          checksum,
          attachmentEncKeyVersion,
          nowMs,
        )
        .run();
    }

    if (endCursor < totalAttachments) {
      await d1
        .prepare(
          `UPDATE inbound_mail_events
           SET status = 'staged',
               attachment_cursor = ?,
               lease_until = 0,
               next_attempt_at = ?,
               updated_at = ?
           WHERE id = ?`,
        )
        .bind(endCursor, nowMs, nowMs, event.id)
        .run();

      await env.INBOUND_MAIL_QUEUE.send({
        eventId: event.id,
        generation: event.generation,
      });

      return {
        eventId: event.id,
        outcome: "chunk_paused",
        ticketId,
        messageId,
        isNewTicket,
        attachmentCursor: endCursor,
        totalAttachments,
        emittedChunk1SideEffects,
      };
    }

    // All attachments complete: delete staging object & explicitly NULL envelope_from!
    await env.ATTACHMENTS.delete(event.staging_object_key).catch(() => {});

    await d1
      .prepare(
        `UPDATE inbound_mail_events
         SET status = 'completed',
             envelope_from = NULL,
             attachment_cursor = ?,
             lease_until = 0,
             completed_at = ?,
             updated_at = ?
         WHERE id = ?`,
      )
      .bind(endCursor, nowMs, nowMs, event.id)
      .run();

    return {
      eventId: event.id,
      outcome: "completed",
      ticketId,
      messageId,
      isNewTicket,
      attachmentCursor: endCursor,
      totalAttachments,
      emittedChunk1SideEffects,
    };
  } catch (err: unknown) {
    const nextAttempts = event.attempts + 1;
    const exhausted = nextAttempts >= INBOUND_MAX_ATTEMPTS;
    const nextAttemptAt = exhausted ? 0 : nowMs + computeMailRetryBackoffMs(nextAttempts);

    console.error(
      sanitizeLogPayload({
        event: "inbound_mail_processing_failed",
        eventId: event.id,
        organizationId: event.organization_id,
        attempts: nextAttempts,
        error: err,
      }),
    );

    await d1
      .prepare(
        `UPDATE inbound_mail_events
         SET status = 'failed',
             attempts = ?,
             lease_until = 0,
             next_attempt_at = ?,
             terminal_reason = ?,
             last_error = 'inbound_processing_error',
             updated_at = ?
         WHERE id = ?`,
      )
      .bind(
        nextAttempts,
        nextAttemptAt,
        exhausted ? "max_retries_exhausted" : null,
        nowMs,
        event.id,
      )
      .run();

    return {
      eventId: event.id,
      outcome: exhausted ? "failed_terminal" : "retry_scheduled",
      ...(exhausted ? { terminalReason: "max_retries_exhausted" } : {}),
    };
  }
}
