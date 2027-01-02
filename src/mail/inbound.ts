// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import type { Address, Email as ParsedPostalEmail } from "postal-mime";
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
  encryptColumns,
  isR2SsecEnabled,
  resolveSearchEncryptionMode,
  utf8Encode,
  verifyReplyToTag,
  type Keyring,
} from "../crypto";
import {
  collectErrorMessages,
  getChangedRowCount,
  isUniqueConstraintError,
} from "../db/d1-helpers";
import { camelRow } from "../db/rows";
import type { Env } from "../env";
import { loadSelfHosts, type RequestWaitUntil } from "../middleware";
import { safeRefreshTicketSearchDocument, upsertTicketSearchIndex } from "../repos/search";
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
  batchRows,
  canonicalizeRecipientAddress,
  cleanHeaderText,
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

const INBOUND_MAX_RAW_BYTES = 25 * 1024 * 1024; // 25 MiB Cloudflare Email Routing cap
const INBOUND_MAX_ATTACHMENT_BYTES = 15 * 1024 * 1024; // 15 MiB per file
const INBOUND_ATTACHMENT_CHUNK_SIZE = 5;
const INBOUND_MAX_ATTEMPTS = 6;
const INBOUND_LEASE_MS = 60_000;
/** Arriving mail is stored within this time or refused, so that a customer erasure can wait for it. */
const INBOUND_STAGING_LEASE_MS = 15 * 60_000;
const INBOUND_MIME_MAX_HEADERS_SIZE = 256 * 1024;
const INBOUND_MIME_MAX_NESTING_DEPTH = 20;
/** Tries to store a mail whose ticket, customer or ticket number changed since it was read. */
const MAX_STORE_TRIES = 4;
const CHUNK1_POST_STEPS_PENDING_CURSOR = -1;
const MAX_PLAIN_BODY_CHARS = 100_000;
const MAX_SUBJECT_CHARS = 500;
const MAX_PREVIEW_CHARS = 240;
const MAX_CUSTOMER_NAME_CHARS = 200;

interface HandleInboundEmailResult {
  readonly accepted: boolean;
  readonly eventId?: string;
  readonly stagingObjectKey?: string;
  readonly rejectReason?: string;
}

type HandleInboundEmailEnv = Pick<Env, "DB" | "ATTACHMENTS" | "INBOUND_MAIL_QUEUE"> &
  Partial<Pick<Env, "R2_SSEC_ENABLED" | "AUTH_SECRET" | "ENCRYPTION_KEYS">>;

type InboundWorkerEnv = Pick<
  Env,
  "DB" | "ATTACHMENTS" | "INBOUND_MAIL_QUEUE" | "SEARCH_ENCRYPTION_MODE" | "R2_SSEC_ENABLED"
> &
  Partial<
    Pick<
      Env,
      "APP_URL" | "APP_ENV" | "ADDITIONAL_SELF_HOSTS" | "ALLOW_LOCAL_WEBHOOKS" | "SYSTEM_MAIL_FROM"
    >
  >;

interface ProcessInboundMailEventOptions {
  readonly nowMs?: number;
  readonly selfHosts?: ReadonlySet<string> | readonly string[];
  readonly waitUntil?: RequestWaitUntil;
  readonly fetchFn?: typeof fetch;
  readonly dohFetchFn?: typeof fetch;
  readonly allowTestDomains?: boolean;
}

interface ProcessInboundMailEventResult {
  readonly eventId: string;
  readonly outcome:
    | "completed"
    | "chunk_paused"
    | "suppressed"
    | "duplicate"
    | "deferred"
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
  /** Set with `deferred` / `retry_scheduled` / `leased_by_other`; the queue consumer waits this long. */
  readonly retryDelaySeconds?: number;
}

interface InboundEventRow {
  readonly id: string;
  readonly inbox_id: string | null;
  readonly organization_id: string;
  readonly staging_object_key: string;
  readonly envelope_from: string | null;
  readonly envelope_to: string;
  readonly status: string;
  readonly message_id: string | null;
  readonly attachment_cursor: number;
  readonly attempts: number;
  readonly lease_until: number;
  readonly next_attempt_at: number;
  readonly terminal_reason: string | null;
}

const EVENT_COLUMNS = `id, inbox_id, organization_id, staging_object_key, envelope_from, envelope_to,
  status, message_id, attachment_cursor, attempts, lease_until, next_attempt_at, terminal_reason`;

interface TicketRow {
  readonly id: string;
  readonly number: number;
  readonly customer_id: string;
  readonly inbox_id: string | null;
  /** Plaintext for a new ticket, FLE ciphertext when loaded (`applyAutomations` accepts both). */
  readonly subject: string;
  readonly status: TicketStatus;
  readonly priority: TicketPriority;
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
  readonly version: number;
}

const TICKET_COLUMNS = `t.id, t.number, t.customer_id, t.inbox_id, t.subject, t.status, t.priority,
  t.assigned_user_id, t.assigned_team_id, t.created_at, t.resolved_at, t.closed_at, t.waiting_since,
  t.snoozed_until, t.snooze_started_at, t.snoozed_total_ms, t.first_response_at, t.version`;

interface PreparedWebhook {
  readonly statement: D1PreparedStatement;
  readonly delivery: WebhookDeliveryRow;
  readonly endpoint: WebhookEndpointRow;
}

/** One claimed event. Every write to the event is fenced by `leaseUntil`. */
interface InboundRun {
  readonly env: InboundWorkerEnv;
  readonly d1: D1Database;
  readonly keyring: Keyring;
  readonly opts: ProcessInboundMailEventOptions;
  readonly event: InboundEventRow;
  readonly organizationId: string;
  readonly leaseUntil: number;
  readonly nowMs: number;
}

interface InboundMail {
  readonly parsed: ParsedPostalEmail;
  readonly rfcMessageId: string | null;
  readonly sender: Mailbox | null;
  readonly replyTo: readonly Mailbox[];
  readonly subject: string;
  readonly body: string;
  readonly preview: string;
}

interface Mailbox {
  readonly email: string;
  readonly name: string;
}

/** The ticket and message that hold the mail after Chunk 1. */
interface StoredMail {
  readonly ticket: TicketRow;
  readonly messageId: string;
  readonly isNewTicket: boolean;
}

/** Another worker, the staging step or an operator took the event over; this run must stop. */
class LeaseLostError extends Error {}

/**
 * Cloudflare Email Routing `email()` handler entry:
 * 1. Rejects messages exceeding 25 MiB (`rawSize`) or targeting unknown/disabled inboxes.
 * 2. Registers a durable `inbound_mail_events` row BEFORE streaming raw MIME to R2 `_mail-staging/<eventId>.eml`.
 * 3. When `R2_SSEC_ENABLED` is enabled (default), encrypts staged `_mail-staging/<eventId>.eml` at rest
 *    with `deriveR2SsecKey(keyring, keyring.activeKeyId, inbox.organization_id)` (M8).
 * 4. On R2 staging failure, persists `status = 'failed', terminal_reason = 'staging_failed'` BEFORE rethrowing
 *    so cron dispatch never enters a 6-attempt retry storm against a missing object.
 * 5. Marks `status = 'staged'` and enqueues `{ eventId }` onto `INBOUND_MAIL_QUEUE`, or refuses the mail
 *    if storing it took longer than `INBOUND_STAGING_LEASE_MS`. Until then the event counts as
 *    `staging_failed`, so that no consumer takes up a mail that was never accepted.
 */
export async function handleInboundEmail(
  message: ForwardableEmailMessage,
  env: HandleInboundEmailEnv,
  _ctx: ExecutionContext,
  opts: { readonly nowMs?: number; readonly keyring?: Keyring } = {},
): Promise<HandleInboundEmailResult> {
  const reject = (rejectReason: string, staged = {}): HandleInboundEmailResult => {
    message.setReject(rejectReason);
    return { accepted: false, ...staged, rejectReason };
  };
  const tooLarge = "Message exceeds 25 MiB size limit.";
  if (message.rawSize > INBOUND_MAX_RAW_BYTES) {
    return reject(tooLarge);
  }
  const recipient = canonicalizeRecipientAddress(message.to);
  if (!recipient) {
    return reject("Invalid recipient address.");
  }

  const d1 = env.DB;
  const inbox = await d1
    .prepare(
      `SELECT id, organization_id FROM inboxes
       WHERE lower(email_address) = ? AND disabled_at IS NULL
       LIMIT 1`,
    )
    .bind(recipient.bare)
    .first<{ id: string; organization_id: string }>();
  if (!inbox) {
    return reject("No active inbox configured for recipient.");
  }

  const now = () => opts.nowMs ?? Date.now();
  const receivedAt = now();
  const organizationId = inbox.organization_id;
  const eventId = generateId(ID_PREFIXES.inboundMailEvent);
  const stagingObjectKey = `_mail-staging/${eventId}.eml`;

  // Register durable ledger row BEFORE streaming bytes to R2 (Spec 01 §3.3)
  await d1
    .prepare(
      `INSERT INTO inbound_mail_events (
         id, inbox_id, organization_id, staging_object_key, envelope_from, envelope_to, status,
         terminal_reason, attachment_cursor, attempts, lease_until, dispatch_until, next_attempt_at,
         generation, created_at, updated_at
       ) VALUES (?, ?, ?, ?, ?, ?, 'processing', 'staging_failed', 0, 0, ?, 0, 0, 1, ?, ?)`,
    )
    .bind(
      eventId,
      inbox.id,
      organizationId,
      stagingObjectKey,
      message.from?.trim() ?? "",
      recipient.raw,
      receivedAt + INBOUND_STAGING_LEASE_MS,
      receivedAt,
      receivedAt,
    )
    .run();

  const markStagingFailed = (lastError: string) =>
    d1
      .prepare(
        `UPDATE inbound_mail_events
         SET status = 'failed', terminal_reason = 'staging_failed', lease_until = 0,
             last_error = ?1, updated_at = ?2,
             envelope_from = CASE WHEN ?1 = 'message_too_large' THEN NULL ELSE envelope_from END
         WHERE id = ?3`,
      )
      .bind(lastError, now(), eventId)
      .run();

  try {
    const raw = await readStreamWithLimit(message.raw, INBOUND_MAX_RAW_BYTES);
    if (raw.exceeded) {
      await markStagingFailed("message_too_large");
      return reject(tooLarge, { eventId, stagingObjectKey });
    }

    // M8: Encrypt staged raw MIME at rest via R2 SSE-C whenever R2_SSEC_ENABLED is true!
    const keyring =
      opts.keyring ?? (env.AUTH_SECRET && env.ENCRYPTION_KEYS ? createKeyring(env) : null);
    const ssecKey =
      keyring && isR2SsecEnabled(env.R2_SSEC_ENABLED)
        ? await deriveR2SsecKey(keyring, keyring.activeKeyId, organizationId)
        : null;
    await env.ATTACHMENTS.put(stagingObjectKey, raw.bytes, {
      httpMetadata: { contentType: "message/rfc822" },
      ...(ssecKey ? { ssecKey: ssecKey.buffer } : {}),
    });
  } catch (error: unknown) {
    // Write terminal_reason = 'staging_failed' BEFORE rethrowing so cron ignores unstaged rows!
    await markStagingFailed("staging_failed");
    console.error(
      sanitizeLogPayload({ event: "inbound_mail_staging_failed", eventId, organizationId, error }),
    );
    throw error;
  }

  // Once the lease has run out, an erasure may have finished without this mail. Then it must not come
  // back, and its sender has to send it again.
  const { meta } = await d1
    .prepare(
      `UPDATE inbound_mail_events
       SET status = 'staged', terminal_reason = NULL, lease_until = 0, updated_at = ?1
       WHERE id = ?2 AND status = 'processing' AND lease_until > ?1`,
    )
    .bind(now(), eventId)
    .run();
  if (meta.changes === 0) {
    await env.ATTACHMENTS.delete(stagingObjectKey);
    throw new Error("The mail took too long to store.");
  }
  await enqueueEvent(env, eventId, organizationId);
  return { accepted: true, eventId, stagingObjectKey };
}

/** The row is durably staged in D1, so cron dispatch recovers a failed queue publish. */
async function enqueueEvent(
  env: Pick<Env, "INBOUND_MAIL_QUEUE">,
  eventId: string,
  organizationId: string,
): Promise<void> {
  try {
    await env.INBOUND_MAIL_QUEUE.send({ eventId });
  } catch (error: unknown) {
    console.error(
      sanitizeLogPayload({ event: "inbound_mail_enqueue_failed", eventId, organizationId, error }),
    );
  }
}

/**
 * Reads a staged `_mail-staging/<eventId>.eml` object from R2, trying the SSE-C key of every FLE
 * key (active first) and then a plaintext read (objects staged with `R2_SSEC_ENABLED="false"`).
 * A wrong key and an R2 outage both throw, so an error never proves that the mail is lost: only
 * when every read answers `null` is the object missing, otherwise the event is retried.
 */
async function readStagedMail(
  bucket: R2Bucket,
  keyring: Keyring,
  organizationId: string,
  objectKey: string,
  range?: R2Range,
): Promise<ArrayBuffer | null> {
  const errors: unknown[] = [];
  for (const keyId of [keyring.activeKeyId, ...keyring.retiredKeyIds(), null]) {
    try {
      const ssecKey = keyId && (await deriveR2SsecKey(keyring, keyId, organizationId)).buffer;
      const object = await bucket.get(objectKey, { range, ...(ssecKey ? { ssecKey } : {}) });
      if (object) {
        return await object.arrayBuffer();
      }
    } catch (err: unknown) {
      errors.push(err);
    }
  }
  if (errors.length > 0) {
    throw new AggregateError(errors, "Staged mail could not be read from R2.");
  }
  return null;
}

/** Flattens address groups and keeps every valid mailbox. */
function toMailboxes(entries: readonly (Address | undefined)[] | undefined): Mailbox[] {
  return (entries ?? [])
    .flatMap((entry) => (entry?.group ? entry.group : [entry]))
    .flatMap((mailbox) => {
      const email = canonicalizeRecipientAddress(mailbox?.address)?.raw;
      return email ? [{ email, name: cleanHeaderText(mailbox?.name ?? "") }] : [];
    });
}

async function parseMime(raw: ArrayBuffer): Promise<ParsedPostalEmail> {
  // Lazy dynamic import so HTTP cold starts exclude MIME parsing weight (Spec 01 §1.3)
  const { default: PostalMime } = await import("postal-mime");
  return new PostalMime({
    maxHeadersSize: INBOUND_MIME_MAX_HEADERS_SIZE,
    maxNestingDepth: INBOUND_MIME_MAX_NESTING_DEPTH,
  }).parse(raw);
}

/** Addresses that the headers of a staged mail give as its author, or `null` if there is no mail. */
export async function readStagedMailAuthors(
  bucket: R2Bucket,
  keyring: Keyring,
  organizationId: string,
  objectKey: string,
): Promise<string[] | null> {
  const raw = await readStagedMail(bucket, keyring, organizationId, objectKey, {
    offset: 0,
    length: INBOUND_MIME_MAX_HEADERS_SIZE,
  });
  if (!raw) {
    return null;
  }
  const { from, replyTo } = await parseMime(raw);
  return toMailboxes([from, ...(replyTo ?? [])]).map(({ email }) => email.toLowerCase());
}

async function parseMail(raw: ArrayBuffer, envelopeFrom: string | null): Promise<InboundMail> {
  const parsed = await parseMime(raw);

  const text = parsed.text?.trim().slice(0, MAX_PLAIN_BODY_CHARS);
  const body = text || (parsed.html?.trim() ? extractPlainText(parsed.html) : "");
  const [sender] = toMailboxes([parsed.from, { name: "", address: envelopeFrom ?? "" }]);
  return {
    parsed,
    rfcMessageId: normalizeMessageId(parsed.messageId),
    sender: sender ?? null,
    replyTo: toMailboxes(parsed.replyTo),
    // A folded Subject keeps its TAB; replies reuse the subject, where control characters are fatal.
    subject: (cleanHeaderText(parsed.subject ?? "") || "(No subject)").slice(0, MAX_SUBJECT_CHARS),
    body: body || "(Empty message)",
    preview: (body || "(Empty message)").replace(/\s+/g, " ").trim().slice(0, MAX_PREVIEW_CHARS),
  };
}

const AUTO_SUBMITTED_VALUES: ReadonlyMap<string, AutoSubmittedHeader> = new Map([
  ["", "no"],
  ["no", "no"],
  ["auto-replied", "auto_replied"],
  ["auto-notified", "auto_notified"],
]);

const PRECEDENCE_VALUES: ReadonlyMap<string, PrecedenceHeader> = new Map([
  ["bulk", "bulk"],
  ["junk", "junk"],
  ["list", "list"],
  ["auto_reply", "auto_reply"],
  ["auto-reply", "auto_reply"],
]);

/** Collects the RFC 3834 / loop signals for the Bend 2 classifier. */
function buildInboundSignals(
  { parsed, sender }: InboundMail,
  envelopeFrom: string | null,
  ownAddresses: ReadonlySet<string>,
  reopensTicket: boolean,
): InboundMailSignals {
  const header = (name: string): string =>
    (parsed.headers.find((h) => h.key.toLowerCase() === name)?.value ?? "").trim().toLowerCase();
  const senders = [envelopeFrom, sender?.email].flatMap(
    (address) => canonicalizeRecipientAddress(address) ?? [],
  );
  // DR, RN, NRN, None only concern receipts, so people's mail clients send them too.
  const suppressesAutoReplies = header("x-auto-response-suppress")
    .split(/[\s,;]+/)
    .some((value) => ["all", "oof", "autoreply"].includes(value));

  return {
    autoSubmitted:
      AUTO_SUBMITTED_VALUES.get(header("auto-submitted").split(";")[0]!.trim()) ?? "auto_generated",
    precedence: PRECEDENCE_VALUES.get(header("precedence")) ?? "normal",
    returnPathNull:
      envelopeFrom === "" ||
      envelopeFrom === "<>" ||
      (parsed.returnPath?.trim() ?? header("return-path")) === "<>",
    isMultipartReport: header("content-type").includes("multipart/report"),
    isMailerDaemon: senders.some(({ bareLocalPart }) =>
      ["mailer-daemon", "postmaster"].includes(bareLocalPart),
    ),
    senderIsOwnInbox: senders.some(({ bare }) => ownAddresses.has(bare)),
    xAutoResponseSuppress: suppressesAutoReplies || ["yes", "true"].includes(header("x-autoreply")),
    hasListId: header("list-id").length > 0,
    existingTicketClosed: reopensTicket,
  };
}

/** What D1 knows about a mail before it is stored. */
interface MailContext {
  /** The mail is already in this inbox, or in another inbox of the same organisation. */
  readonly isDuplicate: boolean;
  readonly ownAddresses: ReadonlySet<string>;
  /** Customer of the `From` address. */
  readonly customerId: string | null;
  readonly existingTicket: TicketRow | null;
  readonly endpoints: readonly WebhookEndpointRow[];
  readonly ticketNumber: number;
}

/**
 * Reads everything that routes the mail in one round trip. Threading has three tenant-safe tiers:
 * 1. `In-Reply-To` / `References` of a ticket whose customer owns the `From` or a `Reply-To`
 *    address (M3: an unknown sender must not append to another customer's ticket).
 * 2. Signed plus-address tag (`support+t<num>.<sig>@domain`), which also authorises aliases.
 * 3. `[#<num>]` in the subject, only for the customer of the `From` address.
 */
async function loadMailContext(
  run: InboundRun,
  mail: InboundMail,
  reserveNumber: boolean,
): Promise<MailContext> {
  const { d1, keyring, event, organizationId } = run;
  const candidates = (tableName: string, columnName: string, emails: readonly string[]) =>
    Promise.all(
      emails.map((value) =>
        computeBlindIndexCandidates(keyring, { organizationId, tableName, columnName, value }),
      ),
    ).then((lists) => JSON.stringify(lists.flat()));
  const from = mail.sender ? [mail.sender.email] : [];
  const [fromIdx, threadIdx, primaryIdx] = await Promise.all([
    candidates("customer_identities", "address", from),
    candidates("customer_identities", "address", [...from, ...mail.replyTo.map((m) => m.email)]),
    candidates("customers", "email", from),
  ]);
  const references = [
    ...new Set([
      ...parseMessageIdList(mail.parsed.inReplyTo),
      ...parseMessageIdList(mail.parsed.references).reverse(),
    ]),
  ];
  const referencesJson = JSON.stringify(references.slice(0, MAX_HEADER_REFERENCES));
  const replyTag = parseSignedReplyPlusTag(
    canonicalizeRecipientAddress(event.envelope_to)?.plusTag,
  );
  const customersOf = `(SELECT customer_id FROM customer_identities
    WHERE organization_id = ?1 AND address_blind_idx IN (SELECT value FROM json_each(?3)))`;
  const statement = (sql: string, ...values: unknown[]) =>
    d1.prepare(sql).bind(organizationId, ...values);

  const [duplicates, inboxes, customers, referenced, tagged, numbered, endpoints, number] =
    await d1.batch([
      statement(
        `SELECT 1 FROM messages
         WHERE organization_id = ?1 AND (rfc_message_id = ?2 OR provider_message_id = ?2)
         UNION ALL
         SELECT 1 FROM inbound_mail_events
         WHERE organization_id = ?1 AND inbox_id = ?3 AND provider_message_id = ?2 AND id != ?4`,
        mail.rfcMessageId,
        event.inbox_id,
        event.id,
      ),
      statement(
        "SELECT email_address FROM inboxes WHERE organization_id = ?1 AND disabled_at IS NULL",
      ),
      // Identities come first. A customer known only by its primary address is reused as the author,
      // but the threading queries below trust identities alone.
      statement(
        `SELECT customer_id, 1 AS verified FROM customer_identities
         WHERE organization_id = ?1 AND address_blind_idx IN (SELECT value FROM json_each(?2))
         UNION ALL
         SELECT id, 0 FROM customers
         WHERE organization_id = ?1 AND primary_email_blind_idx IN (SELECT value FROM json_each(?3))
         ORDER BY verified DESC
         LIMIT 1`,
        fromIdx,
        primaryIdx,
      ),
      statement(
        `SELECT ${TICKET_COLUMNS}
         FROM messages m
         JOIN tickets t ON t.id = m.ticket_id AND t.organization_id = m.organization_id
         WHERE +m.organization_id = ?1
           AND m.id IN (
             SELECT id FROM messages
             WHERE organization_id = ?1 AND rfc_message_id IN (SELECT value FROM json_each(?2))
             UNION ALL
             SELECT id FROM messages
             WHERE organization_id = ?1 AND provider_message_id IN (SELECT value FROM json_each(?2))
           )
           AND t.customer_id IN ${customersOf}
         ORDER BY m.created_at DESC
         LIMIT 1`,
        referencesJson,
        threadIdx,
      ),
      statement(
        `SELECT ${TICKET_COLUMNS} FROM tickets t WHERE t.organization_id = ?1 AND t.number = ?2`,
        replyTag?.ticketNumber ?? null,
      ),
      statement(
        `SELECT ${TICKET_COLUMNS} FROM tickets t
         WHERE t.organization_id = ?1 AND t.number = ?2 AND t.customer_id IN ${customersOf}`,
        extractSubjectTicketNumber(mail.parsed.subject),
        fromIdx,
      ),
      statement(
        `SELECT id, organization_id, kind, url, secret, config, enc_key_version, events, enabled,
                failure_count, disabled_at
         FROM webhook_endpoints
         WHERE organization_id = ?1 AND enabled = 1 AND disabled_at IS NULL
         LIMIT 20`,
      ),
      statement(
        reserveNumber
          ? `UPDATE organizations SET next_ticket_number = next_ticket_number + 1 WHERE id = ?1
             RETURNING next_ticket_number - 1 AS number`
          : "SELECT next_ticket_number AS number FROM organizations WHERE id = ?1",
      ),
    ]);

  const ownAddresses = [
    ...batchRows<{ email_address: string }>(inboxes).map((row) => row.email_address),
    run.env.SYSTEM_MAIL_FROM,
  ].flatMap((address) => canonicalizeRecipientAddress(address)?.bare ?? []);

  let existingTicket = batchRows<TicketRow>(referenced)[0] ?? null;
  const taggedTicket = batchRows<TicketRow>(tagged)[0];
  if (!existingTicket && taggedTicket && replyTag) {
    const valid = await verifyReplyToTag(
      keyring,
      organizationId,
      taggedTicket.id,
      replyTag.signature,
    );
    existingTicket = valid ? taggedTicket : null;
  }

  return {
    isDuplicate: batchRows(duplicates).length > 0,
    ownAddresses: new Set(ownAddresses),
    customerId: batchRows<{ customer_id: string }>(customers)[0]?.customer_id ?? null,
    existingTicket: existingTicket ?? batchRows<TicketRow>(numbered)[0] ?? null,
    endpoints: batchRows<WebhookEndpointRow>(endpoints),
    ticketNumber: batchRows<{ number: number }>(number)[0]!.number,
  };
}

/** Encrypts one `webhook_deliveries` row per endpoint subscribed to `eventName`. */
async function prepareWebhooks(
  run: InboundRun,
  endpoints: readonly WebhookEndpointRow[],
  eventName: string,
  data: Record<string, unknown>,
): Promise<PreparedWebhook[]> {
  const { d1, keyring, organizationId, nowMs } = run;
  // With `waitUntil` the rows start leased, because this Worker delivers them right after the
  // commit. Should it die first, cron takes them over when the lease expires.
  const lease = run.opts.waitUntil
    ? { status: "processing", lease_until: nowMs + WEBHOOK_DELIVERY_LEASE_MS }
    : { status: "pending", lease_until: 0 };
  const subscribed = endpoints.filter((endpoint) => {
    try {
      const events: unknown = JSON.parse(endpoint.events);
      return Array.isArray(events) && events.includes(eventName);
    } catch {
      return false;
    }
  });
  return Promise.all(
    subscribed.map(async (endpoint): Promise<PreparedWebhook> => {
      const id = generateId(ID_PREFIXES.webhookDelivery);
      const { payload } = await encryptColumns(
        keyring,
        { organizationId, tableName: "webhook_deliveries", rowId: id },
        {
          payload: JSON.stringify({ id, event: eventName, organizationId, createdAt: nowMs, data }),
        },
      );
      const delivery: WebhookDeliveryRow = {
        id,
        organization_id: organizationId,
        endpoint_id: endpoint.id,
        event: eventName,
        payload,
        enc_key_version: keyring.activeKeyId,
        attempts: 0,
        next_attempt_at: nowMs,
        ...lease,
      };
      return {
        delivery,
        endpoint,
        statement: insertRow(d1, "webhook_deliveries", {
          ...delivery,
          created_at: nowMs,
          updated_at: nowMs,
        }),
      };
    }),
  );
}

/** Best-effort immediate delivery; the rows are durable, so cron covers every failure. */
function dispatchWebhooks(
  run: InboundRun,
  webhooks: readonly PreparedWebhook[],
  selfHosts: ReadonlySet<string> | readonly string[],
): void {
  const { d1, keyring, env, organizationId, nowMs, opts } = run;
  if (!opts.waitUntil || webhooks.length === 0) {
    return;
  }
  opts.waitUntil(
    Promise.allSettled(
      webhooks.map(({ delivery, endpoint }) =>
        attemptWebhookDelivery(d1, keyring, env, {
          deliveryId: delivery.id,
          organizationId,
          selfHosts,
          fetchFn: opts.fetchFn,
          dohFetchFn: opts.dohFetchFn,
          allowTestDomains: opts.allowTestDomains,
          nowMs,
          preloadedDelivery: delivery,
          preloadedEndpoint: endpoint,
        }),
      ),
    ),
  );
}

/** Builds the rows of a customer that writes for the first time. */
async function buildCustomerInserts(
  run: InboundRun,
  sender: Mailbox,
): Promise<{ readonly customerId: string; readonly statements: D1PreparedStatement[] }> {
  const { d1, keyring, organizationId, nowMs } = run;
  const customerId = generateId(ID_PREFIXES.customer);
  const identityId = generateId(ID_PREFIXES.customerIdentity);
  const { email } = sender;
  const name = (sender.name || email.split("@")[0]!.split("+")[0]!).slice(
    0,
    MAX_CUSTOMER_NAME_CHARS,
  );
  const shared = {
    organization_id: organizationId,
    enc_key_version: keyring.activeKeyId,
    created_at: nowMs,
    updated_at: nowMs,
  };
  const [customer, identity, primaryIdx, identityIdx] = await Promise.all([
    encryptColumns(
      keyring,
      { organizationId, tableName: "customers", rowId: customerId },
      { name, email },
    ),
    encryptColumns(
      keyring,
      { organizationId, tableName: "customer_identities", rowId: identityId },
      { address: email },
    ),
    computeBlindIndex(keyring, {
      organizationId,
      tableName: "customers",
      columnName: "email",
      value: email,
    }),
    computeBlindIndex(keyring, {
      organizationId,
      tableName: "customer_identities",
      columnName: "address",
      value: email,
    }),
  ]);
  return {
    customerId,
    statements: [
      insertRow(d1, "customers", {
        ...{ id: customerId, ...shared, ...customer },
        primary_email_blind_idx: primaryIdx,
        normalized_search: plaintextSearch(run, `${name} ${email}`),
        last_contacted_at: nowMs,
      }),
      insertRow(d1, "customer_identities", {
        ...{ id: identityId, ...shared, ...identity },
        customer_id: customerId,
        kind: "email",
        address_blind_idx: identityIdx,
        is_primary: 1,
        source: "inbound_from",
      }),
    ],
  };
}

/** Searchable copy of a text, which exists only in `plaintext_fts` mode. */
function plaintextSearch(run: InboundRun, text: string): string {
  return resolveSearchEncryptionMode(run.env.SEARCH_ENCRYPTION_MODE) === "plaintext_fts"
    ? text.toLowerCase()
    : "";
}

function insertRow(
  d1: D1Database,
  table: string,
  row: Readonly<Record<string, string | number | null>>,
): D1PreparedStatement {
  const columns = Object.keys(row);
  const placeholders = columns.map(() => "?").join(", ");
  return d1
    .prepare(`INSERT INTO ${table} (${columns.join(", ")}) VALUES (${placeholders})`)
    .bind(...Object.values(row));
}

/** Updates the event only while this run still holds its lease. */
function updateEvent(
  run: InboundRun,
  changes: Readonly<Record<string, string | number | null>>,
): D1PreparedStatement {
  const assignments = Object.keys(changes).map((column) => `${column} = ?`);
  return run.d1
    .prepare(
      `UPDATE inbound_mail_events SET ${assignments.join(", ")}, updated_at = ?
       WHERE id = ? AND status = 'processing' AND lease_until = ?`,
    )
    .bind(...Object.values(changes), run.nowMs, run.event.id, run.leaseUntil);
}

/** Writes `rows` and releases the event in one transaction. */
async function releaseEvent(
  run: InboundRun,
  changes: Readonly<Record<string, string | number | null>>,
  rows: readonly D1PreparedStatement[] = [],
): Promise<void> {
  const results = await run.d1.batch([...rows, updateEvent(run, { ...changes, lease_until: 0 })]);
  if (getChangedRowCount(results[rows.length]!) !== 1) {
    throw new LeaseLostError();
  }
}

/** The ticket after a customer reply: reopened, awake, and its snooze time added to the SLA clock. */
function applyReply(
  ticket: TicketRow,
  reopens: boolean,
  nowMs: number,
): { readonly ticket: TicketRow; readonly snoozedMs: number } {
  const status = reopens ? "open" : ticket.status;
  const { resolvedAt, closedAt, waitingSince } = computeStatusTimestamps(
    {
      status: ticket.status,
      resolvedAt: ticket.resolved_at,
      closedAt: ticket.closed_at,
      waitingSince: ticket.waiting_since,
    },
    status,
    nowMs,
  );
  const snoozedMs =
    ticket.snoozed_until !== null && ticket.snooze_started_at !== null
      ? Math.max(0, nowMs - ticket.snooze_started_at)
      : 0;
  return {
    snoozedMs,
    ticket: {
      ...ticket,
      status,
      resolved_at: resolvedAt,
      closed_at: closedAt,
      waiting_since: waitingSince,
      snoozed_until: null,
      snooze_started_at: null,
      snoozed_total_ms: ticket.snoozed_total_ms + snoozedMs,
      version: ticket.version + 1,
    },
  };
}

interface Chunk1Plan {
  readonly stored: StoredMail;
  readonly webhooks: readonly PreparedWebhook[];
  readonly statements: readonly D1PreparedStatement[];
}

/**
 * B2: Builds the single atomic Chunk-1 batch: customer, ticket, message, assignee notification,
 * activity log, webhook deliveries and the event itself. The cursor `-1` marks the idempotent
 * post-commit steps as pending. Two sub-selects answer `NULL` when something changed since the
 * mail was routed, and the `NOT NULL` columns then abort the whole batch:
 * - `messages.organization_id` when this run lost the event,
 * - `messages.ticket_id` / `tickets.number` when the ticket version or the number is taken.
 */
async function planChunk1(
  run: InboundRun,
  mail: InboundMail,
  sender: Mailbox,
  context: MailContext,
  reopens: boolean,
  reservedNumber: number | null,
): Promise<Chunk1Plan> {
  const { d1, keyring, event, organizationId, nowMs } = run;
  const { existingTicket } = context;
  const isNewTicket = existingTicket === null;
  const { effect } = processInboundChunk({ state: "awaiting_first_chunk", isNewTicket });
  const eventName =
    effect === "emit_ticket_created_and_notify" ? "ticket.created" : "message.received";
  const messageId = generateId(ID_PREFIXES.message);

  const created = context.customerId ? null : await buildCustomerInserts(run, sender);
  const customerId = created?.customerId ?? context.customerId!;
  const reply = existingTicket && applyReply(existingTicket, reopens, nowMs);
  const ticket: TicketRow = reply?.ticket ?? {
    id: generateId(ID_PREFIXES.ticket),
    number: reservedNumber ?? context.ticketNumber,
    customer_id: customerId,
    inbox_id: event.inbox_id,
    subject: mail.subject,
    status: "open",
    priority: "normal",
    assigned_user_id: null,
    assigned_team_id: null,
    created_at: nowMs,
    resolved_at: null,
    closed_at: null,
    waiting_since: null,
    snoozed_until: null,
    snooze_started_at: null,
    snoozed_total_ms: 0,
    first_response_at: null,
    version: 1,
  };

  const [encTicket, encMessage, webhooks] = await Promise.all([
    encryptColumns(
      keyring,
      { organizationId, tableName: "tickets", rowId: ticket.id },
      { subject: mail.subject, last_message_preview: mail.preview },
    ),
    encryptColumns(
      keyring,
      { organizationId, tableName: "messages", rowId: messageId },
      { body_text: mail.body },
    ),
    prepareWebhooks(run, context.endpoints, eventName, {
      ticketId: ticket.id,
      ticketNumber: ticket.number,
      messageId,
      status: ticket.status,
      priority: ticket.priority,
    }),
  ]);

  const insertMessage = d1
    .prepare(
      `INSERT INTO messages (
         id, organization_id, ticket_id, author_type, author_customer_id, kind, body_format,
         body_text, normalized_search, enc_key_version, provider_message_id, rfc_message_id,
         delivery_status, created_at
       ) VALUES (
         ?1,
         (SELECT organization_id FROM inbound_mail_events
          WHERE id = ?2 AND status = 'processing' AND lease_until = ?3 AND message_id IS NULL),
         (SELECT id FROM tickets WHERE organization_id = ?4 AND id = ?5 AND version = ?6),
         'customer', ?7, 'message', 'plain', ?8, ?9, ?10, ?11, ?11, 'received', ?12
       )`,
    )
    .bind(
      messageId,
      event.id,
      run.leaseUntil,
      organizationId,
      ticket.id,
      existingTicket?.version ?? ticket.version,
      customerId,
      encMessage.body_text,
      plaintextSearch(run, mail.body.slice(0, 4096)),
      keyring.activeKeyId,
      mail.rfcMessageId,
      nowMs,
    );

  const ticketStatements = reply
    ? [
        insertMessage,
        d1
          .prepare(
            `UPDATE tickets
             SET status = ?1, resolved_at = ?2, closed_at = ?3, waiting_since = ?4,
                 last_message_preview = ?5, message_count = message_count + 1,
                 last_customer_reply_at = ?6, last_reply_at = ?6, updated_at = ?6,
                 snoozed_until = NULL, snooze_started_at = NULL, snooze_reason = NULL,
                 snoozed_total_ms = snoozed_total_ms + ?7,
                 first_response_due_at = first_response_due_at + ?7,
                 resolution_due_at = resolution_due_at + ?7,
                 next_sla_due_at = next_sla_due_at + ?7,
                 version = version + 1
             WHERE organization_id = ?8 AND id = ?9`,
          )
          .bind(
            ticket.status,
            ticket.resolved_at,
            ticket.closed_at,
            ticket.waiting_since,
            encTicket.last_message_preview,
            nowMs,
            reply.snoozedMs,
            organizationId,
            ticket.id,
          ),
        // Single assignee notification on Chunk 1 ONLY!
        ...(ticket.assigned_user_id
          ? [
              insertRow(d1, "notifications", {
                id: generateId(ID_PREFIXES.notification),
                organization_id: organizationId,
                user_id: ticket.assigned_user_id,
                ticket_id: ticket.id,
                type: "customer_reply",
                title: `New customer reply on ticket #${ticket.number}`,
                created_at: nowMs,
              }),
            ]
          : []),
      ]
    : [
        d1
          .prepare(
            `INSERT INTO tickets (
               id, organization_id, number, customer_id, inbox_id, subject, status, priority,
               normalized_search, last_message_preview, enc_key_version, message_count,
               last_customer_reply_at, last_reply_at, version, sla_state, snoozed_total_ms,
               created_at, updated_at
             ) VALUES (
               ?1, ?2,
               CASE WHEN ?3 THEN ?4 ELSE
                 (SELECT next_ticket_number FROM organizations
                  WHERE id = ?2 AND next_ticket_number = ?4)
               END,
               ?5, ?6, ?7, 'open', 'normal', ?8, ?9, ?10, 1, ?11, ?11, 1, 'none', 0, ?11, ?11
             )`,
          )
          .bind(
            ticket.id,
            organizationId,
            reservedNumber === null ? 0 : 1,
            ticket.number,
            customerId,
            event.inbox_id,
            encTicket.subject,
            plaintextSearch(run, mail.subject),
            encTicket.last_message_preview,
            keyring.activeKeyId,
            nowMs,
          ),
        ...(reservedNumber !== null
          ? []
          : [
              d1
                .prepare(
                  `UPDATE organizations
                   SET next_ticket_number = next_ticket_number + 1, updated_at = ?
                   WHERE id = ?`,
                )
                .bind(nowMs, organizationId),
            ]),
        insertMessage,
      ];

  return {
    stored: { ticket, messageId, isNewTicket },
    webhooks,
    statements: [
      ...(created?.statements ?? [
        d1
          .prepare(
            `UPDATE customers SET last_contacted_at = ?, updated_at = ?
             WHERE organization_id = ? AND id = ?`,
          )
          .bind(nowMs, nowMs, organizationId, customerId),
      ]),
      ...ticketStatements,
      buildActivityLogStatement(d1, {
        organizationId,
        ticketId: ticket.id,
        actorType: "customer",
        actorLabel: "Customer",
        eventType: eventName,
        entityType: isNewTicket ? "ticket" : "message",
        entityId: isNewTicket ? ticket.id : messageId,
        metadata: { ticketNumber: ticket.number, channel: "email", inboundEventId: event.id },
        createdAt: nowMs,
      }).statement,
      ...webhooks.map((webhook) => webhook.statement),
      updateEvent(run, {
        message_id: messageId,
        provider_message_id: mail.rfcMessageId,
        attachment_cursor: CHUNK1_POST_STEPS_PENDING_CURSOR,
      }),
    ],
  };
}

/**
 * Chunk 1: routes the mail, runs the Bend 2 RFC 3834 loop/bounce & self-inbox classifier and stores
 * the mail. When an agent, another mail or a ticket creation got in between, it routes again.
 */
async function storeMail(
  run: InboundRun,
  mail: InboundMail,
): Promise<Chunk1Plan | "duplicate" | "suppressed"> {
  let isContended = false;
  let reservedNumber: number | null = null;
  for (let tries = 1; ; tries += 1) {
    const context = await loadMailContext(run, mail, isContended && reservedNumber === null);
    if (isContended) {
      reservedNumber ??= context.ticketNumber;
    }
    if (context.isDuplicate) {
      return "duplicate";
    }
    const { existingTicket, ownAddresses } = context;
    const reopensTicket = existingTicket !== null && existingTicket.status !== "open";
    const disposition = classifyInboundMail(
      buildInboundSignals(mail, run.event.envelope_from, ownAddresses, reopensTicket),
    );
    if (disposition.disposition !== "deliver_human" || !mail.sender) {
      return "suppressed";
    }
    const plan = await planChunk1(
      run,
      mail,
      mail.sender,
      context,
      triggersReopen(disposition),
      reservedNumber,
    );
    try {
      await run.d1.batch([...plan.statements]);
      return plan;
    } catch (err: unknown) {
      const message = collectErrorMessages(err);
      if (message.includes("NOT NULL constraint failed: messages.organization_id")) {
        throw new LeaseLostError();
      }
      const changedMeanwhile =
        isUniqueConstraintError(err) ||
        /NOT NULL constraint failed: (?:messages\.ticket_id|tickets\.number)/.test(message);
      if (!changedMeanwhile || tries >= MAX_STORE_TRIES) {
        throw err;
      }
      // Many mails at once compete for the next number, so the second try takes one up front.
      isContended ||= message.includes("tickets.number");
    }
  }
}

/** Reloads the ticket and message that an earlier attempt or chunk has committed. */
async function loadStoredMail(run: InboundRun, messageId: string): Promise<StoredMail> {
  const ticket = await run.d1
    .prepare(
      `SELECT ${TICKET_COLUMNS}
       FROM messages m
       JOIN tickets t ON t.id = m.ticket_id AND t.organization_id = m.organization_id
       WHERE m.id = ? AND m.organization_id = ?`,
    )
    .bind(messageId, run.organizationId)
    .first<TicketRow>();
  if (!ticket) {
    throw new Error("Referenced Chunk-1 message or ticket row not found.");
  }
  return { ticket, messageId, isNewTicket: false };
}

/**
 * B2: Idempotent steps after the Chunk-1 commit: search document, SLA targets and automations
 * (deduped by `automation_runs`). They run again until the cursor has left `-1`.
 */
async function runPostSteps(
  run: InboundRun,
  mail: InboundMail,
  { ticket, isNewTicket }: StoredMail,
  selfHosts: ReadonlySet<string> | readonly string[],
): Promise<void> {
  const { env, d1, keyring, event, organizationId, nowMs } = run;
  const refreshSearch = (ticketId: string) =>
    safeRefreshTicketSearchDocument(d1, keyring, env, organizationId, ticketId);
  const search = isNewTicket
    ? upsertTicketSearchIndex(d1, keyring, env, organizationId, ticket.id, [
        mail.subject,
        mail.body,
      ]).catch((error: unknown) => {
        console.error(
          sanitizeLogPayload({
            event: "inbound_fts_upsert_failed",
            eventId: event.id,
            ticketId: ticket.id,
            error,
          }),
        );
      })
    : refreshSearch(ticket.id);

  let record;
  try {
    // On a retry an agent may have snoozed the ticket meanwhile, so its own fields count.
    const stored = { ...camelRow(ticket), slaBreachNotifiedAt: null };
    record = { ...stored, ...(await refreshTicketTargets(d1, organizationId, stored, nowMs)) };
  } finally {
    await search;
  }
  await applyAutomations(d1, keyring, {
    organizationId,
    eventKey: `inbound:${event.id}`,
    ticket: record,
    nowMs,
    env,
    selfHosts,
    waitUntil: run.opts.waitUntil,
    onSearchRefreshNeeded: refreshSearch,
  });
}

/**
 * Uploads one chunk of attachments to R2 `<orgId>/mail/<eventId>/<idx>` and returns their rows.
 * A retry uploads the whole chunk again, maybe under a rotated key, so the key version of an
 * existing row follows the latest upload (M17).
 */
async function uploadAttachments(
  run: InboundRun,
  { ticket, messageId }: StoredMail,
  parsed: ParsedPostalEmail,
  startCursor: number,
): Promise<D1PreparedStatement[]> {
  const { env, d1, keyring, event, organizationId, nowMs } = run;
  const chunk = parsed.attachments.slice(startCursor, startCursor + INBOUND_ATTACHMENT_CHUNK_SIZE);
  if (chunk.length === 0) {
    return [];
  }
  // M8: Never stamp `activeKeyId` onto plaintext R2 objects!
  const ssecEnabled = isR2SsecEnabled(env.R2_SSEC_ENABLED);
  const encKeyVersion = ssecEnabled ? keyring.activeKeyId : PLAIN_R2_ENC_VERSION;
  const ssecKey = ssecEnabled
    ? await deriveR2SsecKey(keyring, keyring.activeKeyId, organizationId)
    : null;

  const uploads = await Promise.allSettled(
    chunk.map(async (attachment, offset): Promise<D1PreparedStatement[]> => {
      const index = startCursor + offset;
      const { content } = attachment;
      const bytes = typeof content === "string" ? utf8Encode(content) : new Uint8Array(content);
      const filename = sanitizeAttachmentFilename(attachment.filename, index);
      const contentType = attachment.mimeType?.trim().toLowerCase() || "application/octet-stream";
      const isTooLarge = bytes.byteLength > INBOUND_MAX_ATTACHMENT_BYTES;
      if (isTooLarge || !isSafeInboundAttachment(contentType, filename, bytes)) {
        console.warn(
          sanitizeLogPayload({
            event: isTooLarge
              ? "inbound_attachment_skipped_oversize"
              : "inbound_attachment_skipped_unsafe_type",
            eventId: event.id,
            index,
            size: bytes.byteLength,
            contentType,
          }),
        );
        return [];
      }

      const objectKey = `${organizationId}/mail/${event.id}/${index}`;
      await env.ATTACHMENTS.put(objectKey, bytes, {
        httpMetadata: { contentType },
        ...(ssecKey ? { ssecKey: ssecKey.buffer } : {}),
      });
      return [
        d1
          .prepare(
            `INSERT INTO attachments (
               id, organization_id, ticket_id, message_id, object_key, filename, content_type,
               size, checksum, enc_key_version, created_at
             ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT(object_key) DO UPDATE SET enc_key_version = excluded.enc_key_version`,
          )
          .bind(
            generateId(ID_PREFIXES.attachment),
            organizationId,
            ticket.id,
            messageId,
            objectKey,
            filename,
            contentType,
            bytes.byteLength,
            await sha256Hex(bytes),
            encKeyVersion,
            nowMs,
          ),
      ];
    }),
  );
  const rows = uploads.flatMap((upload) => (upload.status === "fulfilled" ? upload.value : []));
  const failure = uploads.find((upload) => upload.status === "rejected");
  if (failure) {
    // Agents see the files that did arrive, and erasure finds them, even if no retry succeeds.
    if (rows.length > 0) {
      await d1.batch(rows);
    }
    throw failure.reason;
  }
  return rows;
}

async function deleteStagedMail(run: InboundRun): Promise<void> {
  await run.env.ATTACHMENTS.delete(run.event.staging_object_key).catch(() => {});
}

/** Explains why an event could not be claimed. */
async function describeUnclaimed(
  d1: D1Database,
  eventId: string,
  nowMs: number,
): Promise<ProcessInboundMailEventResult> {
  const event = await d1
    .prepare(`SELECT ${EVENT_COLUMNS} FROM inbound_mail_events WHERE id = ?`)
    .bind(eventId)
    .first<InboundEventRow>();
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
  const isLeased = event.status === "processing" && event.lease_until > nowMs;
  const dueAt = isLeased ? event.lease_until : event.next_attempt_at;
  return {
    eventId,
    outcome: isLeased || dueAt <= nowMs ? "leased_by_other" : "deferred",
    retryDelaySeconds: Math.max(1, Math.ceil((dueAt - nowMs) / 1_000)),
  };
}

async function recordInboundFailure(
  run: InboundRun,
  error: unknown,
  postStepsDone: boolean,
): Promise<ProcessInboundMailEventResult> {
  const { event, organizationId, nowMs } = run;
  const eventId = event.id;
  const attempts = event.attempts + 1;
  const exhausted = attempts >= INBOUND_MAX_ATTEMPTS;
  const backoffMs = computeMailRetryBackoffMs(attempts);
  console.error(
    sanitizeLogPayload({
      event: "inbound_mail_processing_failed",
      eventId,
      organizationId,
      attempts,
      error,
    }),
  );
  const recorded = await updateEvent(run, {
    status: "failed",
    attempts,
    lease_until: 0,
    next_attempt_at: exhausted ? 0 : nowMs + backoffMs,
    terminal_reason: exhausted ? "max_retries_exhausted" : null,
    last_error: "inbound_processing_error",
    ...(postStepsDone ? { attachment_cursor: 0 } : {}),
  }).run();
  if (getChangedRowCount(recorded) !== 1) {
    return { eventId, outcome: "leased_by_other" };
  }
  return exhausted
    ? { eventId, outcome: "failed_terminal", terminalReason: "max_retries_exhausted" }
    : { eventId, outcome: "retry_scheduled", retryDelaySeconds: Math.ceil(backoffMs / 1_000) };
}

/**
 * Processes a staged `inbound_mail_events` record:
 * - Claims it for 60 s, honouring `next_attempt_at` (M08) without using up an attempt.
 * - Reads and parses the staged MIME object (`readStagedMail`, lazy `postal-mime`).
 * - Chunk 1 (`storeMail`): deduplicates, classifies and threads the mail, and commits ticket, message,
 *   notification, activity log and webhook deliveries in ONE atomic `d1.batch()`.
 * - Runs the idempotent post-commit steps (`runPostSteps`) while `attachment_cursor < 0`.
 * - Uploads attachments in chunks of 5 (<= 15 MiB each), cleans up staging, and sets `envelope_from = NULL`.
 */
export async function processInboundMailEvent(
  env: InboundWorkerEnv,
  d1: D1Database,
  keyring: Keyring,
  eventId: string,
  opts: ProcessInboundMailEventOptions = {},
): Promise<ProcessInboundMailEventResult> {
  const nowMs = opts.nowMs ?? Date.now();
  const leaseUntil = nowMs + INBOUND_LEASE_MS;
  const event = await d1
    .prepare(
      `UPDATE inbound_mail_events
       SET status = 'processing', lease_until = ?1, updated_at = ?2
       WHERE id = ?3
         AND terminal_reason IS NULL
         AND next_attempt_at <= ?2
         AND (status IN ('staged', 'failed') OR (status = 'processing' AND lease_until <= ?2))
       RETURNING ${EVENT_COLUMNS}`,
    )
    .bind(leaseUntil, nowMs, eventId)
    .first<InboundEventRow>();
  if (!event) {
    return describeUnclaimed(d1, eventId, nowMs);
  }

  const organizationId = event.organization_id;
  const run: InboundRun = { env, d1, keyring, opts, event, organizationId, leaseUntil, nowMs };
  let postStepsDone = false;
  try {
    const [raw, selfHosts] = await Promise.all([
      readStagedMail(env.ATTACHMENTS, keyring, organizationId, event.staging_object_key),
      opts.selfHosts ?? loadSelfHosts(d1, env),
    ]);
    if (!raw) {
      const terminalReason = "staging_failed";
      await releaseEvent(run, {
        status: "failed",
        terminal_reason: terminalReason,
        last_error: "staging_object_missing",
      });
      return { eventId, outcome: "failed_terminal", terminalReason };
    }
    const mail = await parseMail(raw, event.envelope_from);

    let stored: StoredMail;
    if (event.message_id === null) {
      const plan = await storeMail(run, mail);
      if (plan === "duplicate") {
        await releaseEvent(run, { status: "completed", envelope_from: null, completed_at: nowMs });
        await deleteStagedMail(run);
        return { eventId, outcome: "duplicate" };
      }
      if (plan === "suppressed") {
        // Hard suppress: NEVER reopen a ticket or answer automatically!
        await releaseEvent(run, {
          status: "suppressed",
          envelope_from: null,
          provider_message_id: mail.rfcMessageId,
          completed_at: nowMs,
        });
        return { eventId, outcome: "suppressed" };
      }
      stored = plan.stored;
      dispatchWebhooks(run, plan.webhooks, selfHosts);
    } else {
      stored = await loadStoredMail(run, event.message_id);
    }

    const needsPostSteps = event.message_id === null || event.attachment_cursor < 0;
    if (needsPostSteps) {
      await runPostSteps(run, mail, stored, selfHosts);
      postStepsDone = true;
    } else if (processInboundChunk({ state: "streaming_remaining_chunks" }).effect !== "none") {
      throw new Error("Chunk 2+ unexpectedly requested side effects.");
    }

    const startCursor = Math.max(0, event.attachment_cursor);
    const rows = await uploadAttachments(run, stored, mail.parsed, startCursor);
    const totalAttachments = mail.parsed.attachments.length;
    const attachmentCursor = Math.min(
      startCursor + INBOUND_ATTACHMENT_CHUNK_SIZE,
      Math.max(startCursor, totalAttachments),
    );
    const isPaused = attachmentCursor < totalAttachments;
    if (isPaused) {
      await releaseEvent(
        run,
        { status: "staged", attachment_cursor: attachmentCursor, next_attempt_at: 0 },
        rows,
      );
      await enqueueEvent(env, eventId, organizationId);
    } else {
      await releaseEvent(
        run,
        {
          status: "completed",
          envelope_from: null,
          attachment_cursor: attachmentCursor,
          completed_at: nowMs,
        },
        rows,
      );
      // Only after the commit: a retry still needs the staged mail.
      await deleteStagedMail(run);
    }
    return {
      eventId,
      outcome: isPaused ? "chunk_paused" : "completed",
      ticketId: stored.ticket.id,
      messageId: stored.messageId,
      isNewTicket: stored.isNewTicket,
      attachmentCursor,
      totalAttachments,
      emittedChunk1SideEffects: needsPostSteps,
    };
  } catch (err: unknown) {
    if (err instanceof LeaseLostError) {
      return { eventId, outcome: "leased_by_other" };
    }
    return recordInboundFailure(run, err, postStepsDone);
  }
}
