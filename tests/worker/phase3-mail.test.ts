// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { env } from "cloudflare:test";
import { beforeAll, describe, expect, it } from "vitest";
import journal from "../../drizzle/migrations/meta/_journal.json";
import {
  computeBlindIndex,
  createKeyring,
  decryptField,
  deriveR2SsecKey,
  encodeHex,
  encryptField,
  generateCsrfToken,
  generateSessionToken,
  hashCsrfToken,
  hashSessionToken,
  isEncryptedEnvelope,
  signReplyToTag,
  signWebhookPayload,
  utf8Encode,
  type Keyring,
} from "../../src/crypto";
import { enableForeignKeys } from "../../src/db/client";
import type { Env } from "../../src/env";
import {
  checkDeploymentReadiness,
  classifyCloudflareSendError,
  CLOUDFLARE_MAX_RAW_ATTACHMENT_BYTES,
  CloudflareEmailTransport,
  computeMailSuppressionBlindIndex,
  CustomHttpTransport,
  encodeBase64Standard,
  formatSignedReplyToAddress,
  handleInboundEmail,
  HTTP_MAX_RAW_ATTACHMENT_BYTES,
  isSafeInboundAttachment,
  LocalCaptureTransport,
  OutgoingMailTransportError,
  PLAIN_R2_ENC_VERSION,
  PostmarkHttpTransport,
  processEmailEventsBatch,
  processInboundMailEvent,
  processOutboundMailJob,
  ResendHttpTransport,
  resolveMailTransport,
  sendSystemMail,
  sha256Hex,
  type OutboundMailEnvelope,
} from "../../src/mail";
import { SESSION_COOKIE_HOST, CSRF_COOKIE_HOST } from "../../src/middleware";
import {
  createMailRecoveryRoutes,
  createReadinessAndDevMailRoutes,
} from "../../src/routes/mail-recovery";
import { createInboundWebhooksRoutes } from "../../src/routes/webhooks-inbound";
import { ERROR_CODES, ServiceMisconfiguredError } from "../../src/shared/errors";
import { generateId, ID_PREFIXES } from "../../src/shared/ids";
import { createApp } from "../../src/worker/app";

const migrationSqlFiles = import.meta.glob("../../drizzle/migrations/*.sql", {
  query: "?raw",
  import: "default",
  eager: true,
}) as Record<string, string>;

/** Encrypts an outbound envelope the way the ticket repo stores it. */
async function encryptEnvelope(
  keyring: Keyring,
  organizationId: string,
  jobId: string,
  envelope: OutboundMailEnvelope,
): Promise<string> {
  return encryptField(
    keyring,
    { organizationId, tableName: "outbound_mail_jobs", rowId: jobId, columnName: "envelope" },
    JSON.stringify(envelope),
  );
}

async function applyAllMigrations(db: D1Database): Promise<void> {
  await enableForeignKeys(db);
  for (const entry of journal.entries) {
    const key = `../../drizzle/migrations/${entry.tag}.sql`;
    const rawSql = migrationSqlFiles[key];
    if (!rawSql) {
      throw new Error(`Missing bundled SQL migration for journal tag: ${entry.tag}`);
    }
    const statements = rawSql
      .split("--> statement-breakpoint")
      .map((s) => s.trim())
      .filter((s) => s.length > 0);
    for (const stmt of statements) {
      await db.prepare(stmt).run();
    }
  }
}

function createMockQueue(): {
  readonly queue: Queue<unknown>;
  readonly sent: unknown[];
} {
  const sent: unknown[] = [];
  const queue = {
    send: async (body: unknown) => {
      sent.push(body);
    },
    sendBatch: async (messages: Iterable<{ body: unknown }>) => {
      for (const m of messages) {
        sent.push(m.body);
      }
    },
  } as unknown as Queue<unknown>;
  return { queue, sent };
}

function createMockRateLimit(allow = true): RateLimit {
  return {
    limit: async () => ({ success: allow }),
  } as unknown as RateLimit;
}

function makeRawMimeStream(raw: string): ReadableStream<Uint8Array> {
  const bytes = utf8Encode(raw);
  return new ReadableStream<Uint8Array>({
    start(controller) {
      controller.enqueue(bytes);
      controller.close();
    },
  });
}

function createMockForwardableEmail(options: {
  readonly from: string;
  readonly to: string;
  readonly raw: string;
  readonly rawSize?: number;
}): {
  readonly message: ForwardableEmailMessage;
  readonly rejectedReasons: string[];
} {
  const rejectedReasons: string[] = [];
  const rawBytes = utf8Encode(options.raw);
  const message = {
    from: options.from,
    to: options.to,
    headers: new Headers(),
    raw: makeRawMimeStream(options.raw),
    rawSize: options.rawSize ?? rawBytes.byteLength,
    canBeForwarded: true,
    setReject: (reason: string) => {
      rejectedReasons.push(reason);
    },
    forward: async () => ({ messageId: "<fwd@rezolv.help>" }),
    reply: async () => ({ messageId: "<reply@rezolv.help>" }),
  } as unknown as ForwardableEmailMessage;
  return { message, rejectedReasons };
}

function createMockExecutionContext(): ExecutionContext {
  return {
    waitUntil: () => {},
    passThroughOnException: () => {},
    props: {},
  } as unknown as ExecutionContext;
}

function createMockQueueMessage<T>(
  id: string,
  body: T,
): {
  readonly message: Message<T>;
  readonly acked: () => boolean;
  readonly retryCalls: Array<{ delaySeconds?: number } | undefined>;
} {
  let isAcked = false;
  const retryCalls: Array<{ delaySeconds?: number } | undefined> = [];
  const message = {
    id,
    timestamp: new Date(),
    body,
    attempts: 1,
    ack: () => {
      isAcked = true;
    },
    retry: (opts?: { delaySeconds?: number }) => {
      retryCalls.push(opts);
    },
  } as unknown as Message<T>;
  return { message, acked: () => isAcked, retryCalls };
}

async function seedTenantWithAdminSession(suffix: string): Promise<{
  readonly orgId: string;
  readonly ownerId: string;
  readonly adminId: string;
  readonly agentId: string;
  readonly inboxId: string;
  readonly inboxEmail: string;
  readonly customerId: string;
  readonly customerEmail: string;
  readonly ownerCookieHeader: string;
  readonly ownerCsrfToken: string;
  readonly adminCookieHeader: string;
  readonly adminCsrfToken: string;
  readonly agentCookieHeader: string;
  readonly agentCsrfToken: string;
  readonly now: number;
}> {
  const now = Date.now();
  const orgId = generateId(ID_PREFIXES.organization);
  const ownerId = generateId(ID_PREFIXES.user);
  const adminId = generateId(ID_PREFIXES.user);
  const agentId = generateId(ID_PREFIXES.user);
  const inboxId = generateId(ID_PREFIXES.inbox);
  const customerId = generateId(ID_PREFIXES.customer);
  const identityId = generateId(ID_PREFIXES.customerIdentity);
  const inboxEmail = `support-${suffix}@rezolv.help`;
  const customerEmail = `customer-${suffix}@external-mail.org`;

  const keyring = createKeyring(env);
  const [encName, encEmail, encIdentity, primaryBlind, identityBlind] = await Promise.all([
    encryptField(
      keyring,
      { organizationId: orgId, tableName: "customers", rowId: customerId, columnName: "name" },
      "Jane Customer",
    ),
    encryptField(
      keyring,
      { organizationId: orgId, tableName: "customers", rowId: customerId, columnName: "email" },
      customerEmail,
    ),
    encryptField(
      keyring,
      {
        organizationId: orgId,
        tableName: "customer_identities",
        rowId: identityId,
        columnName: "address",
      },
      customerEmail,
    ),
    computeBlindIndex(keyring, {
      organizationId: orgId,
      tableName: "customers",
      columnName: "email",
      value: customerEmail,
    }),
    computeBlindIndex(keyring, {
      organizationId: orgId,
      tableName: "customer_identities",
      columnName: "address",
      value: customerEmail,
    }),
  ]);

  const ownerSessionToken = generateSessionToken();
  const ownerCsrfToken = generateCsrfToken();
  const adminSessionToken = generateSessionToken();
  const adminCsrfToken = generateCsrfToken();
  const agentSessionToken = generateSessionToken();
  const agentCsrfToken = generateCsrfToken();
  const [
    ownerTokenHash,
    ownerCsrfHash,
    adminTokenHash,
    adminCsrfHash,
    agentTokenHash,
    agentCsrfHash,
  ] = await Promise.all([
    hashSessionToken(keyring, ownerSessionToken),
    hashCsrfToken(keyring, ownerCsrfToken),
    hashSessionToken(keyring, adminSessionToken),
    hashCsrfToken(keyring, adminCsrfToken),
    hashSessionToken(keyring, agentSessionToken),
    hashCsrfToken(keyring, agentCsrfToken),
  ]);

  await env.DB.batch([
    env.DB.prepare(
      "INSERT INTO organizations (id, name, slug, support_email, next_ticket_number, created_at, updated_at) VALUES (?, ?, ?, ?, 1001, ?, ?)",
    ).bind(orgId, `Mail Org ${suffix}`, `mail-org-${suffix}`, inboxEmail, now, now),
    env.DB.prepare(
      "INSERT INTO users (id, email, name, password_hash, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)",
    ).bind(
      ownerId,
      `owner-${suffix}@rezolv.help`,
      "Owner",
      "$pbkdf2-sha256$v=1$i=100000$a$b",
      now,
      now,
    ),
    env.DB.prepare(
      "INSERT INTO users (id, email, name, password_hash, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)",
    ).bind(
      adminId,
      `admin-${suffix}@rezolv.help`,
      "Admin",
      "$pbkdf2-sha256$v=1$i=100000$a$b",
      now,
      now,
    ),
    env.DB.prepare(
      "INSERT INTO users (id, email, name, password_hash, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)",
    ).bind(
      agentId,
      `agent-${suffix}@rezolv.help`,
      "Agent",
      "$pbkdf2-sha256$v=1$i=100000$a$b",
      now,
      now,
    ),
    env.DB.prepare(
      "INSERT INTO organization_memberships (organization_id, user_id, role, created_at) VALUES (?, ?, 'owner', ?)",
    ).bind(orgId, ownerId, now),
    env.DB.prepare(
      "INSERT INTO organization_memberships (organization_id, user_id, role, created_at) VALUES (?, ?, 'admin', ?)",
    ).bind(orgId, adminId, now),
    env.DB.prepare(
      "INSERT INTO organization_memberships (organization_id, user_id, role, created_at) VALUES (?, ?, 'agent', ?)",
    ).bind(orgId, agentId, now),
    env.DB.prepare(
      "INSERT INTO inboxes (id, organization_id, name, email_address, provider, is_default, created_at, updated_at) VALUES (?, ?, 'Support', ?, 'cloudflare', 1, ?, ?)",
    ).bind(inboxId, orgId, inboxEmail, now, now),
    env.DB.prepare(
      "INSERT INTO customers (id, organization_id, name, email, primary_email_blind_idx, enc_key_version, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
    ).bind(customerId, orgId, encName, encEmail, primaryBlind, keyring.activeKeyId, now, now),
    env.DB.prepare(
      "INSERT INTO customer_identities (id, organization_id, customer_id, kind, address, address_blind_idx, is_primary, source, enc_key_version, created_at, updated_at) VALUES (?, ?, ?, 'email', ?, ?, 1, 'manual', ?, ?, ?)",
    ).bind(
      identityId,
      orgId,
      customerId,
      encIdentity,
      identityBlind,
      keyring.activeKeyId,
      now,
      now,
    ),
    env.DB.prepare(
      "INSERT INTO sessions (id, user_id, organization_id, token_hash, csrf_token_hash, expires_at, last_seen_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
    ).bind(
      generateId(ID_PREFIXES.session),
      ownerId,
      orgId,
      ownerTokenHash,
      ownerCsrfHash,
      now + 3_600_000,
      now,
      now,
    ),
    env.DB.prepare(
      "INSERT INTO sessions (id, user_id, organization_id, token_hash, csrf_token_hash, expires_at, last_seen_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
    ).bind(
      generateId(ID_PREFIXES.session),
      adminId,
      orgId,
      adminTokenHash,
      adminCsrfHash,
      now + 3_600_000,
      now,
      now,
    ),
    env.DB.prepare(
      "INSERT INTO sessions (id, user_id, organization_id, token_hash, csrf_token_hash, expires_at, last_seen_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
    ).bind(
      generateId(ID_PREFIXES.session),
      agentId,
      orgId,
      agentTokenHash,
      agentCsrfHash,
      now + 3_600_000,
      now,
      now,
    ),
  ]);

  return {
    orgId,
    ownerId,
    adminId,
    agentId,
    inboxId,
    inboxEmail,
    customerId,
    customerEmail,
    ownerCookieHeader: `${SESSION_COOKIE_HOST}=${ownerSessionToken}; ${CSRF_COOKIE_HOST}=${ownerCsrfToken}`,
    ownerCsrfToken,
    adminCookieHeader: `${SESSION_COOKIE_HOST}=${adminSessionToken}; ${CSRF_COOKIE_HOST}=${adminCsrfToken}`,
    adminCsrfToken,
    agentCookieHeader: `${SESSION_COOKIE_HOST}=${agentSessionToken}; ${CSRF_COOKIE_HOST}=${agentCsrfToken}`,
    agentCsrfToken,
    now,
  };
}

async function seedTicketAndOutboundJob(options: {
  readonly orgId: string;
  readonly inboxId: string;
  readonly inboxEmail: string;
  readonly customerId: string;
  readonly customerEmail: string;
  readonly subject?: string;
  readonly text?: string;
  readonly priorCustomerRfcId?: string;
  readonly priorAgentRfcId?: string;
  readonly attachments?: ReadonlyArray<{
    readonly objectKey: string;
    readonly filename: string;
    readonly contentType: string;
    readonly size: number;
    readonly checksum: string;
    readonly encKeyVersion: string;
  }>;
}): Promise<{
  readonly ticketId: string;
  readonly ticketNumber: number;
  readonly messageId: string;
  readonly jobId: string;
}> {
  const now = Date.now();
  const keyring = createKeyring(env);
  const ticketId = generateId(ID_PREFIXES.ticket);
  const messageId = generateId(ID_PREFIXES.message);
  const jobId = generateId(ID_PREFIXES.outboundMailJob);
  const numRow = await env.DB.prepare(
    "UPDATE organizations SET next_ticket_number = next_ticket_number + 1 WHERE id = ? RETURNING next_ticket_number - 1 AS num",
  )
    .bind(options.orgId)
    .first<{ num: number }>();
  const ticketNumber = numRow?.num ?? 1001;

  const subject = options.subject ?? "Billing question";
  const text = options.text ?? "Here is your invoice update.";

  const [encSubj, encBody, encEnvelope] = await Promise.all([
    encryptField(
      keyring,
      {
        organizationId: options.orgId,
        tableName: "tickets",
        rowId: ticketId,
        columnName: "subject",
      },
      subject,
    ),
    encryptField(
      keyring,
      {
        organizationId: options.orgId,
        tableName: "messages",
        rowId: messageId,
        columnName: "body_text",
      },
      text,
    ),
    encryptEnvelope(keyring, options.orgId, jobId, {
      from: options.inboxEmail,
      to: options.customerEmail,
      subject: `Re: ${subject} [#${ticketNumber}]`,
      text,
      inboxEmail: options.inboxEmail,
      ticketId,
      ticketNumber,
      customerId: options.customerId,
      ...(options.attachments ? { attachments: [...options.attachments] } : {}),
    }),
  ]);

  const batch: D1PreparedStatement[] = [
    env.DB.prepare(
      `INSERT INTO tickets (
         id, organization_id, number, customer_id, inbox_id, subject, status, priority,
         enc_key_version, message_count, version, created_at, updated_at
       ) VALUES (?, ?, ?, ?, ?, ?, 'open', 'normal', ?, 1, 1, ?, ?)`,
    ).bind(
      ticketId,
      options.orgId,
      ticketNumber,
      options.customerId,
      options.inboxId,
      encSubj,
      keyring.activeKeyId,
      now,
      now,
    ),
  ];

  if (options.priorCustomerRfcId) {
    const priorId = generateId(ID_PREFIXES.message);
    const encPrior = await encryptField(
      keyring,
      {
        organizationId: options.orgId,
        tableName: "messages",
        rowId: priorId,
        columnName: "body_text",
      },
      "Initial customer question",
    );
    batch.push(
      env.DB.prepare(
        `INSERT INTO messages (
           id, organization_id, ticket_id, author_type, author_customer_id, kind, body_format,
           body_text, enc_key_version, rfc_message_id, delivery_status, created_at
         ) VALUES (?, ?, ?, 'customer', ?, 'message', 'plain', ?, ?, ?, 'received', ?)`,
      ).bind(
        priorId,
        options.orgId,
        ticketId,
        options.customerId,
        encPrior,
        keyring.activeKeyId,
        options.priorCustomerRfcId,
        now - 2_000,
      ),
    );
  }

  if (options.priorAgentRfcId) {
    const priorAgentId = generateId(ID_PREFIXES.message);
    const encPrior = await encryptField(
      keyring,
      {
        organizationId: options.orgId,
        tableName: "messages",
        rowId: priorAgentId,
        columnName: "body_text",
      },
      "First agent follow-up",
    );
    batch.push(
      env.DB.prepare(
        `INSERT INTO messages (
           id, organization_id, ticket_id, author_type, kind, body_format,
           body_text, enc_key_version, rfc_message_id, delivery_status, created_at
         ) VALUES (?, ?, ?, 'agent', 'message', 'plain', ?, ?, ?, 'sent', ?)`,
      ).bind(
        priorAgentId,
        options.orgId,
        ticketId,
        encPrior,
        keyring.activeKeyId,
        options.priorAgentRfcId,
        now - 1_000,
      ),
    );
  }

  batch.push(
    env.DB.prepare(
      `INSERT INTO messages (
         id, organization_id, ticket_id, author_type, kind, body_format,
         body_text, enc_key_version, delivery_status, created_at
       ) VALUES (?, ?, ?, 'agent', 'message', 'plain', ?, ?, 'queued', ?)`,
    ).bind(messageId, options.orgId, ticketId, encBody, keyring.activeKeyId, now),
    env.DB.prepare(
      `INSERT INTO outbound_mail_jobs (
         id, organization_id, message_id, idempotency_key, status, attempts, next_attempt_at,
         lease_until, dispatch_until, generation, envelope, enc_key_version, created_at, updated_at
       ) VALUES (?, ?, ?, ?, 'pending', 0, ?, 0, 0, 1, ?, ?, ?, ?)`,
    ).bind(
      jobId,
      options.orgId,
      messageId,
      `idem_${jobId}`,
      now,
      encEnvelope,
      keyring.activeKeyId,
      now,
      now,
    ),
  );

  await env.DB.batch(batch);
  return { ticketId, ticketNumber, messageId, jobId };
}

function buildMultipartMimeWithAttachments(options: {
  readonly from: string;
  readonly to: string;
  readonly subject: string;
  readonly messageId: string;
  readonly text: string;
  readonly extraHeaders?: readonly string[];
  readonly attachments?: ReadonlyArray<{
    readonly filename: string;
    readonly contentType: string;
    readonly content: string;
  }>;
}): string {
  const boundary = "----RezolvTestBoundary991";
  const headers = [
    `From: ${options.from}`,
    `To: ${options.to}`,
    `Subject: ${options.subject}`,
    `Message-ID: ${options.messageId}`,
    ...(options.extraHeaders ?? []),
    "MIME-Version: 1.0",
    `Content-Type: multipart/mixed; boundary="${boundary}"`,
  ];

  const parts: string[] = [
    `--${boundary}\r\nContent-Type: text/plain; charset="utf-8"\r\n\r\n${options.text}\r\n`,
  ];

  for (const att of options.attachments ?? []) {
    const b64 = encodeBase64Standard(utf8Encode(att.content));
    parts.push(
      `--${boundary}\r\n` +
        `Content-Type: ${att.contentType}; name="${att.filename}"\r\n` +
        `Content-Disposition: attachment; filename="${att.filename}"\r\n` +
        `Content-Transfer-Encoding: base64\r\n\r\n` +
        `${b64}\r\n`,
    );
  }

  parts.push(`--${boundary}--\r\n`);
  return `${headers.join("\r\n")}\r\n\r\n${parts.join("")}`;
}

async function signSvixTestHeaders(
  secretWithPrefix: string,
  svixId: string,
  timestampSec: number,
  rawBody: string,
): Promise<{
  readonly "svix-id": string;
  readonly "svix-timestamp": string;
  readonly "svix-signature": string;
}> {
  const rawB64 = secretWithPrefix.replace(/^whsec_/, "");
  const bin = atob(rawB64);
  const keyBytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) {
    keyBytes[i] = bin.charCodeAt(i);
  }
  const key = await crypto.subtle.importKey(
    "raw",
    keyBytes,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const mac = new Uint8Array(
    await crypto.subtle.sign("HMAC", key, utf8Encode(`${svixId}.${timestampSec}.${rawBody}`)),
  );
  return {
    "svix-id": svixId,
    "svix-timestamp": String(timestampSec),
    "svix-signature": `v1,${encodeBase64Standard(mac)}`,
  };
}

describe("Phase 3b — Cloudflare Email Service, Pluggable Transports, Inbound/Outbound/Events, Recovery & Readiness", () => {
  beforeAll(async () => {
    await applyAllMigrations(env.DB);
  });

  // =========================================================================
  // 1. Transports & Resolver Precedence
  // =========================================================================
  describe("Transports & resolveMailTransport precedence", () => {
    it("CloudflareEmailTransport sends raw Uint8Array with disposition='attachment', enforces 20 MiB cap, classifies symbolic errors & safely times out", async () => {
      const capturedBuilders: EmailMessageBuilder[] = [];
      const mockBinding: SendEmail = {
        send: async (builder: EmailMessage | EmailMessageBuilder) => {
          capturedBuilders.push(builder as EmailMessageBuilder);
          return { messageId: "cf-msg-101@rezolv.help" };
        },
      };

      const transport = new CloudflareEmailTransport(mockBinding);
      expect(transport.id).toBe("cloudflare");
      expect(transport.supportsIdempotencyKey).toBe(false);
      expect(transport.assignsMessageId).toBe(true);
      expect(transport.maxRawAttachmentBytes).toBe(CLOUDFLARE_MAX_RAW_ATTACHMENT_BYTES);

      const rawBytes = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
      const res = await transport.send({
        from: "support@rezolv.help",
        to: "alice@example.org",
        subject: "Test with binary PNG",
        text: "Hello world",
        replyTo: "support+t1001.abcdefghijklmnop@rezolv.help",
        inReplyTo: "root-1@example.org",
        references: ["root-1@example.org", "<mid-2@rezolv.help>"],
        attachments: [
          {
            filename: "logo.png",
            contentType: "image/png",
            content: rawBytes,
          },
        ],
      });

      expect(res.providerMessageId).toBe("<cf-msg-101@rezolv.help>");
      expect(capturedBuilders).toHaveLength(1);
      const sentBuilder = capturedBuilders[0]!;
      expect(sentBuilder.headers?.["In-Reply-To"]).toBe("<root-1@example.org>");
      expect(sentBuilder.headers?.References).toBe("<root-1@example.org> <mid-2@rezolv.help>");
      expect(sentBuilder.attachments).toHaveLength(1);
      const sentAtt = sentBuilder.attachments![0]!;
      expect(sentAtt.disposition).toBe("attachment");
      expect(sentAtt.filename).toBe("logo.png");
      expect(sentAtt.type).toBe("image/png");
      // Raw Uint8Array passed directly — zero base64 string conversion!
      expect(sentAtt.content).toBeInstanceOf(Uint8Array);
      expect(sentAtt.content).toBe(rawBytes);

      // 20 MiB raw cap enforcement
      const oversized = new Uint8Array(CLOUDFLARE_MAX_RAW_ATTACHMENT_BYTES + 1);
      expect(() =>
        transport.precheck({
          from: "support@rezolv.help",
          to: "alice@example.org",
          subject: "Oversized",
          text: "Too big",
          attachments: [
            { filename: "huge.bin", contentType: "application/octet-stream", content: oversized },
          ],
        }),
      ).toThrowError(OutgoingMailTransportError);

      // Symbolic error classification matrix
      for (const code of ["E_RATE_LIMIT_EXCEEDED", "E_DAILY_LIMIT_EXCEEDED"]) {
        const classified = classifyCloudflareSendError(
          Object.assign(new Error("throttled"), { code }),
        );
        expect(classified.failureClass).toBe("retryable_throttle");
        expect(classified.symbolicCode).toBe(code);
      }
      expect(classifyCloudflareSendError({ status: 429, message: "Too many" }).failureClass).toBe(
        "retryable_throttle",
      );
      for (const code of [
        "E_DOMAIN_NOT_VERIFIED",
        "E_SENDER_NOT_VERIFIED",
        "E_RECIPIENT_PLAN_RESTRICTED",
        "E_HEADER_NOT_ALLOWED",
        "E_HEADER_USE_API_FIELD",
      ]) {
        const classified = classifyCloudflareSendError(new Error(`Rejected: ${code}`));
        expect(classified.failureClass).toBe("permanent_rejected");
        expect(classified.symbolicCode).toBe(code);
      }
      expect(classifyCloudflareSendError(new Error("socket reset")).failureClass).toBe(
        "delivery_uncertain",
      );

      // Timeout race attaches .catch(() => {}) to dangling binding promise so late rejection never crashes
      let rejectLate!: (err: Error) => void;
      const slowBinding: SendEmail = {
        send: () =>
          new Promise<EmailSendResult>((_resolve, reject) => {
            rejectLate = reject;
          }),
      };
      const fastTimeoutTransport = new CloudflareEmailTransport(slowBinding, 25);
      await expect(
        fastTimeoutTransport.send({
          from: "support@rezolv.help",
          to: "alice@example.org",
          subject: "Slow send",
          text: "Body",
        }),
      ).rejects.toMatchObject({
        failureClass: "delivery_uncertain",
        symbolicCode: "send_timeout",
      });
      // Trigger late rejection after timeout settled — must NOT cause unhandled rejection!
      rejectLate(new Error("late binding failure after timeout"));
      await new Promise((r) => setTimeout(r, 15));
    });

    it("ResendHttpTransport, PostmarkHttpTransport, CustomHttpTransport (SSRF + manual redirect) and LocalCaptureTransport enforce caps and wire contracts", async () => {
      // 1. Resend: Idempotency-Key + Base64 attachment + 10 MiB cap
      let resendUrl = "";
      let resendHeaders: Record<string, string> = {};
      let resendBody: Record<string, unknown> = {};
      const resend = new ResendHttpTransport("re_test_key", {
        fetchFn: (async (input: RequestInfo | URL, init?: RequestInit) => {
          resendUrl = String(input);
          resendHeaders = (init?.headers ?? {}) as Record<string, string>;
          resendBody = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
          return new Response(JSON.stringify({ id: "re_abc123" }), { status: 200 });
        }) as typeof fetch,
      });

      expect(resend.id).toBe("http-resend");
      expect(resend.supportsIdempotencyKey).toBe(true);
      expect(resend.assignsMessageId).toBe(false);
      expect(resend.maxRawAttachmentBytes).toBe(HTTP_MAX_RAW_ATTACHMENT_BYTES);

      const resendOut = await resend.send(
        {
          from: "support@rezolv.help",
          to: "bob@example.org",
          subject: "Hello Resend",
          text: "Hi Bob",
          attachments: [
            {
              filename: "note.txt",
              contentType: "text/plain",
              content: utf8Encode("hello-attachment"),
            },
          ],
        },
        { idempotencyKey: "idem-key-1" },
      );
      expect(resendUrl).toBe("https://api.resend.com/emails");
      expect(resendHeaders["Idempotency-Key"]).toBe("idem-key-1");
      expect(resendOut.providerMessageId).toBe("<re_abc123>");
      const resendAtts = resendBody.attachments as Array<{ filename: string; content: string }>;
      expect(resendAtts[0]!.content).toBe(encodeBase64Standard(utf8Encode("hello-attachment")));

      // 10 MiB raw cap enforced on Resend
      expect(() =>
        resend.precheck({
          from: "support@rezolv.help",
          to: "bob@example.org",
          subject: "Too big",
          text: "Body",
          attachments: [
            {
              filename: "big.bin",
              contentType: "application/octet-stream",
              content: new Uint8Array(HTTP_MAX_RAW_ATTACHMENT_BYTES + 1),
            },
          ],
        }),
      ).toThrowError(OutgoingMailTransportError);

      // 2. Postmark
      let postmarkTokenHeader = "";
      const postmark = new PostmarkHttpTransport("pm_token_xyz", {
        fetchFn: (async (_input: RequestInfo | URL, init?: RequestInit) => {
          postmarkTokenHeader = ((init?.headers ?? {}) as Record<string, string>)[
            "X-Postmark-Server-Token"
          ]!;
          return new Response(JSON.stringify({ MessageID: "pm-msg-777" }), { status: 200 });
        }) as typeof fetch,
      });
      expect(postmark.supportsIdempotencyKey).toBe(false);
      expect(postmark.maxRawAttachmentBytes).toBe(HTTP_MAX_RAW_ATTACHMENT_BYTES);
      const pmRes = await postmark.send({
        from: "support@rezolv.help",
        to: "bob@example.org",
        subject: "Hello Postmark",
        text: "Body",
      });
      expect(postmarkTokenHeader).toBe("pm_token_xyz");
      expect(pmRes.providerMessageId).toBe("<pm-msg-777>");

      // 3. CustomHttpTransport: SSRF blocks metadata IP BEFORE fetch is ever called!
      let fetchCalledForBlocked = false;
      const blockedCustom = new CustomHttpTransport({
        endpoint: "https://169.254.169.254/send",
        apiKey: "secret",
        selfHosts: ["rezolv.help"],
        fetchFn: (async () => {
          fetchCalledForBlocked = true;
          return new Response("{}", { status: 200 });
        }) as typeof fetch,
      });
      await expect(
        blockedCustom.send({
          from: "support@rezolv.help",
          to: "bob@example.org",
          subject: "SSRF test",
          text: "Body",
        }),
      ).rejects.toMatchObject({
        failureClass: "permanent_rejected",
      });
      expect(fetchCalledForBlocked).toBe(false);

      // CustomHttpTransport: DoH passes + sends with redirect: "manual" + X-Rezolv-Signature
      let seenRedirect: RequestRedirect | undefined;
      let seenSigHeader = "";
      const allowedCustom = new CustomHttpTransport({
        endpoint: "https://relay.publicmail.org/v1/send",
        apiKey: "custom_key",
        webhookSecret: "custom_hmac_secret",
        selfHosts: ["rezolv.help"],
        fetchFn: (async (input: RequestInfo | URL, init?: RequestInit) => {
          const url = String(input);
          if (url.startsWith("https://cloudflare-dns.com/dns-query")) {
            const parsed = new URL(url);
            if (parsed.searchParams.get("type") === "A") {
              return new Response(
                JSON.stringify({ Status: 0, Answer: [{ type: 1, data: "93.184.216.34" }] }),
                { status: 200 },
              );
            }
            return new Response(JSON.stringify({ Status: 0, Answer: [] }), { status: 200 });
          }
          seenRedirect = init?.redirect;
          seenSigHeader =
            ((init?.headers ?? {}) as Record<string, string>)["X-Rezolv-Signature"] ?? "";
          return new Response(JSON.stringify({ messageId: "custom-99@relay.publicmail.org" }), {
            status: 200,
          });
        }) as typeof fetch,
      });
      const customRes = await allowedCustom.send(
        {
          from: "support@rezolv.help",
          to: "bob@example.org",
          subject: "Relay test",
          text: "Body",
        },
        { idempotencyKey: "idem-custom-1" },
      );
      expect(customRes.providerMessageId).toBe("<custom-99@relay.publicmail.org>");
      expect(seenRedirect).toBe("manual");
      expect(seenSigHeader).toMatch(/^t=\d+,v1=[0-9a-f]{64}$/);

      // 4. LocalCaptureTransport writes into D1 mail_captures
      const capture = new LocalCaptureTransport(env.DB, null);
      const capRes = await capture.send({
        from: "no-reply@rezolv.help",
        to: "dev@example.org",
        subject: "Local capture test",
        text: "Captured body",
      });
      expect(capRes.providerMessageId).toMatch(/^<cap_[A-Za-z0-9_-]+@capture\.rezolv\.local>$/);
      const capturedRow = await env.DB.prepare(
        "SELECT to_address, subject, text FROM mail_captures WHERE subject = ? LIMIT 1",
      )
        .bind("Local capture test")
        .first<{ to_address: string; subject: string; text: string }>();
      expect(capturedRow?.to_address).toBe("dev@example.org");
      expect(capturedRow?.text).toBe("Captured body");
    });

    it("resolveMailTransport obeys Spec 05 §1.4 exact precedence & fail-closed explicit MAIL_PROVIDER", () => {
      const dummyBinding = { send: async () => ({ messageId: "<x@y>" }) } as unknown as SendEmail;

      // Explicit MAIL_PROVIDER wins over everything (even DEV_MAIL_MODE=capture)
      expect(
        resolveMailTransport(
          { MAIL_PROVIDER: "cloudflare", DEV_MAIL_MODE: "capture", EMAIL: dummyBinding },
          env.DB,
        )?.id,
      ).toBe("cloudflare");

      // Explicit MAIL_PROVIDER fails closed if binding/key missing
      expect(() => resolveMailTransport({ MAIL_PROVIDER: "cloudflare" }, env.DB)).toThrowError(
        ServiceMisconfiguredError,
      );
      expect(() => resolveMailTransport({ MAIL_PROVIDER: "http-resend" }, env.DB)).toThrowError(
        ServiceMisconfiguredError,
      );
      expect(() => resolveMailTransport({ MAIL_PROVIDER: "unknown-xyz" }, env.DB)).toThrowError(
        ServiceMisconfiguredError,
      );

      // Unset MAIL_PROVIDER: DEV_MAIL_MODE=capture MUST beat env.EMAIL (local dev parity!)
      expect(
        resolveMailTransport(
          { DEV_MAIL_MODE: "capture", EMAIL: dummyBinding, RESEND_API_KEY: "re_123" },
          env.DB,
        )?.id,
      ).toBe("capture");

      // Fallback chain: EMAIL -> RESEND_API_KEY -> POSTMARK_SERVER_TOKEN -> MAIL_HTTP_* -> null
      expect(
        resolveMailTransport(
          { DEV_MAIL_MODE: "disabled", EMAIL: dummyBinding, RESEND_API_KEY: "re_123" },
          env.DB,
        )?.id,
      ).toBe("cloudflare");
      expect(
        resolveMailTransport(
          { DEV_MAIL_MODE: "disabled", RESEND_API_KEY: "re_123", POSTMARK_SERVER_TOKEN: "pm_1" },
          env.DB,
        )?.id,
      ).toBe("http-resend");
      expect(
        resolveMailTransport(
          {
            DEV_MAIL_MODE: "disabled",
            POSTMARK_SERVER_TOKEN: "pm_1",
            MAIL_HTTP_ENDPOINT: "https://relay.example.org",
            MAIL_HTTP_API_KEY: "k",
          },
          env.DB,
        )?.id,
      ).toBe("http-postmark");
      expect(
        resolveMailTransport(
          {
            DEV_MAIL_MODE: "disabled",
            MAIL_HTTP_ENDPOINT: "https://relay.example.org",
            MAIL_HTTP_API_KEY: "k",
          },
          env.DB,
        )?.id,
      ).toBe("http-custom");
      expect(resolveMailTransport({ DEV_MAIL_MODE: "disabled" }, env.DB)).toBeNull();
    });
  });

  // =========================================================================
  // 2. System Mail & Outbound Mail Pipeline
  // =========================================================================
  describe("System mail & outbound pipeline (non-idempotent fence, throttle, uncertain, suppression, R2 SSE-C)", () => {
    it("sendSystemMail persists normalized <providerMessageId> in system_mail_deliveries and rejects *.workers.dev on Cloudflare", async () => {
      const mockBinding: SendEmail = {
        send: async () => ({ messageId: "sys-reset-001@rezolv.help" }),
      };

      const res = await sendSystemMail(
        {
          MAIL_PROVIDER: "cloudflare",
          EMAIL: mockBinding,
          SYSTEM_MAIL_FROM: "no-reply@rezolv.help",
        },
        env.DB,
        {
          kind: "password_reset",
          to: "owner@rezolv.help",
          subject: "Reset your Rezolv password",
          text: "Click to reset...",
        },
      );

      expect(res.deliveryId.startsWith("smd_")).toBe(true);
      expect(res.provider).toBe("cloudflare");
      expect(res.providerMessageId).toBe("<sys-reset-001@rezolv.help>");

      const row = await env.DB.prepare(
        "SELECT id, provider_message_id, kind, provider, status FROM system_mail_deliveries WHERE id = ?",
      )
        .bind(res.deliveryId)
        .first<{
          id: string;
          provider_message_id: string;
          kind: string;
          provider: string;
          status: string;
        }>();
      expect(row).toEqual({
        id: res.deliveryId,
        provider_message_id: "<sys-reset-001@rezolv.help>",
        kind: "password_reset",
        provider: "cloudflare",
        status: "sent",
      });

      // Rejects *.workers.dev on Cloudflare
      await expect(
        sendSystemMail(
          {
            MAIL_PROVIDER: "cloudflare",
            EMAIL: mockBinding,
            SYSTEM_MAIL_FROM: "no-reply@rezolv.workers.dev",
          },
          env.DB,
          {
            kind: "invitation",
            to: "agent@rezolv.help",
            subject: "Join workspace",
            text: "Welcome",
          },
        ),
      ).rejects.toMatchObject({ code: ERROR_CODES.PROVIDER_MISCONFIGURED });
    });

    it("processOutboundMailJob decrypts FLE envelope, loads R2 SSE-C attachments, builds thread References & signed Reply-To, and persists wire Message-ID", async () => {
      const tenant = await seedTenantWithAdminSession("out-ok");
      const keyring = createKeyring(env);

      // Store SSE-C encrypted attachment in R2
      const attBytes = utf8Encode("PDF-BINARY-CONTENT-12345");
      const attKey = `${tenant.orgId}/uploads/att_out_1.pdf`;
      const attChecksum = await sha256Hex(attBytes);
      const ssecKey = await deriveR2SsecKey(keyring, keyring.activeKeyId, tenant.orgId);
      await env.ATTACHMENTS.put(attKey, attBytes, {
        httpMetadata: { contentType: "application/pdf" },
        ssecKey: ssecKey.buffer,
      });

      const seeded = await seedTicketAndOutboundJob({
        orgId: tenant.orgId,
        inboxId: tenant.inboxId,
        inboxEmail: tenant.inboxEmail,
        customerId: tenant.customerId,
        customerEmail: tenant.customerEmail,
        priorCustomerRfcId: "<cust-root@external-mail.org>",
        priorAgentRfcId: "<agent-mid@rezolv.help>",
        attachments: [
          {
            objectKey: attKey,
            filename: "invoice.pdf",
            contentType: "application/pdf",
            size: attBytes.byteLength,
            checksum: attChecksum,
            encKeyVersion: keyring.activeKeyId,
          },
        ],
      });

      const capturedBuilders: EmailMessageBuilder[] = [];
      const mockBinding: SendEmail = {
        send: async (b: EmailMessage | EmailMessageBuilder) => {
          capturedBuilders.push(b as EmailMessageBuilder);
          return { messageId: "cf-wire-999@rezolv.help" };
        },
      };

      const res = await processOutboundMailJob(
        {
          ...env,
          MAIL_PROVIDER: "cloudflare",
          EMAIL: mockBinding,
          R2_SSEC_ENABLED: "true",
        },
        env.DB,
        keyring,
        seeded.jobId,
      );

      expect(res.outcome).toBe("sent");
      expect(res.providerMessageId).toBe("<cf-wire-999@rezolv.help>");

      const capturedBuilder = capturedBuilders[0];
      expect(capturedBuilder).toBeDefined();

      // Verify threading headers include BOTH prior customer AND prior agent messages
      expect(capturedBuilder?.headers?.["In-Reply-To"]).toBe("<agent-mid@rezolv.help>");
      expect(capturedBuilder?.headers?.References).toBe(
        "<cust-root@external-mail.org> <agent-mid@rezolv.help>",
      );

      // Verify signed Reply-To tag matches signReplyToTag
      const expectedTag = await signReplyToTag(keyring, tenant.orgId, seeded.ticketId);
      expect(capturedBuilder?.replyTo).toBe(
        formatSignedReplyToAddress(tenant.inboxEmail, seeded.ticketNumber, expectedTag),
      );

      // Verify raw Uint8Array attachment with disposition: "attachment"
      expect(capturedBuilder?.attachments).toHaveLength(1);
      expect(capturedBuilder?.attachments![0]!.disposition).toBe("attachment");
      expect(capturedBuilder?.attachments![0]!.content).toBeInstanceOf(Uint8Array);

      // Verify both outbound_mail_jobs.provider_message_id AND messages.rfc_message_id persisted!
      const jobRow = await env.DB.prepare(
        "SELECT status, provider_message_id, send_attempted_at FROM outbound_mail_jobs WHERE id = ?",
      )
        .bind(seeded.jobId)
        .first<{ status: string; provider_message_id: string; send_attempted_at: number | null }>();
      expect(jobRow?.status).toBe("sent");
      expect(jobRow?.provider_message_id).toBe("<cf-wire-999@rezolv.help>");
      expect(jobRow?.send_attempted_at).not.toBeNull();

      const msgRow = await env.DB.prepare(
        "SELECT provider_message_id, rfc_message_id, delivery_status FROM messages WHERE id = ?",
      )
        .bind(seeded.messageId)
        .first<{ provider_message_id: string; rfc_message_id: string; delivery_status: string }>();
      expect(msgRow?.provider_message_id).toBe("<cf-wire-999@rezolv.help>");
      expect(msgRow?.rfc_message_id).toBe("<cf-wire-999@rezolv.help>");
      expect(msgRow?.delivery_status).toBe("sent");
    });

    it("enforces non-idempotent send_attempted_at fence, retryable_throttle clearing, delivery_uncertain ack_duplicate_risk & mail_suppressions pre-send block", async () => {
      const tenant = await seedTenantWithAdminSession("out-fsm");
      const keyring = createKeyring(env);

      // Case A: retryable_throttle clears send_attempted_at = NULL and keeps messages.delivery_status = 'queued'
      const throttleSeed = await seedTicketAndOutboundJob({
        orgId: tenant.orgId,
        inboxId: tenant.inboxId,
        inboxEmail: tenant.inboxEmail,
        customerId: tenant.customerId,
        customerEmail: tenant.customerEmail,
      });

      let attemptCount = 0;
      const flakyThrottleBinding: SendEmail = {
        send: async () => {
          attemptCount += 1;
          if (attemptCount === 1) {
            throw Object.assign(new Error("Rate limit exceeded"), {
              code: "E_RATE_LIMIT_EXCEEDED",
            });
          }
          return { messageId: "cf-after-throttle@rezolv.help" };
        },
      };

      const throttleRes = await processOutboundMailJob(
        { ...env, MAIL_PROVIDER: "cloudflare", EMAIL: flakyThrottleBinding },
        env.DB,
        keyring,
        throttleSeed.jobId,
      );
      expect(throttleRes.outcome).toBe("retry_scheduled");
      expect(throttleRes.failureClass).toBe("retryable_throttle");
      expect(throttleRes.symbolicCode).toBe("E_RATE_LIMIT_EXCEEDED");

      const afterThrottleJob = await env.DB.prepare(
        "SELECT status, send_attempted_at, terminal_reason, last_error FROM outbound_mail_jobs WHERE id = ?",
      )
        .bind(throttleSeed.jobId)
        .first<{
          status: string;
          send_attempted_at: number | null;
          terminal_reason: string | null;
          last_error: string | null;
        }>();
      expect(afterThrottleJob?.status).toBe("failed");
      expect(afterThrottleJob?.send_attempted_at).toBeNull(); // CRITICAL: cleared for safe retry!
      expect(afterThrottleJob?.terminal_reason).toBeNull();
      expect(afterThrottleJob?.last_error).toBe("E_RATE_LIMIT_EXCEEDED");

      const afterThrottleMsg = await env.DB.prepare(
        "SELECT delivery_status FROM messages WHERE id = ?",
      )
        .bind(throttleSeed.messageId)
        .first<{ delivery_status: string }>();
      expect(afterThrottleMsg?.delivery_status).toBe("queued"); // CRITICAL: stays queued!

      // Second attempt succeeds cleanly because send_attempted_at was cleared (advance clock past backoff)
      const retrySuccess = await processOutboundMailJob(
        { ...env, MAIL_PROVIDER: "cloudflare", EMAIL: flakyThrottleBinding },
        env.DB,
        keyring,
        throttleSeed.jobId,
        { nowMs: (throttleRes.nextAttemptAt ?? Date.now()) + 1_000 },
      );
      expect(retrySuccess.outcome).toBe("sent");
      expect(attemptCount).toBe(2);

      // Case B: delivery_uncertain keeps send_attempted_at set & requires ack_duplicate_risk: true on recovery API
      const uncertainSeed = await seedTicketAndOutboundJob({
        orgId: tenant.orgId,
        inboxId: tenant.inboxId,
        inboxEmail: tenant.inboxEmail,
        customerId: tenant.customerId,
        customerEmail: tenant.customerEmail,
      });

      const timeoutBinding: SendEmail = {
        send: async () => {
          throw new Error("Connection dropped mid-flight");
        },
      };
      const uncertainRes = await processOutboundMailJob(
        { ...env, MAIL_PROVIDER: "cloudflare", EMAIL: timeoutBinding },
        env.DB,
        keyring,
        uncertainSeed.jobId,
      );
      expect(uncertainRes.outcome).toBe("delivery_uncertain");

      const uncertainRow = await env.DB.prepare(
        "SELECT status, send_attempted_at, terminal_reason, generation FROM outbound_mail_jobs WHERE id = ?",
      )
        .bind(uncertainSeed.jobId)
        .first<{
          status: string;
          send_attempted_at: number | null;
          terminal_reason: string | null;
          generation: number;
        }>();
      expect(uncertainRow?.send_attempted_at).not.toBeNull(); // KEPT set!
      expect(uncertainRow?.terminal_reason).toBe("delivery_uncertain");
      expect(uncertainRow?.generation).toBe(1);

      // Mount Mail Recovery routes and test admin retry guard
      const outQueue = createMockQueue();
      const inQueue = createMockQueue();
      const testEnv: Env = {
        ...env,
        OUTBOUND_MAIL_QUEUE: outQueue.queue,
        INBOUND_MAIL_QUEUE: inQueue.queue,
        PUBLIC_RATE_LIMIT: createMockRateLimit(true),
      };
      const app = createApp([(a) => a.route("/api/mail-recovery", createMailRecoveryRoutes())]);

      // Agent (non-admin) is forbidden -> 403
      const agentListRes = await app.fetch(
        new Request("https://rezolv.help/api/mail-recovery", {
          headers: { Cookie: tenant.agentCookieHeader },
        }),
        testEnv,
      );
      expect(agentListRes.status).toBe(403);

      // Admin lists failed/uncertain jobs -> 200
      const adminListRes = await app.fetch(
        new Request("https://rezolv.help/api/mail-recovery", {
          headers: { Cookie: tenant.adminCookieHeader },
        }),
        testEnv,
      );
      expect(adminListRes.status).toBe(200);
      const listJson = (await adminListRes.json()) as {
        outboundJobs: Array<{ id: string; requiresDuplicateRiskAck: boolean }>;
      };
      const listed = listJson.outboundJobs.find((j) => j.id === uncertainSeed.jobId);
      expect(listed?.requiresDuplicateRiskAck).toBe(true);

      // Retry WITHOUT ack_duplicate_risk: true -> 409 Conflict!
      const noAckRes = await app.fetch(
        new Request(`https://rezolv.help/api/mail-recovery/outbound/${uncertainSeed.jobId}/retry`, {
          method: "POST",
          headers: {
            Cookie: tenant.adminCookieHeader,
            "X-CSRF-Token": tenant.adminCsrfToken,
            Origin: "https://rezolv.help",
            "Content-Type": "application/json",
          },
          body: JSON.stringify({ ack_duplicate_risk: false }),
        }),
        testEnv,
      );
      expect(noAckRes.status).toBe(409);

      // Retry WITH ack_duplicate_risk: true -> 200, generation incremented to 2, enqueued!
      const withAckRes = await app.fetch(
        new Request(`https://rezolv.help/api/mail-recovery/outbound/${uncertainSeed.jobId}/retry`, {
          method: "POST",
          headers: {
            Cookie: tenant.adminCookieHeader,
            "X-CSRF-Token": tenant.adminCsrfToken,
            Origin: "https://rezolv.help",
            "Content-Type": "application/json",
          },
          body: JSON.stringify({ ack_duplicate_risk: true }),
        }),
        testEnv,
      );
      expect(withAckRes.status).toBe(200);
      const retryJson = (await withAckRes.json()) as {
        id: string;
        status: string;
        generation: number;
      };
      expect(retryJson.generation).toBe(2);
      expect(retryJson.status).toBe("pending");
      expect(outQueue.sent).toContainEqual({ jobId: uncertainSeed.jobId, generation: 2 });

      // Case C: mail_suppressions pre-send block absorbs job WITHOUT hitting provider!
      const suppressedEmail = "blocked-user@external-mail.org";
      const suppBlind = await computeMailSuppressionBlindIndex(
        keyring,
        tenant.orgId,
        suppressedEmail,
      );
      await env.DB.prepare(
        "INSERT INTO mail_suppressions (id, organization_id, address_blind_idx, reason, created_at) VALUES (?, ?, ?, 'complained', ?)",
      )
        .bind(generateId(ID_PREFIXES.mailSuppression), tenant.orgId, suppBlind, Date.now())
        .run();

      const suppressedSeed = await seedTicketAndOutboundJob({
        orgId: tenant.orgId,
        inboxId: tenant.inboxId,
        inboxEmail: tenant.inboxEmail,
        customerId: tenant.customerId,
        customerEmail: suppressedEmail,
      });

      let providerHitCount = 0;
      const spyBinding: SendEmail = {
        send: async () => {
          providerHitCount += 1;
          return { messageId: "<never@rezolv.help>" };
        },
      };
      const suppResult = await processOutboundMailJob(
        { ...env, MAIL_PROVIDER: "cloudflare", EMAIL: spyBinding },
        env.DB,
        keyring,
        suppressedSeed.jobId,
      );
      expect(suppResult.outcome).toBe("suppressed");
      expect(suppResult.terminalReason).toBe("complained");
      expect(providerHitCount).toBe(0);

      // Complained job is an absorbing state: admin retry MUST fail 409 even with ack_duplicate_risk: true!
      const complainedRetryRes = await app.fetch(
        new Request(
          `https://rezolv.help/api/mail-recovery/outbound/${suppressedSeed.jobId}/retry`,
          {
            method: "POST",
            headers: {
              Cookie: tenant.adminCookieHeader,
              "X-CSRF-Token": tenant.adminCsrfToken,
              Origin: "https://rezolv.help",
              "Content-Type": "application/json",
            },
            body: JSON.stringify({ ack_duplicate_risk: true }),
          },
        ),
        testEnv,
      );
      expect(complainedRetryRes.status).toBe(409);

      // Case D: permanent_rejected clears send_attempted_at = NULL and marks messages.delivery_status = 'failed'
      const permSeed = await seedTicketAndOutboundJob({
        orgId: tenant.orgId,
        inboxId: tenant.inboxId,
        inboxEmail: tenant.inboxEmail,
        customerId: tenant.customerId,
        customerEmail: tenant.customerEmail,
      });
      const permBinding: SendEmail = {
        send: async () => {
          throw Object.assign(new Error("Domain not verified"), { code: "E_DOMAIN_NOT_VERIFIED" });
        },
      };
      const permRes = await processOutboundMailJob(
        { ...env, MAIL_PROVIDER: "cloudflare", EMAIL: permBinding },
        env.DB,
        keyring,
        permSeed.jobId,
      );
      expect(permRes.outcome).toBe("failed_terminal");
      expect(permRes.terminalReason).toBe("E_DOMAIN_NOT_VERIFIED");
      const permJobRow = await env.DB.prepare(
        "SELECT send_attempted_at, terminal_reason, last_error FROM outbound_mail_jobs WHERE id = ?",
      )
        .bind(permSeed.jobId)
        .first<{ send_attempted_at: number | null; terminal_reason: string; last_error: string }>();
      expect(permJobRow).toEqual({
        send_attempted_at: null,
        terminal_reason: "E_DOMAIN_NOT_VERIFIED",
        last_error: "E_DOMAIN_NOT_VERIFIED",
      });
      const permMsgRow = await env.DB.prepare("SELECT delivery_status FROM messages WHERE id = ?")
        .bind(permSeed.messageId)
        .first<{ delivery_status: string }>();
      expect(permMsgRow?.delivery_status).toBe("failed");

      // Case E: pre-existing send_attempted_at on expired lease blocks double-send on non-idempotent transport
      const fencedSeed = await seedTicketAndOutboundJob({
        orgId: tenant.orgId,
        inboxId: tenant.inboxId,
        inboxEmail: tenant.inboxEmail,
        customerId: tenant.customerId,
        customerEmail: tenant.customerEmail,
      });
      await env.DB.prepare(
        "UPDATE outbound_mail_jobs SET status = 'processing', lease_until = 1, send_attempted_at = ? WHERE id = ?",
      )
        .bind(Date.now() - 10_000, fencedSeed.jobId)
        .run();
      let fencedHits = 0;
      const fencedRes = await processOutboundMailJob(
        {
          ...env,
          MAIL_PROVIDER: "cloudflare",
          EMAIL: {
            send: async () => {
              fencedHits += 1;
              return { messageId: "<dup@rezolv.help>" };
            },
          } as SendEmail,
        },
        env.DB,
        keyring,
        fencedSeed.jobId,
      );
      expect(fencedRes.outcome).toBe("delivery_uncertain");
      expect(fencedHits).toBe(0);
    });
  });

  // =========================================================================
  // 3. Inbound Mail Pipeline (Staging, RFC 3834, 3-Tier Threading, Chunk-1 Gate, SSE-C)
  // =========================================================================
  describe("Inbound mail pipeline (handleInboundEmail, RFC 3834, 3-tier threading, Chunk-1 gate & SSE-C)", () => {
    it("rejects >25 MiB & unknown inbox, records staging_failed on R2 error, and stages valid MIME", async () => {
      const tenant = await seedTenantWithAdminSession("in-stage");
      const inQueue = createMockQueue();
      const ctx = createMockExecutionContext();

      // Oversized > 25 MiB rejected via setReject
      const oversized = createMockForwardableEmail({
        from: "alice@example.org",
        to: tenant.inboxEmail,
        raw: "Subject: Hi\r\n\r\nBody",
        rawSize: 25 * 1024 * 1024 + 10,
      });
      const oversizeRes = await handleInboundEmail(
        oversized.message,
        { DB: env.DB, ATTACHMENTS: env.ATTACHMENTS, INBOUND_MAIL_QUEUE: inQueue.queue },
        ctx,
      );
      expect(oversizeRes.accepted).toBe(false);
      expect(oversized.rejectedReasons).toHaveLength(1);

      // Unknown inbox rejected via setReject
      const unknown = createMockForwardableEmail({
        from: "alice@example.org",
        to: "nobody@rezolv.help",
        raw: "Subject: Hi\r\n\r\nBody",
      });
      const unknownRes = await handleInboundEmail(
        unknown.message,
        { DB: env.DB, ATTACHMENTS: env.ATTACHMENTS, INBOUND_MAIL_QUEUE: inQueue.queue },
        ctx,
      );
      expect(unknownRes.accepted).toBe(false);
      expect(unknown.rejectedReasons).toHaveLength(1);

      // R2 staging error writes terminal_reason = 'staging_failed' BEFORE rethrowing
      const failingR2 = {
        put: async () => {
          throw new Error("R2 outage");
        },
      } as unknown as R2Bucket;
      const r2FailEmail = createMockForwardableEmail({
        from: "alice@example.org",
        to: tenant.inboxEmail,
        raw: "From: alice@example.org\r\nTo: " + tenant.inboxEmail + "\r\nSubject: Fail\r\n\r\nHi",
      });
      await expect(
        handleInboundEmail(
          r2FailEmail.message,
          { DB: env.DB, ATTACHMENTS: failingR2, INBOUND_MAIL_QUEUE: inQueue.queue },
          ctx,
        ),
      ).rejects.toThrowError("R2 outage");

      const failedStageRow = await env.DB.prepare(
        "SELECT status, terminal_reason FROM inbound_mail_events WHERE organization_id = ? AND terminal_reason = 'staging_failed' LIMIT 1",
      )
        .bind(tenant.orgId)
        .first<{ status: string; terminal_reason: string }>();
      expect(failedStageRow).toEqual({ status: "failed", terminal_reason: "staging_failed" });
    });

    it("suppresses RFC 3834 auto-replies/bounces/self-loops, nulls envelope_from, and never reopens closed tickets", async () => {
      const tenant = await seedTenantWithAdminSession("in-rfc3834");
      const keyring = createKeyring(env);
      const inQueue = createMockQueue();
      const ctx = createMockExecutionContext();

      // Create a closed ticket for the customer with a known message ID
      const closedTicketId = generateId(ID_PREFIXES.ticket);
      const origMsgId = generateId(ID_PREFIXES.message);
      const encSubj = await encryptField(
        keyring,
        {
          organizationId: tenant.orgId,
          tableName: "tickets",
          rowId: closedTicketId,
          columnName: "subject",
        },
        "Closed Support Issue",
      );
      const encBody = await encryptField(
        keyring,
        {
          organizationId: tenant.orgId,
          tableName: "messages",
          rowId: origMsgId,
          columnName: "body_text",
        },
        "Solved!",
      );
      await env.DB.batch([
        env.DB.prepare(
          "INSERT INTO tickets (id, organization_id, number, customer_id, inbox_id, subject, status, priority, enc_key_version, message_count, closed_at, version, created_at, updated_at) VALUES (?, ?, 2050, ?, ?, ?, 'closed', 'normal', ?, 1, ?, 1, ?, ?)",
        ).bind(
          closedTicketId,
          tenant.orgId,
          tenant.customerId,
          tenant.inboxId,
          encSubj,
          keyring.activeKeyId,
          tenant.now,
          tenant.now,
          tenant.now,
        ),
        env.DB.prepare(
          "INSERT INTO messages (id, organization_id, ticket_id, author_type, kind, body_format, body_text, enc_key_version, rfc_message_id, delivery_status, created_at) VALUES (?, ?, ?, 'agent', 'message', 'plain', ?, ?, '<closed-ref@rezolv.help>', 'sent', ?)",
        ).bind(origMsgId, tenant.orgId, closedTicketId, encBody, keyring.activeKeyId, tenant.now),
      ]);

      // Send an Auto-Submitted: auto-replied Out-Of-Office message referencing the closed ticket
      const oooRaw = buildMultipartMimeWithAttachments({
        from: tenant.customerEmail,
        to: tenant.inboxEmail,
        subject: "Automatic reply: Closed Support Issue",
        messageId: "<ooo-1@external-mail.org>",
        text: "I am out of office until Monday.",
        extraHeaders: ["Auto-Submitted: auto-replied", "In-Reply-To: <closed-ref@rezolv.help>"],
      });
      const oooMsg = createMockForwardableEmail({
        from: tenant.customerEmail,
        to: tenant.inboxEmail,
        raw: oooRaw,
      });
      const staged = await handleInboundEmail(
        oooMsg.message,
        { DB: env.DB, ATTACHMENTS: env.ATTACHMENTS, INBOUND_MAIL_QUEUE: inQueue.queue },
        ctx,
      );
      expect(staged.accepted).toBe(true);

      const procRes = await processInboundMailEvent(
        { ...env, INBOUND_MAIL_QUEUE: inQueue.queue },
        env.DB,
        keyring,
        staged.eventId!,
      );
      expect(procRes.outcome).toBe("suppressed");

      // Verify envelope_from is explicitly NULLed and closed ticket was NOT reopened!
      const evRow = await env.DB.prepare(
        "SELECT status, envelope_from FROM inbound_mail_events WHERE id = ?",
      )
        .bind(staged.eventId!)
        .first<{ status: string; envelope_from: string | null }>();
      expect(evRow).toEqual({ status: "suppressed", envelope_from: null });

      const ticketRow = await env.DB.prepare(
        "SELECT status, message_count FROM tickets WHERE id = ?",
      )
        .bind(closedTicketId)
        .first<{ status: string; message_count: number }>();
      expect(ticketRow).toEqual({ status: "closed", message_count: 1 });

      // Self-inbox loop suppression: sender === workspace inbox email -> suppressed & envelope_from NULL
      const selfLoopRaw = buildMultipartMimeWithAttachments({
        from: tenant.inboxEmail,
        to: tenant.inboxEmail,
        subject: "Loopback mail",
        messageId: "<self-loop-1@rezolv.help>",
        text: "Should never create a ticket",
      });
      const selfStaged = await handleInboundEmail(
        createMockForwardableEmail({
          from: tenant.inboxEmail,
          to: tenant.inboxEmail,
          raw: selfLoopRaw,
        }).message,
        { DB: env.DB, ATTACHMENTS: env.ATTACHMENTS, INBOUND_MAIL_QUEUE: inQueue.queue },
        ctx,
      );
      const selfRes = await processInboundMailEvent(
        { ...env, INBOUND_MAIL_QUEUE: inQueue.queue },
        env.DB,
        keyring,
        selfStaged.eventId!,
      );
      expect(selfRes.outcome).toBe("suppressed");
      const selfRow = await env.DB.prepare(
        "SELECT status, envelope_from FROM inbound_mail_events WHERE id = ?",
      )
        .bind(selfStaged.eventId!)
        .first<{ status: string; envelope_from: string | null }>();
      expect(selfRow).toEqual({ status: "suppressed", envelope_from: null });

      // Admin inbound recovery API: retries failed (non-staging_failed) event, increments generation, rejects staging_failed
      const recoverableId = generateId(ID_PREFIXES.inboundMailEvent);
      const unstagedId = generateId(ID_PREFIXES.inboundMailEvent);
      await env.DB.batch([
        env.DB.prepare(
          `INSERT INTO inbound_mail_events (
             id, inbox_id, organization_id, staging_object_key, envelope_to, status,
             attempts, generation, terminal_reason, last_error, created_at, updated_at
           ) VALUES (?, ?, ?, ?, ?, 'failed', 6, 1, 'max_retries_exhausted', 'inbound_processing_error', ?, ?)`,
        ).bind(
          recoverableId,
          tenant.inboxId,
          tenant.orgId,
          `_mail-staging/${recoverableId}.eml`,
          tenant.inboxEmail,
          tenant.now,
          tenant.now,
        ),
        env.DB.prepare(
          `INSERT INTO inbound_mail_events (
             id, inbox_id, organization_id, staging_object_key, envelope_to, status,
             attempts, generation, terminal_reason, last_error, created_at, updated_at
           ) VALUES (?, ?, ?, ?, ?, 'failed', 0, 1, 'staging_failed', 'staging_failed', ?, ?)`,
        ).bind(
          unstagedId,
          tenant.inboxId,
          tenant.orgId,
          `_mail-staging/${unstagedId}.eml`,
          tenant.inboxEmail,
          tenant.now,
          tenant.now,
        ),
      ]);

      const retryQueue = createMockQueue();
      const recoveryApp = createApp([
        (a) => a.route("/api/mail-recovery", createMailRecoveryRoutes()),
      ]);
      const retryEnv: Env = {
        ...env,
        INBOUND_MAIL_QUEUE: retryQueue.queue,
        OUTBOUND_MAIL_QUEUE: createMockQueue().queue,
      };

      const inRetryOk = await recoveryApp.fetch(
        new Request(`https://rezolv.help/api/mail-recovery/inbound/${recoverableId}/retry`, {
          method: "POST",
          headers: {
            Cookie: tenant.adminCookieHeader,
            "X-CSRF-Token": tenant.adminCsrfToken,
            Origin: "https://rezolv.help",
            "Content-Type": "application/json",
          },
          body: JSON.stringify({ generation: 1 }),
        }),
        retryEnv,
      );
      expect(inRetryOk.status).toBe(200);
      expect(await inRetryOk.json()).toEqual({
        id: recoverableId,
        status: "staged",
        generation: 2,
      });
      expect(retryQueue.sent).toContainEqual({ eventId: recoverableId });

      const inRetryStagingFail = await recoveryApp.fetch(
        new Request(`https://rezolv.help/api/mail-recovery/inbound/${unstagedId}/retry`, {
          method: "POST",
          headers: {
            Cookie: tenant.adminCookieHeader,
            "X-CSRF-Token": tenant.adminCsrfToken,
            Origin: "https://rezolv.help",
            "Content-Type": "application/json",
          },
          body: JSON.stringify({}),
        }),
        retryEnv,
      );
      expect(inRetryStagingFail.status).toBe(409);
    });

    it("supports 3-tier threading (In-Reply-To, signed Reply-To, [#num]+blind index), Chunk-1 single-emission gate with 7 SSE-C attachments, FLE encryption & NULL envelope_from", async () => {
      const tenant = await seedTenantWithAdminSession("in-full");
      const keyring = createKeyring(env);
      const inQueue = createMockQueue();
      const ctx = createMockExecutionContext();

      // Configure a webhook endpoint subscribing to ticket.created + message.received to verify Chunk-1 single emission
      const whId = generateId(ID_PREFIXES.webhookEndpoint);
      const encSecret = await encryptField(
        keyring,
        {
          organizationId: tenant.orgId,
          tableName: "webhook_endpoints",
          rowId: whId,
          columnName: "secret",
        },
        "wh_test_secret_123",
      );
      await env.DB.prepare(
        `INSERT INTO webhook_endpoints (id, organization_id, kind, url, secret, enc_key_version, events, enabled, created_at, updated_at)
         VALUES (?, ?, 'generic', 'https://hooks.example.org/events', ?, ?, '["ticket.created","message.received"]', 1, ?, ?)`,
      )
        .bind(whId, tenant.orgId, encSecret, keyring.activeKeyId, tenant.now, tenant.now)
        .run();

      // Inbound email with 7 safe attachments (triggers 2 chunks: 5 + 2)
      const sevenAttachments = Array.from({ length: 7 }, (_, i) => ({
        filename: `doc-${i + 1}.txt`,
        contentType: "text/plain",
        content: `Attachment payload number ${i + 1}`,
      }));

      const firstRaw = buildMultipartMimeWithAttachments({
        from: `New Sender <new-sender-${tenant.orgId.slice(-6)}@external-mail.org>`,
        to: tenant.inboxEmail,
        subject: "Need help with deployment",
        messageId: "<inbound-root-77@external-mail.org>",
        text: "Please check these 7 diagnostic logs.",
        attachments: sevenAttachments,
      });

      const firstMail = createMockForwardableEmail({
        from: `new-sender-${tenant.orgId.slice(-6)}@external-mail.org`,
        to: tenant.inboxEmail,
        raw: firstRaw,
      });
      const staged1 = await handleInboundEmail(
        firstMail.message,
        { DB: env.DB, ATTACHMENTS: env.ATTACHMENTS, INBOUND_MAIL_QUEUE: inQueue.queue },
        ctx,
      );
      expect(staged1.accepted).toBe(true);

      // Process Chunk 1 -> creates FLE ticket/message, fires webhook ONCE, stores attachments 0..4, pauses at cursor 5
      const chunk1Res = await processInboundMailEvent(
        { ...env, INBOUND_MAIL_QUEUE: inQueue.queue, R2_SSEC_ENABLED: "true" },
        env.DB,
        keyring,
        staged1.eventId!,
      );
      expect(chunk1Res.outcome).toBe("chunk_paused");
      expect(chunk1Res.isNewTicket).toBe(true);
      expect(chunk1Res.attachmentCursor).toBe(5);
      expect(chunk1Res.totalAttachments).toBe(7);
      expect(chunk1Res.emittedChunk1SideEffects).toBe(true);

      // Process Chunk 2 -> stores attachments 5..6, emits ZERO extra webhooks/activities, cleans staging, NULLs envelope_from
      const chunk2Res = await processInboundMailEvent(
        { ...env, INBOUND_MAIL_QUEUE: inQueue.queue, R2_SSEC_ENABLED: "true" },
        env.DB,
        keyring,
        staged1.eventId!,
      );
      expect(chunk2Res.outcome).toBe("completed");
      expect(chunk2Res.attachmentCursor).toBe(7);
      expect(chunk2Res.emittedChunk1SideEffects).toBe(false);

      // Verify exactly 1 webhook delivery & 1 ticket.created activity (Chunk-1 single-emission gate!)
      const whCount = await env.DB.prepare(
        "SELECT count(*) AS cnt FROM webhook_deliveries WHERE organization_id = ? AND event = 'ticket.created'",
      )
        .bind(tenant.orgId)
        .first<{ cnt: number }>();
      expect(whCount?.cnt).toBe(1);

      const actCount = await env.DB.prepare(
        "SELECT count(*) AS cnt FROM activity_logs WHERE organization_id = ? AND ticket_id = ? AND event_type = 'ticket.created'",
      )
        .bind(tenant.orgId, chunk1Res.ticketId!)
        .first<{ cnt: number }>();
      expect(actCount?.cnt).toBe(1);

      // Verify FLE encryption on ticket.subject & message.body_text (body_format = 'plain')
      const ticketRow = await env.DB.prepare(
        "SELECT id, number, subject, customer_id FROM tickets WHERE id = ?",
      )
        .bind(chunk1Res.ticketId!)
        .first<{ id: string; number: number; subject: string; customer_id: string }>();
      expect(isEncryptedEnvelope(ticketRow?.subject)).toBe(true);
      const decSubject = await decryptField(
        keyring,
        {
          organizationId: tenant.orgId,
          tableName: "tickets",
          rowId: ticketRow!.id,
          columnName: "subject",
        },
        ticketRow!.subject,
      );
      expect(decSubject).toBe("Need help with deployment");

      const msgRow = await env.DB.prepare(
        "SELECT id, body_format, body_text FROM messages WHERE id = ?",
      )
        .bind(chunk1Res.messageId!)
        .first<{ id: string; body_format: string; body_text: string }>();
      expect(msgRow?.body_format).toBe("plain");
      expect(isEncryptedEnvelope(msgRow?.body_text)).toBe(true);

      // Verify all 7 attachments exist in D1 & R2 with SSE-C encryption
      const attRows = await env.DB.prepare(
        "SELECT object_key, enc_key_version FROM attachments WHERE message_id = ? ORDER BY object_key ASC",
      )
        .bind(chunk1Res.messageId!)
        .all<{ object_key: string; enc_key_version: string }>();
      expect(attRows.results).toHaveLength(7);

      const ssecKey = await deriveR2SsecKey(keyring, keyring.activeKeyId, tenant.orgId);
      const r2Att0 = await env.ATTACHMENTS.get(attRows.results[0]!.object_key, {
        ssecKey: ssecKey.buffer,
      });
      expect(await r2Att0?.text()).toBe("Attachment payload number 1");

      // Staging object deleted & envelope_from explicitly set to NULL
      expect(await env.ATTACHMENTS.get(staged1.stagingObjectKey!)).toBeNull();
      const completedEv = await env.DB.prepare(
        "SELECT status, envelope_from FROM inbound_mail_events WHERE id = ?",
      )
        .bind(staged1.eventId!)
        .first<{ status: string; envelope_from: string | null }>();
      expect(completedEv).toEqual({ status: "completed", envelope_from: null });

      // Tier 1 Threading: In-Reply-To matches existing ticket
      const senderAddr = `new-sender-${tenant.orgId.slice(-6)}@external-mail.org`;
      const tier1Raw = buildMultipartMimeWithAttachments({
        from: senderAddr,
        to: tenant.inboxEmail,
        subject: "Following up",
        messageId: "<tier1-reply@external-mail.org>",
        text: "Tier 1 reply body",
        extraHeaders: ["In-Reply-To: <inbound-root-77@external-mail.org>"],
      });
      const tier1Stage = await handleInboundEmail(
        createMockForwardableEmail({ from: senderAddr, to: tenant.inboxEmail, raw: tier1Raw })
          .message,
        { DB: env.DB, ATTACHMENTS: env.ATTACHMENTS, INBOUND_MAIL_QUEUE: inQueue.queue },
        ctx,
      );
      const tier1Res = await processInboundMailEvent(
        { ...env, INBOUND_MAIL_QUEUE: inQueue.queue },
        env.DB,
        keyring,
        tier1Stage.eventId!,
      );
      expect(tier1Res.outcome).toBe("completed");
      expect(tier1Res.isNewTicket).toBe(false);
      expect(tier1Res.ticketId).toBe(ticketRow!.id);

      // Tier 2 Threading: Signed Reply-To plus-tag (`support+t<num>.<sig>@rezolv.help`)
      const replyTag = await signReplyToTag(keyring, tenant.orgId, ticketRow!.id);
      const signedTo = formatSignedReplyToAddress(tenant.inboxEmail, ticketRow!.number, replyTag);
      const tier2Raw = buildMultipartMimeWithAttachments({
        from: senderAddr,
        to: signedTo,
        subject: "No refs no subject tag",
        messageId: "<tier2-reply@external-mail.org>",
        text: "Tier 2 signed plus-tag reply",
      });
      const tier2Stage = await handleInboundEmail(
        createMockForwardableEmail({ from: senderAddr, to: signedTo, raw: tier2Raw }).message,
        { DB: env.DB, ATTACHMENTS: env.ATTACHMENTS, INBOUND_MAIL_QUEUE: inQueue.queue },
        ctx,
      );
      const tier2Res = await processInboundMailEvent(
        { ...env, INBOUND_MAIL_QUEUE: inQueue.queue },
        env.DB,
        keyring,
        tier2Stage.eventId!,
      );
      expect(tier2Res.outcome).toBe("completed");
      expect(tier2Res.isNewTicket).toBe(false);
      expect(tier2Res.ticketId).toBe(ticketRow!.id);

      // Tier 3 Threading: `[#<num>]` subject tag + verified customer blind-index match
      const tier3Raw = buildMultipartMimeWithAttachments({
        from: senderAddr,
        to: tenant.inboxEmail,
        subject: `Re: Need help [#${ticketRow!.number}]`,
        messageId: "<tier3-reply@external-mail.org>",
        text: "Tier 3 subject tag reply",
      });
      const tier3Stage = await handleInboundEmail(
        createMockForwardableEmail({ from: senderAddr, to: tenant.inboxEmail, raw: tier3Raw })
          .message,
        { DB: env.DB, ATTACHMENTS: env.ATTACHMENTS, INBOUND_MAIL_QUEUE: inQueue.queue },
        ctx,
      );
      const tier3Res = await processInboundMailEvent(
        { ...env, INBOUND_MAIL_QUEUE: inQueue.queue },
        env.DB,
        keyring,
        tier3Stage.eventId!,
      );
      expect(tier3Res.outcome).toBe("completed");
      expect(tier3Res.isNewTicket).toBe(false);
      expect(tier3Res.ticketId).toBe(ticketRow!.id);

      // Tier 3 Security Check: DIFFERENT customer using `[#<num>]` must NOT hijack the ticket!
      const attackerEmail = `attacker-${tenant.orgId.slice(-6)}@other.org`;
      const hijackRaw = buildMultipartMimeWithAttachments({
        from: attackerEmail,
        to: tenant.inboxEmail,
        subject: `Re: Hijack attempt [#${ticketRow!.number}]`,
        messageId: "<hijack-1@other.org>",
        text: "Trying to inject into someone else's ticket",
      });
      const hijackStage = await handleInboundEmail(
        createMockForwardableEmail({ from: attackerEmail, to: tenant.inboxEmail, raw: hijackRaw })
          .message,
        { DB: env.DB, ATTACHMENTS: env.ATTACHMENTS, INBOUND_MAIL_QUEUE: inQueue.queue },
        ctx,
      );
      const hijackRes = await processInboundMailEvent(
        { ...env, INBOUND_MAIL_QUEUE: inQueue.queue },
        env.DB,
        keyring,
        hijackStage.eventId!,
      );
      expect(hijackRes.outcome).toBe("completed");
      expect(hijackRes.isNewTicket).toBe(true);
      expect(hijackRes.ticketId).not.toBe(ticketRow!.id);
    });
  });

  // =========================================================================
  // 4. Delivery Events Consumer (rezolv-email-events) & Signed Inbound Webhooks
  // =========================================================================
  describe("rezolv-email-events consumer & signed inbound webhooks", () => {
    it("matches outbound_mail_jobs & system_mail_deliveries, stores PII-redacted JSON subset only, and enforces immutable complained suppression", async () => {
      const tenant = await seedTenantWithAdminSession("events-cf");
      const keyring = createKeyring(env);

      // 1. Seed a sent outbound job
      const outSeed = await seedTicketAndOutboundJob({
        orgId: tenant.orgId,
        inboxId: tenant.inboxId,
        inboxEmail: tenant.inboxEmail,
        customerId: tenant.customerId,
        customerEmail: "victim-pii@example.org",
      });
      await env.DB.prepare(
        "UPDATE outbound_mail_jobs SET status = 'sent', provider_message_id = '<cf-ev-out-1@rezolv.help>' WHERE id = ?",
      )
        .bind(outSeed.jobId)
        .run();

      // 2. Seed a system_mail_deliveries row
      const sysRes = await sendSystemMail(
        {
          MAIL_PROVIDER: "cloudflare",
          EMAIL: { send: async () => ({ messageId: "cf-ev-sys-1@rezolv.help" }) } as SendEmail,
          SYSTEM_MAIL_FROM: "no-reply@rezolv.help",
        },
        env.DB,
        {
          kind: "invitation",
          to: "invitee@rezolv.help",
          subject: "You are invited",
          text: "Join us",
        },
      );

      // Build queue messages containing raw PII fields (recipient, subject, smtpResponse) that MUST be redacted!
      const msgComplained = createMockQueueMessage("q-1", {
        type: "cf.email.sending.message.complained",
        timestamp: "2026-11-30T05:00:00Z",
        payload: {
          eventId: "cf-ext-comp-1",
          messageId: "cf-ev-out-1@rezolv.help",
          recipient: "victim-pii@example.org",
          subject: "CONFIDENTIAL SUBJECT",
          delivery: {
            status: "complained",
            smtpStatusCode: 550,
            smtpEnhancedStatusCode: "5.7.1",
            smtpResponse: "550 5.7.1 victim-pii@example.org marked as spam",
          },
        },
      });
      const msgSystemDelivered = createMockQueueMessage("q-2", {
        type: "cf.email.sending.message.delivered",
        timestamp: "2026-11-30T05:00:01Z",
        payload: {
          eventId: "cf-ext-sys-1",
          messageId: "cf-ev-sys-1@rezolv.help",
          recipient: "invitee@rezolv.help",
          delivery: { status: "delivered", smtpStatusCode: 250 },
        },
      });
      const msgUnmatched = createMockQueueMessage("q-3", {
        type: "cf.email.sending.message.delivered",
        payload: {
          eventId: "cf-ext-unmatched-1",
          messageId: "not-yet-committed@rezolv.help",
        },
      });

      const batchRes = await processEmailEventsBatch(env, env.DB, keyring, [
        msgComplained.message,
        msgSystemDelivered.message,
        msgUnmatched.message,
      ]);

      expect(batchRes.matchedOutbound).toBe(1);
      expect(batchRes.matchedSystemMail).toBe(1);
      expect(batchRes.retried).toBe(1);
      expect(msgComplained.acked()).toBe(true);
      expect(msgSystemDelivered.acked()).toBe(true); // System mail acked immediately — zero DLQ storm!
      expect(msgUnmatched.acked()).toBe(false);
      expect(msgUnmatched.retryCalls).toEqual([{ delaySeconds: 60 }]);

      // Verify provider_delivery_events contains ZERO PII (no recipient, no subject, no raw smtpResponse!)
      const pdeRow = await env.DB.prepare(
        "SELECT payload, processed_at FROM provider_delivery_events WHERE provider = 'cloudflare' AND external_event_id = 'cf-ext-comp-1'",
      ).first<{ payload: string; processed_at: number | null }>();
      expect(pdeRow?.processed_at).not.toBeNull();
      expect(pdeRow?.payload).not.toContain("victim-pii@example.org");
      expect(pdeRow?.payload).not.toContain("CONFIDENTIAL SUBJECT");
      expect(pdeRow?.payload).not.toContain("marked as spam");
      const parsedPde = JSON.parse(pdeRow!.payload) as Record<string, unknown>;
      expect(parsedPde).toEqual({
        eventType: "cf.email.sending.message.complained",
        providerMessageId: "<cf-ev-out-1@rezolv.help>",
        smtpCode: "550 5.7.1",
        category: "complained",
        timestamp: "2026-11-30T05:00:00Z",
      });

      // Verify system_mail_deliveries updated to delivered
      const sysRow = await env.DB.prepare("SELECT status FROM system_mail_deliveries WHERE id = ?")
        .bind(sysRes.deliveryId)
        .first<{ status: string }>();
      expect(sysRow?.status).toBe("delivered");

      // Verify mail_suppressions recorded immutable 'complained'
      const compBlind = await computeMailSuppressionBlindIndex(
        keyring,
        tenant.orgId,
        "victim-pii@example.org",
      );
      const suppRow = await env.DB.prepare(
        "SELECT reason FROM mail_suppressions WHERE organization_id = ? AND address_blind_idx = ?",
      )
        .bind(tenant.orgId, compBlind)
        .first<{ reason: string }>();
      expect(suppRow?.reason).toBe("complained");

      // Subsequent hard bounce event MUST NOT overwrite immutable 'complained' on job or suppression!
      const msgLateBounce = createMockQueueMessage("q-4", {
        type: "cf.email.sending.message.bounced",
        payload: {
          eventId: "cf-ext-bounce-late",
          messageId: "cf-ev-out-1@rezolv.help",
          delivery: { status: "bounced", smtpStatusCode: 550, category: "hard" },
        },
      });
      await processEmailEventsBatch(env, env.DB, keyring, [msgLateBounce.message]);

      const jobAfterLateBounce = await env.DB.prepare(
        "SELECT terminal_reason FROM outbound_mail_jobs WHERE id = ?",
      )
        .bind(outSeed.jobId)
        .first<{ terminal_reason: string }>();
      expect(jobAfterLateBounce?.terminal_reason).toBe("complained");

      const suppAfterLateBounce = await env.DB.prepare(
        "SELECT reason FROM mail_suppressions WHERE organization_id = ? AND address_blind_idx = ?",
      )
        .bind(tenant.orgId, compBlind)
        .first<{ reason: string }>();
      expect(suppAfterLateBounce?.reason).toBe("complained");

      // Duplicate external_event_id is deduplicated and acked immediately
      const dupMsg = createMockQueueMessage("q-5", msgComplained.message.body);
      const dupRes = await processEmailEventsBatch(env, env.DB, keyring, [dupMsg.message]);
      expect(dupRes.deduplicated).toBe(1);
      expect(dupMsg.acked()).toBe(true);
    });

    it("verifies signed Resend (Svix) & Postmark webhooks with ±300s window, 256 KiB cap & event dedup", async () => {
      const tenant = await seedTenantWithAdminSession("webhooks-in");
      const outSeed = await seedTicketAndOutboundJob({
        orgId: tenant.orgId,
        inboxId: tenant.inboxId,
        inboxEmail: tenant.inboxEmail,
        customerId: tenant.customerId,
        customerEmail: "bounced-wh@external-mail.org",
      });
      await env.DB.prepare(
        "UPDATE outbound_mail_jobs SET status = 'sent', provider_message_id = '<re_wh_900>' WHERE id = ?",
      )
        .bind(outSeed.jobId)
        .run();

      const svixSecret = `whsec_${encodeBase64Standard(utf8Encode("super-secret-svix-signing-key-32"))}`;
      const postmarkSecret = "postmark-hmac-secret-token-32bytes";
      const nowSec = Math.floor(Date.now() / 1_000);

      const testEnv: Env = {
        ...env,
        PUBLIC_RATE_LIMIT: createMockRateLimit(true),
        RESEND_WEBHOOK_SECRET: svixSecret,
        POSTMARK_WEBHOOK_TOKEN: postmarkSecret,
      };
      const app = createApp([(a) => a.route("/api/webhooks", createInboundWebhooksRoutes())]);

      // 1. Valid Resend Svix webhook (hard bounce -> records suppression)
      const resendBody = JSON.stringify({
        type: "email.bounced",
        created_at: "2026-11-30T05:10:00Z",
        data: {
          email_id: "re_wh_900",
          to: ["bounced-wh@external-mail.org"],
          bounce: { type: "Permanent", subType: "General" },
        },
      });
      const svixHeaders = await signSvixTestHeaders(svixSecret, "msg_svix_1", nowSec, resendBody);
      const res1 = await app.fetch(
        new Request("https://rezolv.help/api/webhooks/resend", {
          method: "POST",
          headers: { "Content-Type": "application/json", ...svixHeaders },
          body: resendBody,
        }),
        testEnv,
      );
      expect(res1.status).toBe(200);
      const json1 = (await res1.json()) as { ok: boolean; matched: boolean; deduplicated: boolean };
      expect(json1).toMatchObject({ ok: true, matched: true, deduplicated: false });

      // Replay same svix-id -> deduplicated: true
      const resReplay = await app.fetch(
        new Request("https://rezolv.help/api/webhooks/resend", {
          method: "POST",
          headers: { "Content-Type": "application/json", ...svixHeaders },
          body: resendBody,
        }),
        testEnv,
      );
      expect(resReplay.status).toBe(200);
      expect(await resReplay.json()).toMatchObject({ ok: true, deduplicated: true });

      // Expired timestamp (> 300s skew) -> 401
      const expiredHeaders = await signSvixTestHeaders(
        svixSecret,
        "msg_svix_old",
        nowSec - 360,
        resendBody,
      );
      const resExpired = await app.fetch(
        new Request("https://rezolv.help/api/webhooks/resend", {
          method: "POST",
          headers: { "Content-Type": "application/json", ...expiredHeaders },
          body: resendBody,
        }),
        testEnv,
      );
      expect(resExpired.status).toBe(401);

      // Oversized > 256 KiB payload -> 413 PayloadTooLargeError
      const hugeBody = "x".repeat(256 * 1024 + 128);
      const resHuge = await app.fetch(
        new Request("https://rezolv.help/api/webhooks/resend", {
          method: "POST",
          headers: { "Content-Type": "application/json", ...svixHeaders },
          body: hugeBody,
        }),
        testEnv,
      );
      expect(resHuge.status).toBe(413);

      // 2. Valid Postmark HMAC webhook (updates system_mail_deliveries)
      const pmSys = await sendSystemMail(
        {
          MAIL_PROVIDER: "http-postmark",
          POSTMARK_SERVER_TOKEN: "pm_tok",
          SYSTEM_MAIL_FROM: "no-reply@rezolv.help",
        },
        env.DB,
        {
          kind: "password_reset",
          to: "user@rezolv.help",
          subject: "Reset",
          text: "Reset link",
        },
        {
          transport: new PostmarkHttpTransport("pm_tok", {
            fetchFn: (async () =>
              new Response(JSON.stringify({ MessageID: "pm-sys-555" }), {
                status: 200,
              })) as typeof fetch,
          }),
        },
      );
      const pmBody = JSON.stringify({
        RecordType: "Delivery",
        MessageID: "pm-sys-555",
        ID: 9901,
        DeliveredAt: "2026-11-30T05:11:00Z",
      });
      const pmSig = await signWebhookPayload(postmarkSecret, nowSec, pmBody);
      const pmWebhookRes = await app.fetch(
        new Request("https://rezolv.help/api/webhooks/postmark", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-Rezolv-Signature": pmSig,
          },
          body: pmBody,
        }),
        testEnv,
      );
      expect(pmWebhookRes.status).toBe(200);
      expect(await pmWebhookRes.json()).toMatchObject({
        ok: true,
        matched: true,
        target: "system_mail_deliveries",
      });
      const pmSysRow = await env.DB.prepare(
        "SELECT status FROM system_mail_deliveries WHERE id = ?",
      )
        .bind(pmSys.deliveryId)
        .first<{ status: string }>();
      expect(pmSysRow?.status).toBe("delivered");

      // Postmark with X-Postmark-Timestamp + X-Postmark-Signature invalid hex -> 401
      const badPmRes = await app.fetch(
        new Request("https://rezolv.help/api/webhooks/postmark", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-Postmark-Timestamp": String(nowSec),
            "X-Postmark-Signature": encodeHex(new Uint8Array(32)),
          },
          body: pmBody,
        }),
        testEnv,
      );
      expect(badPmRes.status).toBe(401);
    });
  });

  // =========================================================================
  // 5. Provider-Aware Readiness & /operations/dev-mail Capture Gating
  // =========================================================================
  describe("Provider-aware DNS readiness & /operations/dev-mail capture gating", () => {
    it("evaluates Cloudflare vs Resend DoH DNS records, FLE/search mode, SYSTEM_MAIL_FROM & subscription advisory without leaking secret material", async () => {
      const tenant = await seedTenantWithAdminSession("ready-dns");
      const mockBinding = {
        send: async () => ({ messageId: "<ok@rezolv.help>" }),
      } as unknown as SendEmail;

      const cfDohFetch = (async (input: RequestInfo | URL) => {
        const url = new URL(String(input));
        const name = url.searchParams.get("name") ?? "";
        const type = url.searchParams.get("type") ?? "";
        if (name === "rezolv.help" && type === "MX") {
          return new Response(
            JSON.stringify({
              Status: 0,
              Answer: [{ type: 15, data: "10 route1.mx.cloudflare.net." }],
            }),
            { status: 200 },
          );
        }
        if (name === "cf-bounce.rezolv.help" && type === "TXT") {
          return new Response(
            JSON.stringify({
              Status: 0,
              Answer: [{ type: 16, data: '"v=spf1 include:_spf.mx.cloudflare.net ~all"' }],
            }),
            { status: 200 },
          );
        }
        if (name === "cf-bounce.rezolv.help" && type === "MX") {
          return new Response(
            JSON.stringify({
              Status: 0,
              Answer: [{ type: 15, data: "10 bounce.cloudflare.net." }],
            }),
            { status: 200 },
          );
        }
        if (name === "cf-bounce._domainkey.rezolv.help" && type === "TXT") {
          return new Response(
            JSON.stringify({
              Status: 0,
              Answer: [{ type: 16, data: '"v=DKIM1; h=sha256; k=rsa; p=ABC"' }],
            }),
            { status: 200 },
          );
        }
        if (name === "_dmarc.rezolv.help" && type === "TXT") {
          return new Response(
            JSON.stringify({
              Status: 0,
              Answer: [{ type: 16, data: '"v=DMARC1; p=quarantine;"' }],
            }),
            { status: 200 },
          );
        }
        return new Response(JSON.stringify({ Status: 0, Answer: [] }), { status: 200 });
      }) as typeof fetch;

      const cfReport = await checkDeploymentReadiness(
        {
          ...env,
          MAIL_PROVIDER: "cloudflare",
          EMAIL: mockBinding,
          SYSTEM_MAIL_FROM: "no-reply@rezolv.help",
          SEARCH_ENCRYPTION_MODE: "blind_tokens",
        },
        env.DB,
        tenant.orgId,
        { fetchFn: cfDohFetch },
      );

      expect(cfReport.provider).toBe("cloudflare");
      expect(cfReport.overallStatus).toBe("ready");
      expect(cfReport.activeInboxCount).toBe(1);
      // Verify ZERO secret bytes leak in serialized readiness report!
      const serialized = JSON.stringify(cfReport);
      expect(serialized).not.toContain("cmV6b2x2LXRlc3QtZmxlLWtleS12MS0zMmJ5dGVzMDA");
      expect(serialized).not.toContain("cmV6b2x2LXRlc3QtYXV0aC1zZWNyZXQtMzJieXRlczE");
      expect(cfReport.checks.find((c) => c.id === "config.encryption_keys")?.details).toMatchObject(
        {
          activeKeyId: "k1",
        },
      );
      const subAdvisory = cfReport.checks.find(
        (c) => c.id === "mail.cloudflare_event_subscription",
      );
      expect(subAdvisory?.status).toBe("advisory");
      expect(JSON.stringify(subAdvisory?.details)).toContain(
        "wrangler queues subscription create rezolv-email-events --source email.sending --zone-id",
      );
      expect(JSON.stringify(subAdvisory?.details)).toContain(
        "--domain rezolv.help --events message.",
      );

      // plaintext_fts -> degraded, *.workers.dev SYSTEM_MAIL_FROM -> failed
      const badReport = await checkDeploymentReadiness(
        {
          ...env,
          APP_ENV: "production",
          MAIL_PROVIDER: "cloudflare",
          EMAIL: mockBinding,
          SYSTEM_MAIL_FROM: "no-reply@rezolv.workers.dev",
          SEARCH_ENCRYPTION_MODE: "plaintext_fts",
        },
        env.DB,
        tenant.orgId,
        { fetchFn: cfDohFetch },
      );
      expect(badReport.overallStatus).toBe("failed");
      expect(badReport.checks.find((c) => c.id === "config.search_encryption_mode")?.status).toBe(
        "degraded",
      );
      expect(badReport.checks.find((c) => c.id === "mail.system_mail_from")?.status).toBe("failed");

      // Resend provider checks send.<domain> & resend._domainkey.<domain>
      const resendDohFetch = (async (input: RequestInfo | URL) => {
        const url = new URL(String(input));
        const name = url.searchParams.get("name") ?? "";
        if (name === "send.rezolv.help") {
          return new Response(
            JSON.stringify({
              Status: 0,
              Answer: [{ type: 16, data: '"v=spf1 include:amazonses.com ~all"' }],
            }),
            { status: 200 },
          );
        }
        if (name === "resend._domainkey.rezolv.help") {
          return new Response(
            JSON.stringify({
              Status: 0,
              Answer: [{ type: 16, data: '"p=MIGfMA0GCSqGSIb3DQEBAQUAA4"' }],
            }),
            { status: 200 },
          );
        }
        return new Response(JSON.stringify({ Status: 0, Answer: [] }), { status: 200 });
      }) as typeof fetch;

      const resendReport = await checkDeploymentReadiness(
        {
          ...env,
          MAIL_PROVIDER: "http-resend",
          RESEND_API_KEY: "re_live_123",
          SYSTEM_MAIL_FROM: "no-reply@rezolv.help",
        },
        env.DB,
        tenant.orgId,
        { fetchFn: resendDohFetch },
      );
      expect(resendReport.provider).toBe("http-resend");
      expect(resendReport.overallStatus).toBe("ready");
      expect(resendReport.checks.find((c) => c.id === "dns.resend.spf.rezolv.help")?.status).toBe(
        "ready",
      );
      expect(resendReport.checks.find((c) => c.id === "dns.resend.dkim.rezolv.help")?.status).toBe(
        "ready",
      );
    });

    it("strictly returns 404 on GET /api/operations/dev-mail unless active transport is capture", async () => {
      const tenant = await seedTenantWithAdminSession("dev-mail-gate");
      const mockBinding = {
        send: async () => ({ messageId: "<ok@rezolv.help>" }),
      } as unknown as SendEmail;

      // Insert a capture row so 404 proves the guard is on transport resolution, not empty table
      const captureTransport = new LocalCaptureTransport(env.DB, tenant.orgId);
      await captureTransport.send({
        from: "support@rezolv.help",
        to: "dev@example.org",
        subject: "Dev Mail Gate Subject",
        text: "Visible only in capture mode",
      });

      const app = createApp([(a) => a.route("/api/operations", createReadinessAndDevMailRoutes())]);

      // When Cloudflare EMAIL transport is active -> MUST return 404!
      const cfRes = await app.fetch(
        new Request("https://rezolv.help/api/operations/dev-mail", {
          headers: { Cookie: tenant.adminCookieHeader },
        }),
        { ...env, MAIL_PROVIDER: "cloudflare", EMAIL: mockBinding },
      );
      expect(cfRes.status).toBe(404);

      // When DEV_MAIL_MODE=disabled and Resend is active -> MUST return 404!
      const resendRes = await app.fetch(
        new Request("https://rezolv.help/api/operations/dev-mail", {
          headers: { Cookie: tenant.adminCookieHeader },
        }),
        { ...env, MAIL_PROVIDER: "http-resend", RESEND_API_KEY: "re_test" },
      );
      expect(resendRes.status).toBe(404);

      // When capture transport is active (via DEV_MAIL_MODE=capture even with EMAIL bound!) -> 200!
      const capRes = await app.fetch(
        new Request("https://rezolv.help/api/operations/dev-mail", {
          headers: { Cookie: tenant.adminCookieHeader },
        }),
        { ...env, MAIL_PROVIDER: undefined, DEV_MAIL_MODE: "capture", EMAIL: mockBinding },
      );
      expect(capRes.status).toBe(200);
      const capJson = (await capRes.json()) as { items: Array<{ subject: string }> };
      expect(capJson.items.some((i) => i.subject === "Dev Mail Gate Subject")).toBe(true);

      // Also verify GET /api/operations/readiness returns 200 for authenticated admin session
      const readyRes = await app.fetch(
        new Request("https://rezolv.help/api/operations/readiness", {
          headers: { Cookie: tenant.adminCookieHeader },
        }),
        { ...env, MAIL_PROVIDER: "capture" },
      );
      expect(readyRes.status).toBe(200);
      const readyJson = (await readyRes.json()) as { provider: string; checks: unknown[] };
      expect(readyJson.provider).toBe("capture");
      expect(readyJson.checks.length).toBeGreaterThan(0);
    });
  });

  // =========================================================================
  // 6. Phase 3 Gate #3 Regression Suite (B2, M1, M3, M4, M5, M8, M10, M11, M12 + Notes)
  // =========================================================================
  describe("Gate #3 Regressions (B2, M1, M3, M4, M5, M8, M10, M11, M12 & RFC Message-ID)", () => {
    it("B2: atomic Chunk-1 batch & retry recovery deliver SLA, activity_logs, ticket.created webhook, FTS5 & automations with zero duplicates", async () => {
      const tenant = await seedTenantWithAdminSession("gate3-b2");
      const keyring = createKeyring(env);
      const inQueue = createMockQueue();
      const ctx = createMockExecutionContext();

      // Seed SLA policy, automation rule (subject_contains "Outage" -> priority = urgent), and webhook endpoint
      const slaId = generateId(ID_PREFIXES.slaPolicy);
      const ruleId = generateId(ID_PREFIXES.automationRule);
      const whId = generateId(ID_PREFIXES.webhookEndpoint);
      const encWhSecret = await encryptField(
        keyring,
        {
          organizationId: tenant.orgId,
          tableName: "webhook_endpoints",
          rowId: whId,
          columnName: "secret",
        },
        "wh_b2_secret",
      );

      await env.DB.batch([
        env.DB.prepare(
          `INSERT INTO sla_policies (id, organization_id, name, priority, first_response_minutes, resolution_minutes, enabled, created_at, updated_at)
           VALUES (?, ?, 'Default SLA', NULL, 60, 480, 1, ?, ?)`,
        ).bind(slaId, tenant.orgId, tenant.now, tenant.now),
        env.DB.prepare(
          `INSERT INTO automation_rules (id, organization_id, name, enabled, position, conditions, actions, created_at, updated_at)
           VALUES (?, ?, 'Escalate Outage', 1, 1, ?, ?, ?, ?)`,
        ).bind(
          ruleId,
          tenant.orgId,
          JSON.stringify([{ type: "subject_contains", value: "Outage" }]),
          JSON.stringify([{ type: "set_priority", value: "urgent" }]),
          tenant.now,
          tenant.now,
        ),
        env.DB.prepare(
          `INSERT INTO webhook_endpoints (id, organization_id, kind, url, secret, enc_key_version, events, enabled, created_at, updated_at)
           VALUES (?, ?, 'generic', 'https://hooks.example.org/b2', ?, ?, '["ticket.created"]', 1, ?, ?)`,
        ).bind(whId, tenant.orgId, encWhSecret, keyring.activeKeyId, tenant.now, tenant.now),
      ]);

      const rawMime = buildMultipartMimeWithAttachments({
        from: `B2 Customer <b2-${tenant.orgId.slice(-6)}@external-mail.org>`,
        to: tenant.inboxEmail,
        subject: "Production Outage Alert",
        messageId: "<b2-root-1@external-mail.org>",
        text: "Database latency spiked dramatically.",
      });
      const staged = await handleInboundEmail(
        createMockForwardableEmail({
          from: `b2-${tenant.orgId.slice(-6)}@external-mail.org`,
          to: tenant.inboxEmail,
          raw: rawMime,
        }).message,
        { ...env, INBOUND_MAIL_QUEUE: inQueue.queue },
        ctx,
      );
      expect(staged.accepted).toBe(true);

      // Inject a transient D1 failure on the first `sla_policies` lookup (right after Chunk-1 atomic batch commits!)
      let injectedFailure = false;
      const flakyD1 = new Proxy(env.DB, {
        get(target, prop, receiver) {
          if (prop === "prepare") {
            return (query: string) => {
              if (!injectedFailure && query.includes("FROM sla_policies")) {
                injectedFailure = true;
                throw new Error("Simulated transient D1 outage after Chunk-1 batch");
              }
              return target.prepare(query);
            };
          }
          const value = Reflect.get(target, prop, receiver);
          return typeof value === "function" ? value.bind(target) : value;
        },
      });

      const firstAttempt = await processInboundMailEvent(
        { ...env, INBOUND_MAIL_QUEUE: inQueue.queue },
        flakyD1,
        keyring,
        staged.eventId!,
        { nowMs: tenant.now },
      );
      expect(firstAttempt.outcome).toBe("retry_scheduled");
      expect(injectedFailure).toBe(true);

      // Verify atomic Chunk-1 batch ALREADY persisted message_id, attachment_cursor = -1, activity_logs & webhook_deliveries!
      const midEvent = await env.DB.prepare(
        "SELECT status, message_id, attachment_cursor FROM inbound_mail_events WHERE id = ?",
      )
        .bind(staged.eventId!)
        .first<{ status: string; message_id: string | null; attachment_cursor: number }>();
      expect(midEvent?.status).toBe("failed");
      expect(midEvent?.message_id).not.toBeNull();
      expect(midEvent?.attachment_cursor).toBe(-1);

      // Retry cleanly on healthy D1 -> completes Chunk-1 post-steps (SLA, FTS5, automations) and flips cursor -> 0!
      const secondAttempt = await processInboundMailEvent(
        { ...env, INBOUND_MAIL_QUEUE: inQueue.queue },
        env.DB,
        keyring,
        staged.eventId!,
        { nowMs: tenant.now + 70_000 },
      );
      expect(secondAttempt.outcome).toBe("completed");
      expect(secondAttempt.emittedChunk1SideEffects).toBe(true);

      // Verify ALL side effects are intact with ZERO duplicates:
      const ticket = await env.DB.prepare(
        "SELECT id, priority, sla_policy_id, next_sla_due_at FROM tickets WHERE id = ?",
      )
        .bind(secondAttempt.ticketId!)
        .first<{
          id: string;
          priority: string;
          sla_policy_id: string | null;
          next_sla_due_at: number | null;
        }>();
      expect(ticket?.priority).toBe("urgent"); // Automation executed!
      expect(ticket?.sla_policy_id).toBe(slaId); // SLA targets refreshed!
      expect(ticket?.next_sla_due_at).not.toBeNull();

      const activityCount = await env.DB.prepare(
        "SELECT count(*) AS cnt FROM activity_logs WHERE organization_id = ? AND ticket_id = ? AND event_type = 'ticket.created'",
      )
        .bind(tenant.orgId, secondAttempt.ticketId!)
        .first<{ cnt: number }>();
      expect(activityCount?.cnt).toBe(1);

      const whCount = await env.DB.prepare(
        "SELECT count(*) AS cnt FROM webhook_deliveries WHERE organization_id = ? AND event = 'ticket.created'",
      )
        .bind(tenant.orgId)
        .first<{ cnt: number }>();
      expect(whCount?.cnt).toBe(1);

      const ftsRow = await env.DB.prepare(
        "SELECT ticket_id FROM ticket_search_rowid_map WHERE organization_id = ? AND ticket_id = ?",
      )
        .bind(tenant.orgId, secondAttempt.ticketId!)
        .first<{ ticket_id: string }>();
      expect(ftsRow?.ticket_id).toBe(secondAttempt.ticketId);
    });

    it("M1: enforces admin role on /readiness & /dev-mail and isolates organization_id IS NULL system captures to single_tenant owners", async () => {
      const tenant = await seedTenantWithAdminSession("gate3-m1");
      const app = createApp([(a) => a.route("/api/operations", createReadinessAndDevMailRoutes())]);

      // Seed both an org-scoped capture and a NULL-org system password-reset capture
      const orgCapture = new LocalCaptureTransport(env.DB, tenant.orgId);
      await orgCapture.send({
        from: tenant.inboxEmail,
        to: tenant.customerEmail,
        subject: "M1 Org Ticket Reply",
        text: "Visible to admin and owner",
      });
      const sysCapture = new LocalCaptureTransport(env.DB, null);
      await sysCapture.send({
        from: "no-reply@rezolv.help",
        to: `owner-gate3-m1@rezolv.help`,
        subject: "M1 Secret Owner Password Reset",
        text: "https://rezolv.help/reset/super-secret-token",
      });

      const captureEnv: Env = {
        ...env,
        MAIL_PROVIDER: "capture",
        DEPLOYMENT_MODE: "single_tenant",
      };

      // Agent -> 403 on BOTH /readiness AND /dev-mail!
      const agentReadiness = await app.fetch(
        new Request("https://rezolv.help/api/operations/readiness", {
          headers: { Cookie: tenant.agentCookieHeader },
        }),
        captureEnv,
      );
      expect(agentReadiness.status).toBe(403);

      const agentDevMail = await app.fetch(
        new Request("https://rezolv.help/api/operations/dev-mail", {
          headers: { Cookie: tenant.agentCookieHeader },
        }),
        captureEnv,
      );
      expect(agentDevMail.status).toBe(403);

      // Admin (non-owner) -> 200 on /dev-mail, sees org mail ONLY (NEVER organization_id IS NULL system mail!)
      const adminDevMail = await app.fetch(
        new Request("https://rezolv.help/api/operations/dev-mail", {
          headers: { Cookie: tenant.adminCookieHeader },
        }),
        captureEnv,
      );
      expect(adminDevMail.status).toBe(200);
      const adminItems = ((await adminDevMail.json()) as { items: Array<{ subject: string }> })
        .items;
      expect(adminItems.some((i) => i.subject === "M1 Org Ticket Reply")).toBe(true);
      expect(adminItems.some((i) => i.subject === "M1 Secret Owner Password Reset")).toBe(false);

      // Owner in single_tenant -> CAN see system mail
      const ownerDevMail = await app.fetch(
        new Request("https://rezolv.help/api/operations/dev-mail", {
          headers: { Cookie: tenant.ownerCookieHeader },
        }),
        captureEnv,
      );
      expect(ownerDevMail.status).toBe(200);
      const ownerItems = ((await ownerDevMail.json()) as { items: Array<{ subject: string }> })
        .items;
      expect(ownerItems.some((i) => i.subject === "M1 Secret Owner Password Reset")).toBe(true);

      // Owner in multi_tenant -> CANNOT see NULL-org system mail!
      const multiOwnerDevMail = await app.fetch(
        new Request("https://rezolv.help/api/operations/dev-mail", {
          headers: { Cookie: tenant.ownerCookieHeader },
        }),
        { ...captureEnv, DEPLOYMENT_MODE: "multi_tenant" },
      );
      expect(multiOwnerDevMail.status).toBe(200);
      const multiOwnerItems = (
        (await multiOwnerDevMail.json()) as { items: Array<{ subject: string }> }
      ).items;
      expect(multiOwnerItems.some((i) => i.subject === "M1 Secret Owner Password Reset")).toBe(
        false,
      );
    });

    it("M3: unknown sender carrying another customer's In-Reply-To opens a new ticket instead of appending", async () => {
      const tenant = await seedTenantWithAdminSession("gate3-m3");
      const keyring = createKeyring(env);
      const inQueue = createMockQueue();
      const ctx = createMockExecutionContext();

      // Seed victim's ticket with known rfc_message_id
      const victimTicket = await seedTicketAndOutboundJob({
        orgId: tenant.orgId,
        inboxId: tenant.inboxId,
        inboxEmail: tenant.inboxEmail,
        customerId: tenant.customerId,
        customerEmail: tenant.customerEmail,
        priorCustomerRfcId: "<victim-secret-thread@external-mail.org>",
      });

      // Unknown third-party sender spoofs In-Reply-To without a valid Tier-2 signed Reply-To tag
      const unknownEmail = `stranger-${tenant.orgId.slice(-6)}@untrusted.org`;
      const spoofRaw = buildMultipartMimeWithAttachments({
        from: unknownEmail,
        to: tenant.inboxEmail,
        subject: "Re: Attempting thread injection",
        messageId: "<spoof-in-reply-to@untrusted.org>",
        text: "Should open a brand new ticket, not append to victim's ticket!",
        extraHeaders: ["In-Reply-To: <victim-secret-thread@external-mail.org>"],
      });
      const staged = await handleInboundEmail(
        createMockForwardableEmail({
          from: unknownEmail,
          to: tenant.inboxEmail,
          raw: spoofRaw,
        }).message,
        { ...env, INBOUND_MAIL_QUEUE: inQueue.queue },
        ctx,
      );
      const proc = await processInboundMailEvent(
        { ...env, INBOUND_MAIL_QUEUE: inQueue.queue },
        env.DB,
        keyring,
        staged.eventId!,
      );
      expect(proc.outcome).toBe("completed");
      expect(proc.isNewTicket).toBe(true);
      expect(proc.ticketId).not.toBe(victimTicket.ticketId);
    });

    it("M4, M5, M11, M12 & HTTP rfc_message_id: honors next_attempt_at defer, Postmark 5xx delivery_uncertain, DoH retryable, OUTBOUND_REPLY_TOKEN=disabled & HTTP Message-ID", async () => {
      const tenant = await seedTenantWithAdminSession("gate3-out");
      const keyring = createKeyring(env);

      // M4: Future next_attempt_at returns deferred + retryDelaySeconds WITHOUT consuming an attempt
      const deferredSeed = await seedTicketAndOutboundJob({
        orgId: tenant.orgId,
        inboxId: tenant.inboxId,
        inboxEmail: tenant.inboxEmail,
        customerId: tenant.customerId,
        customerEmail: tenant.customerEmail,
      });
      const baseNow = Date.now();
      await env.DB.prepare(
        "UPDATE outbound_mail_jobs SET status = 'failed', attempts = 1, next_attempt_at = ? WHERE id = ?",
      )
        .bind(baseNow + 180_000, deferredSeed.jobId)
        .run();

      let transportHits = 0;
      const deferredRes = await processOutboundMailJob(
        {
          ...env,
          MAIL_PROVIDER: "cloudflare",
          EMAIL: {
            send: async () => {
              transportHits += 1;
              return { messageId: "<never@rezolv.help>" };
            },
          } as SendEmail,
        },
        env.DB,
        keyring,
        deferredSeed.jobId,
        { nowMs: baseNow },
      );
      expect(deferredRes.outcome).toBe("deferred");
      expect(deferredRes.status).toBe("deferred");
      expect(deferredRes.retryDelaySeconds).toBe(180);
      expect(transportHits).toBe(0);
      const afterDefer = await env.DB.prepare(
        "SELECT attempts FROM outbound_mail_jobs WHERE id = ?",
      )
        .bind(deferredSeed.jobId)
        .first<{ attempts: number }>();
      expect(afterDefer?.attempts).toBe(1); // Attempt NOT consumed!

      // M5: Postmark HTTP 5xx -> delivery_uncertain (keeps send_attempted_at set!); HTTP 429 -> retryable_throttle
      const pm500Transport = new PostmarkHttpTransport("pm_key", {
        fetchFn: (async () => new Response("internal error", { status: 503 })) as typeof fetch,
      });
      const pmSeed = await seedTicketAndOutboundJob({
        orgId: tenant.orgId,
        inboxId: tenant.inboxId,
        inboxEmail: tenant.inboxEmail,
        customerId: tenant.customerId,
        customerEmail: tenant.customerEmail,
      });
      const pm503Res = await processOutboundMailJob(env, env.DB, keyring, pmSeed.jobId, {
        transport: pm500Transport,
      });
      expect(pm503Res.outcome).toBe("delivery_uncertain");
      expect(pm503Res.failureClass).toBe("delivery_uncertain");
      const pmJobRow = await env.DB.prepare(
        "SELECT send_attempted_at, terminal_reason FROM outbound_mail_jobs WHERE id = ?",
      )
        .bind(pmSeed.jobId)
        .first<{ send_attempted_at: number | null; terminal_reason: string | null }>();
      expect(pmJobRow?.send_attempted_at).not.toBeNull();
      expect(pmJobRow?.terminal_reason).toBe("delivery_uncertain");

      const pm429Transport = new PostmarkHttpTransport("pm_key", {
        fetchFn: (async () => new Response("slow down", { status: 429 })) as typeof fetch,
      });
      await expect(
        pm429Transport.send({
          from: tenant.inboxEmail,
          to: tenant.customerEmail,
          subject: "Rate limit",
          text: "Body",
        }),
      ).rejects.toMatchObject({ failureClass: "retryable_throttle", symbolicCode: "http_429" });

      // M11: CustomHttpTransport DoH failure -> retryable_throttle (NOT permanent_rejected!)
      const dohFailCustom = new CustomHttpTransport({
        endpoint: "https://relay.publicmail.org/send",
        apiKey: "key",
        selfHosts: ["rezolv.help"],
        dohFetchFn: (async () => new Response("dns error", { status: 502 })) as typeof fetch,
      });
      await expect(
        dohFailCustom.send({
          from: tenant.inboxEmail,
          to: tenant.customerEmail,
          subject: "DoH outage",
          text: "Body",
        }),
      ).rejects.toMatchObject({
        failureClass: "retryable_throttle",
        symbolicCode: "dns_resolution_failed",
      });

      // M12 + HTTP transport RFC Message-ID: OUTBOUND_REPLY_TOKEN=disabled strips pre-set +tag in Reply-To
      // AND Resend HTTP transport sends & persists deterministic RFC Message-ID to messages.rfc_message_id!
      const httpSeed = await seedTicketAndOutboundJob({
        orgId: tenant.orgId,
        inboxId: tenant.inboxId,
        inboxEmail: tenant.inboxEmail,
        customerId: tenant.customerId,
        customerEmail: tenant.customerEmail,
      });
      // Re-encrypt envelope with a plus-addressed replyTo to prove OUTBOUND_REPLY_TOKEN=disabled strips it!
      const plusEnvelope = await encryptEnvelope(keyring, tenant.orgId, httpSeed.jobId, {
        from: tenant.inboxEmail,
        to: tenant.customerEmail,
        subject: `Re: M12 test [#${httpSeed.ticketNumber}]`,
        text: "Testing disabled reply token + HTTP Message-ID",
        replyTo: `support-gate3-out+reply-abc123@rezolv.help`,
        inboxEmail: tenant.inboxEmail,
        ticketId: httpSeed.ticketId,
        ticketNumber: httpSeed.ticketNumber,
        customerId: tenant.customerId,
      });
      await env.DB.prepare("UPDATE outbound_mail_jobs SET envelope = ? WHERE id = ?")
        .bind(plusEnvelope, httpSeed.jobId)
        .run();

      let sentResendPayload: Record<string, unknown> = {};
      const mockResend = new ResendHttpTransport("re_test", {
        fetchFn: (async (_u: RequestInfo | URL, init?: RequestInit) => {
          sentResendPayload = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
          return new Response(JSON.stringify({ id: "re_msg_777" }), { status: 200 });
        }) as typeof fetch,
      });

      const httpOutRes = await processOutboundMailJob(
        { ...env, OUTBOUND_REPLY_TOKEN: "disabled" },
        env.DB,
        keyring,
        httpSeed.jobId,
        { transport: mockResend },
      );
      expect(httpOutRes.outcome).toBe("sent");
      expect(sentResendPayload.reply_to).toBe(tenant.inboxEmail); // Bare inbox address — NO plus tag!
      const expectedRfcId = `<${httpSeed.messageId}@rezolv.help>`;
      expect((sentResendPayload.headers as Record<string, string>)["Message-ID"]).toBe(
        expectedRfcId,
      );
      const httpMsgRow = await env.DB.prepare(
        "SELECT provider_message_id, rfc_message_id FROM messages WHERE id = ?",
      )
        .bind(httpSeed.messageId)
        .first<{ provider_message_id: string; rfc_message_id: string }>();
      expect(httpMsgRow).toEqual({
        provider_message_id: "<re_msg_777>",
        rfc_message_id: expectedRfcId,
      });
    });

    it("M8: reads outbound SSE-C attachments by encKeyVersion even with R2_SSEC_ENABLED=false, encrypts _mail-staging/, stamps 'plain' when disabled & blocks NUL-prefixed SVG", async () => {
      const tenant = await seedTenantWithAdminSession("gate3-m8");
      const keyring = createKeyring(env);
      const inQueue = createMockQueue();
      const ctx = createMockExecutionContext();

      // 1. NUL-prefixed <svg> polyglot MUST be rejected!
      const nulSvg = new Uint8Array([0x00, 0x00, ...utf8Encode("<svg onload=alert(1)></svg>")]);
      expect(isSafeInboundAttachment("application/octet-stream", "polyglot.bin", nulSvg)).toBe(
        false,
      );

      // Wrap env.ATTACHMENTS in a strict SSE-C-enforcing Proxy (Miniflare's local R2 ignores ssecKey)
      // so we verify exact 32-byte SSE-C key enforcement on BOTH put() and get()!
      const storedSsecHexByKey = new Map<string, string | null>();
      const extractSsecHex = (opts: unknown): string | null => {
        if (!opts || typeof opts !== "object" || !("ssecKey" in opts)) {
          return null;
        }
        const raw = (opts as { ssecKey?: unknown }).ssecKey;
        if (raw instanceof ArrayBuffer) {
          return encodeHex(new Uint8Array(raw));
        }
        if (typeof raw === "string") {
          return raw.toLowerCase();
        }
        return null;
      };
      const strictSsecR2 = new Proxy(env.ATTACHMENTS, {
        get(target, prop, receiver) {
          if (prop === "put") {
            return async (key: string, value: unknown, opts?: R2PutOptions) => {
              storedSsecHexByKey.set(key, extractSsecHex(opts));
              return target.put(key, value as Parameters<R2Bucket["put"]>[1], opts);
            };
          }
          if (prop === "get") {
            return async (key: string, opts?: R2GetOptions) => {
              const expectedHex = storedSsecHexByKey.get(key) ?? null;
              const providedHex = extractSsecHex(opts);
              if (expectedHex !== null && providedHex !== expectedHex) {
                throw new Error("R2 SSE-C key mismatch or missing ssecKey");
              }
              return target.get(key, opts);
            };
          }
          const val = Reflect.get(target, prop, receiver);
          return typeof val === "function" ? val.bind(target) : val;
        },
      });

      // 2. Outbound attachment encrypted with SSE-C (`encKeyVersion = "k1"`) MUST still decrypt when R2_SSEC_ENABLED="false"!
      const secretBytes = utf8Encode("CONFIDENTIAL-ATTACHMENT-DATA");
      const attKey = `${tenant.orgId}/uploads/m8_ssec_att.txt`;
      const ssecKey = await deriveR2SsecKey(keyring, keyring.activeKeyId, tenant.orgId);
      await strictSsecR2.put(attKey, secretBytes, {
        httpMetadata: { contentType: "text/plain" },
        ssecKey: ssecKey.buffer,
      });
      const seeded = await seedTicketAndOutboundJob({
        orgId: tenant.orgId,
        inboxId: tenant.inboxId,
        inboxEmail: tenant.inboxEmail,
        customerId: tenant.customerId,
        customerEmail: tenant.customerEmail,
        attachments: [
          {
            objectKey: attKey,
            filename: "secret.txt",
            contentType: "text/plain",
            size: secretBytes.byteLength,
            checksum: await sha256Hex(secretBytes),
            encKeyVersion: keyring.activeKeyId,
          },
        ],
      });

      const outRes = await processOutboundMailJob(
        {
          ...env,
          ATTACHMENTS: strictSsecR2,
          MAIL_PROVIDER: "cloudflare",
          EMAIL: { send: async () => ({ messageId: "<m8-out@rezolv.help>" }) } as SendEmail,
          R2_SSEC_ENABLED: "false", // Toggled OFF, yet encKeyVersion="k1" STILL passes exact SSE-C key!
        },
        env.DB,
        keyring,
        seeded.jobId,
      );
      expect(outRes.outcome).toBe("sent");

      // 3. Inbound _mail-staging/<eventId>.eml is SSE-C encrypted when R2_SSEC_ENABLED="true"
      //    and inbound attachment stamps enc_key_version="plain" when R2_SSEC_ENABLED="false"!
      const rawMime = buildMultipartMimeWithAttachments({
        from: tenant.customerEmail,
        to: tenant.inboxEmail,
        subject: "M8 Staging Encryption Test",
        messageId: "<m8-stage-1@external-mail.org>",
        text: "Sensitive customer email body",
        attachments: [
          { filename: "plain.txt", contentType: "text/plain", content: "hello plain r2" },
        ],
      });
      const staged = await handleInboundEmail(
        createMockForwardableEmail({
          from: tenant.customerEmail,
          to: tenant.inboxEmail,
          raw: rawMime,
        }).message,
        {
          ...env,
          ATTACHMENTS: strictSsecR2,
          INBOUND_MAIL_QUEUE: inQueue.queue,
          R2_SSEC_ENABLED: "true",
        },
        ctx,
      );
      expect(staged.accepted).toBe(true);
      expect(storedSsecHexByKey.get(staged.stagingObjectKey!)).toBe(encodeHex(ssecKey));

      // Strict SSE-C R2 rejects unencrypted read without matching ssecKey!
      await expect(strictSsecR2.get(staged.stagingObjectKey!)).rejects.toThrowError(
        "R2 SSE-C key mismatch",
      );

      // Process staged SSE-C email with R2_SSEC_ENABLED="false" -> decrypts staged SSE-C email AND stamps new attachment as "plain"!
      const procRes = await processInboundMailEvent(
        {
          ...env,
          ATTACHMENTS: strictSsecR2,
          INBOUND_MAIL_QUEUE: inQueue.queue,
          R2_SSEC_ENABLED: "false",
        },
        env.DB,
        keyring,
        staged.eventId!,
      );
      expect(procRes.outcome).toBe("completed");

      const attRow = await env.DB.prepare(
        "SELECT object_key, enc_key_version FROM attachments WHERE message_id = ? LIMIT 1",
      )
        .bind(procRes.messageId!)
        .first<{ object_key: string; enc_key_version: string }>();
      expect(attRow?.enc_key_version).toBe(PLAIN_R2_ENC_VERSION);
      expect(storedSsecHexByKey.get(attRow!.object_key)).toBeNull();
    });

    it("M10: CSAT deferred claim embeds rating links in BOTH text & sanitized html, stamps sent_at ONLY after send, and rolls back on terminal pre-send failure", async () => {
      const tenant = await seedTenantWithAdminSession("gate3-m10");
      const keyring = createKeyring(env);

      // Enable CSAT satisfaction surveys for this org
      await env.DB.prepare(
        "INSERT INTO organization_settings (organization_id, key, value, updated_at) VALUES (?, 'satisfaction', '{\"enabled\":true}', ?)",
      )
        .bind(tenant.orgId, tenant.now)
        .run();

      // Case 1: Terminal pre-send rejection -> CSAT reservation is ROLLED BACK (deleted)!
      const failSeed = await seedTicketAndOutboundJob({
        orgId: tenant.orgId,
        inboxId: tenant.inboxId,
        inboxEmail: tenant.inboxEmail,
        customerId: tenant.customerId,
        customerEmail: tenant.customerEmail,
      });
      const failEnv = await encryptEnvelope(keyring, tenant.orgId, failSeed.jobId, {
        from: tenant.inboxEmail,
        to: tenant.customerEmail,
        subject: "Resolved ticket (failing send)",
        text: "Your issue is resolved.",
        html: "<p>Your issue is resolved.</p>",
        inboxEmail: tenant.inboxEmail,
        ticketId: failSeed.ticketId,
        ticketNumber: failSeed.ticketNumber,
        customerId: tenant.customerId,
        includeCsatPrompt: true,
      });
      await env.DB.prepare("UPDATE outbound_mail_jobs SET envelope = ? WHERE id = ?")
        .bind(failEnv, failSeed.jobId)
        .run();

      const failRes = await processOutboundMailJob(
        {
          ...env,
          MAIL_PROVIDER: "cloudflare",
          EMAIL: {
            send: async () => {
              throw Object.assign(new Error("Domain not verified"), {
                code: "E_DOMAIN_NOT_VERIFIED",
              });
            },
          } as SendEmail,
        },
        env.DB,
        keyring,
        failSeed.jobId,
      );
      expect(failRes.outcome).toBe("failed_terminal");

      // Survey row MUST have been rolled back!
      const rolledBackRow = await env.DB.prepare("SELECT id FROM csat_surveys WHERE ticket_id = ?")
        .bind(failSeed.ticketId)
        .first<{ id: string }>();
      expect(rolledBackRow).toBeNull();

      // Case 2: Successful send -> embeds links in BOTH text & sanitized html, and stamps sent_at > 0 ONLY after send!
      const okSeed = await seedTicketAndOutboundJob({
        orgId: tenant.orgId,
        inboxId: tenant.inboxId,
        inboxEmail: tenant.inboxEmail,
        customerId: tenant.customerId,
        customerEmail: tenant.customerEmail,
      });
      const okEnv = await encryptEnvelope(keyring, tenant.orgId, okSeed.jobId, {
        from: tenant.inboxEmail,
        to: tenant.customerEmail,
        subject: "Resolved ticket (success)",
        text: "All fixed!",
        html: "<p>All fixed!</p><script>evil()</script>",
        inboxEmail: tenant.inboxEmail,
        ticketId: okSeed.ticketId,
        ticketNumber: okSeed.ticketNumber,
        customerId: tenant.customerId,
        includeCsatPrompt: true,
      });
      await env.DB.prepare("UPDATE outbound_mail_jobs SET envelope = ? WHERE id = ?")
        .bind(okEnv, okSeed.jobId)
        .run();

      let sentAtDuringSend: number | null = null;
      const captured: EmailMessageBuilder[] = [];
      const okRes = await processOutboundMailJob(
        {
          ...env,
          MAIL_PROVIDER: "cloudflare",
          EMAIL: {
            send: async (builder: EmailMessage | EmailMessageBuilder) => {
              captured.push(builder as EmailMessageBuilder);
              // Inspect DB MID-SEND: sent_at MUST still be 0 (not stamped prematurely before send succeeds!)
              const midRow = await env.DB.prepare(
                "SELECT sent_at FROM csat_surveys WHERE ticket_id = ?",
              )
                .bind(okSeed.ticketId)
                .first<{ sent_at: number }>();
              sentAtDuringSend = midRow?.sent_at ?? null;
              return { messageId: "<m10-csat-ok@rezolv.help>" };
            },
          } as SendEmail,
        },
        env.DB,
        keyring,
        okSeed.jobId,
      );
      expect(okRes.outcome).toBe("sent");
      expect(sentAtDuringSend).toBe(0); // Unsent sentinel during send!

      // After send succeeds, sent_at MUST be stamped > 0!
      const finalSurvey = await env.DB.prepare(
        "SELECT sent_at FROM csat_surveys WHERE ticket_id = ?",
      )
        .bind(okSeed.ticketId)
        .first<{ sent_at: number }>();
      expect(finalSurvey?.sent_at).toBeGreaterThan(0);

      // Verify CSAT rating links exist in BOTH text AND sanitized html (with <script> stripped)!
      const sentMsg = captured[0]!;
      expect(sentMsg.text).toContain("https://rezolv.help/rate/");
      expect(sentMsg.html).toContain("https://rezolv.help/rate/");
      expect(sentMsg.html).not.toContain("<script>");

      // Also verify events.ts `delivered` clears stale terminal_reason & webhooks-inbound sanitizes smtpCode
      await env.DB.prepare(
        "UPDATE outbound_mail_jobs SET terminal_reason = 'delivery_uncertain' WHERE id = ?",
      )
        .bind(okSeed.jobId)
        .run();
      const delivMsg = createMockQueueMessage("q-clear-tr", {
        type: "cf.email.sending.message.delivered",
        payload: {
          eventId: "cf-ev-clear-tr-1",
          messageId: "<m10-csat-ok@rezolv.help>",
        },
      });
      await processEmailEventsBatch(env, env.DB, keyring, [delivMsg.message]);
      const clearedJob = await env.DB.prepare(
        "SELECT status, terminal_reason FROM outbound_mail_jobs WHERE id = ?",
      )
        .bind(okSeed.jobId)
        .first<{ status: string; terminal_reason: string | null }>();
      expect(clearedJob).toEqual({ status: "sent", terminal_reason: null });

      // Custom webhook smtpCode injection is sanitized to null
      const customSecret = "custom_wh_secret_m10";
      const customApp = createApp([(a) => a.route("/api/webhooks", createInboundWebhooksRoutes())]);
      const customBody = JSON.stringify({
        eventId: "cust-smtp-sanitize-1",
        eventType: "bounced",
        messageId: "<m10-csat-ok@rezolv.help>",
        smtpCode: "550 victim@example.org <script>",
        category: "soft",
      });
      const ts = Math.floor(Date.now() / 1_000);
      const sig = await signWebhookPayload(customSecret, ts, customBody);
      const customWhRes = await customApp.fetch(
        new Request("https://rezolv.help/api/webhooks/custom", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-Rezolv-Signature": sig,
          },
          body: customBody,
        }),
        {
          ...env,
          PUBLIC_RATE_LIMIT: createMockRateLimit(true),
          MAIL_HTTP_WEBHOOK_SECRET: customSecret,
        },
      );
      expect(customWhRes.status).toBe(200);
      const pdeCustom = await env.DB.prepare(
        "SELECT payload FROM provider_delivery_events WHERE provider = 'http-custom' AND external_event_id = 'cust-smtp-sanitize-1'",
      ).first<{ payload: string }>();
      expect(pdeCustom?.payload).not.toContain("victim@example.org");
      expect(JSON.parse(pdeCustom!.payload).smtpCode).toBeNull();
    });

    it("N1 & N2: exercises real workerd default global fetch (ZERO injected fetchFn) with native workerd receiver & RequestInit validation for Resend, Postmark, Custom (with DoH) & checkDeploymentReadiness, plus 3xx DoH rejection & header dedup", async () => {
      const tenant = await seedTenantWithAdminSession("gate3-n1n2");
      const keyring = createKeyring(env);

      // Install a globalThis.fetch harness that FIRST invokes real native workerd `fetch`
      // with the exact `this` receiver, `input`, and `init` (plus an already-aborted signal)
      // so workerd's own C++ receiver check (N1: Illegal invocation) and RequestInit parser
      // (N2: redirect: "error" TypeError) run verbatim on every call before returning stubs.
      const nativeFetch = globalThis.fetch;
      let seenPostmarkHeaders: Array<{ Name: string; Value: string }> = [];
      let seenFetchCalls = 0;

      const strictWorkerdFetch = async function (
        this: unknown,
        input: RequestInfo | URL,
        init?: RequestInit,
      ): Promise<Response> {
        seenFetchCalls += 1;
        // Run real workerd native fetch validation (receiver check + RequestInit parsing)
        // with an already-aborted signal so it fails cleanly with AbortError before network I/O,
        // while still throwing real workerd TypeErrors for Illegal invocation or invalid redirect!
        try {
          await Reflect.apply(nativeFetch, this, [
            input,
            { ...(init ?? {}), signal: AbortSignal.abort() },
          ]);
        } catch (err) {
          const isAbort =
            err instanceof Error && (err.name === "AbortError" || /aborted/i.test(err.message));
          if (!isAbort) {
            throw err;
          }
        }

        const urlStr =
          typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
        const url = new URL(urlStr);
        const method = (
          init?.method ?? (input instanceof Request ? input.method : "GET")
        ).toUpperCase();

        if (
          url.origin === "https://api.resend.com" &&
          url.pathname === "/emails" &&
          method === "POST"
        ) {
          return new Response(JSON.stringify({ id: "re_default_fetch_1" }), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          });
        }

        if (
          url.origin === "https://api.postmarkapp.com" &&
          url.pathname === "/email" &&
          method === "POST"
        ) {
          const parsed = JSON.parse(String(init?.body ?? "{}")) as {
            Headers?: Array<{ Name: string; Value: string }>;
          };
          seenPostmarkHeaders = parsed.Headers ?? [];
          return new Response(JSON.stringify({ MessageID: "pm_default_fetch_1" }), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          });
        }

        if (
          url.origin === "https://relay.defaultfetch.org" &&
          url.pathname === "/send" &&
          method === "POST"
        ) {
          return new Response(
            JSON.stringify({ messageId: "custom_default_fetch_1@relay.defaultfetch.org" }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          );
        }

        if (
          url.origin === "https://cloudflare-dns.com" &&
          url.pathname === "/dns-query" &&
          method === "GET"
        ) {
          const name = url.searchParams.get("name");
          const type = url.searchParams.get("type");
          if (name === "relay.defaultfetch.org" && type === "A") {
            return new Response(
              JSON.stringify({ Status: 0, Answer: [{ type: 1, data: "93.184.216.34" }] }),
              { status: 200, headers: { "Content-Type": "application/dns-json" } },
            );
          }
          if (name === "relay.defaultfetch.org" && type === "AAAA") {
            return new Response(JSON.stringify({ Status: 0, Answer: [] }), {
              status: 200,
              headers: { "Content-Type": "application/dns-json" },
            });
          }
          if (name === "rezolv.help" && type === "MX") {
            return new Response(
              JSON.stringify({
                Status: 0,
                Answer: [{ type: 15, data: "10 route1.mx.cloudflare.net." }],
              }),
              { status: 200, headers: { "Content-Type": "application/dns-json" } },
            );
          }
          if (name === "cf-bounce.rezolv.help" && type === "TXT") {
            return new Response(
              JSON.stringify({
                Status: 0,
                Answer: [{ type: 16, data: '"v=spf1 include:_spf.mx.cloudflare.net ~all"' }],
              }),
              { status: 200, headers: { "Content-Type": "application/dns-json" } },
            );
          }
          if (name === "cf-bounce.rezolv.help" && type === "MX") {
            return new Response(
              JSON.stringify({
                Status: 0,
                Answer: [{ type: 15, data: "10 bounce.cloudflare.net." }],
              }),
              { status: 200, headers: { "Content-Type": "application/dns-json" } },
            );
          }
          if (name === "cf-bounce._domainkey.rezolv.help" && type === "TXT") {
            // Simulate 302 redirect on DKIM DoH lookup -> must NOT follow & must cleanly degrade
            return new Response("", {
              status: 302,
              headers: { Location: "https://evil.example/redirect" },
            });
          }
          if (name === "_dmarc.rezolv.help" && type === "TXT") {
            return new Response(
              JSON.stringify({ Status: 0, Answer: [{ type: 16, data: '"v=DMARC1; p=none;"' }] }),
              { status: 200, headers: { "Content-Type": "application/dns-json" } },
            );
          }
        }

        throw new Error(`Unexpected default fetch call in test: ${method} ${urlStr}`);
      };

      // Prove the harness itself catches BOTH workerd regressions (N1 Illegal invocation & N2 redirect: "error")
      await expect(Reflect.apply(strictWorkerdFetch, {}, ["https://example.org"])).rejects.toThrow(
        TypeError,
      );
      await expect(
        strictWorkerdFetch("https://example.org", { redirect: "error" }),
      ).rejects.toThrow(TypeError);

      globalThis.fetch = strictWorkerdFetch as typeof fetch;
      try {
        seenFetchCalls = 0;

        // 1. ResendHttpTransport using real default workerd fetch (no fetchFn!)
        const resend = new ResendHttpTransport("re_live_default_fetch");
        const resendRes = await resend.send(
          {
            from: tenant.inboxEmail,
            to: tenant.customerEmail,
            subject: "Default fetch Resend",
            text: "Hello from real workerd fetch",
          },
          { idempotencyKey: "idem_default_resend_1" },
        );
        expect(resendRes.providerMessageId).toBe("<re_default_fetch_1>");

        // 2. PostmarkHttpTransport using real default workerd fetch + case-insensitive header dedup
        const postmark = new PostmarkHttpTransport("pm_token_default_fetch");
        const pmRes = await postmark.send({
          from: tenant.inboxEmail,
          to: tenant.customerEmail,
          subject: "Default fetch Postmark",
          text: "Body",
          messageId: "<msg-dedup@rezolv.help>",
          inReplyTo: "<parent-1@example.org>",
          references: ["<root-0@example.org>", "<parent-1@example.org>"],
          headers: {
            "in-reply-to": "<stale-dup@example.org>",
            REFERENCES: "<stale-ref@example.org>",
            "X-Custom-Tag": "ok",
          },
        });
        expect(pmRes.providerMessageId).toBe("<pm_default_fetch_1>");
        expect(
          seenPostmarkHeaders.filter((h) => h.Name.toLowerCase() === "in-reply-to"),
        ).toHaveLength(1);
        expect(
          seenPostmarkHeaders.filter((h) => h.Name.toLowerCase() === "references"),
        ).toHaveLength(1);
        expect(seenPostmarkHeaders.some((h) => h.Name === "X-Custom-Tag")).toBe(true);

        // 3. CustomHttpTransport using real default workerd fetch (BOTH DoH A/AAAA AND POST!)
        const custom = new CustomHttpTransport({
          endpoint: "https://relay.defaultfetch.org/send",
          apiKey: "custom_default_key",
          selfHosts: ["rezolv.help"],
        });
        const customRes = await custom.send({
          from: tenant.inboxEmail,
          to: tenant.customerEmail,
          subject: "Default fetch Custom",
          text: "Body",
        });
        expect(customRes.providerMessageId).toBe("<custom_default_fetch_1@relay.defaultfetch.org>");

        // 4. checkDeploymentReadiness using real default workerd fetch (no fetchFn!) — including 3xx DoH redirect rejection!
        const readyReport = await checkDeploymentReadiness(
          {
            ...env,
            MAIL_PROVIDER: "cloudflare",
            EMAIL: { send: async () => ({ messageId: "<ok@rezolv.help>" }) } as SendEmail,
            SYSTEM_MAIL_FROM: "no-reply@rezolv.help",
          },
          env.DB,
          tenant.orgId,
        );
        expect(readyReport.provider).toBe("cloudflare");
        expect(
          readyReport.checks.find((c) => c.id === "dns.cloudflare.mx.rezolv.help")?.status,
        ).toBe("ready");
        expect(
          readyReport.checks.find((c) => c.id === "dns.cloudflare.dkim.rezolv.help")?.status,
        ).toBe("degraded");
        // Resend (1) + Postmark (1) + Custom DoH A/AAAA + POST (3) + Readiness 5 DoH lookups = 10 calls
        expect(seenFetchCalls).toBe(10);
      } finally {
        globalThis.fetch = nativeFetch;
      }

      // 5. Cleanup verification: multi-attempt CSAT rollback (attempt 1 throttle -> attempt 2 permanent_rejected)
      //    AND non-fatal post-send markCsatSurveySent error NEVER reverts a sent job!
      await env.DB.prepare(
        "INSERT INTO organization_settings (organization_id, key, value, updated_at) VALUES (?, 'satisfaction', '{\"enabled\":true}', ?)",
      )
        .bind(tenant.orgId, tenant.now)
        .run();

      const retryRollbackSeed = await seedTicketAndOutboundJob({
        orgId: tenant.orgId,
        inboxId: tenant.inboxId,
        inboxEmail: tenant.inboxEmail,
        customerId: tenant.customerId,
        customerEmail: tenant.customerEmail,
      });
      const retryEnvJson = await encryptEnvelope(keyring, tenant.orgId, retryRollbackSeed.jobId, {
        from: tenant.inboxEmail,
        to: tenant.customerEmail,
        subject: "Multi-attempt CSAT rollback",
        text: "Resolved",
        inboxEmail: tenant.inboxEmail,
        ticketId: retryRollbackSeed.ticketId,
        ticketNumber: retryRollbackSeed.ticketNumber,
        customerId: tenant.customerId,
        includeCsatPrompt: true,
      });
      await env.DB.prepare("UPDATE outbound_mail_jobs SET envelope = ? WHERE id = ?")
        .bind(retryEnvJson, retryRollbackSeed.jobId)
        .run();

      // Attempt 1: throttled (reserves csat_surveys with sent_at = 0)
      const att1 = await processOutboundMailJob(
        {
          ...env,
          MAIL_PROVIDER: "cloudflare",
          EMAIL: {
            send: async () => {
              throw Object.assign(new Error("Rate limited"), { code: "E_RATE_LIMIT_EXCEEDED" });
            },
          } as SendEmail,
        },
        env.DB,
        keyring,
        retryRollbackSeed.jobId,
      );
      expect(att1.outcome).toBe("retry_scheduled");
      const midSurvey = await env.DB.prepare("SELECT sent_at FROM csat_surveys WHERE ticket_id = ?")
        .bind(retryRollbackSeed.ticketId)
        .first<{ sent_at: number }>();
      expect(midSurvey?.sent_at).toBe(0);

      // Attempt 2: permanent_rejected -> rolls back unsent csat_surveys row from attempt 1!
      const att2 = await processOutboundMailJob(
        {
          ...env,
          MAIL_PROVIDER: "cloudflare",
          EMAIL: {
            send: async () => {
              throw Object.assign(new Error("Domain not verified"), {
                code: "E_DOMAIN_NOT_VERIFIED",
              });
            },
          } as SendEmail,
        },
        env.DB,
        keyring,
        retryRollbackSeed.jobId,
        { nowMs: (att1.nextAttemptAt ?? Date.now()) + 1_000 },
      );
      expect(att2.outcome).toBe("failed_terminal");
      const afterRollback = await env.DB.prepare("SELECT id FROM csat_surveys WHERE ticket_id = ?")
        .bind(retryRollbackSeed.ticketId)
        .first<{ id: string }>();
      expect(afterRollback).toBeNull();

      // Post-send markCsatSurveySent D1 failure MUST NOT revert job from 'sent'!
      const postSendSeed = await seedTicketAndOutboundJob({
        orgId: tenant.orgId,
        inboxId: tenant.inboxId,
        inboxEmail: tenant.inboxEmail,
        customerId: tenant.customerId,
        customerEmail: tenant.customerEmail,
      });
      const postSendEnvJson = await encryptEnvelope(keyring, tenant.orgId, postSendSeed.jobId, {
        from: tenant.inboxEmail,
        to: tenant.customerEmail,
        subject: "Post-send CSAT isolation",
        text: "Resolved",
        inboxEmail: tenant.inboxEmail,
        ticketId: postSendSeed.ticketId,
        ticketNumber: postSendSeed.ticketNumber,
        customerId: tenant.customerId,
        includeCsatPrompt: true,
      });
      await env.DB.prepare("UPDATE outbound_mail_jobs SET envelope = ? WHERE id = ?")
        .bind(postSendEnvJson, postSendSeed.jobId)
        .run();

      const flakyMarkSentD1 = new Proxy(env.DB, {
        get(target, prop, receiver) {
          if (prop === "prepare") {
            return (query: string) => {
              if (query.includes("UPDATE csat_surveys")) {
                throw new Error("Transient D1 error during post-send markCsatSurveySent");
              }
              return target.prepare(query);
            };
          }
          const val = Reflect.get(target, prop, receiver);
          return typeof val === "function" ? val.bind(target) : val;
        },
      });

      const postSendRes = await processOutboundMailJob(
        {
          ...env,
          MAIL_PROVIDER: "cloudflare",
          EMAIL: {
            send: async () => ({ messageId: "<post-send-isolated@rezolv.help>" }),
          } as SendEmail,
        },
        flakyMarkSentD1,
        keyring,
        postSendSeed.jobId,
      );
      expect(postSendRes.outcome).toBe("sent");
      const jobAfterPostSendErr = await env.DB.prepare(
        "SELECT status, provider_message_id FROM outbound_mail_jobs WHERE id = ?",
      )
        .bind(postSendSeed.jobId)
        .first<{ status: string; provider_message_id: string }>();
      expect(jobAfterPostSendErr).toEqual({
        status: "sent",
        provider_message_id: "<post-send-isolated@rezolv.help>",
      });
    });
  });
});
