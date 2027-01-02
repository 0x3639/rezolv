// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
//
// Audit (area: mail): regression tests for the M-numbered findings of the 2026-12 audit.
import { env } from "cloudflare:test";
import { beforeAll, describe, expect, it } from "vitest";
import journal from "../../drizzle/migrations/meta/_journal.json";
import {
  computeBlindIndex,
  createKeyring,
  deriveR2SsecKey,
  encryptField,
  generateCsrfToken,
  generateSessionToken,
  hashCsrfToken,
  hashSessionToken,
  signWebhookPayload,
  utf8Encode,
  type Keyring,
} from "../../src/crypto";
import { enableForeignKeys } from "../../src/db/client";
import type { Env } from "../../src/env";
import {
  computeMailSuppressionBlindIndex,
  encodeBase64Standard,
  handleInboundEmail,
  PLAIN_R2_ENC_VERSION,
  processEmailEventsBatch,
  processInboundMailEvent,
  processOutboundMailJob,
  ResendHttpTransport,
  sha256Hex,
  type OutboundMailEnvelope,
} from "../../src/mail";
import { CSRF_COOKIE_HOST, SESSION_COOKIE_HOST } from "../../src/middleware";
import { routeQueueBatch } from "../../src/queues/router";
import { searchTicketIds } from "../../src/repos";
import { addTicketMessage } from "../../src/repos/tickets";
import { createMailRecoveryRoutes } from "../../src/routes/mail-recovery";
import { createInboundWebhooksRoutes } from "../../src/routes/webhooks-inbound";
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
       ) VALUES (?, ?, ?, ?, ?, ?, 'open', 'normal', ?, ?, 1, ?, ?)`,
    ).bind(
      ticketId,
      options.orgId,
      ticketNumber,
      options.customerId,
      options.inboxId,
      encSubj,
      keyring.activeKeyId,
      options.priorCustomerRfcId ? 2 : 1,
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

type Tenant = Awaited<ReturnType<typeof seedTenantWithAdminSession>>;

const MIN = 60_000;
const HOUR = 60 * MIN;

async function stageMail(options: {
  readonly from: string;
  readonly to: string;
  readonly raw: string;
  readonly nowMs?: number;
}): Promise<string> {
  const mail = createMockForwardableEmail(options);
  const res = await handleInboundEmail(
    mail.message,
    { ...env, INBOUND_MAIL_QUEUE: createMockQueue().queue },
    createMockExecutionContext(),
    { nowMs: options.nowMs },
  );
  expect(res.accepted).toBe(true);
  return res.eventId!;
}

function inboundEnv(overrides: Partial<Env> = {}): Env {
  return { ...env, INBOUND_MAIL_QUEUE: createMockQueue().queue, ...overrides } as Env;
}

function plainMime(options: {
  readonly from: string;
  readonly to: string;
  readonly subject: string;
  readonly messageId: string;
  readonly text: string;
  readonly extraHeaders?: readonly string[];
}): string {
  return [
    `From: ${options.from}`,
    `To: ${options.to}`,
    `Subject: ${options.subject}`,
    `Message-ID: ${options.messageId}`,
    ...(options.extraHeaders ?? []),
    "MIME-Version: 1.0",
    'Content-Type: text/plain; charset="utf-8"',
    "",
    options.text,
    "",
  ].join("\r\n");
}

/** R2 binding whose `get()` throws a transient platform error for the first `failures` calls. */
function flakyBucket(failures: number): { readonly bucket: R2Bucket; readonly heal: () => void } {
  let remaining = failures;
  const bucket = new Proxy(env.ATTACHMENTS, {
    get(target, prop) {
      if (prop === "get") {
        return async (key: string, opts?: R2GetOptions) => {
          if (remaining > 0) {
            remaining -= 1;
            throw new Error("get: We encountered an internal error. Please try again. (10001)");
          }
          return target.get(key, opts);
        };
      }
      const value = Reflect.get(target, prop, target) as unknown;
      return typeof value === "function" ? (value.bind(target) as unknown) : value;
    },
  });
  return {
    bucket,
    heal: () => {
      remaining = 0;
    },
  };
}

function recoveryApp(nowMs: number): ReturnType<typeof createApp> {
  return createApp([
    (a) => a.route("/api/mail-recovery", createMailRecoveryRoutes({ nowMs: () => nowMs })),
  ]);
}

async function retryViaApi(
  tenant: Tenant,
  kind: "inbound" | "outbound",
  id: string,
  nowMs: number,
  body: Record<string, unknown> = {},
): Promise<Response> {
  return recoveryApp(nowMs).fetch(
    new Request(`https://rezolv.help/api/mail-recovery/${kind}/${id}/retry`, {
      method: "POST",
      headers: {
        Cookie: tenant.adminCookieHeader,
        "X-CSRF-Token": tenant.adminCsrfToken,
        Origin: "https://rezolv.help",
        "Content-Type": "application/json",
      },
      body: JSON.stringify(body),
    }),
    {
      ...env,
      OUTBOUND_MAIL_QUEUE: createMockQueue().queue,
      INBOUND_MAIL_QUEUE: createMockQueue().queue,
      PUBLIC_RATE_LIMIT: createMockRateLimit(true),
    } as Env,
  );
}

async function postSignedWebhook(
  provider: "postmark" | "custom",
  payload: Record<string, unknown>,
): Promise<Response> {
  const secret = "audit-webhook-secret-32-bytes-long!!";
  const body = JSON.stringify(payload);
  const nowSec = Math.floor(Date.now() / 1_000);
  const app = createApp([(a) => a.route("/api/webhooks", createInboundWebhooksRoutes())]);
  return app.fetch(
    new Request(`https://rezolv.help/api/webhooks/${provider}`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Rezolv-Signature": await signWebhookPayload(secret, nowSec, body),
      },
      body,
    }),
    {
      ...env,
      PUBLIC_RATE_LIMIT: createMockRateLimit(true),
      POSTMARK_WEBHOOK_TOKEN: secret,
      MAIL_HTTP_WEBHOOK_SECRET: secret,
    } as Env,
  );
}

async function suppressionReason(orgId: string, email: string): Promise<string | null> {
  const blind = await computeMailSuppressionBlindIndex(createKeyring(env), orgId, email);
  const row = await env.DB.prepare(
    "SELECT reason FROM mail_suppressions WHERE organization_id = ? AND address_blind_idx = ?",
  )
    .bind(orgId, blind)
    .first<{ reason: string }>();
  return row?.reason ?? null;
}

async function jobRow(jobId: string): Promise<{
  status: string;
  terminal_reason: string | null;
  attempts: number;
} | null> {
  return env.DB.prepare(
    "SELECT status, terminal_reason, attempts FROM outbound_mail_jobs WHERE id = ?",
  )
    .bind(jobId)
    .first();
}

/**
 * Fake Resend API implementing its documented idempotency contract:
 * same key + same payload -> original response, no new email; same key + other payload -> 409.
 */
function fakeResend(): {
  readonly fetchFn: typeof fetch;
  readonly delivered: string[];
  dropNextResponse: boolean;
} {
  const byKey = new Map<string, { body: string; id: string }>();
  const state = {
    delivered: [] as string[],
    dropNextResponse: false,
    fetchFn: (async (_url: RequestInfo | URL, init?: RequestInit) => {
      const key = new Headers(init?.headers).get("Idempotency-Key") ?? "";
      const body = String(init?.body);
      const prior = byKey.get(key);
      let id: string;
      if (prior) {
        if (prior.body !== body) {
          return Response.json({ name: "invalid_idempotent_request" }, { status: 409 });
        }
        id = prior.id;
      } else {
        id = `re_${crypto.randomUUID()}`;
        byKey.set(key, { body, id });
        state.delivered.push(id);
      }
      if (state.dropNextResponse) {
        state.dropNextResponse = false;
        throw new TypeError("Network connection lost.");
      }
      return Response.json({ id });
    }) as typeof fetch,
  };
  return state;
}

describe("Audit: mail", () => {
  beforeAll(async () => {
    await applyAllMigrations(env.DB);
  });

  it("M00 a customer reply moves a waiting_customer / pending ticket back to open", async () => {
    const tenant = await seedTenantWithAdminSession("aud00");
    const keyring = createKeyring(env);
    const after: Record<string, string | undefined> = {};
    for (const status of ["waiting_customer", "pending", "resolved", "closed"]) {
      const root = `<aud00-${status}@external-mail.org>`;
      const seed = await seedTicketAndOutboundJob({ ...tenant, priorCustomerRfcId: root });
      await env.DB.prepare("UPDATE tickets SET status = ? WHERE id = ?")
        .bind(status, seed.ticketId)
        .run();
      const eventId = await stageMail({
        from: tenant.customerEmail,
        to: tenant.inboxEmail,
        raw: plainMime({
          from: tenant.customerEmail,
          to: tenant.inboxEmail,
          subject: "Re: Billing question",
          messageId: `<aud00-${status}-reply@external-mail.org>`,
          text: "Here is the info you asked for",
          extraHeaders: [`In-Reply-To: ${root}`],
        }),
      });
      const res = await processInboundMailEvent(inboundEnv(), env.DB, keyring, eventId);
      expect(res).toMatchObject({ outcome: "completed", ticketId: seed.ticketId });
      const row = await env.DB.prepare("SELECT status FROM tickets WHERE id = ?")
        .bind(seed.ticketId)
        .first<{ status: string }>();
      after[status] = row?.status;
    }
    expect(after).toEqual({
      waiting_customer: "open",
      pending: "open",
      resolved: "open",
      closed: "open",
    });
  });

  it("M01 a transient R2 read error on the staged MIME is retried, not turned into permanent mail loss", async () => {
    const tenant = await seedTenantWithAdminSession("aud01");
    const keyring = createKeyring(env);
    const eventId = await stageMail({
      from: tenant.customerEmail,
      to: tenant.inboxEmail,
      raw: plainMime({
        from: tenant.customerEmail,
        to: tenant.inboxEmail,
        subject: "Outage",
        messageId: "<aud01@external-mail.org>",
        text: "Please help",
      }),
    });

    // Short R2 outage: every GET of this one attempt throws (active SSE-C key + plaintext fallback).
    const { bucket, heal } = flakyBucket(Number.POSITIVE_INFINITY);
    const first = await processInboundMailEvent(
      inboundEnv({ ATTACHMENTS: bucket }),
      env.DB,
      keyring,
      eventId,
    );
    heal();
    // The MIME object is still there, so a later attempt must be able to process it.
    const later = await processInboundMailEvent(inboundEnv(), env.DB, keyring, eventId, {
      nowMs: Date.now() + 3_600_000,
    });
    expect({ first: first.outcome, later: later.outcome }).toEqual({
      first: "retry_scheduled",
      later: "completed",
    });
  });

  it("M02 one email addressed to two inboxes of the same workspace does not dead-end the second copy", async () => {
    const tenant = await seedTenantWithAdminSession("aud02");
    const keyring = createKeyring(env);
    const salesEmail = "sales-aud02@rezolv.help";
    await env.DB.prepare(
      "INSERT INTO inboxes (id, organization_id, name, email_address, provider, is_default, created_at, updated_at) VALUES (?, ?, 'Sales', ?, 'cloudflare', 0, ?, ?)",
    )
      .bind(generateId(ID_PREFIXES.inbox), tenant.orgId, salesEmail, tenant.now, tenant.now)
      .run();

    const raw = plainMime({
      from: tenant.customerEmail,
      to: `${tenant.inboxEmail}, ${salesEmail}`,
      subject: "Quote and support",
      messageId: "<aud02@external-mail.org>",
      text: "Hello both teams",
    });
    const outcomes: string[] = [];
    for (const to of [tenant.inboxEmail, salesEmail]) {
      const eventId = await stageMail({ from: tenant.customerEmail, to, raw });
      outcomes.push(
        (await processInboundMailEvent(inboundEnv(), env.DB, keyring, eventId)).outcome,
      );
    }
    expect(outcomes[0]).toBe("completed");
    expect(["completed", "duplicate"]).toContain(outcomes[1]);
  });

  it("M03 agents can reply to a ticket whose inbound Subject was folded with a TAB", async () => {
    const tenant = await seedTenantWithAdminSession("aud03");
    const keyring = createKeyring(env);
    const eventId = await stageMail({
      from: tenant.customerEmail,
      to: tenant.inboxEmail,
      raw: plainMime({
        from: tenant.customerEmail,
        to: tenant.inboxEmail,
        subject:
          "A rather long subject line that the sending client folded\r\n\tonto a second line",
        messageId: "<aud03@external-mail.org>",
        text: "Hi",
      }),
    });
    const inbound = await processInboundMailEvent(inboundEnv(), env.DB, keyring, eventId);
    expect(inbound.outcome).toBe("completed");

    const reply = await addTicketMessage(
      env.DB,
      keyring,
      env,
      {
        authMethod: "session",
        organizationId: tenant.orgId,
        userId: tenant.agentId,
        role: "agent",
        scopes: "session_full",
        inboxes: { kind: "all" } as never,
      },
      inbound.ticketId!,
      { body: "Thanks, looking into it." },
      { selfHosts: [] },
    );
    const job = await env.DB.prepare("SELECT id FROM outbound_mail_jobs WHERE message_id = ?")
      .bind(reply.message.id)
      .first<{ id: string }>();
    const sent = await processOutboundMailJob(
      {
        ...env,
        MAIL_PROVIDER: "cloudflare",
        EMAIL: { send: async () => ({ messageId: "<aud03-out@rezolv.help>" }) } as SendEmail,
      },
      env.DB,
      keyring,
      job!.id,
      { nowMs: Date.now() + 1_000 },
    );
    expect(sent).toMatchObject({ outcome: "sent" });
  });

  it("M04 a Postmark AutoResponder (out-of-office) bounce does not permanently suppress the customer", async () => {
    const tenant = await seedTenantWithAdminSession("aud04");
    const seed = await seedTicketAndOutboundJob({ ...tenant });
    await env.DB.prepare(
      "UPDATE outbound_mail_jobs SET status = 'sent', provider_message_id = '<pm-aud04>' WHERE id = ?",
    )
      .bind(seed.jobId)
      .run();
    const res = await postSignedWebhook("postmark", {
      RecordType: "Bounce",
      MessageID: "pm-aud04",
      ID: 4_001,
      Type: "AutoResponder",
      TypeCode: 64,
      BouncedAt: "2026-12-01T00:00:00Z",
    });
    expect(res.status).toBe(200);
    expect(await suppressionReason(tenant.orgId, tenant.customerEmail)).toBeNull();
  });

  it("M05 custom webhook 'email.delivery_delayed' / 'delivery_failed' are not recorded as delivered", async () => {
    const tenant = await seedTenantWithAdminSession("aud05");
    const statuses: Array<string | undefined> = [];
    for (const [i, eventType] of ["email.delivery_failed", "email.delivery_delayed"].entries()) {
      const seed = await seedTicketAndOutboundJob({ ...tenant });
      await env.DB.prepare(
        "UPDATE outbound_mail_jobs SET status = 'sent', provider_message_id = ? WHERE id = ?",
      )
        .bind(`<custom-aud05-${i}>`, seed.jobId)
        .run();
      const eventId = `evt-aud05-${i}`;
      const res = await postSignedWebhook("custom", {
        eventId,
        eventType,
        messageId: `custom-aud05-${i}`,
      });
      expect(res.status).toBe(200);
      const row = await env.DB.prepare(
        "SELECT status, last_error FROM outbound_mail_jobs WHERE id = ?",
      )
        .bind(seed.jobId)
        .first<{ status: string; last_error: string | null }>();
      statuses.push(i === 0 ? row?.status : (row?.last_error ?? undefined));
    }
    expect(statuses[0]).toBe("failed");
    expect(statuses[1]).toBe("email.delivery_delayed");
  });

  it("M06 a custom-relay bounce with a 4xx (temporary) smtpCode does not permanently suppress the customer", async () => {
    const tenant = await seedTenantWithAdminSession("aud06");
    const seed = await seedTicketAndOutboundJob({ ...tenant });
    await env.DB.prepare(
      "UPDATE outbound_mail_jobs SET status = 'sent', provider_message_id = '<custom-aud06>' WHERE id = ?",
    )
      .bind(seed.jobId)
      .run();
    await postSignedWebhook("custom", {
      eventId: "evt-aud06",
      eventType: "bounced",
      messageId: "custom-aud06",
      smtpCode: "452",
    });
    expect(await suppressionReason(tenant.orgId, tenant.customerEmail)).toBeNull();
  });

  it("M07 a transient R2 error while loading a reply attachment is retried, not terminal", async () => {
    const tenant = await seedTenantWithAdminSession("aud07");
    const bytes = utf8Encode("invoice");
    const objectKey = `${tenant.orgId}/uploads/aud07`;
    await env.ATTACHMENTS.put(objectKey, bytes);
    const seed = await seedTicketAndOutboundJob({
      ...tenant,
      attachments: [
        {
          objectKey,
          filename: "invoice.txt",
          contentType: "text/plain",
          size: bytes.byteLength,
          checksum: await sha256Hex(bytes),
          encKeyVersion: PLAIN_R2_ENC_VERSION,
        },
      ],
    });
    const res = await processOutboundMailJob(
      {
        ...env,
        ATTACHMENTS: flakyBucket(1).bucket,
        MAIL_PROVIDER: "cloudflare",
        EMAIL: { send: async () => ({ messageId: "<aud07@rezolv.help>" }) } as SendEmail,
      },
      env.DB,
      createKeyring(env),
      seed.jobId,
      { nowMs: Date.now() + 1_000 },
    ).catch(() => ({ outcome: "threw_for_queue_retry" }));
    expect(["retry_scheduled", "threw_for_queue_retry"]).toContain(res.outcome);
    expect((await jobRow(seed.jobId))?.terminal_reason).toBeNull();
  });

  it("M08 inbound retries honour next_attempt_at, so a 10-minute outage does not exhaust all attempts", async () => {
    const tenant = await seedTenantWithAdminSession("aud08");
    const keyring = createKeyring(env);
    const t0 = Date.now();
    const eventId = await stageMail({
      from: tenant.customerEmail,
      to: tenant.inboxEmail,
      nowMs: t0,
      raw: buildMultipartMimeWithAttachments({
        from: tenant.customerEmail,
        to: tenant.inboxEmail,
        subject: "Outage",
        messageId: "<aud08@external-mail.org>",
        text: "See file",
        attachments: [{ filename: "a.txt", contentType: "text/plain", content: "abc" }],
      }),
    });
    const putFails = new Proxy(env.ATTACHMENTS, {
      get(target, prop) {
        if (prop === "put") {
          return async () => {
            throw new Error("put: internal error (10001)");
          };
        }
        const value = Reflect.get(target, prop, target) as unknown;
        return typeof value === "function" ? (value.bind(target) as unknown) : value;
      },
    });
    // The queue consumer redelivers every 60s (QUEUE_RETRY_DELAY_SECONDS).
    for (let i = 0; i < 10; i += 1) {
      await processInboundMailEvent(
        inboundEnv({ ATTACHMENTS: putFails }),
        env.DB,
        keyring,
        eventId,
        { nowMs: t0 + i * MIN + i },
      );
    }
    const row = await env.DB.prepare(
      "SELECT attempts, terminal_reason FROM inbound_mail_events WHERE id = ?",
    )
      .bind(eventId)
      .first<{ attempts: number; terminal_reason: string | null }>();
    expect(row?.terminal_reason).toBeNull();
  });

  it("M09 a manual retry more than 23h after the first attempt still gets automatic retries", async () => {
    const tenant = await seedTenantWithAdminSession("aud09");
    const seed = await seedTicketAndOutboundJob({ ...tenant });
    const t0 = Date.now() + 1_000;
    const codes = ["E_DOMAIN_NOT_VERIFIED", "E_RATE_LIMIT_EXCEEDED"];
    const outEnv = {
      ...env,
      MAIL_PROVIDER: "cloudflare",
      EMAIL: {
        send: async () => {
          throw Object.assign(new Error("rejected"), { code: codes.shift() });
        },
      } as unknown as SendEmail,
    };
    const first = await processOutboundMailJob(outEnv, env.DB, createKeyring(env), seed.jobId, {
      nowMs: t0,
    });
    expect(first.outcome).toBe("failed_terminal");

    const later = t0 + 24 * HOUR;
    await env.DB.prepare("UPDATE sessions SET expires_at = ? WHERE organization_id = ?")
      .bind(later + HOUR, tenant.orgId)
      .run();
    expect((await retryViaApi(tenant, "outbound", seed.jobId, later)).status).toBe(200);

    const second = await processOutboundMailJob(outEnv, env.DB, createKeyring(env), seed.jobId, {
      nowMs: later + 1_000,
    });
    expect(second.outcome).toBe("retry_scheduled");
  });

  it("M10 (Resend) manually retrying a bounced reply actually sends a new email", async () => {
    const tenant = await seedTenantWithAdminSession("aud10");
    const seed = await seedTicketAndOutboundJob({ ...tenant });
    const resend = fakeResend();
    const transport = new ResendHttpTransport("re_key", { fetchFn: resend.fetchFn });
    const t0 = Date.now() + 1_000;
    const first = await processOutboundMailJob(env, env.DB, createKeyring(env), seed.jobId, {
      transport,
      nowMs: t0,
    });
    expect(first.outcome).toBe("sent");
    // Soft bounce (mailbox full): job fails, customer is not suppressed.
    await env.DB.prepare(
      "UPDATE outbound_mail_jobs SET status = 'failed', terminal_reason = 'provider_bounced' WHERE id = ?",
    )
      .bind(seed.jobId)
      .run();
    expect((await retryViaApi(tenant, "outbound", seed.jobId, t0 + HOUR)).status).toBe(200);
    const second = await processOutboundMailJob(env, env.DB, createKeyring(env), seed.jobId, {
      transport,
      nowMs: t0 + HOUR + 1_000,
    });
    expect(second.outcome).toBe("sent");
    expect(resend.delivered).toHaveLength(2);
  });

  it("M11 (Resend) a lost response followed by a customer reply does not flip a delivered message to failed", async () => {
    const tenant = await seedTenantWithAdminSession("aud11");
    const keyring = createKeyring(env);
    const seed = await seedTicketAndOutboundJob({
      ...tenant,
      priorCustomerRfcId: "<aud11-root@external-mail.org>",
    });
    const resend = fakeResend();
    const transport = new ResendHttpTransport("re_key", { fetchFn: resend.fetchFn });
    const t0 = Date.now() + 1_000;
    resend.dropNextResponse = true;
    const first = await processOutboundMailJob(env, env.DB, keyring, seed.jobId, {
      transport,
      nowMs: t0,
    });
    expect(first.outcome).toBe("retry_scheduled");
    expect(resend.delivered).toHaveLength(1);

    // The customer received it and answers before the automatic retry fires.
    const eventId = await stageMail({
      from: tenant.customerEmail,
      to: tenant.inboxEmail,
      nowMs: t0 + 20_000,
      raw: plainMime({
        from: tenant.customerEmail,
        to: tenant.inboxEmail,
        subject: "Re: Billing question",
        messageId: "<aud11-reply@external-mail.org>",
        text: "Thanks!",
        extraHeaders: ["In-Reply-To: <aud11-root@external-mail.org>"],
      }),
    });
    const inbound = await processInboundMailEvent(inboundEnv(), env.DB, keyring, eventId, {
      nowMs: t0 + 21_000,
    });
    expect(inbound.ticketId).toBe(seed.ticketId);

    const second = await processOutboundMailJob(env, env.DB, keyring, seed.jobId, {
      transport,
      nowMs: first.nextAttemptAt! + 1_000,
    });
    expect(second).toMatchObject({ outcome: "sent" });
  });

  it("M12 a customer reply keeps earlier messages of the ticket searchable", async () => {
    const tenant = await seedTenantWithAdminSession("aud12");
    const keyring = createKeyring(env);
    const first = await stageMail({
      from: tenant.customerEmail,
      to: tenant.inboxEmail,
      raw: plainMime({
        from: tenant.customerEmail,
        to: tenant.inboxEmail,
        subject: "Printer",
        messageId: "<aud12-1@external-mail.org>",
        text: "The flugelhorn cartridge is broken",
      }),
    });
    const created = await processInboundMailEvent(inboundEnv(), env.DB, keyring, first);
    const search = async (q: string) =>
      (await searchTicketIds(env.DB, keyring, env, tenant.orgId, q)).ticketIds;
    expect(await search("flugelhorn")).toEqual([created.ticketId]);

    const second = await stageMail({
      from: tenant.customerEmail,
      to: tenant.inboxEmail,
      raw: plainMime({
        from: tenant.customerEmail,
        to: tenant.inboxEmail,
        subject: "Re: Printer",
        messageId: "<aud12-2@external-mail.org>",
        text: "Any news?",
        extraHeaders: ["In-Reply-To: <aud12-1@external-mail.org>"],
      }),
    });
    const replied = await processInboundMailEvent(inboundEnv(), env.DB, keyring, second);
    expect(replied.ticketId).toBe(created.ticketId);
    expect(await search("flugelhorn")).toEqual([created.ticketId]);
  });

  it("M13 X-Auto-Response-Suppress values outside All|OOF|AutoReply do not drop human mail", async () => {
    const tenant = await seedTenantWithAdminSession("aud13");
    const outcomes: string[] = [];
    for (const [i, value] of ["None", "DR, RN, NRN"].entries()) {
      const eventId = await stageMail({
        from: tenant.customerEmail,
        to: tenant.inboxEmail,
        raw: plainMime({
          from: tenant.customerEmail,
          to: tenant.inboxEmail,
          subject: "Human question",
          messageId: `<aud13-${i}@external-mail.org>`,
          text: "I am a person",
          extraHeaders: [`X-Auto-Response-Suppress: ${value}`],
        }),
      });
      outcomes.push(
        (await processInboundMailEvent(inboundEnv(), env.DB, createKeyring(env), eventId)).outcome,
      );
    }
    expect(outcomes).toEqual(["completed", "completed"]);
  });

  it("M14 an HTTP-provider bounce that arrives before the send is committed is not lost", async () => {
    const tenant = await seedTenantWithAdminSession("aud14");
    const seed = await seedTicketAndOutboundJob({ ...tenant });
    const payload = {
      eventId: "evt-aud14",
      eventType: "bounced",
      messageId: "custom-aud14",
      smtpCode: "550",
    };
    let early: Response | null = null;
    // Relay that reports the bounce while the worker is still waiting for its HTTP answer.
    const transport = {
      id: "http-custom",
      supportsIdempotencyKey: true,
      assignsMessageId: false,
      maxRawAttachmentBytes: 1_000_000,
      precheck: () => {},
      send: async () => {
        early = await postSignedWebhook("custom", payload);
        return { providerMessageId: "<custom-aud14>" };
      },
    } as const;
    const sent = await processOutboundMailJob(env, env.DB, createKeyring(env), seed.jobId, {
      transport,
      nowMs: Date.now() + 1_000,
    });
    expect(sent.outcome).toBe("sent");
    // Webhook senders redeliver only on a non-2xx answer.
    if (!early!.ok) {
      await postSignedWebhook("custom", payload);
    }
    expect((await jobRow(seed.jobId))?.status).toBe("failed");
  });

  it("M15 a late 'delivered' event older than the bounce does not turn a bounced reply back to sent", async () => {
    const tenant = await seedTenantWithAdminSession("aud15");
    const seed = await seedTicketAndOutboundJob({ ...tenant });
    await env.DB.prepare(
      "UPDATE outbound_mail_jobs SET status = 'sent', provider_message_id = '<cf-aud15>' WHERE id = ?",
    )
      .bind(seed.jobId)
      .run();
    const ev = (type: string, eventId: string, timestamp: string) =>
      createMockQueueMessage(eventId, {
        type: `cf.email.sending.message.${type}`,
        timestamp,
        payload: { eventId, messageId: "<cf-aud15>", timestamp },
      }).message;
    await processEmailEventsBatch(env, env.DB, createKeyring(env), [
      ev("bounced", "aud15-b", "2026-12-01T00:05:00Z"),
      ev("delivered", "aud15-d", "2026-12-01T00:00:00Z"),
    ]);
    const msg = await env.DB.prepare("SELECT delivery_status FROM messages WHERE id = ?")
      .bind(seed.messageId)
      .first<{ delivery_status: string }>();
    expect(msg?.delivery_status).toBe("failed");
  });

  it("M16 mail-recovery does not show another tenant's dead-letter references", async () => {
    const a = await seedTenantWithAdminSession("aud16a");
    const b = await seedTenantWithAdminSession("aud16b");
    const seedB = await seedTicketAndOutboundJob({ ...b });
    await env.DB.prepare(
      "INSERT INTO mail_dlq_records (id, queue_name, kind, reference, created_at) VALUES (?, 'rezolv-mail-outbound-dlq', 'outbound', ?, ?)",
    )
      .bind(generateId(ID_PREFIXES.mailDlqRecord), seedB.jobId, Date.now())
      .run();
    const res = await recoveryApp(Date.now()).fetch(
      new Request("https://rezolv.help/api/mail-recovery", {
        headers: { Cookie: a.adminCookieHeader },
      }),
      {
        ...env,
        DEPLOYMENT_MODE: "multi_tenant",
        PUBLIC_RATE_LIMIT: createMockRateLimit(true),
      } as Env,
    );
    const json = (await res.json()) as { dlqRecords: Array<{ reference: string }> };
    expect(json.dlqRecords.map((r) => r.reference)).not.toContain(seedB.jobId);
  });

  it("M17 attachments stay readable when an inbound retry crosses an FLE key rotation", async () => {
    const tenant = await seedTenantWithAdminSession("aud17");
    const k1Env = env.ENCRYPTION_KEYS;
    const keys = (JSON.parse(k1Env) as { keys: Record<string, string> }).keys;
    const rotated = createKeyring({
      ...env,
      ENCRYPTION_KEYS: JSON.stringify({
        active: "k2",
        keys: { ...keys, k2: "cmV6b2x2LXRlc3QtZmxlLWtleS12Mi0zMmJ5dGVzMDA" },
      }),
    } as Env);
    const t0 = Date.now();
    const eventId = await stageMail({
      from: tenant.customerEmail,
      to: tenant.inboxEmail,
      nowMs: t0,
      raw: buildMultipartMimeWithAttachments({
        from: tenant.customerEmail,
        to: tenant.inboxEmail,
        subject: "Two files",
        messageId: "<aud17@external-mail.org>",
        text: "See files",
        attachments: [
          { filename: "a.txt", contentType: "text/plain", content: "first file" },
          { filename: "b.txt", contentType: "text/plain", content: "second file" },
        ],
      }),
    });
    // The local R2 emulator ignores SSE-C keys on GET, so record the key of the last successful
    // PUT per object and compare it with the key the stored row points at. Only PUT #2 fails.
    const writtenWith = new Map<string, string>();
    const hex = (b: ArrayBuffer): string =>
      [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, "0")).join("");
    let puts = 0;
    const secondPutFails = new Proxy(env.ATTACHMENTS, {
      get(target, prop) {
        const value = Reflect.get(target, prop, target) as unknown;
        if (prop === "put") {
          return async (...args: Parameters<R2Bucket["put"]>) => {
            puts += 1;
            if (puts === 2) {
              throw new Error("put: internal error (10001)");
            }
            const key = (args[2] as R2PutOptions | undefined)?.ssecKey;
            writtenWith.set(args[0], key instanceof ArrayBuffer ? hex(key) : "no-key");
            return target.put(...args);
          };
        }
        return typeof value === "function" ? (value.bind(target) as unknown) : value;
      },
    });
    const first = await processInboundMailEvent(
      inboundEnv({ ATTACHMENTS: secondPutFails }),
      env.DB,
      createKeyring(env),
      eventId,
      { nowMs: t0 },
    );
    expect(first.outcome).toBe("retry_scheduled");
    const second = await processInboundMailEvent(
      inboundEnv({ ATTACHMENTS: secondPutFails }),
      env.DB,
      rotated,
      eventId,
      { nowMs: t0 + 2 * MIN },
    );
    expect(second.outcome).toBe("completed");

    const rows = await env.DB.prepare(
      "SELECT object_key, enc_key_version FROM attachments WHERE message_id = ? ORDER BY object_key",
    )
      .bind(second.messageId!)
      .all<{ object_key: string; enc_key_version: string }>();
    expect(rows.results.length).toBe(2);
    const keyMatches: boolean[] = [];
    for (const row of rows.results) {
      const rowKey = await deriveR2SsecKey(rotated, row.enc_key_version, tenant.orgId);
      keyMatches.push(writtenWith.get(row.object_key) === hex(rowKey.buffer));
    }
    expect(keyMatches).toEqual([true, true]);
  });

  it("M02 the second inbox copy of an email burns no ticket number", async () => {
    const tenant = await seedTenantWithAdminSession("aud02b");
    const keyring = createKeyring(env);
    const salesEmail = "sales-aud02b@rezolv.help";
    await env.DB.prepare(
      "INSERT INTO inboxes (id, organization_id, name, email_address, provider, is_default, created_at, updated_at) VALUES (?, ?, 'Sales', ?, 'cloudflare', 0, ?, ?)",
    )
      .bind(generateId(ID_PREFIXES.inbox), tenant.orgId, salesEmail, tenant.now, tenant.now)
      .run();
    const raw = plainMime({
      from: "new-aud02b@external-mail.org",
      to: `${tenant.inboxEmail}, ${salesEmail}`,
      subject: "Both teams",
      messageId: "<aud02b@external-mail.org>",
      text: "Hello",
    });
    const outcomes = [];
    for (const to of [tenant.inboxEmail, salesEmail]) {
      const eventId = await stageMail({ from: "new-aud02b@external-mail.org", to, raw });
      const res = await processInboundMailEvent(inboundEnv(), env.DB, keyring, eventId);
      outcomes.push(res.outcome);
    }
    expect(outcomes).toEqual(["completed", "duplicate"]);
    const org = await env.DB.prepare(
      "SELECT next_ticket_number AS n FROM organizations WHERE id = ?",
    )
      .bind(tenant.orgId)
      .first<{ n: number }>();
    expect(org?.n).toBe(1002);
  });

  it("many new mails at once all get a ticket and consecutive numbers", async () => {
    const tenant = await seedTenantWithAdminSession("audnum");
    const keyring = createKeyring(env);
    const eventIds: string[] = [];
    for (let i = 0; i < 8; i += 1) {
      const from = `burst-${i % 4}@external-mail.org`;
      eventIds.push(
        await stageMail({
          from,
          to: tenant.inboxEmail,
          raw: plainMime({
            from,
            to: tenant.inboxEmail,
            subject: `Burst ${i}`,
            messageId: `<audnum-${i}@external-mail.org>`,
            text: "Hi",
          }),
        }),
      );
    }
    const results = await Promise.all(
      eventIds.map((id) => processInboundMailEvent(inboundEnv(), env.DB, keyring, id)),
    );
    expect(results.map((r) => r.outcome)).toEqual(eventIds.map(() => "completed"));
    const rows = await env.DB.prepare(
      "SELECT number FROM tickets WHERE organization_id = ? ORDER BY number",
    )
      .bind(tenant.orgId)
      .all<{ number: number }>();
    expect(rows.results.map((r) => r.number)).toEqual(eventIds.map((_, i) => 1001 + i));
  });

  it("M08 the queue consumer waits for the stored backoff instead of a fixed minute", async () => {
    const tenant = await seedTenantWithAdminSession("aud08q");
    const eventId = await stageMail({
      from: tenant.customerEmail,
      to: tenant.inboxEmail,
      raw: plainMime({
        from: tenant.customerEmail,
        to: tenant.inboxEmail,
        subject: "Later",
        messageId: "<aud08q@external-mail.org>",
        text: "Hi",
      }),
    });
    await env.DB.prepare(
      "UPDATE inbound_mail_events SET status = 'failed', attempts = 3, next_attempt_at = ? WHERE id = ?",
    )
      .bind(Date.now() + 15 * MIN, eventId)
      .run();
    // `generation` is what older deployments still have in the queue.
    const msg = createMockQueueMessage("q-aud08", { eventId, generation: 1 });
    await routeQueueBatch(
      { queue: "rezolv-mail-inbound", messages: [msg.message] } as unknown as MessageBatch<unknown>,
      inboundEnv(),
      createMockExecutionContext(),
    );
    expect(msg.acked()).toBe(false);
    expect(msg.retryCalls[0]?.delaySeconds).toBeGreaterThan(14 * 60);
    const row = await env.DB.prepare("SELECT attempts FROM inbound_mail_events WHERE id = ?")
      .bind(eventId)
      .first<{ attempts: number }>();
    expect(row?.attempts).toBe(3);
  });

  it("a consumer that comes while a mail is still being stored leaves it alone", async () => {
    const tenant = await seedTenantWithAdminSession("audslow");
    const keyring = createKeyring(env);
    const t0 = Date.now();
    let early: string | undefined;
    const slowPut = new Proxy(env.ATTACHMENTS, {
      get(target, prop) {
        const value = Reflect.get(target, prop, target) as unknown;
        if (prop === "put") {
          return async (...args: Parameters<R2Bucket["put"]>) => {
            const eventId = args[0].replace("_mail-staging/", "").replace(".eml", "");
            const res = await processInboundMailEvent(inboundEnv(), env.DB, keyring, eventId, {
              nowMs: t0 + 2 * MIN,
            });
            early = res.outcome;
            const list = await recoveryApp(t0).fetch(
              new Request("https://rezolv.help/api/mail-recovery", {
                headers: { Cookie: tenant.adminCookieHeader },
              }),
              { ...env, PUBLIC_RATE_LIMIT: createMockRateLimit(true) } as Env,
            );
            expect(await list.json()).toMatchObject({ inboundEvents: [] });
            return target.put(...args);
          };
        }
        return typeof value === "function" ? (value.bind(target) as unknown) : value;
      },
    });
    const raw = plainMime({
      from: tenant.customerEmail,
      to: tenant.inboxEmail,
      subject: "Slow",
      messageId: "<audslow@external-mail.org>",
      text: "Still here",
    });
    const mail = createMockForwardableEmail({
      from: tenant.customerEmail,
      to: tenant.inboxEmail,
      raw,
    });
    const staged = await handleInboundEmail(
      mail.message,
      { ...env, ATTACHMENTS: slowPut, INBOUND_MAIL_QUEUE: createMockQueue().queue },
      createMockExecutionContext(),
      { nowMs: t0 },
    );
    expect(staged.accepted).toBe(true);
    expect(early).toBe("already_terminal");
    const later = await processInboundMailEvent(inboundEnv(), env.DB, keyring, staged.eventId!, {
      nowMs: t0 + 3 * MIN,
    });
    expect(later.outcome).toBe("completed");
  });

  it("a manual inbound retry is refused while the event is being processed", async () => {
    const tenant = await seedTenantWithAdminSession("audlease");
    const eventId = await stageMail({
      from: tenant.customerEmail,
      to: tenant.inboxEmail,
      raw: plainMime({
        from: tenant.customerEmail,
        to: tenant.inboxEmail,
        subject: "Busy",
        messageId: "<audlease@external-mail.org>",
        text: "Hi",
      }),
    });
    const now = Date.now();
    const setLease = (leaseUntil: number) =>
      env.DB.prepare(
        "UPDATE inbound_mail_events SET status = 'processing', lease_until = ? WHERE id = ?",
      )
        .bind(leaseUntil, eventId)
        .run();
    await setLease(now + 30_000);
    expect((await retryViaApi(tenant, "inbound", eventId, now)).status).toBe(409);
    await setLease(now - 1);
    expect((await retryViaApi(tenant, "inbound", eventId, now)).status).toBe(200);
  });

  it("a reply that races with an agent closing the ticket still reopens it", async () => {
    const tenant = await seedTenantWithAdminSession("audver");
    const root = "<audver-root@external-mail.org>";
    const seed = await seedTicketAndOutboundJob({ ...tenant, priorCustomerRfcId: root });
    const eventId = await stageMail({
      from: tenant.customerEmail,
      to: tenant.inboxEmail,
      raw: plainMime({
        from: tenant.customerEmail,
        to: tenant.inboxEmail,
        subject: "Re: Billing question",
        messageId: "<audver-reply@external-mail.org>",
        text: "One more thing",
        extraHeaders: [`In-Reply-To: ${root}`],
      }),
    });
    // The agent closes the ticket after the mail was routed and before it is stored.
    let batches = 0;
    const racingDb = new Proxy(env.DB, {
      get(target, prop) {
        const value = Reflect.get(target, prop, target) as unknown;
        if (prop === "batch") {
          return async (statements: D1PreparedStatement[]) => {
            batches += 1;
            if (batches === 2) {
              await target
                .prepare(
                  "UPDATE tickets SET status = 'closed', closed_at = 1, version = version + 1 WHERE id = ?",
                )
                .bind(seed.ticketId)
                .run();
            }
            return target.batch(statements);
          };
        }
        return typeof value === "function" ? (value.bind(target) as unknown) : value;
      },
    });
    const res = await processInboundMailEvent(inboundEnv(), racingDb, createKeyring(env), eventId);
    expect(res).toMatchObject({ outcome: "completed", ticketId: seed.ticketId });
    const ticket = await env.DB.prepare(
      "SELECT status, closed_at, message_count FROM tickets WHERE id = ?",
    )
      .bind(seed.ticketId)
      .first();
    expect(ticket).toEqual({ status: "open", closed_at: null, message_count: 3 });
  });

  it("a hard bounce whose suppression cannot be stored is delivered again, not swallowed", async () => {
    const tenant = await seedTenantWithAdminSession("audsup");
    const seed = await seedTicketAndOutboundJob({ ...tenant });
    const job = await env.DB.prepare("SELECT envelope FROM outbound_mail_jobs WHERE id = ?")
      .bind(seed.jobId)
      .first<{ envelope: string }>();
    const setEnvelope = (envelope: string) =>
      env.DB.prepare(
        "UPDATE outbound_mail_jobs SET envelope = ?, provider_message_id = '<audsup>' WHERE id = ?",
      )
        .bind(envelope, seed.jobId)
        .run();
    await env.DB.prepare("UPDATE outbound_mail_jobs SET status = 'sent' WHERE id = ?")
      .bind(seed.jobId)
      .run();
    const bounce = {
      eventId: "evt-audsup",
      eventType: "bounced",
      messageId: "audsup",
      smtpCode: "550",
    };
    await setEnvelope("enc:v1:broken");
    expect((await postSignedWebhook("custom", bounce)).status).toBe(500);
    expect((await jobRow(seed.jobId))?.status).toBe("failed");
    await setEnvelope(job!.envelope);
    expect((await postSignedWebhook("custom", bounce)).status).toBe(200);
    expect(await suppressionReason(tenant.orgId, tenant.customerEmail)).toBe("hard_bounced");
  });

  it("a lost response is never followed by a second email, whatever changes before the retry", async () => {
    const tenant = await seedTenantWithAdminSession("auddup");
    const keyring = createKeyring(env);
    const resend = fakeResend();
    const transport = new ResendHttpTransport("re_key", { fetchFn: resend.fetchFn });
    const t0 = Date.now() + 1_000;

    // Same provider: the payload is repeated although the Reply-To setting changed meanwhile.
    const repeated = await seedTicketAndOutboundJob({ ...tenant });
    resend.dropNextResponse = true;
    await processOutboundMailJob(env, env.DB, keyring, repeated.jobId, { transport, nowMs: t0 });
    const second = await processOutboundMailJob(
      { ...env, OUTBOUND_REPLY_TOKEN: "disabled" },
      env.DB,
      keyring,
      repeated.jobId,
      { transport, nowMs: t0 + 2 * MIN },
    );
    expect(second.outcome).toBe("sent");
    expect(resend.delivered).toHaveLength(1);

    // Other provider: it cannot know the earlier attempt, so an operator has to decide.
    const switched = await seedTicketAndOutboundJob({ ...tenant });
    resend.dropNextResponse = true;
    await processOutboundMailJob(env, env.DB, keyring, switched.jobId, { transport, nowMs: t0 });
    let cloudflareSends = 0;
    const cloudflareEnv = {
      ...env,
      MAIL_PROVIDER: "cloudflare",
      EMAIL: {
        send: async () => {
          cloudflareSends += 1;
          return { messageId: "<auddup-cf@rezolv.help>" };
        },
      } as unknown as SendEmail,
    };
    const blocked = await processOutboundMailJob(cloudflareEnv, env.DB, keyring, switched.jobId, {
      nowMs: t0 + 2 * MIN,
    });
    expect(blocked.outcome).toBe("delivery_uncertain");
    expect(cloudflareSends).toBe(0);

    // The same holds after a crash and after a doubtful attempt that was followed by a throttle.
    const crashed = await seedTicketAndOutboundJob({ ...tenant });
    await env.DB.prepare(
      `UPDATE outbound_mail_jobs
       SET status = 'processing', lease_until = ?, send_attempted_at = ?,
           last_error = 'sending:http-resend'
       WHERE id = ?`,
    )
      .bind(t0 + MIN, t0, crashed.jobId)
      .run();
    const throttled = await seedTicketAndOutboundJob({ ...tenant });
    resend.dropNextResponse = true;
    await processOutboundMailJob(env, env.DB, keyring, throttled.jobId, { transport, nowMs: t0 });
    const busy = new ResendHttpTransport("re_key", {
      fetchFn: async () => new Response("{}", { status: 429 }),
    });
    const retried = await processOutboundMailJob(env, env.DB, keyring, throttled.jobId, {
      transport: busy,
      nowMs: t0 + 2 * MIN,
    });
    expect(retried.outcome).toBe("retry_scheduled");
    for (const { jobId } of [crashed, throttled]) {
      const res = await processOutboundMailJob(cloudflareEnv, env.DB, keyring, jobId, {
        nowMs: t0 + 20 * MIN,
      });
      expect(res.outcome).toBe("delivery_uncertain");
    }
    expect(cloudflareSends).toBe(0);
    expect(resend.delivered).toHaveLength(3);

    // The uncertain job keeps its idempotency key through the acknowledged retry.
    expect((await retryViaApi(tenant, "outbound", switched.jobId, t0 + 3 * MIN)).status).toBe(409);
    const keyOf = async () =>
      (
        await env.DB.prepare("SELECT idempotency_key AS k FROM outbound_mail_jobs WHERE id = ?")
          .bind(switched.jobId)
          .first<{ k: string }>()
      )?.k;
    const before = await keyOf();
    const acked = await retryViaApi(tenant, "outbound", switched.jobId, t0 + 3 * MIN, {
      ack_duplicate_risk: true,
    });
    expect(acked.status).toBe(200);
    expect(await keyOf()).toBe(before);
    const last = await processOutboundMailJob(env, env.DB, keyring, switched.jobId, {
      transport,
      nowMs: t0 + 4 * MIN,
    });
    expect(last.outcome).toBe("sent");
    expect(resend.delivered).toHaveLength(3);
  });

  it("a retried mail does not wake a ticket an agent has snoozed meanwhile", async () => {
    const tenant = await seedTenantWithAdminSession("aud-retry-snooze");
    const keyring = createKeyring(env);
    const t0 = Date.now();
    await env.DB.prepare(
      `INSERT INTO sla_policies (id, organization_id, name, resolution_minutes, enabled, created_at, updated_at)
       VALUES (?, ?, 'P', 60, 1, ?, ?)`,
    )
      .bind(generateId(ID_PREFIXES.slaPolicy), tenant.orgId, t0, t0)
      .run();
    const eventId = await stageMail({
      from: tenant.customerEmail,
      to: tenant.inboxEmail,
      raw: plainMime({
        from: tenant.customerEmail,
        to: tenant.inboxEmail,
        subject: "Sleepy",
        messageId: "<aud-retry-snooze@external-mail.org>",
        text: "Hello",
      }),
    });
    // The mail is stored, then the steps after it fail.
    const failing = new Proxy(env.DB, {
      get(target, prop) {
        const value = Reflect.get(target, prop) as unknown;
        if (prop === "prepare") {
          return (sql: string) => {
            if (sql.includes("FROM sla_policies")) throw new Error("D1_ERROR: connection lost");
            return target.prepare(sql);
          };
        }
        return typeof value === "function" ? (value.bind(target) as unknown) : value;
      },
    });
    const first = await processInboundMailEvent(inboundEnv(), failing, keyring, eventId);
    expect(first.outcome).toBe("retry_scheduled");
    const snoozedUntil = t0 + 6 * 3_600_000;
    const ticket = await env.DB.prepare(
      `UPDATE tickets SET snoozed_until = ?, snooze_started_at = ?
       WHERE organization_id = ? RETURNING id`,
    )
      .bind(snoozedUntil, t0 + 60_000, tenant.orgId)
      .first<{ id: string }>();
    const later = await processInboundMailEvent(inboundEnv(), env.DB, keyring, eventId, {
      nowMs: t0 + 3 * 3_600_000,
    });
    expect(later.outcome).toBe("completed");
    const stored = await env.DB.prepare("SELECT snoozed_until, sla_state FROM tickets WHERE id = ?")
      .bind(ticket!.id)
      .first();
    expect(stored).toEqual({ snoozed_until: snoozedUntil, sla_state: "ok" });
  });
});
