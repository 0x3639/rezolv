// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { env } from "cloudflare:test";
import { afterEach, beforeAll, describe, expect, it } from "vitest";
import journal from "../../drizzle/migrations/meta/_journal.json";
import { utf8Encode } from "../../src/crypto";
import { enableForeignKeys } from "../../src/db/client";
import type { Env } from "../../src/env";
import {
  clearNegativeAuthCache,
  CSRF_COOKIE_HOST,
  invalidateDeploymentHostsCache,
  SESSION_COOKIE_HOST,
} from "../../src/middleware";
import { ERROR_CODES } from "../../src/shared/errors";
import worker from "../../src/worker/index";

const migrationSqlFiles = import.meta.glob("../../drizzle/migrations/*.sql", {
  query: "?raw",
  import: "default",
  eager: true,
}) as Record<string, string>;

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

function createTrackingExecutionContext(): {
  readonly ctx: ExecutionContext;
  readonly drain: () => Promise<void>;
} {
  const pending: Promise<unknown>[] = [];
  const ctx = {
    waitUntil: (promise: Promise<unknown>) => {
      pending.push(promise);
    },
    passThroughOnException: () => {},
    props: {},
  } as unknown as ExecutionContext;

  return {
    ctx,
    drain: async () => {
      while (pending.length > 0) {
        const batch = pending.splice(0, pending.length);
        await Promise.allSettled(batch);
      }
    },
  };
}

function createCaptureQueue(): {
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

function createMockQueueMessage<T>(
  id: string,
  body: T,
): {
  readonly message: Message<T>;
  readonly isAcked: () => boolean;
  readonly retryCalls: Array<{ delaySeconds?: number } | undefined>;
} {
  let acked = false;
  const retryCalls: Array<{ delaySeconds?: number } | undefined> = [];
  const message = {
    id,
    timestamp: new Date(),
    body,
    attempts: 1,
    ack: () => {
      acked = true;
    },
    retry: (opts?: { delaySeconds?: number }) => {
      retryCalls.push(opts);
    },
  } as unknown as Message<T>;
  return { message, isAcked: () => acked, retryCalls };
}

function createMockMessageBatch(
  queue: string,
  messages: readonly Message<unknown>[],
): {
  readonly batch: MessageBatch<unknown>;
  readonly isRetryAllCalled: () => boolean;
  readonly isAckAllCalled: () => boolean;
} {
  let retryAllCalled = false;
  let ackAllCalled = false;
  const batch = {
    queue,
    messages,
    ackAll: () => {
      ackAllCalled = true;
    },
    retryAll: () => {
      retryAllCalled = true;
    },
  } as unknown as MessageBatch<unknown>;
  return {
    batch,
    isRetryAllCalled: () => retryAllCalled,
    isAckAllCalled: () => ackAllCalled,
  };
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

function createMockInboundEmail(options: {
  readonly from: string;
  readonly to: string;
  readonly raw: string;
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
    rawSize: rawBytes.byteLength,
    canBeForwarded: true,
    setReject: (reason: string) => {
      rejectedReasons.push(reason);
    },
    forward: async () => ({ messageId: "<fwd@rezolv.help>" }),
    reply: async () => ({ messageId: "<reply@rezolv.help>" }),
  } as unknown as ForwardableEmailMessage;
  return { message, rejectedReasons };
}

function extractCookiesFromSetCookie(res: Response): {
  readonly cookieHeader: string;
  readonly sessionToken: string;
  readonly csrfToken: string;
} {
  const setCookies = res.headers.getSetCookie();
  let sessionToken = "";
  let csrfToken = "";
  for (const raw of setCookies) {
    const firstSegment = raw.split(";")[0]?.trim() ?? "";
    if (firstSegment.startsWith(`${SESSION_COOKIE_HOST}=`)) {
      sessionToken = firstSegment.slice(SESSION_COOKIE_HOST.length + 1);
    } else if (firstSegment.startsWith(`${CSRF_COOKIE_HOST}=`)) {
      csrfToken = firstSegment.slice(CSRF_COOKIE_HOST.length + 1);
    }
  }
  return {
    cookieHeader: `${SESSION_COOKIE_HOST}=${sessionToken}; ${CSRF_COOKIE_HOST}=${csrfToken}`,
    sessionToken,
    csrfToken,
  };
}

function createAllowRateLimit(): RateLimit {
  return {
    limit: async () => ({ success: true }),
  } as unknown as RateLimit;
}

describe("Phase 3 Cross-Module E2E Wiring — Default Worker (fetch, email, queue)", () => {
  beforeAll(async () => {
    await applyAllMigrations(env.DB);
  });

  afterEach(() => {
    clearNegativeAuthCache();
    invalidateDeploymentHostsCache();
  });

  it("wires full auth bootstrap -> dual-auth -> tickets -> outbound mail -> capture -> dev-mail -> forgot-password -> email-events -> inbound MIME -> operations -> DLQ", async () => {
    const outboundQueue = createCaptureQueue();
    const inboundQueue = createCaptureQueue();

    const wiredEnv: Env = {
      ...env,
      MAIL_PROVIDER: "capture",
      DEV_MAIL_MODE: "capture",
      SYSTEM_MAIL_FROM: "no-reply@rezolv.help",
      OUTBOUND_MAIL_QUEUE: outboundQueue.queue,
      INBOUND_MAIL_QUEUE: inboundQueue.queue,
      AUTH_RATE_LIMIT: createAllowRateLimit(),
      AUTH_STRICT_RATE_LIMIT: createAllowRateLimit(),
      WRITE_RATE_LIMIT: createAllowRateLimit(),
      PUBLIC_RATE_LIMIT: createAllowRateLimit(),
    };

    const callFetch = async (
      path: string,
      init: RequestInit = {},
      overrideEnv: Env = wiredEnv,
    ): Promise<Response> => {
      const { ctx, drain } = createTrackingExecutionContext();
      const req = new Request(`https://rezolv.help${path}`, init) as Request<
        unknown,
        IncomingRequestCfProperties
      >;
      const res = await worker.fetch!(req, overrideEnv, ctx);
      await drain();
      return res;
    };

    // -----------------------------------------------------------------------
    // 1. Single Mode atomic bootstrap via POST /api/auth/signup
    // -----------------------------------------------------------------------
    const signupRes = await callFetch("/api/auth/signup", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Origin: "https://rezolv.help",
      },
      body: JSON.stringify({
        name: "Rezolv Owner",
        email: "owner@rezolv.help",
        password: "SuperStrongPassword!2026",
        workspaceName: "Rezolv HQ",
        supportEmail: "support@rezolv.help",
      }),
    });
    expect(signupRes.status).toBe(201);
    const { cookieHeader, csrfToken } = extractCookiesFromSetCookie(signupRes);
    expect(cookieHeader).toContain(`${SESSION_COOKIE_HOST}=`);
    expect(csrfToken.length).toBeGreaterThan(10);

    // Second signup blocked atomically by Single Mode lock -> 403 registration_closed
    const secondSignupRes = await callFetch("/api/auth/signup", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Origin: "https://rezolv.help",
      },
      body: JSON.stringify({
        name: "Intruder",
        email: "intruder@rezolv.help",
        password: "AnotherStrongPassword!2026",
        workspaceName: "Evil Org",
      }),
    });
    expect(secondSignupRes.status).toBe(403);
    const secondSignupBody = (await secondSignupRes.json()) as { error: { code: string } };
    expect(secondSignupBody.error.code).toBe(ERROR_CODES.REGISTRATION_CLOSED);

    const sessionPostHeaders = {
      "Content-Type": "application/json",
      Cookie: cookieHeader,
      Origin: "https://rezolv.help",
      "X-CSRF-Token": csrfToken,
    };

    // -----------------------------------------------------------------------
    // 2. Create API key -> verify /api/v1/tickets dual-auth & M8 /api/v1/attachments 404
    // -----------------------------------------------------------------------
    const apiKeyRes = await callFetch("/api/organization/api-keys", {
      method: "POST",
      headers: sessionPostHeaders,
      body: JSON.stringify({
        name: "Integration Key",
        scopes: ["tickets:read", "tickets:write", "customers:read", "customers:write"],
      }),
    });
    expect(apiKeyRes.status).toBe(201);
    const apiKeyBody = (await apiKeyRes.json()) as { key: string };
    expect(apiKeyBody.key).toMatch(/^rzv_live_/);

    // Dual-auth rejects cookie + Bearer simultaneously with 400 ambiguous_credentials
    const ambigRes = await callFetch("/api/v1/tickets", {
      method: "GET",
      headers: {
        Cookie: cookieHeader,
        Authorization: `Bearer ${apiKeyBody.key}`,
      },
    });
    expect(ambigRes.status).toBe(400);
    expect(((await ambigRes.json()) as { error: { code: string } }).error.code).toBe(
      ERROR_CODES.AMBIGUOUS_CREDENTIALS,
    );

    // Bearer-only succeeds on /api/v1/tickets
    const v1TicketsRes = await callFetch("/api/v1/tickets", {
      method: "GET",
      headers: {
        Authorization: `Bearer ${apiKeyBody.key}`,
      },
    });
    expect(v1TicketsRes.status).toBe(200);

    // M8: Attachments are strictly session-only -> /api/v1/attachments/* MUST return 404
    const v1AttachmentRes = await callFetch("/api/v1/attachments/upload-intent", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${apiKeyBody.key}`,
      },
      body: JSON.stringify({}),
    });
    expect(v1AttachmentRes.status).toBe(404);

    // -----------------------------------------------------------------------
    // 3. Create customer & ticket -> public agent reply -> outbound queue -> capture -> dev-mail
    // -----------------------------------------------------------------------
    const customerRes = await callFetch("/api/customers", {
      method: "POST",
      headers: sessionPostHeaders,
      body: JSON.stringify({
        name: "Jane Customer",
        email: "jane@customer.org",
      }),
    });
    expect(customerRes.status).toBe(201);
    const customerBody = (await customerRes.json()) as { customer: { id: string } };
    const customerId = customerBody.customer.id;

    const ticketRes = await callFetch("/api/tickets", {
      method: "POST",
      headers: sessionPostHeaders,
      body: JSON.stringify({
        customerId,
        subject: "Billing invoice request",
        body: "Could you resend invoice #42?",
        sendEmail: false,
      }),
    });
    expect(ticketRes.status).toBe(201);
    const ticketBody = (await ticketRes.json()) as { ticket: { id: string; number: number } };
    const ticketId = ticketBody.ticket.id;

    // Public agent reply enqueues FLE outbound_mail_jobs + sends to OUTBOUND_MAIL_QUEUE
    outboundQueue.sent.length = 0;
    const replyRes = await callFetch(`/api/tickets/${ticketId}/messages`, {
      method: "POST",
      headers: sessionPostHeaders,
      body: JSON.stringify({
        kind: "message",
        body: "Here is your invoice #42 confirmation!",
        clientMessageId: "client-msg-e2e-0001",
      }),
    });
    expect(replyRes.status).toBe(201);
    expect(outboundQueue.sent.length).toBe(1);

    const queuedOutbound = outboundQueue.sent[0] as { jobId: string; generation?: number };
    expect(queuedOutbound.jobId).toMatch(/^omj_/);

    // Dispatch REAL worker.queue on rezolv-mail-outbound -> p3-mail decrypts p3-tickets's FLE envelope & delivers to LocalCaptureTransport
    const outMsg = createMockQueueMessage("qmsg-out-1", queuedOutbound);
    const outBatch = createMockMessageBatch("rezolv-mail-outbound", [outMsg.message]);
    const outCtx = createTrackingExecutionContext();
    await worker.queue!(outBatch.batch, wiredEnv, outCtx.ctx);
    await outCtx.drain();
    expect(outMsg.isAcked()).toBe(true);
    expect(outMsg.retryCalls).toHaveLength(0);

    // Verify GET /api/operations/dev-mail returns the captured email
    const devMailRes = await callFetch("/api/operations/dev-mail", {
      method: "GET",
      headers: { Cookie: cookieHeader },
    });
    expect(devMailRes.status).toBe(200);
    const devMailBody = (await devMailRes.json()) as {
      items: Array<{ to: string; subject: string; text: string }>;
    };
    expect(devMailBody.items.length).toBeGreaterThanOrEqual(1);
    expect(
      devMailBody.items.some(
        (m) =>
          m.to === "jane@customer.org" && m.text.includes("Here is your invoice #42 confirmation!"),
      ),
    ).toBe(true);

    // -----------------------------------------------------------------------
    // 4. POST /api/auth/forgot-password -> real sendSystemMail -> system_mail_deliveries -> rezolv-email-events ack
    // -----------------------------------------------------------------------
    const forgotRes = await callFetch("/api/auth/forgot-password", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Origin: "https://rezolv.help",
      },
      body: JSON.stringify({ email: "owner@rezolv.help" }),
    });
    expect(forgotRes.status).toBe(200);

    const smdRow = await env.DB.prepare(
      "SELECT id, provider_message_id, kind, status FROM system_mail_deliveries ORDER BY created_at DESC LIMIT 1",
    ).first<{ id: string; provider_message_id: string; kind: string; status: string }>();
    expect(smdRow).not.toBeNull();
    expect(smdRow?.kind).toBe("password_reset");
    expect(smdRow?.status).toBe("sent");

    // Dispatch Cloudflare Email Sending delivery event onto worker.queue("rezolv-email-events")
    const evMsg = createMockQueueMessage("qmsg-ev-1", {
      type: "cf.email.sending.message.delivered",
      timestamp: new Date().toISOString(),
      payload: {
        eventId: "cf-ev-e2e-001",
        messageId: smdRow!.provider_message_id,
      },
    });
    const evBatch = createMockMessageBatch("rezolv-email-events", [evMsg.message]);
    const evCtx = createTrackingExecutionContext();
    await worker.queue!(evBatch.batch, wiredEnv, evCtx.ctx);
    await evCtx.drain();
    expect(evMsg.isAcked()).toBe(true);
    expect(evMsg.retryCalls).toHaveLength(0);

    const updatedSmd = await env.DB.prepare(
      "SELECT status FROM system_mail_deliveries WHERE id = ?",
    )
      .bind(smdRow!.id)
      .first<{ status: string }>();
    expect(updatedSmd?.status).toBe("delivered");

    // -----------------------------------------------------------------------
    // 5. worker.email -> R2 staging -> worker.queue("rezolv-mail-inbound") -> GET /api/tickets/:id
    // -----------------------------------------------------------------------
    inboundQueue.sent.length = 0;
    const rawMime = [
      "From: Bob Inbound <bob@external.org>",
      "To: support@rezolv.help",
      "Subject: Inbound E2E Question",
      "Message-ID: <inbound-e2e-001@external.org>",
      "Date: Mon, 30 Nov 2026 05:00:00 +0000",
      "Content-Type: text/plain; charset=utf-8",
      "",
      "Hello support team from inbound MIME!",
    ].join("\r\n");

    const { message: inboundEmail, rejectedReasons } = createMockInboundEmail({
      from: "bob@external.org",
      to: "support@rezolv.help",
      raw: rawMime,
    });
    const emailCtx = createTrackingExecutionContext();
    await worker.email!(inboundEmail, wiredEnv, emailCtx.ctx);
    await emailCtx.drain();
    expect(rejectedReasons).toHaveLength(0);
    expect(inboundQueue.sent.length).toBe(1);

    const inboundPayload = inboundQueue.sent[0] as { eventId: string };
    expect(inboundPayload.eventId).toMatch(/^ime_/);

    const inMsg = createMockQueueMessage("qmsg-in-1", inboundPayload);
    const inBatch = createMockMessageBatch("rezolv-mail-inbound", [inMsg.message]);
    const inCtx = createTrackingExecutionContext();
    await worker.queue!(inBatch.batch, wiredEnv, inCtx.ctx);
    await inCtx.drain();
    expect(inMsg.isAcked()).toBe(true);

    const completedInbound = await env.DB.prepare(
      "SELECT status, envelope_from, message_id FROM inbound_mail_events WHERE id = ?",
    )
      .bind(inboundPayload.eventId)
      .first<{ status: string; envelope_from: string | null; message_id: string | null }>();
    expect(completedInbound?.status).toBe("completed");
    expect(completedInbound?.envelope_from).toBeNull();
    expect(completedInbound?.message_id).toMatch(/^msg_/);

    const inboundMsgRow = await env.DB.prepare("SELECT ticket_id FROM messages WHERE id = ?")
      .bind(completedInbound!.message_id!)
      .first<{ ticket_id: string }>();
    expect(inboundMsgRow?.ticket_id).toMatch(/^tkt_/);

    const fetchedInboundTicket = await callFetch(`/api/tickets/${inboundMsgRow!.ticket_id}`, {
      method: "GET",
      headers: { Cookie: cookieHeader },
    });
    expect(fetchedInboundTicket.status).toBe(200);
    const fetchedInboundBody = (await fetchedInboundTicket.json()) as {
      ticket: { subject: string };
      messages: Array<{ bodyText: string }>;
    };
    expect(fetchedInboundBody.ticket.subject).toBe("Inbound E2E Question");
    expect(
      fetchedInboundBody.messages.some((m) =>
        m.bodyText.includes("Hello support team from inbound MIME!"),
      ),
    ).toBe(true);

    // -----------------------------------------------------------------------
    // 6. Both GET /api/operations/dashboard AND GET /api/operations/readiness return 200
    // -----------------------------------------------------------------------
    const dashRes = await callFetch("/api/operations/dashboard", {
      method: "GET",
      headers: { Cookie: cookieHeader },
    });
    expect(dashRes.status).toBe(200);
    const dashBody = (await dashRes.json()) as {
      kpis: { all: number; open: number; waiting: number };
      recentTickets: unknown[];
    };
    expect(dashBody.kpis.all).toBeGreaterThanOrEqual(2);
    expect(dashBody.kpis.open).toBeGreaterThanOrEqual(1);
    expect(Array.isArray(dashBody.recentTickets)).toBe(true);

    const readinessRes = await callFetch("/api/operations/readiness", {
      method: "GET",
      headers: { Cookie: cookieHeader },
    });
    expect(readinessRes.status).toBe(200);
    const readinessBody = (await readinessRes.json()) as {
      status: string;
      checks: Array<{ id: string }>;
    };
    expect(Array.isArray(readinessBody.checks)).toBe(true);
    expect(readinessBody.checks.length).toBeGreaterThan(0);

    // -----------------------------------------------------------------------
    // 7. DLQ consumer records mail_dlq_records idempotently & maintenance queue fails closed
    // -----------------------------------------------------------------------
    const dlqPayload = {
      type: "cf.email.sending.message.bounced",
      payload: { eventId: "dlq-ev-001", messageId: "<missing@rezolv.help>" },
    };
    for (let attempt = 0; attempt < 2; attempt++) {
      const dlqMsg = createMockQueueMessage(`dlq-msg-${attempt}`, dlqPayload);
      const dlqBatch = createMockMessageBatch("rezolv-email-events-dlq", [dlqMsg.message]);
      const dlqCtx = createTrackingExecutionContext();
      await worker.queue!(dlqBatch.batch, wiredEnv, dlqCtx.ctx);
      await dlqCtx.drain();
      expect(dlqMsg.isAcked()).toBe(true);
    }

    const dlqRows = await env.DB.prepare(
      "SELECT queue_name, kind, reference FROM mail_dlq_records WHERE queue_name = 'rezolv-email-events-dlq' AND reference = 'dlq-ev-001'",
    ).all<{ queue_name: string; kind: string; reference: string }>();
    expect(dlqRows.results).toEqual([
      { queue_name: "rezolv-email-events-dlq", kind: "email_event", reference: "dlq-ev-001" },
    ]);

    // Dynamic `${EMAIL_EVENTS_QUEUE_NAME}-dlq` routing resolves `kind = 'email_event'`
    const customDlqMsg = createMockQueueMessage("dlq-custom-1", {
      type: "cf.email.sending.message.bounced",
      payload: { eventId: "dlq-custom-ev-001", messageId: "<missing2@rezolv.help>" },
    });
    const customDlqBatch = createMockMessageBatch("custom-email-events-dlq", [
      customDlqMsg.message,
    ]);
    const customDlqCtx = createTrackingExecutionContext();
    await worker.queue!(
      customDlqBatch.batch,
      { ...wiredEnv, EMAIL_EVENTS_QUEUE_NAME: "custom-email-events" },
      customDlqCtx.ctx,
    );
    await customDlqCtx.drain();
    expect(customDlqMsg.isAcked()).toBe(true);
    const customDlqRow = await env.DB.prepare(
      "SELECT kind, reference FROM mail_dlq_records WHERE queue_name = 'custom-email-events-dlq' AND reference = 'dlq-custom-ev-001'",
    ).first<{ kind: string; reference: string }>();
    expect(customDlqRow).toEqual({ kind: "email_event", reference: "dlq-custom-ev-001" });

    // Unknown queues fail closed (retryAll) so messages are never silently dropped
    const unknownMsg = createMockQueueMessage("unk-1", { taskId: "unk_1" });
    const unknownBatch = createMockMessageBatch("rezolv-unknown-queue", [unknownMsg.message]);
    const unknownCtx = createTrackingExecutionContext();
    await worker.queue!(unknownBatch.batch, wiredEnv, unknownCtx.ctx);
    await unknownCtx.drain();
    expect(unknownBatch.isRetryAllCalled()).toBe(true);
    expect(unknownMsg.isAcked()).toBe(false);

    // -----------------------------------------------------------------------
    // 8. Fail-closed master secret validation on worker.email and worker.queue
    // -----------------------------------------------------------------------
    const badEnv: Env = { ...wiredEnv, AUTH_SECRET: "weak" };
    const { message: badSecretEmail, rejectedReasons: badSecretRejects } = createMockInboundEmail({
      from: "bob@external.org",
      to: "support@rezolv.help",
      raw: rawMime,
    });
    const badCtx = createTrackingExecutionContext();
    await expect(worker.email!(badSecretEmail, badEnv, badCtx.ctx)).rejects.toThrow();
    expect(badSecretRejects.length).toBe(1);

    const badQueueBatch = createMockMessageBatch("rezolv-mail-outbound", []);
    await expect(worker.queue!(badQueueBatch.batch, badEnv, badCtx.ctx)).rejects.toThrow();
  });
});
