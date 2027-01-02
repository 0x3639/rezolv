// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { env } from "cloudflare:test";
import { afterEach, beforeAll, describe, expect, it } from "vitest";
import journal from "../../drizzle/migrations/meta/_journal.json";
import { matchesQueue } from "../../src/core";
import {
  clearKeyringCache,
  createKeyring,
  decryptField,
  encodeBase64Url,
  encryptField,
  generateApiKey,
  generateCsrfToken,
  generateSessionToken,
  hashApiKey,
  hashCsrfToken,
  hashSessionToken,
  isEncryptedEnvelope,
} from "../../src/crypto";
import { enableForeignKeys } from "../../src/db/client";
import type { Env } from "../../src/env";
import {
  clearNegativeAuthCache,
  CSRF_COOKIE_HOST,
  requireDualAuth,
  requireSessionAuth,
  SESSION_COOKIE_HOST,
} from "../../src/middleware";
import {
  createUploadIntent,
  getAttachmentForDownload,
  TICKET_QUEUES,
  type TicketQueue,
  type TicketRecord,
} from "../../src/repos";
import { createAttachmentsRoutes } from "../../src/routes/attachments";
import { createCustomersRoutes } from "../../src/routes/customers";
import { createOperationsRoutes } from "../../src/routes/operations";
import { createSavedRepliesRoutes } from "../../src/routes/saved-replies";
import { createSearchRoutes } from "../../src/routes/search";
import { createTagsRoutes } from "../../src/routes/tags";
import { createTicketsRoutes } from "../../src/routes/tickets";
import { ERROR_CODES, NotFoundError } from "../../src/shared/errors";
import { generateId, ID_PREFIXES } from "../../src/shared/ids";
import type { Principal, Role } from "../../src/shared/types";
import { createApp } from "../../src/worker/app";

const ORIGIN = "https://rezolv.help";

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

function makeTestApp() {
  return createApp({
    includeGlobalRegistrars: false,
    registrars: [
      (app) => {
        // Browser session surface `/api/*`
        app.route("/api/customers", createCustomersRoutes(requireSessionAuth));
        app.route("/api/tickets", createTicketsRoutes(requireSessionAuth));
        app.route("/api/operations", createOperationsRoutes());
        app.route("/api/tags", createTagsRoutes(requireSessionAuth));
        app.route("/api/saved-replies", createSavedRepliesRoutes(requireSessionAuth));
        app.route("/api/search", createSearchRoutes(requireSessionAuth));
        // M8: Attachments strictly session-only, NEVER mounted on /api/v1/*
        app.route("/api/attachments", createAttachmentsRoutes());

        // Dual-auth programmatic surface `/api/v1/*`
        app.route("/api/v1/customers", createCustomersRoutes(requireDualAuth));
        app.route("/api/v1/tickets", createTicketsRoutes(requireDualAuth));
        app.route("/api/v1/tags", createTagsRoutes(requireDualAuth));
        app.route("/api/v1/saved-replies", createSavedRepliesRoutes(requireDualAuth));
        app.route("/api/v1/search", createSearchRoutes(requireDualAuth));
      },
    ],
  });
}

function createAllowRateLimit(): RateLimit {
  return {
    limit: async () => ({ success: true }),
  } as unknown as RateLimit;
}

function makeTestEnv(overrides: Partial<Env> = {}): {
  readonly testEnv: Env;
  readonly sentOutboundMessages: unknown[];
} {
  const sentOutboundMessages: unknown[] = [];
  const mockOutboundQueue = {
    send: async (body: unknown) => {
      sentOutboundMessages.push(body);
    },
    sendBatch: async () => undefined,
  } as unknown as Queue<unknown>;

  const testEnv: Env = {
    ...env,
    APP_URL: ORIGIN,
    APP_ENV: "production",
    R2_SSEC_ENABLED: "true",
    SEARCH_ENCRYPTION_MODE: "blind_tokens",
    AUTH_RATE_LIMIT: createAllowRateLimit(),
    AUTH_STRICT_RATE_LIMIT: createAllowRateLimit(),
    WRITE_RATE_LIMIT: createAllowRateLimit(),
    PUBLIC_RATE_LIMIT: createAllowRateLimit(),
    OUTBOUND_MAIL_QUEUE: mockOutboundQueue,
    ...overrides,
  };

  return { testEnv, sentOutboundMessages };
}

function createWaitUntilCollector(): {
  readonly ctx: ExecutionContext;
  readonly flush: () => Promise<void>;
} {
  const pending: Promise<unknown>[] = [];
  const ctx = {
    waitUntil(promise: Promise<unknown>) {
      pending.push(promise);
    },
    passThroughOnException() {
      // no-op
    },
  } as unknown as ExecutionContext;
  return {
    ctx,
    flush: async () => {
      await Promise.allSettled(pending);
    },
  };
}

function makeRotatedEncryptionKeys(currentJson: string, newKeyId = "k2"): string {
  const parsed = JSON.parse(currentJson) as { active: string; keys: Record<string, string> };
  const newBytes = new Uint8Array(32);
  for (let i = 0; i < 32; i++) {
    newBytes[i] = (i * 17 + 73) & 0xff;
  }
  return JSON.stringify({
    active: newKeyId,
    keys: {
      ...parsed.keys,
      [newKeyId]: encodeBase64Url(newBytes),
    },
  });
}

interface TenantFixture {
  readonly orgId: string;
  readonly ownerId: string;
  readonly adminId: string;
  readonly agentId: string;
  readonly inboxAId: string;
  readonly inboxBId: string;
  readonly now: number;
}

async function seedTenant(suffix: string): Promise<TenantFixture> {
  const now = Date.now();
  const orgId = generateId(ID_PREFIXES.organization);
  const ownerId = generateId(ID_PREFIXES.user);
  const adminId = generateId(ID_PREFIXES.user);
  const agentId = generateId(ID_PREFIXES.user);
  const inboxAId = generateId(ID_PREFIXES.inbox);
  const inboxBId = generateId(ID_PREFIXES.inbox);

  await env.DB.batch([
    env.DB.prepare(
      "INSERT INTO organizations (id, name, slug, support_email, next_ticket_number, created_at, updated_at) VALUES (?, ?, ?, ?, 1001, ?, ?)",
    ).bind(orgId, `Org ${suffix}`, `org-${suffix}`, `support-${suffix}@rezolv.help`, now, now),
    env.DB.prepare(
      "INSERT INTO users (id, email, name, password_hash, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)",
    ).bind(
      ownerId,
      `owner-${suffix}@rezolv.help`,
      "Owner One",
      "$pbkdf2-sha256$v=1$i=100000$a$b",
      now,
      now,
    ),
    env.DB.prepare(
      "INSERT INTO users (id, email, name, password_hash, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)",
    ).bind(
      adminId,
      `admin-${suffix}@rezolv.help`,
      "Admin One",
      "$pbkdf2-sha256$v=1$i=100000$a$b",
      now,
      now,
    ),
    env.DB.prepare(
      "INSERT INTO users (id, email, name, password_hash, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)",
    ).bind(
      agentId,
      `agent-${suffix}@rezolv.help`,
      "Agent One",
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
      "INSERT INTO inboxes (id, organization_id, name, email_address, provider, is_default, created_at, updated_at) VALUES (?, ?, 'Support A', ?, 'cloudflare', 1, ?, ?)",
    ).bind(inboxAId, orgId, `support-a-${suffix}@rezolv.help`, now, now),
    env.DB.prepare(
      "INSERT INTO inboxes (id, organization_id, name, email_address, provider, is_default, created_at, updated_at) VALUES (?, ?, 'Billing B', ?, 'cloudflare', 0, ?, ?)",
    ).bind(inboxBId, orgId, `billing-b-${suffix}@rezolv.help`, now, now),
  ]);

  return { orgId, ownerId, adminId, agentId, inboxAId, inboxBId, now };
}

async function createSessionHeaders(
  testEnv: Env,
  orgId: string,
  userId: string,
): Promise<{
  readonly cookieHeader: string;
  readonly csrfToken: string;
  readonly headers: (extra?: Record<string, string>) => Record<string, string>;
}> {
  const keyring = createKeyring(testEnv);
  const rawSession = generateSessionToken();
  const rawCsrf = generateCsrfToken();
  const [tokenHash, csrfHash] = await Promise.all([
    hashSessionToken(keyring, rawSession),
    hashCsrfToken(keyring, rawCsrf),
  ]);
  const now = Date.now();
  await env.DB.prepare(
    `INSERT INTO sessions (
       id, user_id, organization_id, token_hash, csrf_token_hash,
       user_agent, ip_hash, expires_at, last_seen_at, created_at
     ) VALUES (?, ?, ?, ?, ?, 'vitest', NULL, ?, ?, ?)`,
  )
    .bind(
      generateId(ID_PREFIXES.session),
      userId,
      orgId,
      tokenHash,
      csrfHash,
      now + 3_600_000,
      now,
      now,
    )
    .run();

  const cookieHeader = `${SESSION_COOKIE_HOST}=${rawSession}; ${CSRF_COOKIE_HOST}=${rawCsrf}`;
  return {
    cookieHeader,
    csrfToken: rawCsrf,
    headers: (extra: Record<string, string> = {}) => ({
      Cookie: cookieHeader,
      "X-CSRF-Token": rawCsrf,
      Origin: ORIGIN,
      ...extra,
    }),
  };
}

async function createApiKeyToken(
  testEnv: Env,
  orgId: string,
  creatorUserId: string,
  scopes: readonly string[],
  inboxIds: readonly string[] | null,
): Promise<{ readonly rawKey: string; readonly apiKeyId: string }> {
  const keyring = createKeyring(testEnv);
  const rawKey = generateApiKey();
  const keyHash = await hashApiKey(keyring, rawKey);
  const apiKeyId = generateId(ID_PREFIXES.apiKey);
  const now = Date.now();

  await env.DB.prepare(
    `INSERT INTO api_keys (
       id, organization_id, name, prefix, key_hash, scopes, inbox_ids,
       created_by_user_id, last_used_at, expires_at, revoked_at, created_at, updated_at
     ) VALUES (?, ?, 'Test Key', ?, ?, ?, ?, ?, NULL, NULL, NULL, ?, ?)`,
  )
    .bind(
      apiKeyId,
      orgId,
      rawKey.slice(0, 13),
      keyHash,
      JSON.stringify(scopes),
      inboxIds === null ? null : JSON.stringify(inboxIds),
      creatorUserId,
      now,
      now,
    )
    .run();

  return { rawKey, apiKeyId };
}

describe("Phase 3b — FLE Repo Layer, Tickets, Customers, Search, Operations, Tags, Saved Replies & Session-Only Attachments", () => {
  beforeAll(async () => {
    await applyAllMigrations(env.DB);
  });

  afterEach(() => {
    clearNegativeAuthCache();
    clearKeyringCache();
  });

  it("encrypts all FLE columns in D1 (enc:v1:), leaks zero plaintext into normalized_search/FTS5 under blind_tokens, and supports multi-key search across key rotation", async () => {
    const app = makeTestApp();
    const { testEnv } = makeTestEnv();
    const tenant = await seedTenant("fle-search");
    const adminSession = await createSessionHeaders(testEnv, tenant.orgId, tenant.adminId);
    const { ctx, flush } = createWaitUntilCollector();

    // 1. Create customer via API
    const custRes = await app.fetch(
      new Request(`${ORIGIN}/api/customers`, {
        method: "POST",
        headers: adminSession.headers({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          name: "Zelda Confidential",
          email: "zelda.secret@example.org",
          company: "Hyrule Labs",
          phone: "+1-555-0199",
          notes: "VIP billing notes supersecret",
        }),
      }),
      testEnv,
      ctx,
    );
    expect(custRes.status).toBe(201);
    const { customer } = (await custRes.json()) as { customer: { id: string; email: string } };

    // Verify raw D1 customer columns are FLE ciphertext (`enc:v1:`) & normalized_search is ""
    const rawCustomer = await env.DB.prepare(
      "SELECT name, email, phone, notes, normalized_search, enc_key_version FROM customers WHERE id = ?",
    )
      .bind(customer.id)
      .first<{
        name: string;
        email: string;
        phone: string;
        notes: string;
        normalized_search: string;
        enc_key_version: string;
      }>();
    expect(rawCustomer).not.toBeNull();
    expect(isEncryptedEnvelope(rawCustomer!.name)).toBe(true);
    expect(isEncryptedEnvelope(rawCustomer!.email)).toBe(true);
    expect(isEncryptedEnvelope(rawCustomer!.phone)).toBe(true);
    expect(isEncryptedEnvelope(rawCustomer!.notes)).toBe(true);
    expect(rawCustomer!.name).not.toContain("Zelda");
    expect(rawCustomer!.email).not.toContain("zelda");
    expect(rawCustomer!.normalized_search).toBe("");

    const rawIdentity = await env.DB.prepare(
      "SELECT address, address_blind_idx, enc_key_version FROM customer_identities WHERE customer_id = ?",
    )
      .bind(customer.id)
      .first<{ address: string; address_blind_idx: string; enc_key_version: string }>();
    expect(isEncryptedEnvelope(rawIdentity!.address)).toBe(true);
    expect(rawIdentity!.address).not.toContain("zelda");

    // 2. Create ticket #1 under initial key (k1)
    const t1Res = await app.fetch(
      new Request(`${ORIGIN}/api/tickets`, {
        method: "POST",
        headers: adminSession.headers({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          customerId: customer.id,
          inboxId: tenant.inboxAId,
          subject: "QuantumWidget invoice discrepancy",
          body: "Customer reported hyperdrive charge anomaly",
          status: "open",
        }),
      }),
      testEnv,
      ctx,
    );
    expect(t1Res.status).toBe(201);
    const { ticket: t1 } = (await t1Res.json()) as { ticket: TicketRecord };

    // Verify raw D1 tickets, messages, and ticket_search_fts have ZERO plaintext!
    const rawTicket = await env.DB.prepare(
      "SELECT subject, last_message_preview, normalized_search, enc_key_version FROM tickets WHERE id = ?",
    )
      .bind(t1.id)
      .first<{
        subject: string;
        last_message_preview: string;
        normalized_search: string;
        enc_key_version: string;
      }>();
    expect(isEncryptedEnvelope(rawTicket!.subject)).toBe(true);
    expect(isEncryptedEnvelope(rawTicket!.last_message_preview)).toBe(true);
    expect(rawTicket!.subject).not.toContain("QuantumWidget");
    expect(rawTicket!.normalized_search).toBe("");

    const rawMsg = await env.DB.prepare(
      "SELECT body_text, normalized_search FROM messages WHERE ticket_id = ?",
    )
      .bind(t1.id)
      .first<{ body_text: string; normalized_search: string }>();
    expect(isEncryptedEnvelope(rawMsg!.body_text)).toBe(true);
    expect(rawMsg!.body_text).not.toContain("hyperdrive");
    expect(rawMsg!.normalized_search).toBe("");

    const rawFts = await env.DB.prepare(
      "SELECT content FROM ticket_search_fts WHERE organization_id = ? AND ticket_id = ?",
    )
      .bind(tenant.orgId, t1.id)
      .first<{ content: string }>();
    expect(rawFts).not.toBeNull();
    expect(rawFts!.content.toLowerCase()).not.toContain("quantumwidget");
    expect(rawFts!.content.toLowerCase()).not.toContain("hyperdrive");
    // Every FTS token under blind_tokens MUST be strict 26-char unpadded lowercase base32
    for (const tok of rawFts!.content.split(" ")) {
      expect(tok).toMatch(/^[a-z2-7]{26}$/);
    }

    // 3. Rotate ENCRYPTION_KEYS (`k1` retired -> `k2` active) and create ticket #2 under `k2`
    const rotatedKeys = makeRotatedEncryptionKeys(testEnv.ENCRYPTION_KEYS, "k2");
    const { testEnv: rotatedEnv } = makeTestEnv({ ENCRYPTION_KEYS: rotatedKeys });
    clearKeyringCache();

    const t2Res = await app.fetch(
      new Request(`${ORIGIN}/api/tickets`, {
        method: "POST",
        headers: adminSession.headers({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          customerId: customer.id,
          inboxId: tenant.inboxAId,
          subject: "QuantumWidget rotated key shipment",
          body: "Tracking number missing after rotation",
          status: "open",
        }),
      }),
      rotatedEnv,
      ctx,
    );
    expect(t2Res.status).toBe(201);
    const { ticket: t2 } = (await t2Res.json()) as { ticket: TicketRecord };
    expect(t2.encKeyVersion).toBe("k2");

    // Multi-key search for shared word "QuantumWidget" MUST match BOTH k1 ticket AND k2 ticket!
    const searchRes = await app.fetch(
      new Request(`${ORIGIN}/api/search?q=QuantumWidget`, {
        method: "GET",
        headers: adminSession.headers(),
      }),
      rotatedEnv,
      ctx,
    );
    expect(searchRes.status).toBe(200);
    const searchBody = (await searchRes.json()) as {
      mode: string;
      items: TicketRecord[];
      total: number;
    };
    expect(searchBody.mode).toBe("blind_tokens");
    expect(searchBody.total).toBe(2);
    expect(searchBody.items.map((t) => t.id).sort()).toEqual([t1.id, t2.id].sort());

    // Multi-key blind-index email search MUST still find customer created under k1!
    const emailSearchRes = await app.fetch(
      new Request(`${ORIGIN}/api/search?q=zelda.secret@example.org`, {
        method: "GET",
        headers: adminSession.headers(),
      }),
      rotatedEnv,
      ctx,
    );
    expect(emailSearchRes.status).toBe(200);
    const emailSearchBody = (await emailSearchRes.json()) as { items: TicketRecord[] };
    expect(emailSearchBody.items.map((t) => t.id).sort()).toEqual([t1.id, t2.id].sort());

    // Metadata-only mode skips FTS word search while keeping exact ticket #number lookup working
    const { testEnv: metaEnv } = makeTestEnv({
      ENCRYPTION_KEYS: rotatedKeys,
      SEARCH_ENCRYPTION_MODE: "metadata_only",
    });
    const metaWordRes = await app.fetch(
      new Request(`${ORIGIN}/api/search?q=QuantumWidget`, {
        method: "GET",
        headers: adminSession.headers(),
      }),
      metaEnv,
      ctx,
    );
    expect(metaWordRes.status).toBe(200);
    expect(await metaWordRes.json()).toEqual({ mode: "metadata_only", items: [], total: 0 });

    const metaNumRes = await app.fetch(
      new Request(`${ORIGIN}/api/search?q=%23${t1.number}`, {
        method: "GET",
        headers: adminSession.headers(),
      }),
      metaEnv,
      ctx,
    );
    expect(metaNumRes.status).toBe(200);
    const metaNumBody = (await metaNumRes.json()) as { mode: string; items: TicketRecord[] };
    expect(metaNumBody.mode).toBe("metadata_only");
    expect(metaNumBody.items.map((t) => t.id)).toEqual([t1.id]);

    await flush();
  });

  it("enforces ticket optimistic locking (409), snooze/wake clock pause, internal-note FRT immutability, sanitized HTML public replies with FLE outbound_mail_jobs, and resolved_at preservation on close", async () => {
    const app = makeTestApp();
    const { testEnv, sentOutboundMessages } = makeTestEnv();
    const tenant = await seedTenant("lifecycle");
    const adminSession = await createSessionHeaders(testEnv, tenant.orgId, tenant.adminId);
    const { ctx, flush } = createWaitUntilCollector();

    // Create customer-initiated open ticket (no FRT stamped yet)
    const createRes = await app.fetch(
      new Request(`${ORIGIN}/api/tickets`, {
        method: "POST",
        headers: adminSession.headers({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          customerEmail: "bob.lifecycle@example.org",
          customerName: "Bob Lifecycle",
          inboxId: tenant.inboxAId,
          subject: "Cannot access billing portal",
          body: "Getting 500 error on login",
          authorType: "customer",
          status: "open",
        }),
      }),
      testEnv,
      ctx,
    );
    expect(createRes.status).toBe(201);
    const { ticket: created } = (await createRes.json()) as { ticket: TicketRecord };
    expect(created.number).toBe(1001);
    expect(created.status).toBe("open");
    expect(created.firstResponseAt).toBeNull();
    expect(created.version).toBe(1);

    // 1. Internal note MUST NOT set firstResponseAt, MUST NOT change status, MUST NOT enqueue outbound_mail_jobs
    const noteRes = await app.fetch(
      new Request(`${ORIGIN}/api/tickets/${created.id}/messages`, {
        method: "POST",
        headers: adminSession.headers({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          kind: "internal_note",
          bodyFormat: "plain",
          body: "Checking backend logs internally before replying",
        }),
      }),
      testEnv,
      ctx,
    );
    expect(noteRes.status).toBe(201);
    const noteBody = (await noteRes.json()) as {
      ticket: TicketRecord;
      message: { kind: string; bodyFormat: string; bodyHtml: string | null };
    };
    expect(noteBody.message.kind).toBe("internal_note");
    expect(noteBody.message.bodyFormat).toBe("plain");
    expect(noteBody.message.bodyHtml).toBeNull();
    expect(noteBody.ticket.firstResponseAt).toBeNull();
    expect(noteBody.ticket.status).toBe("open");

    const jobsAfterNote = await env.DB.prepare(
      "SELECT COUNT(*) AS cnt FROM outbound_mail_jobs WHERE organization_id = ?",
    )
      .bind(tenant.orgId)
      .first<{ cnt: number }>();
    expect(jobsAfterNote!.cnt).toBe(0);

    // 2. Public HTML reply stamps FRT, sanitizes XSS, transitions open -> waiting_customer,
    //    inserts FLE-encrypted outbound_mail_jobs, and dispatches OUTBOUND_MAIL_QUEUE via waitUntil
    const replyRes = await app.fetch(
      new Request(`${ORIGIN}/api/tickets/${created.id}/messages`, {
        method: "POST",
        headers: adminSession.headers({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          kind: "message",
          bodyFormat: "html",
          bodyHtml:
            '<p>Fixed! Visit <a href="https://rezolv.help/docs">docs</a> <a href="javascript:alert(1)">bad</a></p><script>alert(1)</script>',
          clientMessageId: "client-msg-unique-0001",
        }),
      }),
      testEnv,
      ctx,
    );
    expect(replyRes.status).toBe(201);
    const replyBody = (await replyRes.json()) as {
      ticket: TicketRecord;
      message: { id: string; bodyHtml: string | null; bodyText: string };
      duplicate: boolean;
    };
    expect(replyBody.duplicate).toBe(false);
    expect(replyBody.ticket.firstResponseAt).not.toBeNull();
    expect(replyBody.ticket.status).toBe("waiting_customer");
    expect(replyBody.message.bodyHtml).not.toContain("<script>");
    expect(replyBody.message.bodyHtml).not.toContain("javascript:");
    expect(replyBody.message.bodyHtml).toContain('href="https://rezolv.help/docs"');

    // Replay with same clientMessageId returns 200 duplicate: true without spawning a second mail job
    const dupRes = await app.fetch(
      new Request(`${ORIGIN}/api/tickets/${created.id}/messages`, {
        method: "POST",
        headers: adminSession.headers({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          kind: "message",
          bodyFormat: "plain",
          body: "Duplicate attempt",
          clientMessageId: "client-msg-unique-0001",
        }),
      }),
      testEnv,
      ctx,
    );
    expect(dupRes.status).toBe(200);
    const dupBody = (await dupRes.json()) as { duplicate: boolean; message: { id: string } };
    expect(dupBody.duplicate).toBe(true);
    expect(dupBody.message.id).toBe(replyBody.message.id);

    // Verify FLE-encrypted outbound_mail_jobs row + waitUntil queue send
    const rawJob = await env.DB.prepare(
      "SELECT id, envelope, enc_key_version, status FROM outbound_mail_jobs WHERE message_id = ?",
    )
      .bind(replyBody.message.id)
      .first<{ id: string; envelope: string; enc_key_version: string; status: string }>();
    expect(rawJob).not.toBeNull();
    expect(rawJob!.status).toBe("pending");
    expect(isEncryptedEnvelope(rawJob!.envelope)).toBe(true);
    expect(rawJob!.envelope).not.toContain("bob.lifecycle@example.org");

    const keyring = createKeyring(testEnv);
    const decryptedEnvelope = JSON.parse(
      await decryptField(
        keyring,
        {
          organizationId: tenant.orgId,
          tableName: "outbound_mail_jobs",
          rowId: rawJob!.id,
          columnName: "envelope",
        },
        rawJob!.envelope,
      ),
    ) as { to: string; replyTo: string; subject: string };
    expect(decryptedEnvelope.to).toBe("bob.lifecycle@example.org");
    expect(decryptedEnvelope.replyTo).toContain("+t1001.");

    await flush();
    expect(sentOutboundMessages.length).toBe(1);
    expect(sentOutboundMessages[0]).toEqual({
      jobId: rawJob!.id,
      organizationId: tenant.orgId,
      generation: 1,
    });

    // 3. Optimistic locking: PATCH with stale version -> 409 ticket_version_conflict
    const stalePatchRes = await app.fetch(
      new Request(`${ORIGIN}/api/tickets/${created.id}`, {
        method: "PATCH",
        headers: adminSession.headers({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          priority: "urgent",
          version: 1, // stale!
        }),
      }),
      testEnv,
      ctx,
    );
    expect(stalePatchRes.status).toBe(409);
    const staleErr = (await stalePatchRes.json()) as { error: { code: string } };
    expect(staleErr.error.code).toBe(ERROR_CODES.TICKET_VERSION_CONFLICT);

    // 4. Snooze & Wake (FLE snooze_reason, idempotent wake)
    const snoozeUntil = Date.now() + 3_600_000;
    const snoozeRes = await app.fetch(
      new Request(`${ORIGIN}/api/tickets/${created.id}/snooze`, {
        method: "POST",
        headers: adminSession.headers({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          until: snoozeUntil,
          reason: "Waiting for finance sign-off",
          version: replyBody.ticket.version,
        }),
      }),
      testEnv,
      ctx,
    );
    expect(snoozeRes.status).toBe(200);
    const { ticket: snoozed } = (await snoozeRes.json()) as { ticket: TicketRecord };
    expect(snoozed.snoozedUntil).toBe(snoozeUntil);
    expect(snoozed.snoozeReason).toBe("Waiting for finance sign-off");

    const rawSnooze = await env.DB.prepare("SELECT snooze_reason FROM tickets WHERE id = ?")
      .bind(created.id)
      .first<{ snooze_reason: string }>();
    expect(isEncryptedEnvelope(rawSnooze!.snooze_reason)).toBe(true);
    expect(rawSnooze!.snooze_reason).not.toContain("finance");

    const wakeRes1 = await app.fetch(
      new Request(`${ORIGIN}/api/tickets/${created.id}/snooze`, {
        method: "DELETE",
        headers: adminSession.headers(),
      }),
      testEnv,
      ctx,
    );
    expect(wakeRes1.status).toBe(200);
    const wakeBody1 = (await wakeRes1.json()) as { ticket: TicketRecord; woke: boolean };
    expect(wakeBody1.woke).toBe(true);
    expect(wakeBody1.ticket.snoozedUntil).toBeNull();

    // Idempotent second wake does not write duplicate unsnoozed log
    const wakeRes2 = await app.fetch(
      new Request(`${ORIGIN}/api/tickets/${created.id}/snooze`, {
        method: "DELETE",
        headers: adminSession.headers(),
      }),
      testEnv,
      ctx,
    );
    expect(wakeRes2.status).toBe(200);
    const wakeBody2 = (await wakeRes2.json()) as { woke: boolean };
    expect(wakeBody2.woke).toBe(false);

    // 5. Resolve -> Close MUST preserve `resolvedAt`!
    const resolveRes = await app.fetch(
      new Request(`${ORIGIN}/api/tickets/${created.id}`, {
        method: "PATCH",
        headers: adminSession.headers({ "Content-Type": "application/json" }),
        body: JSON.stringify({ status: "resolved", version: wakeBody1.ticket.version }),
      }),
      testEnv,
      ctx,
    );
    expect(resolveRes.status).toBe(200);
    const { ticket: resolved } = (await resolveRes.json()) as { ticket: TicketRecord };
    expect(resolved.status).toBe("resolved");
    expect(resolved.resolvedAt).not.toBeNull();

    const closeRes = await app.fetch(
      new Request(`${ORIGIN}/api/tickets/${created.id}`, {
        method: "PATCH",
        headers: adminSession.headers({ "Content-Type": "application/json" }),
        body: JSON.stringify({ status: "closed", version: resolved.version }),
      }),
      testEnv,
      ctx,
    );
    expect(closeRes.status).toBe(200);
    const { ticket: closed } = (await closeRes.json()) as { ticket: TicketRecord };
    expect(closed.status).toBe("closed");
    expect(closed.resolvedAt).toBe(resolved.resolvedAt);
    expect(closed.closedAt).not.toBeNull();

    await flush();
  });

  it("maintains strict 11-queue filter & count parity (matching Bend 2 matchesQueue/isOpenForCounts) and supports canonical /tickets/bulk on /api and /api/v1", async () => {
    const app = makeTestApp();
    const { testEnv } = makeTestEnv();
    const tenant = await seedTenant("queues-bulk");
    const adminSession = await createSessionHeaders(testEnv, tenant.orgId, tenant.adminId);
    const { ctx, flush } = createWaitUntilCollector();

    const createOne = async (payload: Record<string, unknown>): Promise<TicketRecord> => {
      const res = await app.fetch(
        new Request(`${ORIGIN}/api/tickets`, {
          method: "POST",
          headers: adminSession.headers({ "Content-Type": "application/json" }),
          body: JSON.stringify({
            customerEmail: "queue-user@example.org",
            inboxId: tenant.inboxAId,
            sendEmail: false,
            ...payload,
          }),
        }),
        testEnv,
        ctx,
      );
      expect(res.status).toBe(201);
      return ((await res.json()) as { ticket: TicketRecord }).ticket;
    };

    const tOpenUnassigned = await createOne({ subject: "Open unassigned", status: "open" });
    const tOpenMine = await createOne({
      subject: "Open mine overdue",
      status: "open",
      assignedUserId: tenant.adminId,
    });
    const tPendingDueSoon = await createOne({
      subject: "Pending due soon",
      status: "pending",
      assignedUserId: tenant.agentId,
    });
    await createOne({
      subject: "Waiting customer",
      status: "waiting_customer",
      assignedUserId: tenant.adminId,
    });
    const tSnoozed = await createOne({
      subject: "Snoozed open breached",
      status: "open",
      assignedUserId: tenant.adminId,
    });
    const tResolved = await createOne({ subject: "Resolved ticket", status: "resolved" });
    const tClosed = await createOne({ subject: "Closed ticket", status: "closed" });

    // Set SLA states directly to test overdue & due_soon queues + snooze exclusion
    await env.DB.batch([
      env.DB.prepare("UPDATE tickets SET sla_state = 'breached' WHERE id = ?").bind(tOpenMine.id),
      env.DB.prepare("UPDATE tickets SET sla_state = 'due_soon' WHERE id = ?").bind(
        tPendingDueSoon.id,
      ),
      env.DB.prepare(
        "UPDATE tickets SET sla_state = 'breached', snoozed_until = ?, snooze_started_at = ? WHERE id = ?",
      ).bind(Date.now() + 86_400_000, Date.now(), tSnoozed.id),
    ]);

    const countsRes = await app.fetch(
      new Request(`${ORIGIN}/api/tickets/counts`, {
        method: "GET",
        headers: adminSession.headers(),
      }),
      testEnv,
      ctx,
    );
    expect(countsRes.status).toBe(200);
    const { counts } = (await countsRes.json()) as { counts: Record<TicketQueue, number> };

    // Expected counts across all 11 queues (tSnoozed excluded from ALL working queues!)
    expect(counts.all).toBe(7);
    expect(counts.open).toBe(2); // tOpenUnassigned, tOpenMine (NOT tSnoozed!)
    expect(counts.overdue).toBe(1); // tOpenMine (NOT tSnoozed!)
    expect(counts.due_soon).toBe(1); // tPendingDueSoon
    expect(counts.pending).toBe(1); // tPendingDueSoon
    expect(counts.unassigned).toBe(1); // tOpenUnassigned
    expect(counts.mine).toBe(2); // tOpenMine, tWaiting (NOT tSnoozed!)
    expect(counts.waiting).toBe(1); // tWaiting
    expect(counts.snoozed).toBe(1); // tSnoozed
    expect(counts.resolved).toBe(1); // tResolved
    expect(counts.closed).toBe(1); // tClosed

    // Verify 1:1 parity between GET /api/tickets?queue=<q>, GET /api/tickets/counts, AND the Bend 2 kernel!
    const allRes = await app.fetch(
      new Request(`${ORIGIN}/api/tickets?queue=all&limit=50`, {
        method: "GET",
        headers: adminSession.headers(),
      }),
      testEnv,
      ctx,
    );
    const allTickets = ((await allRes.json()) as { items: TicketRecord[] }).items;
    const checkNow = Date.now();
    const kernelMatchesQueue = (queue: TicketQueue, t: TicketRecord): boolean => {
      const isSnoozed = t.snoozedUntil !== null && t.snoozedUntil > checkNow;
      switch (queue) {
        case "all":
          return true;
        case "snoozed":
          return isSnoozed;
        case "resolved":
        case "closed":
          return t.status === queue;
        case "waiting":
          return t.status === "waiting_customer" && !isSnoozed;
        default:
          return matchesQueue(
            queue,
            {
              status: t.status,
              isSnoozed,
              assigneeId: t.assignedUserId,
              inboxAllowed: true,
              slaOverdue: t.slaState === "breached",
              slaDueSoon: t.slaState === "due_soon",
            },
            tenant.adminId,
          );
      }
    };

    for (const q of TICKET_QUEUES) {
      const qRes = await app.fetch(
        new Request(`${ORIGIN}/api/tickets?queue=${q}&limit=50`, {
          method: "GET",
          headers: adminSession.headers(),
        }),
        testEnv,
        ctx,
      );
      expect(qRes.status).toBe(200);
      const qItems = ((await qRes.json()) as { items: TicketRecord[] }).items;
      expect(qItems.length, `queue=${q} list vs count parity`).toBe(counts[q]);

      const bendMatched = allTickets.filter((t) => kernelMatchesQueue(q, t));
      expect(qItems.map((t) => t.id).sort(), `queue=${q} SQL vs Bend 2 parity`).toEqual(
        bendMatched.map((t) => t.id).sort(),
      );
    }

    // Test canonical /api/tickets/bulk AND /api/v1/tickets/bulk
    const bulkSessionRes = await app.fetch(
      new Request(`${ORIGIN}/api/tickets/bulk`, {
        method: "POST",
        headers: adminSession.headers({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          ticketIds: [tOpenUnassigned.id, tResolved.id],
          priority: "high",
          status: "closed",
        }),
      }),
      testEnv,
      ctx,
    );
    expect(bulkSessionRes.status).toBe(200);
    const bulkBody = (await bulkSessionRes.json()) as {
      updatedCount: number;
      updatedIds: string[];
    };
    expect(bulkBody.updatedCount).toBe(2);

    // Verify tResolved kept its resolved_at even when bulk-closed!
    const closedRow = await env.DB.prepare(
      "SELECT status, resolved_at, closed_at FROM tickets WHERE id = ?",
    )
      .bind(tResolved.id)
      .first<{ status: string; resolved_at: number | null; closed_at: number | null }>();
    expect(closedRow!.status).toBe("closed");
    expect(closedRow!.resolved_at).not.toBeNull();
    expect(closedRow!.closed_at).not.toBeNull();

    // Test /api/v1/tickets/bulk with Bearer API key
    const { rawKey } = await createApiKeyToken(
      testEnv,
      tenant.orgId,
      tenant.adminId,
      ["tickets:read", "tickets:write"],
      [tenant.inboxAId],
    );
    const bulkV1Res = await app.fetch(
      new Request(`${ORIGIN}/api/v1/tickets/bulk`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${rawKey}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          ticketIds: [tClosed.id],
          status: "open",
        }),
      }),
      testEnv,
      ctx,
    );
    expect(bulkV1Res.status).toBe(200);
    const bulkV1Body = (await bulkV1Res.json()) as { updatedCount: number };
    expect(bulkV1Body.updatedCount).toBe(1);

    await flush();
  });

  it("enforces FLE draft revision conflict (409 draft_revision_conflict) and supports operations, tags & saved replies CRUD", async () => {
    const app = makeTestApp();
    const { testEnv } = makeTestEnv();
    const tenant = await seedTenant("ops-drafts");
    const adminSession = await createSessionHeaders(testEnv, tenant.orgId, tenant.adminId);
    const { ctx, flush } = createWaitUntilCollector();

    const tRes = await app.fetch(
      new Request(`${ORIGIN}/api/tickets`, {
        method: "POST",
        headers: adminSession.headers({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          customerEmail: "draft-user@example.org",
          inboxId: tenant.inboxAId,
          subject: "Draft test ticket",
          sendEmail: false,
        }),
      }),
      testEnv,
      ctx,
    );
    const { ticket } = (await tRes.json()) as { ticket: TicketRecord };

    // First draft save (revision 0 -> 1)
    const d1Res = await app.fetch(
      new Request(`${ORIGIN}/api/operations/tickets/${ticket.id}/draft`, {
        method: "PUT",
        headers: adminSession.headers({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          kind: "message",
          bodyFormat: "html",
          body: "<p>Confidential draft text</p>",
          revision: 0,
        }),
      }),
      testEnv,
      ctx,
    );
    expect(d1Res.status).toBe(200);
    const { draft: d1 } = (await d1Res.json()) as {
      draft: { revision: number; bodyFormat: string; body: string };
    };
    expect(d1.revision).toBe(1);
    expect(d1.bodyFormat).toBe("html");

    // Verify raw D1 draft body is FLE-encrypted (`enc:v1:`)
    const rawDraft = await env.DB.prepare(
      "SELECT body, body_format, revision FROM ticket_drafts WHERE ticket_id = ?",
    )
      .bind(ticket.id)
      .first<{ body: string; body_format: string; revision: number }>();
    expect(isEncryptedEnvelope(rawDraft!.body)).toBe(true);
    expect(rawDraft!.body).not.toContain("Confidential draft");
    expect(rawDraft!.body_format).toBe("html");

    // Valid update (revision 1 -> 2)
    const d2Res = await app.fetch(
      new Request(`${ORIGIN}/api/operations/tickets/${ticket.id}/draft`, {
        method: "PUT",
        headers: adminSession.headers({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          kind: "message",
          bodyFormat: "plain",
          body: "Updated draft text",
          revision: 1,
        }),
      }),
      testEnv,
      ctx,
    );
    expect(d2Res.status).toBe(200);
    expect(((await d2Res.json()) as { draft: { revision: number } }).draft.revision).toBe(2);

    // Stale tab save (revision 1 while DB has 2) -> 409 draft_revision_conflict!
    const staleDraftRes = await app.fetch(
      new Request(`${ORIGIN}/api/operations/tickets/${ticket.id}/draft`, {
        method: "PUT",
        headers: adminSession.headers({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          kind: "message",
          bodyFormat: "plain",
          body: "Stale overwrite attempt",
          revision: 1,
        }),
      }),
      testEnv,
      ctx,
    );
    expect(staleDraftRes.status).toBe(409);
    expect(((await staleDraftRes.json()) as { error: { code: string } }).error.code).toBe(
      ERROR_CODES.DRAFT_REVISION_CONFLICT,
    );

    // Dashboard, read state, notifications, views, teams, tags, saved replies
    const readRes = await app.fetch(
      new Request(`${ORIGIN}/api/operations/tickets/${ticket.id}/read`, {
        method: "POST",
        headers: adminSession.headers(),
      }),
      testEnv,
      ctx,
    );
    expect(readRes.status).toBe(200);

    const dashRes = await app.fetch(
      new Request(`${ORIGIN}/api/operations/dashboard`, {
        method: "GET",
        headers: adminSession.headers(),
      }),
      testEnv,
      ctx,
    );
    expect(dashRes.status).toBe(200);
    const dashBody = (await dashRes.json()) as {
      kpis: { all: number };
      recentTickets: Array<{ subject: string }>;
    };
    expect(dashBody.kpis.all).toBe(1);
    expect(dashBody.recentTickets[0]!.subject).toBe("Draft test ticket");

    const viewRes = await app.fetch(
      new Request(`${ORIGIN}/api/operations/views`, {
        method: "POST",
        headers: adminSession.headers({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          name: "Urgent",
          visibility: "shared",
          filters: { priority: "urgent" },
        }),
      }),
      testEnv,
      ctx,
    );
    expect(viewRes.status).toBe(201);

    const teamRes = await app.fetch(
      new Request(`${ORIGIN}/api/operations/teams`, {
        method: "POST",
        headers: adminSession.headers({ "Content-Type": "application/json" }),
        body: JSON.stringify({ name: "Billing Squad" }),
      }),
      testEnv,
      ctx,
    );
    expect(teamRes.status).toBe(201);
    const { team } = (await teamRes.json()) as { team: { id: string } };

    const addMemRes = await app.fetch(
      new Request(`${ORIGIN}/api/operations/teams/${team.id}/members`, {
        method: "POST",
        headers: adminSession.headers({ "Content-Type": "application/json" }),
        body: JSON.stringify({ userId: tenant.agentId }),
      }),
      testEnv,
      ctx,
    );
    expect(addMemRes.status).toBe(201);

    // Tags + Saved replies
    const tagRes = await app.fetch(
      new Request(`${ORIGIN}/api/tags`, {
        method: "POST",
        headers: adminSession.headers({ "Content-Type": "application/json" }),
        body: JSON.stringify({ name: "VIP", color: "#ff0000" }),
      }),
      testEnv,
      ctx,
    );
    expect(tagRes.status).toBe(201);
    const { tag } = (await tagRes.json()) as { tag: { id: string; name: string } };
    expect(tag.name).toBe("vip");

    const srRes = await app.fetch(
      new Request(`${ORIGIN}/api/saved-replies`, {
        method: "POST",
        headers: adminSession.headers({ "Content-Type": "application/json" }),
        body: JSON.stringify({ name: "Greeting", content: "Hello there!", category: "General" }),
      }),
      testEnv,
      ctx,
    );
    expect(srRes.status).toBe(201);
    const { savedReply } = (await srRes.json()) as { savedReply: { id: string } };

    const srPatchRes = await app.fetch(
      new Request(`${ORIGIN}/api/saved-replies/${savedReply.id}`, {
        method: "PATCH",
        headers: adminSession.headers({ "Content-Type": "application/json" }),
        body: JSON.stringify({ content: "Hello updated!" }),
      }),
      testEnv,
      ctx,
    );
    expect(srPatchRes.status).toBe(200);

    const srMissingPatch = await app.fetch(
      new Request(`${ORIGIN}/api/saved-replies/rpl_doesnotexist123`, {
        method: "PATCH",
        headers: adminSession.headers({ "Content-Type": "application/json" }),
        body: JSON.stringify({ content: "Nope" }),
      }),
      testEnv,
      ctx,
    );
    expect(srMissingPatch.status).toBe(404);

    await flush();
  });

  it("handles customer blind-index dedup, identity rotation, and atomic customer merge preserving csat_surveys with zero cascade loss", async () => {
    const app = makeTestApp();
    const { testEnv } = makeTestEnv();
    const tenant = await seedTenant("merge-csat");
    const adminSession = await createSessionHeaders(testEnv, tenant.orgId, tenant.adminId);
    const agentSession = await createSessionHeaders(testEnv, tenant.orgId, tenant.agentId);
    const { ctx, flush } = createWaitUntilCollector();

    // Create target & source customers
    const targetRes = await app.fetch(
      new Request(`${ORIGIN}/api/customers`, {
        method: "POST",
        headers: adminSession.headers({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          name: "Target Customer",
          email: "target.primary@example.org",
          notes: "Target notes",
        }),
      }),
      testEnv,
      ctx,
    );
    expect(targetRes.status).toBe(201);
    const { customer: target } = (await targetRes.json()) as { customer: { id: string } };

    const sourceRes = await app.fetch(
      new Request(`${ORIGIN}/api/customers`, {
        method: "POST",
        headers: adminSession.headers({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          name: "Source Customer",
          email: "source.old@example.org",
          phone: "+1-555-0200",
          notes: "Source notes",
        }),
      }),
      testEnv,
      ctx,
    );
    expect(sourceRes.status).toBe(201);
    const { customer: source } = (await sourceRes.json()) as { customer: { id: string } };

    // Cross-customer duplicate email collision -> 409 identity_in_use
    const dupIdentRes = await app.fetch(
      new Request(`${ORIGIN}/api/customers/${target.id}/identities`, {
        method: "POST",
        headers: adminSession.headers({ "Content-Type": "application/json" }),
        body: JSON.stringify({ address: "SOURCE.OLD@example.org" }),
      }),
      testEnv,
      ctx,
    );
    expect(dupIdentRes.status).toBe(409);
    const dupErr = (await dupIdentRes.json()) as {
      error: { code: string; details?: { ownerCustomerId?: string } };
    };
    expect(dupErr.error.code).toBe(ERROR_CODES.IDENTITY_IN_USE);
    expect(dupErr.error.details?.ownerCustomerId).toBe(source.id);

    // Add secondary identity to target, rotate it to primary, refuse deleting primary, delete old secondary
    const addSecRes = await app.fetch(
      new Request(`${ORIGIN}/api/customers/${target.id}/identities`, {
        method: "POST",
        headers: adminSession.headers({ "Content-Type": "application/json" }),
        body: JSON.stringify({ address: "target.newprimary@example.org" }),
      }),
      testEnv,
      ctx,
    );
    expect(addSecRes.status).toBe(201);
    const { identity: secIdent } = (await addSecRes.json()) as { identity: { id: string } };

    const rotRes = await app.fetch(
      new Request(`${ORIGIN}/api/customers/${target.id}/identities/${secIdent.id}/primary`, {
        method: "PATCH",
        headers: adminSession.headers(),
      }),
      testEnv,
      ctx,
    );
    expect(rotRes.status).toBe(200);
    const rotBody = (await rotRes.json()) as {
      customer: { email: string };
      identities: Array<{ id: string; isPrimary: boolean }>;
    };
    expect(rotBody.customer.email).toBe("target.newprimary@example.org");
    expect(rotBody.identities.filter((i) => i.isPrimary).map((i) => i.id)).toEqual([secIdent.id]);

    // Deleting primary identity must fail with 409
    const delPrimRes = await app.fetch(
      new Request(`${ORIGIN}/api/customers/${target.id}/identities/${secIdent.id}`, {
        method: "DELETE",
        headers: adminSession.headers(),
      }),
      testEnv,
      ctx,
    );
    expect(delPrimRes.status).toBe(409);

    // Seed ticket + FLE-encrypted CSAT survey owned by `source` customer!
    const srcTicketRes = await app.fetch(
      new Request(`${ORIGIN}/api/tickets`, {
        method: "POST",
        headers: adminSession.headers({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          customerId: source.id,
          inboxId: tenant.inboxAId,
          subject: "Source customer ticket with CSAT",
          status: "resolved",
          sendEmail: false,
        }),
      }),
      testEnv,
      ctx,
    );
    expect(srcTicketRes.status).toBe(201);
    const { ticket: srcTicket } = (await srcTicketRes.json()) as { ticket: TicketRecord };

    const keyring = createKeyring(testEnv);
    const csatId = generateId(ID_PREFIXES.csatSurvey);
    const encCsatComment = await encryptField(
      keyring,
      {
        organizationId: tenant.orgId,
        tableName: "csat_surveys",
        rowId: csatId,
        columnName: "comment",
      },
      "Super helpful support experience!",
    );
    const now = Date.now();
    await env.DB.prepare(
      `INSERT INTO csat_surveys (
         id, organization_id, ticket_id, customer_id, message_id,
         rating, comment, enc_key_version, sent_at, expires_at,
         responded_at, consumed_at, created_at, updated_at
       ) VALUES (?, ?, ?, ?, NULL, 5, ?, ?, ?, ?, ?, ?, ?, ?)`,
    )
      .bind(
        csatId,
        tenant.orgId,
        srcTicket.id,
        source.id,
        encCsatComment,
        keyring.activeKeyId,
        now,
        now + 86_400_000,
        now,
        now,
        now,
        now,
      )
      .run();

    // Agent role CANNOT merge customers -> 403 forbidden
    const agentMergeRes = await app.fetch(
      new Request(`${ORIGIN}/api/customers/${target.id}/merge`, {
        method: "POST",
        headers: agentSession.headers({ "Content-Type": "application/json" }),
        body: JSON.stringify({ sourceCustomerId: source.id }),
      }),
      testEnv,
      ctx,
    );
    expect(agentMergeRes.status).toBe(403);

    // Admin merges `source` into `target` -> MUST preserve csat_surveys & re-parent everything!
    const mergeRes = await app.fetch(
      new Request(`${ORIGIN}/api/customers/${target.id}/merge`, {
        method: "POST",
        headers: adminSession.headers({ "Content-Type": "application/json" }),
        body: JSON.stringify({ sourceCustomerId: source.id }),
      }),
      testEnv,
      ctx,
    );
    expect(mergeRes.status).toBe(200);
    const mergeBody = (await mergeRes.json()) as {
      customer: { id: string; phone: string | null; notes: string | null };
      movedTickets: number;
      movedIdentities: number;
      movedCsatSurveys: number;
    };
    expect(mergeBody.movedTickets).toBe(1);
    expect(mergeBody.movedIdentities).toBe(1);
    expect(mergeBody.movedCsatSurveys).toBe(1);
    expect(mergeBody.customer.phone).toBe("+1-555-0200");
    expect(mergeBody.customer.notes).toContain("Target notes");
    expect(mergeBody.customer.notes).toContain("Source notes");

    // Source customer is deleted
    const deletedSource = await env.DB.prepare("SELECT id FROM customers WHERE id = ?")
      .bind(source.id)
      .first<{ id: string }>();
    expect(deletedSource).toBeNull();

    // CRITICAL: `csat_surveys` row still exists, re-parented to `target.id`, with intact FLE comment!
    const preservedCsat = await env.DB.prepare(
      "SELECT id, customer_id, ticket_id, rating, comment FROM csat_surveys WHERE id = ?",
    )
      .bind(csatId)
      .first<{
        id: string;
        customer_id: string;
        ticket_id: string;
        rating: number;
        comment: string;
      }>();
    expect(preservedCsat).not.toBeNull();
    expect(preservedCsat!.customer_id).toBe(target.id);
    expect(preservedCsat!.ticket_id).toBe(srcTicket.id);
    expect(preservedCsat!.rating).toBe(5);
    const decryptedCsatComment = await decryptField(
      keyring,
      {
        organizationId: tenant.orgId,
        tableName: "csat_surveys",
        rowId: csatId,
        columnName: "comment",
      },
      preservedCsat!.comment,
    );
    expect(decryptedCsatComment).toBe("Super helpful support experience!");

    await flush();
  });

  it("enforces InboxLattice returning 404 (never 403) on out-of-scope tickets, customers, and search for inbox-restricted API keys", async () => {
    const app = makeTestApp();
    const { testEnv } = makeTestEnv();
    const tenant = await seedTenant("inbox-lattice");
    const adminSession = await createSessionHeaders(testEnv, tenant.orgId, tenant.adminId);
    const { ctx, flush } = createWaitUntilCollector();

    // Create ticket A in inboxA and ticket B in inboxB
    const resA = await app.fetch(
      new Request(`${ORIGIN}/api/tickets`, {
        method: "POST",
        headers: adminSession.headers({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          customerEmail: "lattice-cust@example.org",
          inboxId: tenant.inboxAId,
          subject: "VisibleSupportToken ticket in Inbox A",
          status: "open",
          sendEmail: false,
        }),
      }),
      testEnv,
      ctx,
    );
    const { ticket: ticketA } = (await resA.json()) as { ticket: TicketRecord };

    const resB = await app.fetch(
      new Request(`${ORIGIN}/api/tickets`, {
        method: "POST",
        headers: adminSession.headers({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          customerEmail: "lattice-cust@example.org",
          inboxId: tenant.inboxBId,
          subject: "VisibleSupportToken secret ticket in Inbox B",
          status: "open",
          sendEmail: false,
        }),
      }),
      testEnv,
      ctx,
    );
    const { ticket: ticketB } = (await resB.json()) as { ticket: TicketRecord };

    // Issue API key restricted strictly to [inboxAId]
    const { rawKey } = await createApiKeyToken(
      testEnv,
      tenant.orgId,
      tenant.adminId,
      ["tickets:read", "tickets:write", "customers:read", "customers:write"],
      [tenant.inboxAId],
    );
    const bearerHeaders = {
      Authorization: `Bearer ${rawKey}`,
      "Content-Type": "application/json",
    };

    // GET /api/v1/tickets returns ONLY ticketA
    const listRes = await app.fetch(
      new Request(`${ORIGIN}/api/v1/tickets`, { method: "GET", headers: bearerHeaders }),
      testEnv,
      ctx,
    );
    expect(listRes.status).toBe(200);
    const listBody = (await listRes.json()) as { items: TicketRecord[] };
    expect(listBody.items.map((t) => t.id)).toEqual([ticketA.id]);

    // GET /api/v1/tickets/counts counts ONLY inboxA
    const countsRes = await app.fetch(
      new Request(`${ORIGIN}/api/v1/tickets/counts`, { method: "GET", headers: bearerHeaders }),
      testEnv,
      ctx,
    );
    expect(countsRes.status).toBe(200);
    const { counts } = (await countsRes.json()) as { counts: { all: number; open: number } };
    expect(counts.all).toBe(1);
    expect(counts.open).toBe(1);

    // GET /api/v1/search filters out ticketB even though both match VisibleSupportToken!
    const searchRes = await app.fetch(
      new Request(`${ORIGIN}/api/v1/search?q=VisibleSupportToken`, {
        method: "GET",
        headers: bearerHeaders,
      }),
      testEnv,
      ctx,
    );
    expect(searchRes.status).toBe(200);
    const searchBody = (await searchRes.json()) as { items: TicketRecord[]; total: number };
    expect(searchBody.total).toBe(1);
    expect(searchBody.items.map((t) => t.id)).toEqual([ticketA.id]);

    // GET /api/v1/customers/:id filters customer ticket history to ONLY inboxA!
    const custRes = await app.fetch(
      new Request(`${ORIGIN}/api/v1/customers/${ticketA.customerId}`, {
        method: "GET",
        headers: bearerHeaders,
      }),
      testEnv,
      ctx,
    );
    expect(custRes.status).toBe(200);
    const custBody = (await custRes.json()) as { tickets: Array<{ id: string }> };
    expect(custBody.tickets.map((t) => t.id)).toEqual([ticketA.id]);

    // Direct access to out-of-scope ticketB MUST return 404 not_found (NEVER 403!)
    for (const [method, path, body] of [
      ["GET", `/api/v1/tickets/${ticketB.id}`, undefined],
      ["PATCH", `/api/v1/tickets/${ticketB.id}`, JSON.stringify({ priority: "urgent" })],
      ["POST", `/api/v1/tickets/${ticketB.id}/messages`, JSON.stringify({ body: "peek" })],
      [
        "POST",
        `/api/v1/tickets/${ticketB.id}/snooze`,
        JSON.stringify({ until: Date.now() + 60_000 }),
      ],
      [
        "POST",
        "/api/v1/tickets",
        JSON.stringify({
          customerId: ticketA.customerId,
          inboxId: tenant.inboxBId,
          subject: "Unauthorized inbox target",
        }),
      ],
    ] as const) {
      const res = await app.fetch(
        new Request(`${ORIGIN}${path}`, {
          method,
          headers: bearerHeaders,
          ...(body ? { body } : {}),
        }),
        testEnv,
        ctx,
      );
      expect(res.status, `${method} ${path} must return 404 out-of-scope`).toBe(404);
      const err = (await res.json()) as { error: { code: string } };
      expect(err.error.code).toBe(ERROR_CODES.NOT_FOUND);
    }

    await flush();
  });

  it("enforces session-only inbox-scoped attachments (401 on Bearer, R2 SSE-C upload -> download, single-use intent, 404 out-of-scope)", async () => {
    const app = makeTestApp();
    const { testEnv } = makeTestEnv({ R2_SSEC_ENABLED: "true" });
    const tenantA = await seedTenant("att-a");
    const tenantB = await seedTenant("att-b");
    const sessionA = await createSessionHeaders(testEnv, tenantA.orgId, tenantA.adminId);
    const sessionB = await createSessionHeaders(testEnv, tenantB.orgId, tenantB.adminId);
    const { ctx, flush } = createWaitUntilCollector();

    // Create ticket in tenantA inboxA and ticket in tenantA inboxB
    const tARes = await app.fetch(
      new Request(`${ORIGIN}/api/tickets`, {
        method: "POST",
        headers: sessionA.headers({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          customerEmail: "att-cust@example.org",
          inboxId: tenantA.inboxAId,
          subject: "Attachment Ticket A",
          sendEmail: false,
        }),
      }),
      testEnv,
      ctx,
    );
    const { ticket: ticketA } = (await tARes.json()) as { ticket: TicketRecord };

    const tBRes = await app.fetch(
      new Request(`${ORIGIN}/api/tickets`, {
        method: "POST",
        headers: sessionA.headers({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          customerEmail: "att-cust@example.org",
          inboxId: tenantA.inboxBId,
          subject: "Attachment Ticket B",
          sendEmail: false,
        }),
      }),
      testEnv,
      ctx,
    );
    const { ticket: ticketB } = (await tBRes.json()) as { ticket: TicketRecord };

    // 1. Bearer API key MUST be rejected with 401 on ALL attachment endpoints (M8)!
    const { rawKey } = await createApiKeyToken(
      testEnv,
      tenantA.orgId,
      tenantA.adminId,
      ["tickets:read", "tickets:write"],
      null,
    );
    const bearerIntentRes = await app.fetch(
      new Request(`${ORIGIN}/api/attachments/upload-intent`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${rawKey}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          ticketId: ticketA.id,
          filename: "report.pdf",
          contentType: "application/pdf",
          size: 128,
        }),
      }),
      testEnv,
      ctx,
    );
    expect(bearerIntentRes.status).toBe(401);

    // 2. Session-authenticated upload intent -> R2 SSE-C upload -> download
    const payloadText = "PDF-binary-confidential-attachment-content-v1";
    const payloadBytes = new TextEncoder().encode(payloadText);

    const intentRes = await app.fetch(
      new Request(`${ORIGIN}/api/attachments/upload-intent`, {
        method: "POST",
        headers: sessionA.headers({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          ticketId: ticketA.id,
          filename: "invoice-2026.pdf",
          contentType: "application/pdf",
          size: payloadBytes.byteLength,
        }),
      }),
      testEnv,
      ctx,
    );
    expect(intentRes.status).toBe(201);
    const intent = (await intentRes.json()) as {
      intentId: string;
      attachmentId: string;
      uploadToken: string;
      objectKey: string;
    };
    expect(intent.intentId.startsWith(ID_PREFIXES.attachmentUploadIntent)).toBe(true);
    expect(intent.objectKey).toBe(`${tenantA.orgId}/uploads/${intent.attachmentId}`);

    const uploadRes = await app.fetch(
      new Request(`${ORIGIN}/api/attachments/upload/${intent.uploadToken}`, {
        method: "PUT",
        headers: sessionA.headers({
          "Content-Type": "application/pdf",
          "X-Attachment-Filename": "invoice-2026.pdf",
        }),
        body: payloadBytes,
      }),
      testEnv,
      ctx,
    );
    expect(uploadRes.status).toBe(201);
    const { attachment } = (await uploadRes.json()) as {
      attachment: { id: string; checksum: string; encKeyVersion: string; size: number };
    };
    expect(attachment.id).toBe(intent.attachmentId);
    expect(attachment.size).toBe(payloadBytes.byteLength);
    expect(attachment.checksum).toMatch(/^[0-9a-f]{64}$/);
    expect(attachment.encKeyVersion).toBe(createKeyring(testEnv).activeKeyId);

    // Single-use intent enforcement: second upload with same token MUST fail with 409!
    const replayUploadRes = await app.fetch(
      new Request(`${ORIGIN}/api/attachments/upload/${intent.uploadToken}`, {
        method: "PUT",
        headers: sessionA.headers({
          "Content-Type": "application/pdf",
          "X-Attachment-Filename": "invoice-2026.pdf",
        }),
        body: payloadBytes,
      }),
      testEnv,
      ctx,
    );
    expect(replayUploadRes.status).toBe(409);

    // Download via session succeeds with hardened headers & exact bytes (even after key rotation!)
    const rotatedEnv = makeTestEnv({
      ENCRYPTION_KEYS: makeRotatedEncryptionKeys(testEnv.ENCRYPTION_KEYS, "k2"),
      R2_SSEC_ENABLED: "true",
    }).testEnv;
    clearKeyringCache();

    const dlRes = await app.fetch(
      new Request(`${ORIGIN}/api/attachments/${attachment.id}`, {
        method: "GET",
        headers: sessionA.headers(),
      }),
      rotatedEnv,
      ctx,
    );
    expect(dlRes.status).toBe(200);
    expect(dlRes.headers.get("Content-Disposition")).toContain(
      'attachment; filename="invoice-2026.pdf"',
    );
    expect(dlRes.headers.get("X-Content-Type-Options")).toBe("nosniff");
    expect(dlRes.headers.get("Cache-Control")).toBe("private, no-store");
    expect(new TextDecoder().decode(await dlRes.arrayBuffer())).toBe(payloadText);

    // Reject HTML polyglot disguised as application/pdf during upload completion!
    const polyglotIntentRes = await app.fetch(
      new Request(`${ORIGIN}/api/attachments/upload-intent`, {
        method: "POST",
        headers: sessionA.headers({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          ticketId: ticketA.id,
          filename: "sneaky.pdf",
          contentType: "application/pdf",
          size: 32,
        }),
      }),
      rotatedEnv,
      ctx,
    );
    expect(polyglotIntentRes.status).toBe(201);
    const polyIntent = (await polyglotIntentRes.json()) as { uploadToken: string };
    const polyUploadRes = await app.fetch(
      new Request(`${ORIGIN}/api/attachments/upload/${polyIntent.uploadToken}`, {
        method: "PUT",
        headers: sessionA.headers({
          "Content-Type": "application/pdf",
          "X-Attachment-Filename": "sneaky.pdf",
        }),
        body: new TextEncoder().encode("<!DOCTYPE html><script>alert(1)</script>"),
      }),
      rotatedEnv,
      ctx,
    );
    expect(polyUploadRes.status).toBe(400);

    // Bearer token on download MUST return 401!
    const bearerDlRes = await app.fetch(
      new Request(`${ORIGIN}/api/attachments/${attachment.id}`, {
        method: "GET",
        headers: { Authorization: `Bearer ${rawKey}` },
      }),
      rotatedEnv,
      ctx,
    );
    expect(bearerDlRes.status).toBe(401);

    // Cross-tenant session download MUST return 404!
    const crossTenantDlRes = await app.fetch(
      new Request(`${ORIGIN}/api/attachments/${attachment.id}`, {
        method: "GET",
        headers: sessionB.headers(),
      }),
      rotatedEnv,
      ctx,
    );
    expect(crossTenantDlRes.status).toBe(404);

    // Restricted InboxLattice principal scoped ONLY to inboxB MUST get 404 on ticketA's attachment
    // and MUST get 404 creating upload-intent for ticketA (while succeeding for ticketB)!
    const restrictedPrincipal: Principal = {
      authMethod: "session",
      organizationId: tenantA.orgId,
      userId: tenantA.adminId,
      role: "admin" as Role,
      scopes: "session_full",
      inboxes: { kind: "restricted", inboxIds: [tenantA.inboxBId] },
    };
    const rotatedKeyring = createKeyring(rotatedEnv);
    await expect(
      getAttachmentForDownload(
        env.DB,
        env.ATTACHMENTS,
        rotatedKeyring,
        restrictedPrincipal,
        attachment.id,
      ),
    ).rejects.toBeInstanceOf(NotFoundError);

    await expect(
      createUploadIntent(env.DB, rotatedKeyring, restrictedPrincipal, {
        ticketId: ticketA.id,
        filename: "out-of-scope.pdf",
        contentType: "application/pdf",
        size: 16,
      }),
    ).rejects.toBeInstanceOf(NotFoundError);

    // Allowed inboxB succeeds for restrictedPrincipal
    const allowedIntent = await createUploadIntent(env.DB, rotatedKeyring, restrictedPrincipal, {
      ticketId: ticketB.id,
      filename: "in-scope.pdf",
      contentType: "application/pdf",
      size: 16,
    });
    expect(allowedIntent.intentId.startsWith(ID_PREFIXES.attachmentUploadIntent)).toBe(true);

    // Claiming attachment onto a message works atomically
    const msgWithAttRes = await app.fetch(
      new Request(`${ORIGIN}/api/tickets/${ticketA.id}/messages`, {
        method: "POST",
        headers: sessionA.headers({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          body: "Please see attached invoice.",
          attachmentIds: [attachment.id],
          sendEmail: false,
        }),
      }),
      rotatedEnv,
      ctx,
    );
    expect(msgWithAttRes.status).toBe(201);
    const claimedAtt = await env.DB.prepare("SELECT message_id FROM attachments WHERE id = ?")
      .bind(attachment.id)
      .first<{ message_id: string | null }>();
    expect(claimedAtt!.message_id).not.toBeNull();

    // Clean up R2 object
    await env.ATTACHMENTS.delete(intent.objectKey);
    await flush();
  });

  it("Review Gate #3 Regressions (M2, M8, M9, M10, M12): InboxLattice leak closure, SSE-C toggle read & NUL-SVG block, concurrent reply safety & disabled inbox 422, deferred CSAT, and OUTBOUND_REPLY_TOKEN=disabled", async () => {
    const app = makeTestApp();
    const { testEnv } = makeTestEnv({ R2_SSEC_ENABLED: "true" });
    const tenant = await seedTenant("rg3-reg");
    const adminSession = await createSessionHeaders(testEnv, tenant.orgId, tenant.adminId);
    const { ctx, flush } = createWaitUntilCollector();

    // --- M2: Restricted API key cannot harvest invisible ownerCustomerId or create tickets on invisible customer ---
    const invisibleTicketRes = await app.fetch(
      new Request(`${ORIGIN}/api/tickets`, {
        method: "POST",
        headers: adminSession.headers({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          customerEmail: "invisible.vip@example.org",
          customerName: "Invisible VIP",
          inboxId: tenant.inboxBId,
          subject: "StarvationWord high rank alpha",
          status: "open",
          sendEmail: false,
        }),
      }),
      testEnv,
      ctx,
    );
    expect(invisibleTicketRes.status).toBe(201);
    const { ticket: invisTicket } = (await invisibleTicketRes.json()) as { ticket: TicketRecord };

    // Add 2 more out-of-scope inboxB tickets matching StarvationWord + 1 in-scope inboxA ticket
    for (let i = 0; i < 2; i++) {
      const r = await app.fetch(
        new Request(`${ORIGIN}/api/tickets`, {
          method: "POST",
          headers: adminSession.headers({ "Content-Type": "application/json" }),
          body: JSON.stringify({
            customerId: invisTicket.customerId,
            inboxId: tenant.inboxBId,
            subject: `StarvationWord StarvationWord extra ${i}`,
            status: "open",
            sendEmail: false,
          }),
        }),
        testEnv,
        ctx,
      );
      expect(r.status).toBe(201);
    }

    const visibleTicketRes = await app.fetch(
      new Request(`${ORIGIN}/api/tickets`, {
        method: "POST",
        headers: adminSession.headers({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          customerEmail: "visible.cust@example.org",
          customerName: "Visible Cust",
          inboxId: tenant.inboxAId,
          subject: "StarvationWord visible ticket in inbox A",
          status: "open",
          sendEmail: false,
        }),
      }),
      testEnv,
      ctx,
    );
    expect(visibleTicketRes.status).toBe(201);
    const { ticket: visTicket } = (await visibleTicketRes.json()) as { ticket: TicketRecord };

    const { rawKey: restrictedKey } = await createApiKeyToken(
      testEnv,
      tenant.orgId,
      tenant.adminId,
      ["tickets:read", "tickets:write", "customers:read", "customers:write"],
      [tenant.inboxAId],
    );
    const restrictedHeaders = {
      Authorization: `Bearer ${restrictedKey}`,
      "Content-Type": "application/json",
    };

    // 1. Creating a customer never reveals that an email belongs to an owner outside the caller's
    //    InboxLattice: a restricted key is refused before the address is looked up.
    const leakProbeRes = await app.fetch(
      new Request(`${ORIGIN}/api/v1/customers`, {
        method: "POST",
        headers: restrictedHeaders,
        body: JSON.stringify({ name: "Probe", email: "invisible.vip@example.org" }),
      }),
      testEnv,
      ctx,
    );
    expect(leakProbeRes.status).toBe(403);
    const leakProbeBody = (await leakProbeRes.json()) as {
      error: { code: string; details?: { ownerCustomerId?: string } };
    };
    expect(leakProbeBody.error.code).toBe(ERROR_CODES.FORBIDDEN);
    expect(leakProbeBody.error.details?.ownerCustomerId).toBeUndefined();

    // 2. Creating a ticket on an invisible customerId OR invisible customerEmail MUST return 404!
    const attachByIdRes = await app.fetch(
      new Request(`${ORIGIN}/api/v1/tickets`, {
        method: "POST",
        headers: restrictedHeaders,
        body: JSON.stringify({
          customerId: invisTicket.customerId,
          inboxId: tenant.inboxAId,
          subject: "Attempt to attach invisible customer by ID",
          sendEmail: false,
        }),
      }),
      testEnv,
      ctx,
    );
    expect(attachByIdRes.status).toBe(404);

    const attachByEmailRes = await app.fetch(
      new Request(`${ORIGIN}/api/v1/tickets`, {
        method: "POST",
        headers: restrictedHeaders,
        body: JSON.stringify({
          customerEmail: "invisible.vip@example.org",
          inboxId: tenant.inboxAId,
          subject: "Attempt to attach invisible customer by email",
          sendEmail: false,
        }),
      }),
      testEnv,
      ctx,
    );
    expect(attachByEmailRes.status).toBe(404);

    // 3. FTS5 search with limit=1 MUST NOT be starved by higher-scoring out-of-scope inboxB rows!
    const nonStarvedSearch = await app.fetch(
      new Request(`${ORIGIN}/api/v1/search?q=StarvationWord&limit=1`, {
        method: "GET",
        headers: restrictedHeaders,
      }),
      testEnv,
      ctx,
    );
    expect(nonStarvedSearch.status).toBe(200);
    const nonStarvedBody = (await nonStarvedSearch.json()) as { items: TicketRecord[] };
    expect(nonStarvedBody.items.map((t) => t.id)).toEqual([visTicket.id]);

    // --- M8: Toggling R2_SSEC_ENABLED=false MUST still decrypt previously SSE-C encrypted attachment + block NUL-prefixed <svg> ---
    const ssecPayload = new TextEncoder().encode("sse-c-must-survive-toggle-off");
    const ssecIntentRes = await app.fetch(
      new Request(`${ORIGIN}/api/attachments/upload-intent`, {
        method: "POST",
        headers: adminSession.headers({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          ticketId: visTicket.id,
          filename: "encrypted.bin",
          contentType: "application/octet-stream",
          size: ssecPayload.byteLength,
        }),
      }),
      testEnv,
      ctx,
    );
    expect(ssecIntentRes.status).toBe(201);
    const ssecIntent = (await ssecIntentRes.json()) as {
      attachmentId: string;
      uploadToken: string;
      objectKey: string;
    };

    const ssecPutRes = await app.fetch(
      new Request(`${ORIGIN}/api/attachments/upload/${ssecIntent.uploadToken}`, {
        method: "PUT",
        headers: adminSession.headers({
          "Content-Type": "application/octet-stream",
          "X-Attachment-Filename": "encrypted.bin",
        }),
        body: ssecPayload,
      }),
      testEnv,
      ctx,
    );
    expect(ssecPutRes.status).toBe(201);

    // Toggle R2_SSEC_ENABLED="false" — download MUST still use row.enc_key_version & succeed!
    const { testEnv: ssecOffEnv } = makeTestEnv({ R2_SSEC_ENABLED: "false" });
    const ssecDownloadRes = await app.fetch(
      new Request(`${ORIGIN}/api/attachments/${ssecIntent.attachmentId}`, {
        method: "GET",
        headers: adminSession.headers(),
      }),
      ssecOffEnv,
      ctx,
    );
    expect(ssecDownloadRes.status).toBe(200);
    expect(new TextDecoder().decode(await ssecDownloadRes.arrayBuffer())).toBe(
      "sse-c-must-survive-toggle-off",
    );
    await env.ATTACHMENTS.delete(ssecIntent.objectKey);

    // NUL-prefixed `<svg>` MUST be rejected with 400!
    const nulSvgIntentRes = await app.fetch(
      new Request(`${ORIGIN}/api/attachments/upload-intent`, {
        method: "POST",
        headers: adminSession.headers({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          ticketId: visTicket.id,
          filename: "masked.bin",
          contentType: "application/octet-stream",
          size: 32,
        }),
      }),
      testEnv,
      ctx,
    );
    expect(nulSvgIntentRes.status).toBe(201);
    const nulSvgIntent = (await nulSvgIntentRes.json()) as { uploadToken: string };
    const nulSvgBytes = new Uint8Array([
      0x00,
      0x00,
      ...new TextEncoder().encode("<svg onload=alert(1)></svg>"),
    ]);
    const nulSvgPutRes = await app.fetch(
      new Request(`${ORIGIN}/api/attachments/upload/${nulSvgIntent.uploadToken}`, {
        method: "PUT",
        headers: adminSession.headers({
          "Content-Type": "application/octet-stream",
          "X-Attachment-Filename": "masked.bin",
        }),
        body: nulSvgBytes,
      }),
      testEnv,
      ctx,
    );
    expect(nulSvgPutRes.status).toBe(400);

    // --- M9: Concurrent subject edit survives agent reply + stale explicit version 409 + disabled inbox 422 ---
    const [patchConcurRes, replyConcurRes] = await Promise.all([
      app.fetch(
        new Request(`${ORIGIN}/api/tickets/${visTicket.id}`, {
          method: "PATCH",
          headers: adminSession.headers({ "Content-Type": "application/json" }),
          body: JSON.stringify({
            subject: "Concurrently Renamed Subject M9",
            version: visTicket.version,
          }),
        }),
        testEnv,
        ctx,
      ),
      app.fetch(
        new Request(`${ORIGIN}/api/tickets/${visTicket.id}/messages`, {
          method: "POST",
          headers: adminSession.headers({ "Content-Type": "application/json" }),
          body: JSON.stringify({
            kind: "message",
            bodyFormat: "plain",
            body: "Agent concurrent reply M9",
          }),
        }),
        testEnv,
        ctx,
      ),
    ]);
    expect(patchConcurRes.status).toBe(200);
    expect(replyConcurRes.status).toBe(201);

    const afterConcurRes = await app.fetch(
      new Request(`${ORIGIN}/api/tickets/${visTicket.id}`, {
        method: "GET",
        headers: adminSession.headers(),
      }),
      testEnv,
      ctx,
    );
    expect(afterConcurRes.status).toBe(200);
    const afterConcur = (await afterConcurRes.json()) as {
      ticket: TicketRecord;
      messages: Array<{ bodyText: string }>;
    };
    // Concurrent subject edit MUST survive!
    expect(afterConcur.ticket.subject).toBe("Concurrently Renamed Subject M9");
    expect(afterConcur.messages.some((m) => m.bodyText === "Agent concurrent reply M9")).toBe(true);

    // Explicit stale version on reply MUST return 409 ticket_version_conflict
    const staleReplyRes = await app.fetch(
      new Request(`${ORIGIN}/api/tickets/${visTicket.id}/messages`, {
        method: "POST",
        headers: adminSession.headers({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          kind: "message",
          body: "Should fail stale version",
          version: 1,
        }),
      }),
      testEnv,
      ctx,
    );
    expect(staleReplyRes.status).toBe(409);

    // --- M10 & M12: No premature CSAT `sent_at` on resolve + `OUTBOUND_REPLY_TOKEN=disabled` omits plus-address ---
    await env.DB.prepare(
      `INSERT INTO organization_settings (organization_id, key, value, updated_by_user_id, updated_at)
       VALUES (?, 'satisfaction', '{"enabled":true}', ?, ?)`,
    )
      .bind(tenant.orgId, tenant.adminId, Date.now())
      .run();

    // Resolve via PATCH (no email sent) -> MUST NOT stamp any csat_surveys row!
    const resolvePatchRes = await app.fetch(
      new Request(`${ORIGIN}/api/tickets/${invisTicket.id}`, {
        method: "PATCH",
        headers: adminSession.headers({ "Content-Type": "application/json" }),
        body: JSON.stringify({ status: "resolved", version: invisTicket.version }),
      }),
      testEnv,
      ctx,
    );
    expect(resolvePatchRes.status).toBe(200);
    const prematureCsatAfterPatch = await env.DB.prepare(
      "SELECT COUNT(*) AS cnt FROM csat_surveys WHERE ticket_id = ?",
    )
      .bind(invisTicket.id)
      .first<{ cnt: number }>();
    expect(prematureCsatAfterPatch!.cnt).toBe(0);

    // Resolve via public reply with OUTBOUND_REPLY_TOKEN="disabled":
    // - zero premature csat_surveys row stamped yet
    // - envelope has CSAT prompt flag AND omits signed `+t...` replyTo!
    const { testEnv: noReplyTokenEnv } = makeTestEnv({ OUTBOUND_REPLY_TOKEN: "disabled" });
    const resolveReplyRes = await app.fetch(
      new Request(`${ORIGIN}/api/tickets/${visTicket.id}/messages`, {
        method: "POST",
        headers: adminSession.headers({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          kind: "message",
          body: "Resolving your issue now!",
          status: "resolved",
        }),
      }),
      noReplyTokenEnv,
      ctx,
    );
    expect(resolveReplyRes.status).toBe(201);
    const resolveReplyBody = (await resolveReplyRes.json()) as { message: { id: string } };

    const prematureCsatAfterReply = await env.DB.prepare(
      "SELECT COUNT(*) AS cnt FROM csat_surveys WHERE ticket_id = ?",
    )
      .bind(visTicket.id)
      .first<{ cnt: number }>();
    expect(prematureCsatAfterReply!.cnt).toBe(0);

    const resolveJob = await env.DB.prepare(
      "SELECT id, envelope FROM outbound_mail_jobs WHERE message_id = ?",
    )
      .bind(resolveReplyBody.message.id)
      .first<{ id: string; envelope: string }>();
    expect(resolveJob).not.toBeNull();
    const decryptedResolveEnv = JSON.parse(
      await decryptField(
        createKeyring(noReplyTokenEnv),
        {
          organizationId: tenant.orgId,
          tableName: "outbound_mail_jobs",
          rowId: resolveJob!.id,
          columnName: "envelope",
        },
        resolveJob!.envelope,
      ),
    ) as { replyTo?: string | null; wantsCsat?: boolean; includeCsatPrompt?: boolean };
    expect(decryptedResolveEnv.replyTo ?? null).toBeNull();
    expect(decryptedResolveEnv.includeCsatPrompt).toBe(true);

    // Disabled inbox MUST reject public agent reply with 422 while allowing internal_note!
    await env.DB.prepare("UPDATE inboxes SET disabled_at = ? WHERE id = ?")
      .bind(Date.now(), tenant.inboxAId)
      .run();
    const disabledInboxReplyRes = await app.fetch(
      new Request(`${ORIGIN}/api/tickets/${visTicket.id}/messages`, {
        method: "POST",
        headers: adminSession.headers({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          kind: "message",
          body: "Should fail because inbox is disabled",
        }),
      }),
      testEnv,
      ctx,
    );
    expect(disabledInboxReplyRes.status).toBe(422);

    const disabledInboxNoteRes = await app.fetch(
      new Request(`${ORIGIN}/api/tickets/${visTicket.id}/messages`, {
        method: "POST",
        headers: adminSession.headers({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          kind: "internal_note",
          body: "Internal notes still work on disabled inbox",
        }),
      }),
      testEnv,
      ctx,
    );
    expect(disabledInboxNoteRes.status).toBe(201);

    await flush();
  });
});
