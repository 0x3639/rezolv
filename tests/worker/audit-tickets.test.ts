// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { env } from "cloudflare:test";
import { afterEach, beforeAll, describe, expect, it } from "vitest";
import journal from "../../drizzle/migrations/meta/_journal.json";
import {
  clearKeyringCache,
  createKeyring,
  encryptField,
  generateApiKey,
  generateCsrfToken,
  generateSessionToken,
  hashApiKey,
  hashCsrfToken,
  hashSessionToken,
} from "../../src/crypto";
import { processMaintenanceTask, type MaintenanceTaskRow } from "../../src/cron/maintenance";
import { enableForeignKeys } from "../../src/db/client";
import type { Env } from "../../src/env";
import {
  clearNegativeAuthCache,
  CSRF_COOKIE_HOST,
  requireDualAuth,
  requireSessionAuth,
  SESSION_COOKIE_HOST,
} from "../../src/middleware";
import { refreshTicketSearchDocument, type TicketRecord } from "../../src/repos";
import { createCustomersRoutes } from "../../src/routes/customers";
import { createMcpRoutes } from "../../src/routes/mcp";
import { createSearchRoutes } from "../../src/routes/search";
import { createTagsRoutes } from "../../src/routes/tags";
import { createTicketsRoutes } from "../../src/routes/tickets";
import { generateId, ID_PREFIXES } from "../../src/shared/ids";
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
        app.route("/api/customers", createCustomersRoutes(requireSessionAuth));
        app.route("/api/tickets", createTicketsRoutes(requireSessionAuth));
        app.route("/api/tags", createTagsRoutes(requireSessionAuth));
        app.route("/api/search", createSearchRoutes(requireSessionAuth));
        app.route("/api/v1/tickets", createTicketsRoutes(requireDualAuth));
        app.route("/api/mcp", createMcpRoutes());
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

interface Harness {
  readonly testEnv: Env;
  readonly tenant: TenantFixture;
  readonly call: <T = Record<string, unknown>>(
    method: string,
    path: string,
    body?: unknown,
    envOverride?: Env,
  ) => Promise<{ readonly status: number; readonly json: T }>;
  readonly flush: () => Promise<void>;
  readonly app: ReturnType<typeof makeTestApp>;
}

async function makeHarness(suffix: string, overrides: Partial<Env> = {}): Promise<Harness> {
  const app = makeTestApp();
  const { testEnv } = makeTestEnv(overrides);
  const tenant = await seedTenant(suffix);
  const session = await createSessionHeaders(testEnv, tenant.orgId, tenant.adminId);
  const { ctx, flush } = createWaitUntilCollector();
  return {
    testEnv,
    tenant,
    flush,
    app,
    call: async <T>(method: string, path: string, body?: unknown, envOverride?: Env) => {
      const res = await app.fetch(
        new Request(`${ORIGIN}${path}`, {
          method,
          headers: session.headers(
            body === undefined ? {} : { "Content-Type": "application/json" },
          ),
          ...(body === undefined ? {} : { body: JSON.stringify(body) }),
        }),
        envOverride ?? testEnv,
        ctx,
      );
      return { status: res.status, json: (await res.json()) as T };
    },
  };
}

async function newTicket(
  h: Harness,
  body: Record<string, unknown>,
): Promise<{ readonly ticket: TicketRecord }> {
  const res = await h.call<{ ticket: TicketRecord }>("POST", "/api/tickets", {
    customerEmail: "cust@example.org",
    inboxId: h.tenant.inboxAId,
    subject: "Audit ticket",
    status: "open",
    sendEmail: false,
    ...body,
  });
  expect(res.status).toBe(201);
  return res.json;
}

async function insertCustomerMessages(
  h: Harness,
  ticketId: string,
  bodies: readonly string[],
  startMs: number,
): Promise<string[]> {
  const keyring = createKeyring(h.testEnv);
  const ids: string[] = [];
  const stmts: D1PreparedStatement[] = [];
  for (let i = 0; i < bodies.length; i++) {
    const id = generateId(ID_PREFIXES.message);
    ids.push(id);
    const enc = await encryptField(
      keyring,
      {
        organizationId: h.tenant.orgId,
        tableName: "messages",
        rowId: id,
        columnName: "body_text",
      },
      bodies[i]!,
    );
    stmts.push(
      env.DB.prepare(
        `INSERT INTO messages (
           id, organization_id, ticket_id, author_type, kind, body_format, body_text,
           normalized_search, enc_key_version, delivery_status, created_at
         ) VALUES (?, ?, ?, 'customer', 'message', 'plain', ?, '', ?, 'received', ?)`,
      ).bind(id, h.tenant.orgId, ticketId, enc, keyring.activeKeyId, startMs + i),
    );
  }
  for (let i = 0; i < stmts.length; i += 50) {
    await env.DB.batch(stmts.slice(i, i + 50));
  }
  return ids;
}

async function searchIds(h: Harness, q: string): Promise<string[]> {
  const res = await h.call<{ items: { id: string }[] }>(
    "GET",
    `/api/search?q=${encodeURIComponent(q)}`,
  );
  expect(res.status).toBe(200);
  return res.json.items.map((t) => t.id);
}

describe("Audit: tickets, customers, search, tags", () => {
  beforeAll(async () => {
    await applyAllMigrations(env.DB);
  });

  afterEach(() => {
    clearNegativeAuthCache();
    clearKeyringCache();
  });

  it("T1 ticket detail includes the newest message on threads longer than 200 messages", async () => {
    const h = await makeHarness("aud-long-thread");
    const { ticket } = await newTicket(h, { body: "first" });
    await insertCustomerMessages(
      h,
      ticket.id,
      Array.from({ length: 200 }, (_, i) => `filler ${i}`),
      Date.now() + 1,
    );
    // Real clock has to be past the fillers so the agent reply is the newest row.
    await new Promise((r) => setTimeout(r, 300));

    const sent = await h.call<{ message: { id: string } }>(
      "POST",
      `/api/tickets/${ticket.id}/messages`,
      { body: "the newest reply", sendEmail: false },
    );
    expect(sent.status).toBe(201);

    const detail = await h.call<{ messages: { id: string }[] }>("GET", `/api/tickets/${ticket.id}`);
    expect(detail.json.messages.map((m) => m.id)).toContain(sent.json.message.id);
  });

  it("T1 ?before= pages back through the older messages", async () => {
    const h = await makeHarness("aud-message-pages");
    const { ticket } = await newTicket(h, {});
    // Equal timestamps: the page boundary has to fall back to the message id.
    const ids = (
      await insertCustomerMessages(
        h,
        ticket.id,
        Array.from({ length: 205 }, (_, i) => `filler ${i}`),
        Date.now(),
      )
    ).sort();
    await env.DB.prepare("UPDATE messages SET created_at = ? WHERE ticket_id = ?")
      .bind(h.tenant.now, ticket.id)
      .run();

    const path = `/api/tickets/${ticket.id}`;
    const newest = await h.call<{ messages: { id: string }[] }>("GET", path);
    expect(newest.json.messages.map((m) => m.id)).toEqual(ids.slice(5));
    const older = await h.call<{ messages: { id: string }[] }>("GET", `${path}?before=${ids[5]}`);
    expect(older.json.messages.map((m) => m.id)).toEqual(ids.slice(0, 5));
  });

  it("T2 replaying a clientMessageId with the original version returns 200 duplicate, not 409", async () => {
    const h = await makeHarness("aud-replay");
    const { ticket } = await newTicket(h, {});
    const payload = {
      body: "exactly once please",
      sendEmail: false,
      clientMessageId: "replay-key-0001",
      version: ticket.version,
    };
    const first = await h.call("POST", `/api/tickets/${ticket.id}/messages`, payload);
    expect(first.status).toBe(201);
    const replay = await h.call<{ duplicate?: boolean }>(
      "POST",
      `/api/tickets/${ticket.id}/messages`,
      payload,
    );
    expect(replay.status).toBe(200);
    expect(replay.json.duplicate).toBe(true);
  });

  it("T3 replying with status resolved on a snoozed ticket clears the snooze like PATCH does", async () => {
    const h = await makeHarness("aud-snooze-resolve");
    const { ticket } = await newTicket(h, {});
    const snoozed = await h.call("POST", `/api/tickets/${ticket.id}/snooze`, {
      until: Date.now() + 86_400_000,
    });
    expect(snoozed.status).toBe(200);
    const reply = await h.call<{ ticket: TicketRecord }>(
      "POST",
      `/api/tickets/${ticket.id}/messages`,
      { body: "All done", status: "resolved", sendEmail: false },
    );
    expect(reply.status).toBe(201);
    expect(reply.json.ticket.status).toBe("resolved");
    const counts = await h.call<{ counts: Record<string, number> }>("GET", "/api/tickets/counts");
    expect(counts.json.counts.resolved).toBe(1);
    expect(counts.json.counts.snoozed).toBe(0);
    expect(reply.json.ticket.snoozedUntil).toBeNull();
  });

  it("T4 a tag added by an automation on ticket creation is searchable", async () => {
    const h = await makeHarness("aud-auto-tag");
    await env.DB.prepare(
      `INSERT INTO automation_rules (id, organization_id, name, enabled, position, conditions, actions, created_at, updated_at)
       VALUES (?, ?, 'Tag outages', 1, 1, ?, ?, ?, ?)`,
    )
      .bind(
        generateId(ID_PREFIXES.automationRule),
        h.tenant.orgId,
        JSON.stringify([{ type: "subject_contains", value: "outage" }]),
        JSON.stringify([{ type: "add_tag", value: "sevzero" }]),
        h.tenant.now,
        h.tenant.now,
      )
      .run();
    const { ticket } = await newTicket(h, { subject: "Total outage" });
    const detail = await h.call<{ tags: { name: string }[] }>("GET", `/api/tickets/${ticket.id}`);
    expect(detail.json.tags.map((t) => t.name)).toEqual(["sevzero"]);
    expect(await searchIds(h, "sevzero")).toEqual([ticket.id]);
  });

  it("T7 plaintext_fts ticket search supports prefixes (Spec 02 §3.5)", async () => {
    const h = await makeHarness("aud-prefix", { SEARCH_ENCRYPTION_MODE: "plaintext_fts" });
    const { ticket } = await newTicket(h, { subject: "Invoice discrepancy" });
    expect(await searchIds(h, "invoice")).toEqual([ticket.id]);
    expect(await searchIds(h, "invoi")).toEqual([ticket.id]);
  });

  it("T8 a ticket opened with an internal note does not expose the note via MCP previews", async () => {
    const h = await makeHarness("aud-note-leak");
    const { ticket } = await newTicket(h, {
      subject: "Quasar refund",
      body: "INTERNAL suspected fraud",
      kind: "internal_note",
    });
    const { rawKey } = await createApiKeyToken(
      h.testEnv,
      h.tenant.orgId,
      h.tenant.adminId,
      ["mcp:read", "tickets:read"],
      null,
    );
    const res = await h.app.fetch(
      new Request(`${ORIGIN}/api/mcp`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${rawKey}` },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "tools/call",
          params: { name: "search_tickets", arguments: { query: `#${ticket.number}` } },
        }),
      }),
      h.testEnv,
      createWaitUntilCollector().ctx,
    );
    const text = await res.text();
    expect(text).toContain(ticket.id);
    expect(text).not.toContain("suspected fraud");
  });

  it("T9 a failure while queueing outbound mail never leaves a reply that can no longer be sent", async () => {
    const h = await makeHarness("aud-atomic-reply");
    const { ticket } = await newTicket(h, {});
    let armed = false;
    let failures = 0;
    const flakyDb = {
      prepare: (sql: string) => {
        if (failures === 0 && sql.includes("INSERT INTO outbound_mail_jobs")) {
          armed = true;
        }
        return env.DB.prepare(sql);
      },
      batch: async (stmts: D1PreparedStatement[]) => {
        if (armed) {
          armed = false;
          failures += 1;
          throw new Error("D1_ERROR: simulated transient failure");
        }
        return env.DB.batch(stmts);
      },
    } as unknown as D1Database;
    const payload = { body: "Your refund is on its way", clientMessageId: "atomic-key-0001" };

    const first = await h.call("POST", `/api/tickets/${ticket.id}/messages`, payload, {
      ...h.testEnv,
      DB: flakyDb,
    });
    expect(failures).toBe(1);
    expect(first.status).toBe(500);

    const retry = await h.call("POST", `/api/tickets/${ticket.id}/messages`, payload);
    expect([200, 201]).toContain(retry.status);
    const jobs = await env.DB.prepare(
      "SELECT COUNT(*) AS cnt FROM outbound_mail_jobs WHERE organization_id = ?",
    )
      .bind(h.tenant.orgId)
      .first<{ cnt: number }>();
    expect(jobs!.cnt).toBe(1);
  });

  it("T11 the message preview never ends in a broken emoji", async () => {
    const h = await makeHarness("aud-preview-emoji");
    const { ticket } = await newTicket(h, { body: `${"a".repeat(159)}😀 tail` });
    expect(ticket.lastMessagePreview).toMatch(/^a{159}/);
    // Neither replaced nor cut in half.
    expect(ticket.lastMessagePreview).not.toMatch(/\uFFFD|\p{Surrogate}/u);
  });

  it("T12 the org search sweep keeps message words for every ticket it rebuilds", async () => {
    const h = await makeHarness("aud-sweep");
    const { ticket: busyA } = await newTicket(h, { subject: "Busy A" });
    const { ticket: busyB } = await newTicket(h, { subject: "Busy B" });
    const { ticket: busyC } = await newTicket(h, { subject: "Busy C" });
    const filler = Array.from({ length: 150 }, (_, i) => `filler ${i}`);
    for (const [t, word] of [
      [busyA, "needlea"],
      [busyB, "needleb"],
      [busyC, "needlec"],
    ] as const) {
      await insertCustomerMessages(h, t.id, filler, Date.now() - 100_000);
      const res = await h.call("POST", `/api/tickets/${t.id}/messages`, {
        body: `contains ${word}`,
        sendEmail: false,
      });
      expect(res.status).toBe(201);
    }
    const before = [
      await searchIds(h, "needlea"),
      await searchIds(h, "needleb"),
      await searchIds(h, "needlec"),
    ];
    expect(before).toEqual([[busyA.id], [busyB.id], [busyC.id]]);

    const task: MaintenanceTaskRow = {
      id: generateId(ID_PREFIXES.maintenanceTask),
      kind: "search",
      organization_id: h.tenant.orgId,
      customer_id: null,
      cursor: null,
      generation: 1,
      attempts: 0,
    };
    await processMaintenanceTask(
      h.testEnv,
      env.DB,
      env.ATTACHMENTS,
      createKeyring(h.testEnv),
      task,
    );
    const after = [
      await searchIds(h, "needlea"),
      await searchIds(h, "needleb"),
      await searchIds(h, "needlec"),
    ];
    expect(after).toEqual(before);
  });

  it("T13 a long reply does not evict the customer's original words from search", async () => {
    const h = await makeHarness("aud-evict");
    const { ticket } = await newTicket(h, { subject: "Help", body: "my zebracorn is broken" });
    expect(await searchIds(h, "zebracorn")).toEqual([ticket.id]);
    const longReply = Array.from({ length: 260 }, (_, i) => `word${i}x`).join(" ");
    const res = await h.call("POST", `/api/tickets/${ticket.id}/messages`, {
      body: longReply,
      sendEmail: false,
    });
    expect(res.status).toBe(201);
    expect(await searchIds(h, "zebracorn")).toEqual([ticket.id]);
  });

  it("names the customer on list and search items", async () => {
    const h = await makeHarness("aud-customer-name");
    const { ticket } = await newTicket(h, { customerName: "Ada Lovelace", subject: "Engine" });
    for (const path of ["/api/tickets", "/api/search?q=engine"]) {
      const res = await h.call<{ items: { id: string; customerName: string | null }[] }>(
        "GET",
        path,
      );
      expect(res.json.items).toMatchObject([{ id: ticket.id, customerName: "Ada Lovelace" }]);
    }
  });

  it("gives tickets created at the same time distinct numbers", async () => {
    const h = await makeHarness("aud-parallel-create");
    await newTicket(h, {});
    const created = await Promise.all(
      Array.from({ length: 6 }, (_, i) => newTicket(h, { subject: `Parallel ${i}` })),
    );
    expect(created.map(({ ticket }) => ticket.number).sort()).toEqual([
      1002, 1003, 1004, 1005, 1006, 1007,
    ]);
    const org = await env.DB.prepare(
      "SELECT next_ticket_number AS n FROM organizations WHERE id = ?",
    )
      .bind(h.tenant.orgId)
      .first<{ n: number }>();
    expect(org?.n).toBe(1008);
  });

  it("saves and mails a reply submitted twice at once only once", async () => {
    const h = await makeHarness("aud-parallel-reply");
    const { ticket } = await newTicket(h, {});
    const replies = await Promise.all(
      Array.from({ length: 3 }, () =>
        h.call<{ message: { id: string } }>("POST", `/api/tickets/${ticket.id}/messages`, {
          body: "once",
          clientMessageId: "parallel-key-1",
        }),
      ),
    );
    expect(replies.map((r) => r.status).sort()).toEqual([200, 200, 201]);
    expect(new Set(replies.map((r) => r.json.message.id)).size).toBe(1);
    const stored = await env.DB.prepare(
      `SELECT (SELECT COUNT(*) FROM messages WHERE ticket_id = ?1) AS messages,
              (SELECT COUNT(*) FROM outbound_mail_jobs WHERE organization_id = ?2) AS jobs,
              (SELECT message_count FROM tickets WHERE id = ?1) AS counted`,
    )
      .bind(ticket.id, h.tenant.orgId)
      .first();
    expect(stored).toEqual({ messages: 1, jobs: 1, counted: 1 });
  });

  it("adding a tag the ticket already has changes and logs nothing", async () => {
    const h = await makeHarness("aud-tag-twice");
    const { ticket } = await newTicket(h, {});
    const add = () =>
      h.call<{ tag: { id: string } }>("POST", `/api/tickets/${ticket.id}/tags`, { name: "vip" });
    const first = await add();
    const again = await add();
    expect(again.status).toBe(first.status);
    expect(again.json.tag).toEqual(first.json.tag);
    const logged = await env.DB.prepare(
      "SELECT COUNT(*) AS n FROM activity_logs WHERE ticket_id = ? AND event_type = 'ticket.tag_added'",
    )
      .bind(ticket.id)
      .first<{ n: number }>();
    expect(logged?.n).toBe(1);
  });

  it("plaintext_fts indexes a batch of documents larger than one D1 string", async () => {
    const h = await makeHarness("aud-fts-large", { SEARCH_ENCRYPTION_MODE: "plaintext_fts" });
    // 64 CJK characters per word: 250 words take 48 KB, and a document up to 384 KB.
    const word = (n: number) => String.fromCodePoint(0x4e00 + n).padEnd(64, "\u6f22");
    const body = (from: number) =>
      Array.from({ length: 250 }, (_, i) => word(from * 250 + i)).join(" ");
    const ids: string[] = [];
    for (let t = 0; t < 8; t++) {
      const { ticket } = await newTicket(h, { subject: `Large ${t}` });
      ids.push(ticket.id);
      await insertCustomerMessages(
        h,
        ticket.id,
        Array.from({ length: 8 }, (_, i) => body(i)),
        Date.now(),
      );
    }
    // Local D1 accepts longer strings than the 2,000,000 bytes that the real one allows.
    let longest = 0;
    const measuring = {
      batch: (statements: D1PreparedStatement[]) => env.DB.batch(statements),
      prepare: (sql: string) => {
        const statement = env.DB.prepare(sql);
        return {
          bind: (...values: unknown[]) => {
            for (const value of values) {
              longest = Math.max(longest, new TextEncoder().encode(String(value)).byteLength);
            }
            return statement.bind(...values);
          },
        };
      },
    } as unknown as D1Database;
    await refreshTicketSearchDocument(
      measuring,
      createKeyring(h.testEnv),
      h.testEnv,
      h.tenant.orgId,
      ...ids,
    );
    expect(longest).toBeGreaterThan(1_000_000);
    expect(longest).toBeLessThan(2_000_000);
    expect((await searchIds(h, word(1_999))).sort()).toEqual([...ids].sort());
  });

  it("indexes the newest part of a thread that is too large to load", async () => {
    const h = await makeHarness("aud-fts-bounded");
    const { ticket } = await newTicket(h, {});
    const filler = "lorem ipsum ".repeat(30_000);
    const names = ["oldest", "older", "middle", "newer", "newest"];
    await insertCustomerMessages(
      h,
      ticket.id,
      names.map((name) => `${name} ${filler}`),
      Date.now(),
    );
    const loaded: number[] = [];
    const counting = {
      prepare: (sql: string) => env.DB.prepare(sql),
      batch: async (statements: D1PreparedStatement[]) => {
        const results = await env.DB.batch<Record<string, unknown>>(statements);
        const bodies = results.flatMap((r) => r.results.flatMap((row) => row.body_text ?? []));
        loaded.push(bodies.reduce<number>((sum, text) => sum + String(text).length, 0));
        return results;
      },
    } as unknown as D1Database;
    await refreshTicketSearchDocument(
      counting,
      createKeyring(h.testEnv),
      h.testEnv,
      h.tenant.orgId,
      ticket.id,
    );
    expect(loaded[0]).toBeGreaterThan(1_000_000);
    expect(loaded[0]).toBeLessThan(1_600_000);
    expect(await searchIds(h, "newest")).toEqual([ticket.id]);
    expect(await searchIds(h, "oldest")).toEqual([]);
  });
});
