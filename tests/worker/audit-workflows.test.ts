// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
//
// Audit (workflows): every test asserts the CORRECT behaviour and fails on the audited commit.
import { env } from "cloudflare:test";
import { afterEach, beforeAll, describe, expect, it } from "vitest";
import journal from "../../drizzle/migrations/meta/_journal.json";
import { extractPlainText, sanitizeHtml } from "../../src/core";
import {
  clearKeyringCache,
  createKeyring,
  generateApiKey,
  generateCsrfToken,
  generateSessionToken,
  hashApiKey,
  hashCsrfToken,
  hashSessionToken,
  type Keyring,
} from "../../src/crypto";
import { processMaintenanceTask, type MaintenanceTaskRow } from "../../src/cron/maintenance";
import { runScheduledMaintenance } from "../../src/cron/scheduler";
import { enableForeignKeys } from "../../src/db/d1-helpers";
import type { Env } from "../../src/env";
import { processOutboundMailJob } from "../../src/mail/outbound";
import type { OutgoingMailMessage, OutgoingMailTransport } from "../../src/mail/transports";
import {
  clearNegativeAuthCache,
  CSRF_COOKIE_HOST,
  invalidateDeploymentHostsCache,
  requireSessionAuth,
  SESSION_COOKIE_HOST,
} from "../../src/middleware";
import {
  addTicketMessage,
  createCustomer,
  createTicket,
  refreshTicketSearchDocument,
  searchTicketIds,
  snoozeTicket,
} from "../../src/repos";
import { createAssistantRoutes } from "../../src/routes/assistant";
import { createAutomationsRoutes } from "../../src/routes/automations";
import { createHelpCenterRoutes } from "../../src/routes/help-center";
import { createKnowledgeBaseRoutes } from "../../src/routes/knowledge-base";
import { createMcpRoutes } from "../../src/routes/mcp";
import { createSatisfactionRoutes, createSlaRoutes } from "../../src/routes/sla";
import { getCsatSurveyState } from "../../src/services/csat";
import { markCsatSurveySent, reserveCsatSurveyForSend } from "../../src/services/primitives";
import { updateSlaPolicy } from "../../src/services/sla";
import { createWebhookEndpoint, updateWebhookEndpoint } from "../../src/services/webhooks-out";
import { generateId, ID_PREFIXES } from "../../src/shared/ids";
import type { ApiScope, Principal, Role } from "../../src/shared/types";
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

function createAllowRateLimit(): RateLimit {
  return {
    limit: async () => ({ success: true }),
  } as unknown as RateLimit;
}

function makeTestEnv(overrides: Partial<Env> = {}): Env {
  return {
    ...env,
    APP_URL: ORIGIN,
    APP_ENV: "production",
    SEARCH_ENCRYPTION_MODE: "blind_tokens",
    AUTH_RATE_LIMIT: createAllowRateLimit(),
    AUTH_STRICT_RATE_LIMIT: createAllowRateLimit(),
    WRITE_RATE_LIMIT: createAllowRateLimit(),
    PUBLIC_RATE_LIMIT: createAllowRateLimit(),
    ...overrides,
  };
}

function createWaitUntilCollector(): {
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

interface SessionAuthFixture {
  readonly userId: string;
  readonly role: Role;
  readonly cookieHeader: string;
  readonly csrfToken: string;
  readonly headers: (extra?: Record<string, string>) => Record<string, string>;
}

interface OrgFixture {
  readonly orgId: string;
  readonly orgSlug: string;
  readonly orgName: string;
  readonly admin: SessionAuthFixture;
  readonly agent: SessionAuthFixture;
  readonly inboxA: string;
  readonly inboxB: string;
  readonly teamId: string;
  readonly tagId: string;
}

async function createSessionUser(
  d1: D1Database,
  keyring: Keyring,
  organizationId: string,
  role: Role,
  emailPrefix: string,
  name: string,
): Promise<SessionAuthFixture> {
  const now = Date.now();
  const userId = generateId(ID_PREFIXES.user);
  const email = `${emailPrefix}-${userId.slice(-6)}@rezolv.help`.toLowerCase();

  await d1
    .prepare(
      `INSERT INTO users (id, email, name, password_hash, created_at, updated_at)
       VALUES (?, ?, ?, '$pbkdf2-sha256$v=1$i=100000$salt$hash', ?, ?)`,
    )
    .bind(userId, email, name, now, now)
    .run();

  await d1
    .prepare(
      `INSERT INTO organization_memberships (organization_id, user_id, role, disabled_at, created_at)
       VALUES (?, ?, ?, NULL, ?)`,
    )
    .bind(organizationId, userId, role, now)
    .run();

  const rawSession = generateSessionToken();
  const rawCsrf = generateCsrfToken();
  const [tokenHash, csrfHash] = await Promise.all([
    hashSessionToken(keyring, rawSession),
    hashCsrfToken(keyring, rawCsrf),
  ]);

  await d1
    .prepare(
      `INSERT INTO sessions (
         id, user_id, organization_id, token_hash, csrf_token_hash,
         expires_at, last_seen_at, created_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
    )
    .bind(
      generateId(ID_PREFIXES.session),
      userId,
      organizationId,
      tokenHash,
      csrfHash,
      now + 86_400_000,
      now,
      now,
    )
    .run();

  const cookieHeader = `${SESSION_COOKIE_HOST}=${rawSession}; ${CSRF_COOKIE_HOST}=${rawCsrf}`;
  return {
    userId,
    role,
    cookieHeader,
    csrfToken: rawCsrf,
    headers: (extra: Record<string, string> = {}) => ({
      Cookie: cookieHeader,
      Origin: ORIGIN,
      "X-CSRF-Token": rawCsrf,
      ...extra,
    }),
  };
}

async function createScopedApiKey(
  d1: D1Database,
  keyring: Keyring,
  organizationId: string,
  createdByUserId: string,
  scopes: readonly ApiScope[],
  inboxIds: readonly string[] | null,
): Promise<string> {
  const rawKey = generateApiKey();
  const keyHash = await hashApiKey(keyring, rawKey);
  const now = Date.now();

  await d1
    .prepare(
      `INSERT INTO api_keys (
         id, organization_id, name, prefix, key_hash, scopes, inbox_ids,
         created_by_user_id, created_at, updated_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    )
    .bind(
      generateId(ID_PREFIXES.apiKey),
      organizationId,
      "Phase4 Key",
      rawKey.slice(0, 13),
      keyHash,
      JSON.stringify(scopes),
      inboxIds === null ? null : JSON.stringify(inboxIds),
      createdByUserId,
      now,
      now,
    )
    .run();

  return rawKey;
}

async function seedOrgFixture(
  d1: D1Database,
  keyring: Keyring,
  slugPrefix: string,
): Promise<OrgFixture> {
  const now = Date.now();
  const orgId = generateId(ID_PREFIXES.organization);
  const orgSlug = `${slugPrefix}-${orgId.slice(-6).toLowerCase()}`;
  const orgName = `Org ${slugPrefix}`;

  await d1
    .prepare(
      `INSERT INTO organizations (id, name, slug, support_email, next_ticket_number, created_at, updated_at)
       VALUES (?, ?, ?, ?, 1001, ?, ?)`,
    )
    .bind(orgId, orgName, orgSlug, `support-${orgSlug}@rezolv.help`, now, now)
    .run();

  const [admin, agent] = await Promise.all([
    createSessionUser(d1, keyring, orgId, "admin", `admin-${slugPrefix}`, "Admin User"),
    createSessionUser(d1, keyring, orgId, "agent", `agent-${slugPrefix}`, "Agent User"),
  ]);

  const inboxA = generateId(ID_PREFIXES.inbox);
  const inboxB = generateId(ID_PREFIXES.inbox);
  const teamId = generateId(ID_PREFIXES.team);
  const tagId = generateId(ID_PREFIXES.tag);

  await d1.batch([
    d1
      .prepare(
        `INSERT INTO inboxes (id, organization_id, name, email_address, provider, is_default, created_at, updated_at)
         VALUES (?, ?, 'Primary Support', ?, 'capture', 1, ?, ?)`,
      )
      .bind(inboxA, orgId, `primary-${orgSlug}@rezolv.help`, now, now),
    d1
      .prepare(
        `INSERT INTO inboxes (id, organization_id, name, email_address, provider, is_default, created_at, updated_at)
         VALUES (?, ?, 'Billing Desk', ?, 'capture', 0, ?, ?)`,
      )
      .bind(inboxB, orgId, `billing-${orgSlug}@rezolv.help`, now, now),
    d1
      .prepare(
        `INSERT INTO teams (id, organization_id, name, created_at, updated_at)
         VALUES (?, ?, 'Tier 2', ?, ?)`,
      )
      .bind(teamId, orgId, now, now),
    d1
      .prepare(
        `INSERT INTO tags (id, organization_id, name, color, created_at)
         VALUES (?, ?, 'vip', '#ff0000', ?)`,
      )
      .bind(tagId, orgId, now),
  ]);

  return { orgId, orgSlug, orgName, admin, agent, inboxA, inboxB, teamId, tagId };
}

function makeDohFetch(ip = "93.184.216.34"): typeof fetch {
  return async (input) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
    const answer = url.includes("type=AAAA") ? [] : [{ type: 1, data: ip }];
    return new Response(JSON.stringify({ Status: 0, Answer: answer }), {
      status: 200,
      headers: { "Content-Type": "application/dns-json" },
    });
  };
}

function makePrincipal(orgId: string, userId: string, role: Role = "admin"): Principal {
  return {
    authMethod: "session",
    organizationId: orgId,
    userId,
    role,
    scopes: "session_full",
    inboxes: { kind: "all" },
  };
}

const SELF_HOSTS = new Set(["rezolv.help"]);

function makeCaptureTransport(): {
  readonly transport: OutgoingMailTransport;
  readonly sent: OutgoingMailMessage[];
} {
  const sent: OutgoingMailMessage[] = [];
  return {
    sent,
    transport: {
      id: "capture",
      supportsIdempotencyKey: true,
      assignsMessageId: true,
      maxRawAttachmentBytes: 1_000_000,
      precheck: () => undefined,
      send: async (msg) => {
        sent.push(msg);
        return { providerMessageId: `<audit-${sent.length}@rezolv.help>` };
      },
    },
  };
}

function makeApp() {
  return createApp({
    includeGlobalRegistrars: false,
    includeDefaultRoutes: false,
    registrars: [
      (app) => {
        app.route("/api/sla", createSlaRoutes(requireSessionAuth));
        app.route("/api/satisfaction", createSatisfactionRoutes(requireSessionAuth));
        app.route("/api/automations", createAutomationsRoutes(requireSessionAuth));
        app.route("/api/knowledge-base", createKnowledgeBaseRoutes(requireSessionAuth));
        app.route("/api/help-center", createHelpCenterRoutes());
        app.route("/api/mcp", createMcpRoutes());
        app.route("/api/assistant", createAssistantRoutes());
      },
    ],
  });
}

async function req(testEnv: Env, path: string, init: RequestInit = {}): Promise<Response> {
  const { ctx, drain } = createWaitUntilCollector();
  const res = await makeApp().fetch(new Request(`${ORIGIN}${path}`, init), testEnv, ctx);
  await drain();
  return res;
}

function jsonInit(method: string, headers: Record<string, string>, body: unknown): RequestInit {
  return {
    method,
    headers: { ...headers, "Content-Type": "application/json" },
    body: JSON.stringify(body),
  };
}

interface McpToolResponse {
  readonly error?: { readonly code: number; readonly message: string };
  readonly result?: { readonly structuredContent: Record<string, unknown> };
}

async function callTool(
  testEnv: Env,
  key: string,
  params: Record<string, unknown>,
): Promise<McpToolResponse> {
  const res = await req(
    testEnv,
    "/api/mcp",
    jsonInit(
      "POST",
      { Authorization: `Bearer ${key}` },
      { jsonrpc: "2.0", id: 1, method: "tools/call", params },
    ),
  );
  return (await res.json()) as McpToolResponse;
}

async function seedCustomer(testEnv: Env, keyring: Keyring, principal: Principal, email: string) {
  return createCustomer(env.DB, keyring, testEnv, principal, { name: "Casey Customer", email });
}

async function enableAi(orgId: string, userId: string): Promise<void> {
  const now = Date.now();
  await env.DB.prepare(
    `INSERT INTO organization_settings (organization_id, key, value, updated_by_user_id, updated_at)
     VALUES (?, 'ai', ?, ?, ?)`,
  )
    .bind(
      orgId,
      JSON.stringify({ aiEnabled: true, aiEgressConsent: true, aiEgressConsentAt: now }),
      userId,
      now,
    )
    .run();
}

async function countDeliveries(orgId: string, event: string): Promise<number> {
  const row = await env.DB.prepare(
    "SELECT COUNT(*) AS cnt FROM webhook_deliveries WHERE organization_id = ? AND event = ?",
  )
    .bind(orgId, event)
    .first<{ cnt: number }>();
  return row?.cnt ?? 0;
}

describe("audit: workflows", () => {
  beforeAll(async () => {
    await applyAllMigrations(env.DB);
  });

  afterEach(() => {
    clearNegativeAuthCache();
    invalidateDeploymentHostsCache();
    clearKeyringCache();
  });

  // ---------------------------------------------------------------------------
  // MCP
  // ---------------------------------------------------------------------------
  it("mcp: tools/call accepts the protocol-reserved params._meta field", async () => {
    const testEnv = makeTestEnv();
    const keyring = createKeyring(testEnv);
    const fx = await seedOrgFixture(env.DB, keyring, "aud-meta");
    const key = await createScopedApiKey(
      env.DB,
      keyring,
      fx.orgId,
      fx.admin.userId,
      ["mcp:read"],
      null,
    );
    const body = await callTool(testEnv, key, {
      name: "list_queues",
      arguments: {},
      _meta: { progressToken: 1 },
    });
    expect(body.error).toBeUndefined();
    expect(body.result).toBeDefined();
  });

  it("mcp: refuses a request id that JSON cannot send back", async () => {
    const testEnv = makeTestEnv();
    const keyring = createKeyring(testEnv);
    const fx = await seedOrgFixture(env.DB, keyring, "aud-rpc-id");
    const key = await createScopedApiKey(
      env.DB,
      keyring,
      fx.orgId,
      fx.admin.userId,
      ["mcp:read"],
      null,
    );
    const init = jsonInit("POST", { Authorization: `Bearer ${key}` }, {});
    const res = await req(testEnv, "/api/mcp", {
      ...init,
      body: '{"jsonrpc":"2.0","id":1e400,"method":"ping"}',
    });
    expect(await res.json()).toMatchObject({ id: null, error: { code: -32600 } });
  });

  it("mcp: search_tickets applies the status filter before the limit", async () => {
    const testEnv = makeTestEnv();
    const keyring = createKeyring(testEnv);
    const fx = await seedOrgFixture(env.DB, keyring, "aud-srch");
    const principal = makePrincipal(fx.orgId, fx.admin.userId);
    const cust = await seedCustomer(testEnv, keyring, principal, "srch@customer.org");
    const base = Date.now() - 60_000;
    for (const [index, status] of (["resolved", "open", "open"] as const).entries()) {
      await createTicket(
        env.DB,
        keyring,
        testEnv,
        principal,
        {
          customerId: cust.id,
          inboxId: fx.inboxA,
          subject: "Zeppelin outage",
          body: "Zeppelin is down.",
          status,
          sendEmail: false,
        },
        { selfHosts: SELF_HOSTS, nowMs: base + index * 1_000 },
      );
    }
    const key = await createScopedApiKey(
      env.DB,
      keyring,
      fx.orgId,
      fx.admin.userId,
      ["mcp:read"],
      null,
    );
    const counts: Record<string, unknown> = {};
    for (const status of ["resolved", "open"]) {
      const body = await callTool(testEnv, key, {
        name: "search_tickets",
        arguments: { query: "zeppelin", status, limit: 1 },
      });
      counts[status] = body.result?.structuredContent.count;
    }
    expect(counts).toEqual({ resolved: 1, open: 1 });
  });

  it.each(["blind_tokens", "plaintext_fts"] as const)(
    "mcp: search_tickets cannot tell which words internal notes contain (%s)",
    async (SEARCH_ENCRYPTION_MODE) => {
      const testEnv = makeTestEnv({ SEARCH_ENCRYPTION_MODE });
      const keyring = createKeyring(testEnv);
      const fx = await seedOrgFixture(env.DB, keyring, `aud-probe-${SEARCH_ENCRYPTION_MODE[0]}`);
      const principal = makePrincipal(fx.orgId, fx.admin.userId);
      const cust = await seedCustomer(testEnv, keyring, principal, "probe@customer.org");
      const { ticket } = await createTicket(
        env.DB,
        keyring,
        testEnv,
        principal,
        {
          customerId: cust.id,
          inboxId: fx.inboxA,
          subject: "Gyroscope",
          body: "It wobbles at breakfast.",
          sendEmail: false,
        },
        { selfHosts: SELF_HOSTS },
      );
      const add = (kind: "message" | "internal_note", body: string) =>
        addTicketMessage(
          env.DB,
          keyring,
          testEnv,
          principal,
          ticket.id,
          { kind, body, sendEmail: false },
          { selfHosts: SELF_HOSTS },
        );
      await add("internal_note", "Suspected fraudster, wobbles too, will mention a refund");
      await add("message", "You get a refund.");
      await refreshTicketSearchDocument(env.DB, keyring, testEnv, fx.orgId, ticket.id);

      const key = await createScopedApiKey(
        env.DB,
        keyring,
        fx.orgId,
        fx.admin.userId,
        ["mcp:read"],
        null,
      );
      const byMcp = async (query: string) =>
        (await callTool(testEnv, key, { name: "search_tickets", arguments: { query } })).result
          ?.structuredContent.count;
      const byTeam = async (query: string) =>
        (await searchTicketIds(env.DB, keyring, testEnv, fx.orgId, query)).ticketIds.length;
      // Words of the note only, also together with words that may be found or behind the mark.
      for (const query of ["fraudster", "gyroscope fraudster", "\uE000fraudster"]) {
        expect({ query, mcp: await byMcp(query), team: await byTeam(query) }).toEqual({
          query,
          mcp: 0,
          team: 1,
        });
      }
      for (const query of ["gyroscope", "breakfast", "wobbles", "refund", "refund gyroscope"]) {
        expect({ query, mcp: await byMcp(query), team: await byTeam(query) }).toEqual({
          query,
          mcp: 1,
          team: 1,
        });
      }

      if (SEARCH_ENCRYPTION_MODE === "plaintext_fts") {
        // A document from before the mark existed may hold words of notes: only the team finds it.
        await env.DB.prepare("UPDATE ticket_search_fts SET content = ? WHERE ticket_id = ?")
          .bind("gyroscope fraudster", ticket.id)
          .run();
        expect([await byMcp("gyroscope"), await byTeam("gyroscope")]).toEqual([0, 1]);

        // The migration that came with the mark queues the work that brings it up to date.
        await env.DB.prepare(
          migrationSqlFiles["../../drizzle/migrations/0003_search_rebuild.sql"]!,
        ).run();
        const task = await env.DB.prepare(
          "SELECT * FROM maintenance_tasks WHERE organization_id = ? AND kind = 'search'",
        )
          .bind(fx.orgId)
          .first<MaintenanceTaskRow & { next_attempt_at: number }>();
        expect(task!.next_attempt_at).toBeGreaterThan(Date.now() + 3_500_000);
        await processMaintenanceTask(testEnv, env.DB, env.ATTACHMENTS, keyring, task!);
        expect([await byMcp("gyroscope"), await byMcp("fraudster")]).toEqual([1, 0]);
      }
    },
  );

  it("mcp: get_ticket includes the latest message of a thread longer than 30 messages", async () => {
    const testEnv = makeTestEnv();
    const keyring = createKeyring(testEnv);
    const fx = await seedOrgFixture(env.DB, keyring, "aud-thread");
    const principal = makePrincipal(fx.orgId, fx.admin.userId);
    const cust = await seedCustomer(testEnv, keyring, principal, "thread@customer.org");
    const base = Date.now() - 3_600_000;
    const { ticket } = await createTicket(
      env.DB,
      keyring,
      testEnv,
      principal,
      {
        customerId: cust.id,
        inboxId: fx.inboxA,
        subject: "Long thread",
        body: "message 0",
        sendEmail: false,
      },
      { selfHosts: SELF_HOSTS, nowMs: base },
    );
    for (let i = 1; i <= 31; i += 1) {
      await addTicketMessage(
        env.DB,
        keyring,
        testEnv,
        principal,
        ticket.id,
        {
          kind: "message",
          body: i === 31 ? "NEWEST_MESSAGE_MARKER" : `message ${i}`,
          sendEmail: false,
        },
        { selfHosts: SELF_HOSTS, nowMs: base + i * 1_000 },
      );
    }
    const key = await createScopedApiKey(
      env.DB,
      keyring,
      fx.orgId,
      fx.admin.userId,
      ["mcp:read"],
      null,
    );
    const body = await callTool(testEnv, key, {
      name: "get_ticket",
      arguments: { ticketId: ticket.id },
    });
    const messages = (body.result?.structuredContent.messages ?? []) as Array<{ bodyText: string }>;
    expect(messages.map((m) => m.bodyText)).toContain("NEWEST_MESSAGE_MARKER");
  });

  it("mcp: a notification-only POST is acknowledged with 202 (protocol 2025-03-26)", async () => {
    const testEnv = makeTestEnv();
    const keyring = createKeyring(testEnv);
    const fx = await seedOrgFixture(env.DB, keyring, "aud-notif");
    const key = await createScopedApiKey(
      env.DB,
      keyring,
      fx.orgId,
      fx.admin.userId,
      ["mcp:read"],
      null,
    );
    const res = await req(
      testEnv,
      "/api/mcp",
      jsonInit(
        "POST",
        { Authorization: `Bearer ${key}` },
        { jsonrpc: "2.0", method: "notifications/initialized" },
      ),
    );
    expect(res.status).toBe(202);
  });

  // ---------------------------------------------------------------------------
  // Knowledge base search
  // ---------------------------------------------------------------------------
  it("kb: a search longer than 48 bytes works on the public help center, admin list and MCP", async () => {
    const testEnv = makeTestEnv();
    const keyring = createKeyring(testEnv);
    const fx = await seedOrgFixture(env.DB, keyring, "aud-kbq");
    const now = Date.now();
    const sentence = "how do I reset my password when I no longer have access to my phone";
    await env.DB.prepare(
      `INSERT INTO kb_articles (
         id, organization_id, title, slug, category, body_format, body, status,
         version, published_at, created_by_user_id, created_at, updated_at
       ) VALUES (?, ?, 'Password reset', 'password-reset', 'Guides', 'plain', ?, 'published', 1, ?, ?, ?, ?)`,
    )
      .bind(
        generateId(ID_PREFIXES.kbArticle),
        fx.orgId,
        `Customers ask: ${sentence}? Contact us.`,
        now,
        fx.admin.userId,
        now,
        now,
      )
      .run();
    const q = encodeURIComponent(sentence);
    const key = await createScopedApiKey(
      env.DB,
      keyring,
      fx.orgId,
      fx.admin.userId,
      ["mcp:read"],
      null,
    );
    const publicRes = await req(testEnv, `/api/help-center/${fx.orgSlug}?q=${q}`);
    const adminRes = await req(testEnv, `/api/knowledge-base?q=${q}`, {
      headers: fx.admin.headers(),
    });
    const mcp = await callTool(testEnv, key, {
      name: "search_knowledge_base",
      arguments: { query: sentence },
    });
    expect({
      publicStatus: publicRes.status,
      adminStatus: adminRes.status,
      mcpError: mcp.error?.code ?? null,
    }).toEqual({ publicStatus: 200, adminStatus: 200, mcpError: null });
  });

  // ---------------------------------------------------------------------------
  // AI assistant
  // ---------------------------------------------------------------------------
  it("assistant: the latest customer message reaches the prompt on long threads", async () => {
    const prompts: string[] = [];
    const ai = {
      run: async (_model: string, input: { messages: Array<{ content: string }> }) => {
        prompts.push(input.messages.map((m) => m.content).join("\n"));
        return { response: "ok" };
      },
    } as unknown as Ai;
    const testEnv = makeTestEnv({ AI: ai });
    const keyring = createKeyring(testEnv);
    const fx = await seedOrgFixture(env.DB, keyring, "aud-ai");
    const principal = makePrincipal(fx.orgId, fx.admin.userId);
    await enableAi(fx.orgId, fx.admin.userId);
    const cust = await seedCustomer(testEnv, keyring, principal, "ai@customer.org");
    const base = Date.now() - 3_600_000;
    const filler = "lorem ipsum ".repeat(200).slice(0, 2_000);
    const { ticket } = await createTicket(
      env.DB,
      keyring,
      testEnv,
      principal,
      { customerId: cust.id, inboxId: fx.inboxA, subject: "Long", body: filler, sendEmail: false },
      { selfHosts: SELF_HOSTS, nowMs: base },
    );
    for (let i = 1; i <= 7; i += 1) {
      await addTicketMessage(
        env.DB,
        keyring,
        testEnv,
        principal,
        ticket.id,
        {
          kind: "message",
          body: i === 7 ? "LATEST_QUESTION_MARKER please cancel my order" : filler,
          sendEmail: false,
        },
        { selfHosts: SELF_HOSTS, nowMs: base + i * 1_000 },
      );
    }
    const res = await req(
      testEnv,
      "/api/assistant/draft",
      jsonInit("POST", fx.admin.headers(), { ticketId: ticket.id }),
    );
    expect(res.status).toBe(200);
    expect(prompts).toHaveLength(1);
    expect(prompts[0]!.includes("LATEST_QUESTION_MARKER")).toBe(true);
  });

  it("assistant: translating a draft longer than 2,000 chars does not silently drop its tail", async () => {
    const prompts: string[] = [];
    const ai = {
      run: async (_model: string, input: { messages: Array<{ content: string }> }) => {
        prompts.push(input.messages.map((m) => m.content).join("\n"));
        return { response: "ok" };
      },
    } as unknown as Ai;
    const testEnv = makeTestEnv({ AI: ai });
    const keyring = createKeyring(testEnv);
    const fx = await seedOrgFixture(env.DB, keyring, "aud-tr");
    const principal = makePrincipal(fx.orgId, fx.admin.userId);
    await enableAi(fx.orgId, fx.admin.userId);
    const cust = await seedCustomer(testEnv, keyring, principal, "tr@customer.org");
    const { ticket } = await createTicket(
      env.DB,
      keyring,
      testEnv,
      principal,
      { customerId: cust.id, inboxId: fx.inboxA, subject: "T", body: "hi", sendEmail: false },
      { selfHosts: SELF_HOSTS },
    );
    const draft = `${"word ".repeat(500)}DRAFT_TAIL_MARKER`;
    const res = await req(
      testEnv,
      "/api/assistant/translate",
      jsonInit("POST", fx.admin.headers(), {
        ticketId: ticket.id,
        text: draft,
        targetLanguage: "de",
      }),
    );
    // Either reject the over-long text or translate all of it; never a silent 200 on a prefix.
    const silentlyTruncated = res.status === 200 && !prompts.join("").includes("DRAFT_TAIL_MARKER");
    expect(silentlyTruncated).toBe(false);
  });

  // ---------------------------------------------------------------------------
  // CSAT
  // ---------------------------------------------------------------------------
  it("csat: re-resolving after the first survey expired never emails already-expired links", async () => {
    const testEnv = makeTestEnv();
    const keyring = createKeyring(testEnv);
    const fx = await seedOrgFixture(env.DB, keyring, "aud-csat-exp");
    const principal = makePrincipal(fx.orgId, fx.admin.userId);
    const cust = await seedCustomer(testEnv, keyring, principal, "csatexp@customer.org");
    const { ticket } = await createTicket(
      env.DB,
      keyring,
      testEnv,
      principal,
      { customerId: cust.id, inboxId: fx.inboxA, subject: "C", body: "hi", sendEmail: false },
      { selfHosts: SELF_HOSTS },
    );
    await env.DB.prepare(
      `INSERT INTO organization_settings (organization_id, key, value, updated_at)
       VALUES (?, 'satisfaction', '{"enabled":true}', ?)`,
    )
      .bind(fx.orgId, Date.now())
      .run();
    const firstSend = Date.now();
    const input = {
      organizationId: fx.orgId,
      ticketId: ticket.id,
      customerId: cust.id,
      appUrl: ORIGIN,
    };
    await reserveCsatSurveyForSend(env.DB, keyring, { ...input, nowMs: firstSend });
    await markCsatSurveySent(env.DB, fx.orgId, ticket.id, firstSend);

    const secondSend = firstSend + 45 * 86_400_000;
    const again = await reserveCsatSurveyForSend(env.DB, keyring, { ...input, nowMs: secondSend });
    const state = again.tokens
      ? await getCsatSurveyState(env.DB, keyring, again.tokens[5], secondSend)
      : null;
    expect({
      linksSent: again.urls !== null,
      linkExpiredOnArrival: state !== null && state.expired,
      state,
    }).toMatchObject({ linkExpiredOnArrival: false });
  });

  async function resolveWithSatisfaction(slug: string, settings: Record<string, unknown>) {
    const testEnv = makeTestEnv();
    const keyring = createKeyring(testEnv);
    const fx = await seedOrgFixture(env.DB, keyring, slug);
    const principal = makePrincipal(fx.orgId, fx.admin.userId);
    const putRes = await req(
      testEnv,
      "/api/satisfaction/settings",
      jsonInit("PUT", fx.admin.headers(), { enabled: true, ...settings }),
    );
    expect(putRes.status).toBe(200);
    const cust = await seedCustomer(testEnv, keyring, principal, `${slug}@customer.org`);
    const { ticket } = await createTicket(
      env.DB,
      keyring,
      testEnv,
      principal,
      { customerId: cust.id, inboxId: fx.inboxA, subject: "C", body: "hi", sendEmail: false },
      { selfHosts: SELF_HOSTS },
    );
    const reply = await addTicketMessage(
      env.DB,
      keyring,
      testEnv,
      principal,
      ticket.id,
      { kind: "message", body: "All fixed.", status: "resolved" },
      { selfHosts: SELF_HOSTS },
    );
    const job = await env.DB.prepare("SELECT id FROM outbound_mail_jobs WHERE message_id = ?")
      .bind(reply.message.id)
      .first<{ id: string }>();
    const { transport, sent } = makeCaptureTransport();
    const res = await processOutboundMailJob(testEnv, env.DB, keyring, job!.id, { transport });
    expect(res.outcome).toBe("sent");
    return sent[0]!;
  }

  it("csat: the configured survey prompt is used in the email", async () => {
    const msg = await resolveWithSatisfaction("aud-csat-q", {
      question: "Was our Berlin team helpful?",
    });
    expect(msg.text).toContain("/rate/");
    expect(msg.text).toContain("Was our Berlin team helpful?");
  });

  // ---------------------------------------------------------------------------
  // SLA
  // ---------------------------------------------------------------------------
  it("sla: one breach produces one ticket.sla_breached alert even if the agent replies meanwhile", async () => {
    const okFetch: typeof fetch = async () => new Response("ok", { status: 200 });
    const testEnv = makeTestEnv();
    const keyring = createKeyring(testEnv);
    const fx = await seedOrgFixture(env.DB, keyring, "aud-sla");
    const principal = makePrincipal(fx.orgId, fx.admin.userId);
    await createWebhookEndpoint(
      env.DB,
      keyring,
      testEnv,
      principal,
      { kind: "generic", url: "https://hooks.customer.org/sla", events: ["ticket.sla_breached"] },
      { selfHosts: SELF_HOSTS, dohFetchFn: makeDohFetch() },
    );
    const created = Date.now() - 6 * 3_600_000;
    await env.DB.prepare(
      `INSERT INTO sla_policies (
         id, organization_id, name, priority, first_response_minutes, resolution_minutes,
         enabled, created_at, updated_at
       ) VALUES (?, ?, 'Default', NULL, NULL, 60, 1, ?, ?)`,
    )
      .bind(generateId(ID_PREFIXES.slaPolicy), fx.orgId, created, created)
      .run();
    const cust = await seedCustomer(testEnv, keyring, principal, "sla@customer.org");
    const { ticket } = await createTicket(
      env.DB,
      keyring,
      testEnv,
      principal,
      { customerId: cust.id, inboxId: fx.inboxA, subject: "S", body: "hi", sendEmail: false },
      { selfHosts: SELF_HOSTS, nowMs: created },
    );

    const tick = async (nowMs: number) => {
      const { ctx, drain } = createWaitUntilCollector();
      await runScheduledMaintenance(testEnv, ctx, {
        nowMs,
        fetchFn: okFetch,
        dohFetchFn: makeDohFetch(),
      });
      await drain();
    };
    await tick(created + 2 * 3_600_000);
    expect(await countDeliveries(fx.orgId, "ticket.sla_breached")).toBe(1);

    for (const minutes of [125, 135]) {
      await addTicketMessage(
        env.DB,
        keyring,
        testEnv,
        principal,
        ticket.id,
        { kind: "message", body: "Still looking into it.", sendEmail: false },
        { selfHosts: SELF_HOSTS, nowMs: created + minutes * 60_000 },
      );
      await tick(created + (minutes + 5) * 60_000);
    }
    expect(await countDeliveries(fx.orgId, "ticket.sla_breached")).toBe(1);
  });

  it("sla: settings accepted by the API never make ticket creation fail", async () => {
    const testEnv = makeTestEnv();
    const keyring = createKeyring(testEnv);
    const fx = await seedOrgFixture(env.DB, keyring, "aud-hor");
    const principal = makePrincipal(fx.orgId, fx.admin.userId);
    const hoursRes = await req(
      testEnv,
      "/api/sla/business-hours",
      jsonInit("PUT", fx.admin.headers(), {
        enabled: true,
        timeZone: "UTC",
        days: [{ dayOfWeek: 1, enabled: true, startMinute: 540, endMinute: 1_020 }],
      }),
    );
    expect(hoursRes.status).toBe(200);
    const policyRes = await req(
      testEnv,
      "/api/sla/policies",
      jsonInit("POST", fx.admin.headers(), { name: "Yearly", resolutionMinutes: 525_600 }),
    );
    expect(policyRes.status).toBe(201);
    const cust = await seedCustomer(testEnv, keyring, principal, "hor@customer.org");
    const outcome = await createTicket(
      env.DB,
      keyring,
      testEnv,
      principal,
      { customerId: cust.id, inboxId: fx.inboxA, subject: "H", body: "hi", sendEmail: false },
      { selfHosts: SELF_HOSTS },
    ).then(
      () => "created",
      (err: unknown) => `threw: ${err instanceof Error ? err.message : String(err)}`,
    );
    const rows = await env.DB.prepare("SELECT COUNT(*) AS n FROM tickets WHERE organization_id = ?")
      .bind(fx.orgId)
      .first<{ n: number }>();
    expect({ outcome, tickets: rows?.n }).toEqual({ outcome: "created", tickets: 1 });
  });

  // ---------------------------------------------------------------------------
  // Automations
  // ---------------------------------------------------------------------------
  it("automations: moving a rule to its neighbour's position changes the order", async () => {
    const testEnv = makeTestEnv();
    const keyring = createKeyring(testEnv);
    const fx = await seedOrgFixture(env.DB, keyring, "aud-reord");
    const mk = async (name: string) => {
      const res = await req(
        testEnv,
        "/api/automations",
        jsonInit("POST", fx.admin.headers(), {
          name,
          conditions: [],
          actions: [{ type: "set_priority", value: "high" }],
        }),
      );
      expect(res.status).toBe(201);
      return ((await res.json()) as { rule: { id: string; position: number } }).rule;
    };
    const first = await mk("first");
    await new Promise((r) => setTimeout(r, 5));
    const second = await mk("second");
    expect([first.position, second.position]).toEqual([0, 1]);

    // Exactly what AutomationsPage.handleReorder sends for "Move down" on the first rule.
    const patchRes = await req(
      testEnv,
      `/api/automations/${first.id}`,
      jsonInit("PATCH", fx.admin.headers(), { position: second.position }),
    );
    expect(patchRes.status).toBe(200);
    const listRes = await req(testEnv, "/api/automations", { headers: fx.admin.headers() });
    const list = (await listRes.json()) as { items: Array<{ name: string }> };
    expect(list.items.map((r) => r.name)).toEqual(["second", "first"]);
  });

  it("automations: rules sharing a position run in the same order they are listed", async () => {
    const testEnv = makeTestEnv();
    const keyring = createKeyring(testEnv);
    const fx = await seedOrgFixture(env.DB, keyring, "aud-tie");
    const principal = makePrincipal(fx.orgId, fx.admin.userId);
    const now = Date.now() - 10_000;
    const suffix = fx.orgId.slice(-8);
    for (const [id, name, priority, createdAt] of [
      [`rul_zzz${suffix}`, "older", "low", now],
      [`rul_aaa${suffix}`, "newer", "urgent", now + 1_000],
    ] as const) {
      await env.DB.prepare(
        `INSERT INTO automation_rules (
           id, organization_id, name, enabled, position, conditions, actions,
           created_by_user_id, created_at, updated_at
         ) VALUES (?, ?, ?, 1, 0, '[]', ?, ?, ?, ?)`,
      )
        .bind(
          id,
          fx.orgId,
          name,
          JSON.stringify([{ type: "set_priority", value: priority }]),
          fx.admin.userId,
          createdAt,
          createdAt,
        )
        .run();
    }
    const listRes = await req(testEnv, "/api/automations", { headers: fx.admin.headers() });
    const list = (await listRes.json()) as { items: Array<{ name: string }> };
    expect(list.items.map((r) => r.name)).toEqual(["older", "newer"]);
    const cust = await seedCustomer(testEnv, keyring, principal, "tie@customer.org");
    const { ticket } = await createTicket(
      env.DB,
      keyring,
      testEnv,
      principal,
      { customerId: cust.id, inboxId: fx.inboxA, subject: "T", body: "hi", sendEmail: false },
      { selfHosts: SELF_HOSTS },
    );
    const row = await env.DB.prepare("SELECT priority FROM tickets WHERE id = ?")
      .bind(ticket.id)
      .first<{ priority: string }>();
    // Listed last => runs last => wins.
    expect(row?.priority).toBe("urgent");
  });

  // ---------------------------------------------------------------------------
  // Outbound webhooks
  // ---------------------------------------------------------------------------
  it("webhooks: a subscribed ticket.snoozed event is delivered when a ticket is snoozed", async () => {
    const testEnv = makeTestEnv();
    const keyring = createKeyring(testEnv);
    const fx = await seedOrgFixture(env.DB, keyring, "aud-wh");
    const principal = makePrincipal(fx.orgId, fx.admin.userId);
    await createWebhookEndpoint(
      env.DB,
      keyring,
      testEnv,
      principal,
      {
        kind: "generic",
        url: "https://hooks.customer.org/snooze",
        events: ["ticket.created", "ticket.snoozed"],
      },
      { selfHosts: SELF_HOSTS, dohFetchFn: makeDohFetch() },
    );
    const cust = await seedCustomer(testEnv, keyring, principal, "wh@customer.org");
    const { ticket } = await createTicket(
      env.DB,
      keyring,
      testEnv,
      principal,
      { customerId: cust.id, inboxId: fx.inboxA, subject: "W", body: "hi", sendEmail: false },
      { selfHosts: SELF_HOSTS },
    );
    await snoozeTicket(
      env.DB,
      keyring,
      principal,
      ticket.id,
      { until: Date.now() + 3_600_000 },
      { selfHosts: SELF_HOSTS },
    );
    expect({
      created: await countDeliveries(fx.orgId, "ticket.created"),
      snoozed: await countDeliveries(fx.orgId, "ticket.snoozed"),
    }).toEqual({ created: 1, snoozed: 1 });
  });

  // ---------------------------------------------------------------------------
  // HTML sanitizer
  // ---------------------------------------------------------------------------
  it("sanitizer: common named entities keep their meaning", () => {
    const out = sanitizeHtml("<p>Caf&eacute; &copy; 2026 &mdash; it&rsquo;s open</p>");
    expect(out).not.toContain("&amp;");
  });

  it("sanitizer: HTML-only inbound mail text decodes common named entities", () => {
    expect(extractPlainText("<p>Caf&eacute; it&rsquo;s &euro;5</p>")).toBe(
      "Caf\u00E9 it\u2019s \u20AC5",
    );
  });

  // ---------------------------------------------------------------------------
  // Regression tests for the reworked services
  // ---------------------------------------------------------------------------
  interface Context {
    readonly testEnv: Env;
    readonly keyring: Keyring;
    readonly fx: OrgFixture;
    readonly principal: Principal;
    readonly send: (method: string, path: string, body?: unknown) => Promise<Response>;
  }

  async function setUp(slug: string, overrides: Partial<Env> = {}): Promise<Context> {
    const testEnv = makeTestEnv(overrides);
    const keyring = createKeyring(testEnv);
    const fx = await seedOrgFixture(env.DB, keyring, slug);
    return {
      testEnv,
      keyring,
      fx,
      principal: makePrincipal(fx.orgId, fx.admin.userId),
      send: (method, path, body) =>
        req(
          testEnv,
          path,
          body === undefined
            ? { method, headers: fx.admin.headers() }
            : jsonInit(method, fx.admin.headers(), body),
        ),
    };
  }

  async function seedTicket({ testEnv, keyring, fx, principal }: Context, body: string) {
    const cust = await seedCustomer(testEnv, keyring, principal, `${fx.orgSlug}@customer.org`);
    const { ticket } = await createTicket(
      env.DB,
      keyring,
      testEnv,
      principal,
      { customerId: cust.id, inboxId: fx.inboxA, subject: "Topic", body, sendEmail: false },
      { selfHosts: SELF_HOSTS, nowMs: Date.now() - 3_600_000 },
    );
    return ticket;
  }

  async function countActivity(orgId: string, eventType: string): Promise<number> {
    const row = await env.DB.prepare(
      "SELECT COUNT(*) AS cnt FROM activity_logs WHERE organization_id = ? AND event_type = ?",
    )
      .bind(orgId, eventType)
      .first<{ cnt: number }>();
    return row?.cnt ?? 0;
  }

  it("kb: search ignores case beyond ASCII and takes wildcards literally", async () => {
    const ctx = await setUp("aud-uni");
    const alphabet =
      "\u0421\u044A\u0435\u0448\u044C \u0436\u0435 \u0435\u0449\u0451 \u044D\u0442\u0438\u0445 \u043C\u044F\u0433\u043A\u0438\u0445 \u0444\u0440\u0430\u043D\u0446\u0443\u0437\u0441\u043A\u0438\u0445 \u0431\u0443\u043B\u043E\u043A, \u0434\u0430 \u0432\u044B\u043F\u0435\u0439 \u0447\u0430\u044E";
    for (const [title, body] of [
      ["\u00C9clair", "CR\u00C8ME br\u00FBl\u00E9e"],
      ["Discount", "Save 100% today"],
      ["Pangram", alphabet.toUpperCase()],
      // Lower case of this letter is two characters.
      ["\u0130stanbul", "Opening hours"],
      // So is the last letter of this word, depending on where it stands.
      ["\u03A3\u039F\u03A6\u039F\u03A3", "\u03C3\u03BF\u03C6\u03CC\u03C2"],
    ] as const) {
      const res = await ctx.send("POST", "/api/knowledge-base", {
        title,
        body,
        status: "published",
      });
      expect(res.status).toBe(201);
    }
    const key = await createScopedApiKey(
      env.DB,
      ctx.keyring,
      ctx.fx.orgId,
      ctx.fx.admin.userId,
      ["mcp:read"],
      null,
    );
    const search = async (query: string) => {
      const q = encodeURIComponent(query);
      const titles = async (res: Response) =>
        ((await res.json()) as { items: Array<{ title: string }> }).items.map((a) => a.title);
      const mcp = await callTool(ctx.testEnv, key, {
        name: "search_knowledge_base",
        arguments: { query },
      });
      const found = [
        await titles(await ctx.send("GET", `/api/knowledge-base?q=${q}`)),
        await titles(await req(ctx.testEnv, `/api/help-center/${ctx.fx.orgSlug}?q=${q}`)),
        (mcp.result?.structuredContent.articles as Array<{ title: string }>).map((a) => a.title),
      ];
      expect(found[1]).toEqual(found[0]);
      expect(found[2]).toEqual(found[0]);
      return found[0];
    };
    expect(await search("\u00E9CLAIR")).toEqual(["\u00C9clair"]);
    expect(await search("cr\u00E8me BR\u00DBL\u00C9E")).toEqual(["\u00C9clair"]);
    expect(await search(alphabet)).toEqual(["Pangram"]);
    expect(await search("\u0130STANBUL")).toEqual(["\u0130stanbul"]);
    for (const wise of [
      "\u03A3\u039F\u03A6\u039F\u03A3",
      "\u03C3\u03BF\u03C6\u03BF\u03C2",
      "\u03C3\u03BF\u03C6\u03BF\u03C3",
      "\u03C3\u03BF\u03C6\u03CC\u03C2",
    ]) {
      expect(await search(wise)).toEqual(["\u03A3\u039F\u03A6\u039F\u03A3"]);
    }
    expect(await search("100%")).toEqual(["Discount"]);
    expect(await search("save%today")).toEqual([]);
    // The separator between the searched columns cannot be matched across.
    expect(await search("discount save")).toEqual([]);
  });

  it("writes that change nothing leave no activity entry", async () => {
    const ctx = await setUp("aud-log");
    const created = await ctx.send("POST", "/api/knowledge-base", { title: "A", body: "b" });
    const { article } = (await created.json()) as { article: { id: string } };
    const edit = (title: string) =>
      ctx.send("PATCH", `/api/knowledge-base/${article.id}`, { title, version: 1 });
    expect((await edit("B")).status).toBe(200);
    expect((await edit("C")).status).toBe(409);
    expect(await countActivity(ctx.fx.orgId, "kb.article_updated")).toBe(1);

    for (const [path, eventType] of [
      ["/api/knowledge-base/kba_missing", "kb.article_deleted"],
      ["/api/automations/rul_missing", "automation.rule_deleted"],
      ["/api/sla/policies/sla_missing", "sla.policy_deleted"],
    ] as const) {
      expect((await ctx.send("DELETE", path)).status).toBe(404);
      expect(await countActivity(ctx.fx.orgId, eventType)).toBe(0);
    }
    expect((await ctx.send("DELETE", `/api/knowledge-base/${article.id}`)).status).toBe(200);
    expect(await countActivity(ctx.fx.orgId, "kb.article_deleted")).toBe(1);
  });

  it("automations: a move renumbers rules that share or skip positions", async () => {
    const ctx = await setUp("aud-gap");
    const ids: Record<string, string> = {};
    for (const [name, position] of [
      ["a", 3],
      ["b", 3],
      ["c", 7],
      ["d", 900],
    ] as const) {
      const res = await ctx.send("POST", "/api/automations", {
        name,
        position,
        conditions: [],
        actions: [{ type: "set_priority", value: "high" }],
      });
      ids[name] = ((await res.json()) as { rule: { id: string } }).rule.id;
      await new Promise((resolve) => setTimeout(resolve, 2));
    }
    const list = async () => {
      const res = await ctx.send("GET", "/api/automations");
      return ((await res.json()) as { items: Array<{ name: string; position: number }> }).items;
    };
    const order = async () => (await list()).map((rule) => rule.name).join("");
    const move = async (name: string, neighbour: string) => {
      const position = (await list()).find((rule) => rule.name === neighbour)!.position;
      const res = await ctx.send("PATCH", `/api/automations/${ids[name]}`, { position });
      expect(res.status).toBe(200);
      const positions = (await list()).map((rule) => rule.position);
      expect(new Set(positions).size).toBe(4);
      return order();
    };
    expect(await order()).toBe("abcd");
    expect(await move("c", "b")).toBe("cabd");
    expect(await move("c", "a")).toBe("acbd");
    expect(await move("d", "b")).toBe("acdb");
    expect(await move("a", "b")).toBe("cdba");
    expect(await move("a", "c")).toBe("acdb");
    // Editing another field neither moves the rule nor touches its neighbours.
    const before = await list();
    await ctx.send("PATCH", `/api/automations/${ids.c}`, { name: "c" });
    expect((await list()).map((rule) => rule.position)).toEqual(before.map((r) => r.position));
  });

  it("sla: impossible targets are refused whichever side is saved last", async () => {
    const ctx = await setUp("aud-imp");
    const hours = (endMinute: number, enabled = true) =>
      ctx.send("PUT", "/api/sla/business-hours", {
        enabled,
        timeZone: "UTC",
        days: [{ dayOfWeek: 1, enabled: true, startMinute: 0, endMinute }],
      });
    const policy = (method: string, path: string, body: unknown) => ctx.send(method, path, body);

    // One minute a week reaches about 2,300 minutes within the horizon.
    expect((await hours(1)).status).toBe(200);
    const yearly = { name: "Yearly", resolutionMinutes: 525_600 };
    expect((await policy("POST", "/api/sla/policies", yearly)).status).toBe(400);
    const created = await policy("POST", "/api/sla/policies", { ...yearly, enabled: false });
    expect(created.status).toBe(201);
    const { id } = ((await created.json()) as { policy: { id: string } }).policy;
    expect((await policy("PATCH", `/api/sla/policies/${id}`, { enabled: true })).status).toBe(400);

    expect((await hours(1, false)).status).toBe(200);
    expect((await policy("PATCH", `/api/sla/policies/${id}`, { enabled: true })).status).toBe(200);
    expect((await hours(1)).status).toBe(400);
    expect((await hours(1_440)).status).toBe(200);
    expect((await seedTicket(ctx, "hi")).id).toBeTruthy();
  });

  it("sla: a policy enabled while its target is edited keeps the target that was checked", async () => {
    const ctx = await setUp("aud-sla-race");
    await ctx.send("PUT", "/api/sla/business-hours", {
      enabled: true,
      timeZone: "UTC",
      days: [{ dayOfWeek: 1, enabled: true, startMinute: 0, endMinute: 1 }],
    });
    const created = await ctx.send("POST", "/api/sla/policies", {
      name: "P",
      resolutionMinutes: 5,
      enabled: false,
    });
    const { id } = ((await created.json()) as { policy: { id: string } }).policy;
    const path = `/api/sla/policies/${id}`;
    let edited = false;
    const db = new Proxy(env.DB, {
      get(target, prop) {
        if (prop === "batch") {
          return async (statements: D1PreparedStatement[]) => {
            if (!edited) {
              edited = true;
              // Allowed by itself, because the policy is still disabled.
              const res = await ctx.send("PATCH", path, { resolutionMinutes: 525_600 });
              expect(res.status).toBe(200);
            }
            return target.batch(statements);
          };
        }
        const value = Reflect.get(target, prop) as unknown;
        return typeof value === "function" ? value.bind(target) : value;
      },
    });
    const policy = await updateSlaPolicy(
      db,
      { principal: ctx.principal, actorLabel: "Admin" },
      id,
      { enabled: true },
    );
    expect(edited).toBe(true);
    expect(policy).toMatchObject({ enabled: true, resolutionMinutes: 5 });
  });

  it("webhooks: editing an endpoint does not undo a concurrent auto-disable", async () => {
    const ctx = await setUp("aud-dis");
    const { testEnv, keyring, principal } = ctx;
    const safeDoh = makeDohFetch();
    const { webhook } = await createWebhookEndpoint(
      env.DB,
      keyring,
      testEnv,
      principal,
      { kind: "generic", url: "https://hooks.customer.org/a", events: ["ticket.created"] },
      { selfHosts: SELF_HOSTS, dohFetchFn: safeDoh },
    );
    const disabledAt = Date.now();
    // The tenth failed delivery lands while the new URL's DNS check is still running.
    const racingDoh: typeof fetch = async (...args) => {
      await env.DB.prepare(
        `UPDATE webhook_endpoints
         SET enabled = 0, failure_count = 10, disabled_at = ?, last_error = 'http_500' WHERE id = ?`,
      )
        .bind(disabledAt, webhook.id)
        .run();
      return safeDoh(...args);
    };
    const edited = await updateWebhookEndpoint(
      env.DB,
      keyring,
      testEnv,
      principal,
      webhook.id,
      { url: "https://hooks.customer.org/b", events: ["ticket.updated"] },
      { selfHosts: SELF_HOSTS, dohFetchFn: racingDoh },
    );
    expect(edited.webhook).toMatchObject({
      url: "https://hooks.customer.org/b",
      events: ["ticket.updated"],
      enabled: false,
      failureCount: 10,
      disabledAt,
    });

    const revived = await updateWebhookEndpoint(
      env.DB,
      keyring,
      testEnv,
      principal,
      webhook.id,
      { enabled: true },
      { selfHosts: SELF_HOSTS, dohFetchFn: safeDoh },
    );
    expect(revived.webhook).toMatchObject({ enabled: true, failureCount: 0, disabledAt: null });
  });

  it("assistant: one malformed field does not reset the rest of a classification", async () => {
    let answer = "";
    const ai = { run: async () => ({ response: answer }) } as unknown as Ai;
    const ctx = await setUp("aud-cls", { AI: ai });
    await enableAi(ctx.fx.orgId, ctx.fx.admin.userId);
    const ticket = await seedTicket(ctx, "Everything is down!");
    const classify = async (response: string) => {
      answer = response;
      const res = await ctx.send("POST", "/api/assistant/classify", { ticketId: ticket.id });
      expect(res.status).toBe(200);
      return ((await res.json()) as { result: unknown }).result;
    };
    expect(
      await classify(
        '```json\n{"category":"outage","priority":"Urgent","sentiment":"angry","tags":["down",7,"","p1"]}\n```',
      ),
    ).toEqual({
      category: "outage",
      priority: "urgent",
      sentiment: "neutral",
      tags: ["down", "p1"],
    });
    expect(await classify("I cannot help with that.")).toEqual({
      category: "general",
      priority: "normal",
      sentiment: "neutral",
      tags: [],
    });
  });

  it("assistant: a translation is complete or refused", async () => {
    let usage = {};
    let response = "ok";
    const calls: Array<{ max_tokens: number; messages: Array<{ content: string }> }> = [];
    const ai = {
      run: async (_model: string, input: (typeof calls)[number]) => {
        calls.push(input);
        return { response, usage };
      },
    } as unknown as Ai;
    const ctx = await setUp("aud-trl", { AI: ai });
    await enableAi(ctx.fx.orgId, ctx.fx.admin.userId);
    const long = await seedTicket(ctx, "x".repeat(10_001));
    const translate = (body: object) =>
      ctx.send("POST", "/api/assistant/translate", {
        ticketId: long.id,
        targetLanguage: "de",
        ...body,
      });
    expect((await translate({})).status).toBe(400);
    expect((await translate({ text: "y".repeat(10_001) })).status).toBe(400);
    expect(calls).toHaveLength(0);

    expect((await translate({ text: `${"y".repeat(9_990)}TAIL` })).status).toBe(200);
    expect(calls[0]!.messages[1]!.content).toContain("TAIL");
    usage = { completion_tokens: calls[0]!.max_tokens };
    expect((await translate({ text: "hello" })).status).toBe(502);

    usage = {};
    response = "z".repeat(16_001);
    expect((await translate({ text: "hello" })).status).toBe(502);
  });

  it("mcp: get_ticket returns the newest external messages in order and never internal notes", async () => {
    const ctx = await setUp("aud-gt");
    const ticket = await seedTicket(ctx, "message 0");
    const add = async (from: number, to: number) => {
      for (let i = from; i <= to; i += 1) {
        for (const kind of ["message", "internal_note"] as const) {
          await addTicketMessage(
            env.DB,
            ctx.keyring,
            ctx.testEnv,
            ctx.principal,
            ticket.id,
            { kind, body: kind === "message" ? `message ${i}` : `SECRET ${i}`, sendEmail: false },
            { selfHosts: SELF_HOSTS, nowMs: Date.now() - 3_600_000 + i * 1_000 },
          );
        }
      }
    };
    const key = async (inboxIds: readonly string[]) =>
      createScopedApiKey(
        env.DB,
        ctx.keyring,
        ctx.fx.orgId,
        ctx.fx.admin.userId,
        ["mcp:read"],
        inboxIds,
      );
    const inboxKey = await key([ctx.fx.inboxA]);
    const read = async () => {
      const args = { name: "get_ticket", arguments: { number: ticket.number } };
      const body = await callTool(ctx.testEnv, inboxKey, args);
      expect(JSON.stringify(body)).not.toContain("SECRET");
      const { messages, truncated } = body.result!.structuredContent as {
        messages: Array<{ bodyText: string }>;
        truncated: boolean;
      };
      return { texts: messages.map((m) => m.bodyText), truncated };
    };
    const numbered = (from: number, to: number) =>
      Array.from({ length: to - from + 1 }, (_, i) => `message ${from + i}`);

    await add(1, 29);
    expect(await read()).toEqual({ texts: numbered(0, 29), truncated: false });
    await add(30, 31);
    expect(await read()).toEqual({ texts: numbered(2, 31), truncated: true });

    const otherInbox = await key([ctx.fx.inboxB]);
    for (const params of [
      { name: "get_ticket", arguments: { ticketId: ticket.id } },
      { name: "get_customer", arguments: { customerId: ticket.customerId } },
      { name: "get_customer", arguments: { email: `${ctx.fx.orgSlug}@customer.org` } },
    ]) {
      const visible = await callTool(ctx.testEnv, inboxKey, params);
      expect(visible.result?.structuredContent.error).toBeUndefined();
      const hidden = await callTool(ctx.testEnv, otherInbox, params);
      expect(hidden.result?.structuredContent.error).toBe("not_found");
    }
  });

  it("mcp: the preview of a ticket opened with an internal note is withheld", async () => {
    const ctx = await setUp("aud-note");
    const cust = await seedCustomer(ctx.testEnv, ctx.keyring, ctx.principal, "nt@customer.org");
    const open = (kind: "message" | "internal_note", body: string) =>
      createTicket(
        env.DB,
        ctx.keyring,
        ctx.testEnv,
        ctx.principal,
        {
          customerId: cust.id,
          inboxId: ctx.fx.inboxA,
          subject: "Quasar refund",
          body,
          kind,
          sendEmail: false,
        },
        { selfHosts: SELF_HOSTS },
      );
    const noted = (await open("internal_note", "SECRET suspected fraud")).ticket;
    const asked = (await open("message", "Where is my refund?")).ticket;
    const key = await createScopedApiKey(
      env.DB,
      ctx.keyring,
      ctx.fx.orgId,
      ctx.fx.admin.userId,
      ["mcp:read"],
      null,
    );
    const found = await callTool(ctx.testEnv, key, {
      name: "search_tickets",
      arguments: { query: "quasar" },
    });
    const previews = Object.fromEntries(
      (
        found.result!.structuredContent.tickets as Array<{
          id: string;
          lastMessagePreview: unknown;
        }>
      ).map((t) => [t.id, t.lastMessagePreview]),
    );
    expect(previews).toEqual({ [noted.id]: null, [asked.id]: "Where is my refund?" });
    const detail = await callTool(ctx.testEnv, key, {
      name: "get_ticket",
      arguments: { ticketId: noted.id },
    });
    expect(JSON.stringify(detail)).not.toContain("SECRET");
  });
});
