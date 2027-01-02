// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { env } from "cloudflare:test";
import { beforeAll, describe, expect, it } from "vitest";
import journal from "../../drizzle/migrations/meta/_journal.json";
import {
  CLEANUP_DISCOVER_PROBE_SQL,
  CORE_CRON_EXISTS_PROBE_SQL,
  createBudgetedD1,
  CronBudgetExhaustedError,
  MAX_CRON_D1_STATEMENTS,
  processMaintenanceTask,
  ROTATION_EXISTS_PROBE_SQL,
  rotateEncryptedFields,
  runScheduledMaintenance,
} from "../../src/cron";
import {
  computeBlindIndex,
  createKeyring,
  decryptField,
  deriveR2SsecKey,
  encodeBase64Url,
  encryptField,
  utf8Decode,
  utf8Encode,
} from "../../src/crypto";
import { ALL_CRON_QUERIES } from "../../src/db/cron-queries";
import { enableForeignKeys } from "../../src/db/d1-helpers";
import type { Env } from "../../src/env";
import {
  clearNegativeAuthCache,
  CSRF_COOKIE_HOST,
  invalidateDeploymentHostsCache,
  SESSION_COOKIE_HOST,
} from "../../src/middleware";
import { clearReadyProbeCache, EXPECTED_MIGRATION_TAGS } from "../../src/routes/ready";
import { generateId, ID_PREFIXES } from "../../src/shared/ids";
import worker from "../../src/worker/index";

const migrationSqlFiles = import.meta.glob("../../drizzle/migrations/*.sql", {
  query: "?raw",
  import: "default",
  eager: true,
}) as Record<string, string>;

const TEST_AUTH_SECRET = encodeBase64Url(new Uint8Array(32).fill(0x41));
const TEST_KEY_K1 = encodeBase64Url(new Uint8Array(32).fill(0x11));
const TEST_KEY_K2 = encodeBase64Url(new Uint8Array(32).fill(0x22));

const SINGLE_KEY_RING_JSON = JSON.stringify({
  active: "k1",
  keys: { k1: TEST_KEY_K1 },
});

const ROTATION_KEY_RING_JSON = JSON.stringify({
  active: "k2",
  keys: { k1: TEST_KEY_K1, k2: TEST_KEY_K2 },
});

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

/**
 * Independent test-side D1 statement counter wrapping `env.DB` (counts EVERY individual
 * statement call AND every entry inside `d1.batch([...])`, properly unwrapping native
 * `D1PreparedStatement` instances for workerd).
 */
function createIndependentCountingDb(rawDb: D1Database): {
  readonly db: D1Database;
  readonly getCount: () => number;
  readonly reset: () => void;
} {
  let count = 0;
  const nativeMap = new WeakMap<object, D1PreparedStatement>();

  function wrapStmt(raw: D1PreparedStatement): D1PreparedStatement {
    const proxy = new Proxy(raw, {
      get(target, prop) {
        if (prop === "bind") {
          return (...args: unknown[]) => wrapStmt(target.bind(...args));
        }
        if (prop === "first") {
          return (col?: string) => {
            count += 1;
            return col !== undefined ? target.first(col) : target.first();
          };
        }
        if (prop === "run") {
          return () => {
            count += 1;
            return target.run();
          };
        }
        if (prop === "all") {
          return () => {
            count += 1;
            return target.all();
          };
        }
        if (prop === "raw") {
          return (opts?: { columnNames?: boolean }) => {
            count += 1;
            return opts !== undefined ? target.raw(opts as never) : target.raw();
          };
        }
        const val = Reflect.get(target, prop, target);
        return typeof val === "function" ? val.bind(target) : val;
      },
    });
    nativeMap.set(proxy, raw);
    return proxy;
  }

  const db = new Proxy(rawDb, {
    get(target, prop) {
      if (prop === "prepare") {
        return (sql: string) => wrapStmt(target.prepare(sql));
      }
      if (prop === "batch") {
        return <T = unknown>(stmts: D1PreparedStatement[]) => {
          count += stmts.length;
          return target.batch<T>(stmts.map((s) => nativeMap.get(s) ?? s));
        };
      }
      if (prop === "exec") {
        return (sql: string) => {
          count += 1;
          return target.exec(sql);
        };
      }
      const val = Reflect.get(target, prop, target);
      return typeof val === "function" ? val.bind(target) : val;
    },
  });

  return {
    db,
    getCount: () => count,
    reset: () => {
      count = 0;
    },
  };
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

function createAllowRateLimit(): RateLimit {
  return {
    limit: async () => ({ success: true }),
  } as unknown as RateLimit;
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
} {
  let retryAllCalled = false;
  const batch = {
    queue,
    messages,
    ackAll: () => {},
    retryAll: () => {
      retryAllCalled = true;
    },
  } as unknown as MessageBatch<unknown>;
  return { batch, isRetryAllCalled: () => retryAllCalled };
}

function extractCookies(res: Response): {
  readonly cookieHeader: string;
  readonly csrfToken: string;
} {
  const setCookies = res.headers.getSetCookie();
  let sessionToken = "";
  let csrfToken = "";
  for (const raw of setCookies) {
    const first = raw.split(";")[0]?.trim() ?? "";
    if (first.startsWith(`${SESSION_COOKIE_HOST}=`)) {
      sessionToken = first.slice(SESSION_COOKIE_HOST.length + 1);
    } else if (first.startsWith(`${CSRF_COOKIE_HOST}=`)) {
      csrfToken = first.slice(CSRF_COOKIE_HOST.length + 1);
    }
  }
  return {
    cookieHeader: `${SESSION_COOKIE_HOST}=${sessionToken}; ${CSRF_COOKIE_HOST}=${csrfToken}`,
    csrfToken,
  };
}

function asIncoming(req: Request): Request<unknown, IncomingRequestCfProperties> {
  return req as unknown as Request<unknown, IncomingRequestCfProperties>;
}

function buildTestEnv(overrides: Partial<Env> = {}): Env {
  const inQ = createCaptureQueue();
  const outQ = createCaptureQueue();
  const inDlq = createCaptureQueue();
  const outDlq = createCaptureQueue();
  const maintQ = createCaptureQueue();
  const maintDlq = createCaptureQueue();

  return {
    DB: env.DB,
    ATTACHMENTS: env.ATTACHMENTS,
    INBOUND_MAIL_QUEUE: inQ.queue,
    OUTBOUND_MAIL_QUEUE: outQ.queue,
    INBOUND_MAIL_DLQ: inDlq.queue,
    OUTBOUND_MAIL_DLQ: outDlq.queue,
    MAINTENANCE_QUEUE: maintQ.queue,
    MAINTENANCE_DLQ: maintDlq.queue,
    AUTH_RATE_LIMIT: createAllowRateLimit(),
    AUTH_STRICT_RATE_LIMIT: createAllowRateLimit(),
    WRITE_RATE_LIMIT: createAllowRateLimit(),
    PUBLIC_RATE_LIMIT: createAllowRateLimit(),
    AUTH_SECRET: TEST_AUTH_SECRET,
    ENCRYPTION_KEYS: SINGLE_KEY_RING_JSON,
    APP_URL: "https://rezolv.help",
    APP_ENV: "test",
    DEPLOYMENT_MODE: "single_tenant",
    ALLOWED_INBOX_DOMAINS: "rezolv.help",
    SEARCH_ENCRYPTION_MODE: "blind_tokens",
    R2_SSEC_ENABLED: "true",
    EMAIL_EVENTS_QUEUE_NAME: "rezolv-email-events",
    DEV_MAIL_MODE: "capture",
    MAIL_PROVIDER: "capture",
    ...overrides,
  };
}

describe("Phase 4b — Cron Engine <=35 D1 Queries/Tick, Maintenance Queue Router, /api/ready & Full Worker Wiring", () => {
  let orgId = "";
  let orgSlug = "";
  let cookieHeader = "";
  let csrfToken = "";
  let apiKey = "";
  let defaultInboxId = "";

  beforeAll(async () => {
    await applyAllMigrations(env.DB);
    invalidateDeploymentHostsCache();
    clearNegativeAuthCache();
    clearReadyProbeCache();

    // Bootstrap single workspace via REAL default worker export
    const testEnv = buildTestEnv();
    const signupCtx = createTrackingExecutionContext();
    const signupRes = await worker.fetch!(
      asIncoming(
        new Request("https://rezolv.help/api/auth/signup", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Origin: "https://rezolv.help",
          },
          body: JSON.stringify({
            name: "Phase4b Owner",
            email: "owner4b@rezolv.help",
            password: "StrongPassword!1234",
            organizationName: "Phase4b Helpdesk",
            supportEmail: "support@rezolv.help",
          }),
        }),
      ),
      testEnv,
      signupCtx.ctx,
    );
    await signupCtx.drain();
    expect(signupRes.status).toBe(201);

    const signupBody = (await signupRes.json()) as {
      organization: { id: string; slug: string };
    };
    orgId = signupBody.organization.id;
    orgSlug = signupBody.organization.slug;
    const cookies = extractCookies(signupRes);
    cookieHeader = cookies.cookieHeader;
    csrfToken = cookies.csrfToken;

    const inboxRow = await env.DB.prepare(
      "SELECT id FROM inboxes WHERE organization_id = ? LIMIT 1",
    )
      .bind(orgId)
      .first<{ id: string }>();
    defaultInboxId = inboxRow!.id;

    // Create scoped API key for /api/v1/* & /api/mcp smoke verification
    const keyCtx = createTrackingExecutionContext();
    const keyRes = await worker.fetch!(
      asIncoming(
        new Request("https://rezolv.help/api/organization/api-keys", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Origin: "https://rezolv.help",
            Cookie: cookieHeader,
            "X-CSRF-Token": csrfToken,
          },
          body: JSON.stringify({
            name: "Phase4b Smoke Key",
            scopes: ["tickets:read", "customers:read", "kb:read", "reports:read", "mcp:read"],
          }),
        }),
      ),
      testEnv,
      keyCtx.ctx,
    );
    await keyCtx.drain();
    expect(keyRes.status).toBe(201);
    const keyBody = (await keyRes.json()) as { token?: string; key?: string };
    apiKey = keyBody.token ?? keyBody.key ?? "";
    expect(apiKey).toMatch(/^rzv_live_/);
  });

  // -------------------------------------------------------------------------
  // 1. GET /api/ready probe (migrations match/missing, 30s cache, READY_PROBE_TOKEN)
  // -------------------------------------------------------------------------
  it("verifies GET /api/ready (503 on missing migration, 200 on full migrations, 30s cache, READY_PROBE_TOKEN minimal vs detailed)", async () => {
    const probeToken = "ready-secret-probe-token-999";
    const counting = createIndependentCountingDb(env.DB);
    const testEnv = buildTestEnv({
      DB: counting.db,
      READY_PROBE_TOKEN: probeToken,
    });

    const callReady = async (headers: Record<string, string> = {}) => {
      const ctx = createTrackingExecutionContext();
      const res = await worker.fetch!(
        asIncoming(new Request("https://rezolv.help/api/ready", { method: "GET", headers })),
        testEnv,
        ctx.ctx,
      );
      await ctx.drain();
      return res;
    };

    // Case A: `d1_migrations` table absent -> 503 minimal without token, detailed with valid Bearer token
    clearReadyProbeCache();
    const resMissingTableMin = await callReady();
    expect(resMissingTableMin.status).toBe(503);
    expect(await resMissingTableMin.json()).toEqual({ ready: false });

    const resMissingTableDet = await callReady({ Authorization: `Bearer ${probeToken}` });
    expect(resMissingTableDet.status).toBe(503);
    expect(await resMissingTableDet.json()).toEqual({
      ready: false,
      migrationsApplied: 0,
      migrationsExpected: EXPECTED_MIGRATION_TAGS.length,
      missingMigrations: [...EXPECTED_MIGRATION_TAGS],
    });

    // Wrong token -> still minimal `{ ready: false }`
    const resWrongToken = await callReady({ Authorization: "Bearer wrong-token" });
    expect(resWrongToken.status).toBe(503);
    expect(await resWrongToken.json()).toEqual({ ready: false });

    // Case B: Create `d1_migrations` with only the first migration -> 503 with missing 0001_fts5
    await env.DB.prepare(
      `CREATE TABLE IF NOT EXISTS d1_migrations (
         id INTEGER PRIMARY KEY AUTOINCREMENT,
         name TEXT UNIQUE NOT NULL,
         applied_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL
       )`,
    ).run();
    await env.DB.prepare("DELETE FROM d1_migrations").run();
    await env.DB.prepare("INSERT INTO d1_migrations (name) VALUES (?)")
      .bind(`${EXPECTED_MIGRATION_TAGS[0]!}.sql`)
      .run();

    clearReadyProbeCache();
    const resPartial = await callReady({ Authorization: `Bearer ${probeToken}` });
    expect(resPartial.status).toBe(503);
    expect(await resPartial.json()).toEqual({
      ready: false,
      migrationsApplied: 1,
      migrationsExpected: EXPECTED_MIGRATION_TAGS.length,
      missingMigrations: EXPECTED_MIGRATION_TAGS.slice(1),
    });

    // Case C: Apply all migrations -> 200 `{ ready: true }` + detailed diagnostics with token + 30s cache hit
    for (const tag of EXPECTED_MIGRATION_TAGS.slice(1)) {
      await env.DB.prepare("INSERT INTO d1_migrations (name) VALUES (?)").bind(`${tag}.sql`).run();
    }

    clearReadyProbeCache();
    counting.reset();

    const resOkMin = await callReady();
    expect(resOkMin.status).toBe(200);
    expect(await resOkMin.json()).toEqual({ ready: true });
    const countAfterFirst = counting.getCount();
    expect(countAfterFirst).toBeGreaterThanOrEqual(1);

    // Second call within 30s hits isolate cache (0 additional D1 queries!)
    const resOkDetailed = await callReady({ Authorization: `bearer ${probeToken}` });
    expect(resOkDetailed.status).toBe(200);
    expect(await resOkDetailed.json()).toEqual({
      ready: true,
      migrationsApplied: EXPECTED_MIGRATION_TAGS.length,
      migrationsExpected: EXPECTED_MIGRATION_TAGS.length,
      missingMigrations: [],
    });
    expect(counting.getCount()).toBe(countAfterFirst);

    // Without READY_PROBE_TOKEN configured, even supplying a Bearer header returns minimal `{ ready: true }`
    const noTokenEnv = buildTestEnv({ READY_PROBE_TOKEN: undefined });
    const noTokenCtx = createTrackingExecutionContext();
    const resNoTokenCfg = await worker.fetch!(
      asIncoming(
        new Request("https://rezolv.help/api/ready", {
          method: "GET",
          headers: { Authorization: `Bearer ${probeToken}` },
        }),
      ),
      noTokenEnv,
      noTokenCtx.ctx,
    );
    await noTokenCtx.drain();
    expect(resNoTokenCfg.status).toBe(200);
    expect(await resNoTokenCfg.json()).toEqual({ ready: true });

    // Clean up synthetic `d1_migrations` table so schema tests remain unaffected
    await env.DB.prepare("DROP TABLE IF EXISTS d1_migrations").run();
    clearReadyProbeCache();
  });

  // -------------------------------------------------------------------------
  // 2. Complete Phase 4 route wiring smoke test on REAL default `worker` export
  // -------------------------------------------------------------------------
  it("smoke-verifies ALL newly mounted Phase 4 routes on default worker with zero Hono shadowing", async () => {
    const testEnv = buildTestEnv();
    const call = async (path: string, init: RequestInit = {}) => {
      const ctx = createTrackingExecutionContext();
      const res = await worker.fetch!(
        asIncoming(new Request(`https://rezolv.help${path}`, init)),
        testEnv,
        ctx.ctx,
      );
      await ctx.drain();
      return res;
    };

    const sessionHeaders = {
      Cookie: cookieHeader,
      Origin: "https://rezolv.help",
      "X-CSRF-Token": csrfToken,
    };
    const bearerHeaders = {
      Authorization: `Bearer ${apiKey}`,
    };

    // Coexistence of /api/organization/settings, /api/organization/webhooks, AND /api/organization/backups
    const [orgSettingsRes, webhooksRes, backupsRes, backupSchedRes] = await Promise.all([
      call("/api/organization/settings", { headers: sessionHeaders }),
      call("/api/organization/webhooks", { headers: sessionHeaders }),
      call("/api/organization/backups", { headers: sessionHeaders }),
      call("/api/organization/backups/schedule", { headers: sessionHeaders }),
    ]);
    expect(orgSettingsRes.status).toBe(200);
    expect(webhooksRes.status).toBe(200);
    expect(backupsRes.status).toBe(200);
    expect(backupSchedRes.status).toBe(200);

    // Workflows: /api/sla, /api/v1/sla, /api/satisfaction, /api/v1/satisfaction, /api/automations, /api/csat, /api/knowledge-base, /api/v1/knowledge-base, /api/help-center
    const [slaRes, slaV1Res, satRes, satV1Res, autoRes, csatRes, kbRes, kbV1Res, hcRes] =
      await Promise.all([
        call("/api/sla", { headers: sessionHeaders }),
        call("/api/v1/sla", { headers: bearerHeaders }),
        call("/api/satisfaction/settings", { headers: sessionHeaders }),
        call("/api/v1/satisfaction/settings", { headers: bearerHeaders }),
        call("/api/automations", { headers: sessionHeaders }),
        call("/api/csat/invalid-token"),
        call("/api/knowledge-base", { headers: sessionHeaders }),
        call("/api/v1/knowledge-base", { headers: bearerHeaders }),
        call(`/api/help-center/${orgSlug}`),
      ]);
    expect(slaRes.status).toBe(200);
    expect(slaV1Res.status).toBe(200);
    expect(satRes.status).toBe(200);
    expect(satV1Res.status).toBe(200);
    expect(autoRes.status).toBe(200);
    expect(csatRes.status).toBe(200); // Reaches link-scanner-safe CSAT handler (`valid: false`)
    const csatBody = (await csatRes.json()) as { valid?: boolean; status?: string };
    expect(csatBody.valid === false || csatBody.status === "invalid").toBe(true);
    expect(kbRes.status).toBe(200);
    expect(kbV1Res.status).toBe(200);
    expect(hcRes.status).toBe(200);

    // Ops / Privacy / Reports / Assistant / MCP
    const [privacyRes, reportsRes, reportsV1Res, assistantRes, mcpRes] = await Promise.all([
      call("/api/privacy/customers/cus_doesnotexist/export", { headers: sessionHeaders }),
      call("/api/reports/summary", { headers: sessionHeaders }),
      call("/api/v1/reports/summary", { headers: bearerHeaders }),
      call("/api/assistant/summarize", {
        method: "POST",
        headers: { ...sessionHeaders, "Content-Type": "application/json" },
        body: JSON.stringify({ ticketId: "tkt_missing" }),
      }),
      call("/api/mcp", {
        method: "POST",
        headers: { ...bearerHeaders, "Content-Type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
      }),
    ]);
    expect(privacyRes.status).toBe(404); // Reaches privacy route (authenticated admin, missing customer)
    expect(reportsRes.status).toBe(200);
    expect(reportsV1Res.status).toBe(200);
    expect(assistantRes.status).toBe(403); // Reaches assistant route (`ai_disabled` fail-closed consent gate)
    expect(mcpRes.status).toBe(200);
    const mcpBody = (await mcpRes.json()) as { result: { tools: Array<{ name: string }> } };
    expect(mcpBody.result.tools.map((t) => t.name)).toContain("search_tickets");
  });

  // -------------------------------------------------------------------------
  // 3. Hard <= 35 D1 query-budget test (IDLE + POPULATED ticks) & full cron verification
  // -------------------------------------------------------------------------
  it("enforces <= 35 D1 statements on BOTH idle and populated ticks while executing SLA, snooze, webhooks, mail dispatch, FLE rotation, pruning & maintenance dispatch", async () => {
    const baseNow = 1_770_000_000_000;

    // --- 3A. Idle tick (single key -> 0 FLE rotation queries) ---
    const idleCounting = createIndependentCountingDb(env.DB);
    const idleEnv = buildTestEnv({
      DB: idleCounting.db,
      ENCRYPTION_KEYS: SINGLE_KEY_RING_JSON,
    });
    const idleCtx = createTrackingExecutionContext();
    const idleResult = await runScheduledMaintenance(idleEnv, idleCtx.ctx, { nowMs: baseNow });
    await idleCtx.drain();

    expect(idleCounting.getCount()).toBeLessThanOrEqual(MAX_CRON_D1_STATEMENTS);
    expect(idleCounting.getCount()).toBeLessThanOrEqual(12);
    expect(idleResult.d1StatementsUsed).toBe(idleCounting.getCount());
    expect(idleResult.steps.every((s) => s.ok)).toBe(true);
    const idleRotateStep = idleResult.steps.find((s) => s.name === "rotateEncryptedFields");
    expect(idleRotateStep?.d1Statements).toBe(0);

    // --- 3B. Populated tick with ALL active subsystems simultaneously ---
    const k1Ring = createKeyring({
      AUTH_SECRET: TEST_AUTH_SECRET,
      ENCRYPTION_KEYS: SINGLE_KEY_RING_JSON,
    });
    const k2Ring = createKeyring({
      AUTH_SECRET: TEST_AUTH_SECRET,
      ENCRYPTION_KEYS: ROTATION_KEY_RING_JSON,
    });

    const customerId = generateId(ID_PREFIXES.customer);
    const identityId = generateId(ID_PREFIXES.customerIdentity);
    const slaBreachTicketId = generateId(ID_PREFIXES.ticket);
    const slaDueSoonTicketId = generateId(ID_PREFIXES.ticket);
    const snoozedTicketId = generateId(ID_PREFIXES.ticket);
    const messageId = generateId(ID_PREFIXES.message);
    const outboundJobId = generateId(ID_PREFIXES.outboundMailJob);
    const inboundEventId = generateId(ID_PREFIXES.inboundMailEvent);
    const endpointId = generateId(ID_PREFIXES.webhookEndpoint);
    const pendingDeliveryId = generateId(ID_PREFIXES.webhookDelivery);
    const maintTaskId = generateId(ID_PREFIXES.maintenanceTask);
    const expiredSessionId = generateId(ID_PREFIXES.session);
    const expiredSysMailId = generateId(ID_PREFIXES.systemMailDelivery);
    const ownerUserRow = await env.DB.prepare("SELECT id FROM users LIMIT 1").first<{
      id: string;
    }>();

    // Encrypt customer & identity under RETIRED key `k1` so `rotateEncryptedFields` rotates k1 -> k2!
    const k1CustName = await encryptField(
      k1Ring,
      { organizationId: orgId, tableName: "customers", rowId: customerId, columnName: "name" },
      "Alice Rotate",
    );
    const k1CustEmail = await encryptField(
      k1Ring,
      { organizationId: orgId, tableName: "customers", rowId: customerId, columnName: "email" },
      "alice.rotate@example.com",
    );
    const k1CustBlind = await computeBlindIndex(k1Ring, {
      keyId: "k1",
      organizationId: orgId,
      tableName: "customers",
      columnName: "email",
      value: "alice.rotate@example.com",
    });
    const k1IdentAddr = await encryptField(
      k1Ring,
      {
        organizationId: orgId,
        tableName: "customer_identities",
        rowId: identityId,
        columnName: "address",
      },
      "alice.rotate@example.com",
    );
    const k1IdentBlind = await computeBlindIndex(k1Ring, {
      keyId: "k1",
      organizationId: orgId,
      tableName: "customer_identities",
      columnName: "address",
      value: "alice.rotate@example.com",
    });

    // Encrypt tickets/messages/webhooks under active `k2` so rotation picks `customers` cleanly on tick 1
    const breachSubj = await encryptField(
      k2Ring,
      {
        organizationId: orgId,
        tableName: "tickets",
        rowId: slaBreachTicketId,
        columnName: "subject",
      },
      "SLA Breach Ticket",
    );
    const dueSoonSubj = await encryptField(
      k2Ring,
      {
        organizationId: orgId,
        tableName: "tickets",
        rowId: slaDueSoonTicketId,
        columnName: "subject",
      },
      "SLA Due Soon Ticket",
    );
    const snoozeSubj = await encryptField(
      k2Ring,
      {
        organizationId: orgId,
        tableName: "tickets",
        rowId: snoozedTicketId,
        columnName: "subject",
      },
      "Expired Snooze Ticket",
    );
    const snoozeReason = await encryptField(
      k2Ring,
      {
        organizationId: orgId,
        tableName: "tickets",
        rowId: snoozedTicketId,
        columnName: "snooze_reason",
      },
      "Waiting on vendor",
    );
    const msgBody = await encryptField(
      k2Ring,
      { organizationId: orgId, tableName: "messages", rowId: messageId, columnName: "body_text" },
      "Hello from outbound mail",
    );
    const outEnvelope = await encryptField(
      k2Ring,
      {
        organizationId: orgId,
        tableName: "outbound_mail_jobs",
        rowId: outboundJobId,
        columnName: "envelope",
      },
      JSON.stringify({ to: "alice.rotate@example.com", subject: "Hi", text: "Hello" }),
    );
    const whSecret = await encryptField(
      k2Ring,
      {
        organizationId: orgId,
        tableName: "webhook_endpoints",
        rowId: endpointId,
        columnName: "secret",
      },
      "a".repeat(64),
    );
    const whPayload = await encryptField(
      k2Ring,
      {
        organizationId: orgId,
        tableName: "webhook_deliveries",
        rowId: pendingDeliveryId,
        columnName: "payload",
      },
      JSON.stringify({
        id: pendingDeliveryId,
        event: "ticket.created",
        data: { ticketId: slaBreachTicketId },
      }),
    );

    const snoozeDurationMs = 600_000;
    const initialSnoozedTotalMs = 120_000;
    const oldDueAt = baseNow + 3_600_000;
    const oldThirtyOneDaysAgo = baseNow - 31 * 86_400_000;

    await env.DB.batch([
      env.DB.prepare(
        `INSERT INTO customers (id, organization_id, name, email, primary_email_blind_idx, enc_key_version, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, 'k1', ?, ?)`,
      ).bind(customerId, orgId, k1CustName, k1CustEmail, k1CustBlind, baseNow, baseNow),
      env.DB.prepare(
        `INSERT INTO customer_identities (id, organization_id, customer_id, kind, address, address_blind_idx, is_primary, source, enc_key_version, created_at, updated_at)
         VALUES (?, ?, ?, 'email', ?, ?, 1, 'manual', 'k1', ?, ?)`,
      ).bind(identityId, orgId, customerId, k1IdentAddr, k1IdentBlind, baseNow, baseNow),
      // Breached SLA ticket (currently 'ok', next_sla_due_at in the past)
      env.DB.prepare(
        `INSERT INTO tickets (id, organization_id, number, customer_id, inbox_id, subject, status, priority, enc_key_version, next_sla_due_at, next_sla_kind, sla_state, created_at, updated_at)
         VALUES (?, ?, 2001, ?, ?, ?, 'open', 'high', 'k2', ?, 'first_response', 'ok', ?, ?)`,
      ).bind(
        slaBreachTicketId,
        orgId,
        customerId,
        defaultInboxId,
        breachSubj,
        baseNow - 60_000,
        baseNow,
        baseNow,
      ),
      // Due soon SLA ticket (currently 'ok', due in 10 minutes)
      env.DB.prepare(
        `INSERT INTO tickets (id, organization_id, number, customer_id, inbox_id, subject, status, priority, enc_key_version, next_sla_due_at, next_sla_kind, sla_state, created_at, updated_at)
         VALUES (?, ?, 2002, ?, ?, ?, 'open', 'normal', 'k2', ?, 'resolution', 'ok', ?, ?)`,
      ).bind(
        slaDueSoonTicketId,
        orgId,
        customerId,
        defaultInboxId,
        dueSoonSubj,
        baseNow + 600_000,
        baseNow,
        baseNow,
      ),
      // Expired snooze ticket
      env.DB.prepare(
        `INSERT INTO tickets (id, organization_id, number, customer_id, inbox_id, subject, status, priority, enc_key_version, first_response_due_at, next_sla_due_at, next_sla_kind, sla_state, snoozed_until, snooze_started_at, snooze_reason, snoozed_total_ms, created_at, updated_at)
         VALUES (?, ?, 2003, ?, ?, ?, 'pending', 'normal', 'k2', ?, ?, 'first_response', 'ok', ?, ?, ?, ?, ?, ?)`,
      ).bind(
        snoozedTicketId,
        orgId,
        customerId,
        defaultInboxId,
        snoozeSubj,
        oldDueAt,
        oldDueAt,
        baseNow - 1_000,
        baseNow - snoozeDurationMs,
        snoozeReason,
        initialSnoozedTotalMs,
        baseNow,
        baseNow,
      ),
      // Outbound mail job + message
      env.DB.prepare(
        `INSERT INTO messages (id, organization_id, ticket_id, author_type, kind, body_format, body_text, enc_key_version, created_at)
         VALUES (?, ?, ?, 'agent', 'message', 'plain', ?, 'k2', ?)`,
      ).bind(messageId, orgId, slaBreachTicketId, msgBody, baseNow),
      env.DB.prepare(
        `INSERT INTO outbound_mail_jobs (id, organization_id, message_id, idempotency_key, status, attempts, next_attempt_at, lease_until, dispatch_until, generation, envelope, enc_key_version, created_at, updated_at)
         VALUES (?, ?, ?, ?, 'pending', 0, ?, 0, 0, 1, ?, 'k2', ?, ?)`,
      ).bind(
        outboundJobId,
        orgId,
        messageId,
        `idem_${outboundJobId}`,
        baseNow - 5_000,
        outEnvelope,
        baseNow,
        baseNow,
      ),
      // Due inbound mail event
      env.DB.prepare(
        `INSERT INTO inbound_mail_events (id, inbox_id, organization_id, staging_object_key, envelope_to, status, attempts, lease_until, dispatch_until, next_attempt_at, generation, created_at, updated_at)
         VALUES (?, ?, ?, ?, 'support@rezolv.help', 'staged', 0, 0, 0, ?, 1, ?, ?)`,
      ).bind(
        inboundEventId,
        defaultInboxId,
        orgId,
        `_mail-staging/${inboundEventId}.eml`,
        baseNow - 5_000,
        baseNow,
        baseNow,
      ),
      // Subscribed webhook endpoint + pending delivery
      env.DB.prepare(
        `INSERT INTO webhook_endpoints (id, organization_id, kind, url, secret, config, enc_key_version, events, enabled, failure_count, created_at, updated_at)
         VALUES (?, ?, 'generic', 'https://hooks.public-receiver.example.org/rezolv', ?, NULL, 'k2', ?, 1, 0, ?, ?)`,
      ).bind(
        endpointId,
        orgId,
        whSecret,
        JSON.stringify(["ticket.created", "ticket.sla_breached"]),
        baseNow,
        baseNow,
      ),
      env.DB.prepare(
        `INSERT INTO webhook_deliveries (id, organization_id, endpoint_id, event, payload, enc_key_version, status, attempts, lease_until, next_attempt_at, created_at, updated_at)
         VALUES (?, ?, ?, 'ticket.created', ?, 'k2', 'pending', 0, 0, ?, ?, ?)`,
      ).bind(pendingDeliveryId, orgId, endpointId, whPayload, baseNow - 5_000, baseNow, baseNow),
      // Expired pruning targets (sessions, system_mail_deliveries, rate_limit_counters)
      env.DB.prepare(
        `INSERT INTO sessions (id, user_id, organization_id, token_hash, csrf_token_hash, expires_at, last_seen_at, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      ).bind(
        expiredSessionId,
        ownerUserRow!.id,
        orgId,
        `tok_${expiredSessionId}`,
        `csrf_${expiredSessionId}`,
        baseNow - 10_000,
        baseNow - 20_000,
        baseNow - 30_000,
      ),
      env.DB.prepare(
        `INSERT INTO system_mail_deliveries (id, provider_message_id, kind, provider, status, created_at, updated_at)
         VALUES (?, ?, 'invitation', 'capture', 'sent', ?, ?)`,
      ).bind(
        expiredSysMailId,
        `<sys-${expiredSysMailId}@rezolv.help>`,
        oldThirtyOneDaysAgo,
        oldThirtyOneDaysAgo,
      ),
      env.DB.prepare(
        `INSERT INTO rate_limit_counters (key, window_start, count, expires_at)
         VALUES ('rl:expired:test', ?, 5, ?)`,
      ).bind(baseNow - 120_000, baseNow - 1_000),
      // Pending maintenance task (will be enqueued to MAINTENANCE_QUEUE)
      env.DB.prepare(
        `INSERT INTO maintenance_tasks (id, kind, organization_id, customer_id, cursor, generation, status, attempts, lease_until, dispatch_until, next_attempt_at, created_at, updated_at)
         VALUES (?, 'uploads', ?, NULL, NULL, 1, 'pending', 0, 0, 0, ?, ?, ?)`,
      ).bind(maintTaskId, orgId, baseNow - 5_000, baseNow, baseNow),
    ]);

    const outboundCapture = createCaptureQueue();
    const inboundCapture = createCaptureQueue();
    const maintCapture = createCaptureQueue();
    const populatedCounting = createIndependentCountingDb(env.DB);
    const deliveredWebhookEvents: string[] = [];

    const mockFetch: typeof fetch = async (input, init) => {
      const url =
        typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (url.startsWith("https://cloudflare-dns.com/dns-query")) {
        const parsed = new URL(url);
        const type = parsed.searchParams.get("type");
        return new Response(
          JSON.stringify({
            Status: 0,
            Answer:
              type === "A"
                ? [{ name: "hooks.public-receiver.example.org.", type: 1, data: "93.184.216.34" }]
                : [],
          }),
          { status: 200, headers: { "Content-Type": "application/dns-json" } },
        );
      }
      const headers = new Headers(init?.headers);
      deliveredWebhookEvents.push(headers.get("X-Rezolv-Event") ?? "unknown");
      return new Response("ok", { status: 200 });
    };

    const populatedEnv = buildTestEnv({
      DB: populatedCounting.db,
      ENCRYPTION_KEYS: ROTATION_KEY_RING_JSON,
      OUTBOUND_MAIL_QUEUE: outboundCapture.queue,
      INBOUND_MAIL_QUEUE: inboundCapture.queue,
      MAINTENANCE_QUEUE: maintCapture.queue,
    });

    const popCtx = createTrackingExecutionContext();
    const popResult = await runScheduledMaintenance(populatedEnv, popCtx.ctx, {
      nowMs: baseNow,
      fetchFn: mockFetch,
      dohFetchFn: mockFetch,
    });
    await popCtx.drain();

    // HARD BUDGET ASSERTION: total D1 statements MUST be <= 35!!
    expect(popResult.steps.every((s) => s.ok)).toBe(true);
    expect(populatedCounting.getCount()).toBeLessThanOrEqual(MAX_CRON_D1_STATEMENTS);
    expect(popResult.d1StatementsUsed).toBe(populatedCounting.getCount());
    console.info(
      `[phase4b-budget] idle=${idleResult.d1StatementsUsed}/${MAX_CRON_D1_STATEMENTS}, populated=${popResult.d1StatementsUsed}/${MAX_CRON_D1_STATEMENTS}`,
    );

    // Verify SLA promotions & breach webhook emission
    const breachedRow = await env.DB.prepare(
      "SELECT sla_state, sla_breach_notified_at FROM tickets WHERE id = ?",
    )
      .bind(slaBreachTicketId)
      .first<{ sla_state: string; sla_breach_notified_at: number | null }>();
    expect(breachedRow?.sla_state).toBe("breached");
    expect(breachedRow?.sla_breach_notified_at).toBe(baseNow);

    const dueSoonRow = await env.DB.prepare("SELECT sla_state FROM tickets WHERE id = ?")
      .bind(slaDueSoonTicketId)
      .first<{ sla_state: string }>();
    expect(dueSoonRow?.sla_state).toBe("due_soon");

    // Both the pre-existing `ticket.created` retry AND the newly emitted `ticket.sla_breached` webhook delivered!
    expect(deliveredWebhookEvents).toContain("ticket.created");
    expect(deliveredWebhookEvents).toContain("ticket.sla_breached");

    // Verify snooze wake accumulated `snoozed_total_ms` and shifted due dates
    const wokenRow = await env.DB.prepare(
      "SELECT snoozed_until, snooze_started_at, snooze_reason, snoozed_total_ms, first_response_due_at, next_sla_due_at FROM tickets WHERE id = ?",
    )
      .bind(snoozedTicketId)
      .first<{
        snoozed_until: number | null;
        snooze_started_at: number | null;
        snooze_reason: string | null;
        snoozed_total_ms: number;
        first_response_due_at: number | null;
        next_sla_due_at: number | null;
      }>();
    expect(wokenRow?.snoozed_until).toBeNull();
    expect(wokenRow?.snooze_started_at).toBeNull();
    expect(wokenRow?.snooze_reason).toBeNull();
    expect(wokenRow?.snoozed_total_ms).toBe(initialSnoozedTotalMs + snoozeDurationMs);
    expect(wokenRow?.first_response_due_at).toBe(oldDueAt + snoozeDurationMs);
    expect(wokenRow?.next_sla_due_at).toBe(oldDueAt + snoozeDurationMs);

    // Verify `ticket.unsnoozed` audit activity was recorded in the snooze-wake batch
    const unsnoozeAct = await env.DB.prepare(
      "SELECT event_type, actor_type FROM activity_logs WHERE ticket_id = ? AND event_type = 'ticket.unsnoozed' LIMIT 1",
    )
      .bind(snoozedTicketId)
      .first<{ event_type: string; actor_type: string }>();
    expect(unsnoozeAct).toEqual({ event_type: "ticket.unsnoozed", actor_type: "system" });

    // Verify mail dispatch & dispatch_until stamping
    expect(outboundCapture.sent).toEqual([
      { jobId: outboundJobId, organizationId: orgId, generation: 1 },
    ]);
    expect(inboundCapture.sent).toEqual([{ eventId: inboundEventId, generation: 1 }]);

    // Verify expired sessions / system_mail_deliveries / rate_limit_counters were pruned
    const [sessCheck, sysMailCheck, rlCheck] = await env.DB.batch([
      env.DB.prepare("SELECT id FROM sessions WHERE id = ?").bind(expiredSessionId),
      env.DB.prepare("SELECT id FROM system_mail_deliveries WHERE id = ?").bind(expiredSysMailId),
      env.DB.prepare("SELECT key FROM rate_limit_counters WHERE key = 'rl:expired:test'"),
    ]);
    expect(sessCheck?.results).toHaveLength(0);
    expect(sysMailCheck?.results).toHaveLength(0);
    expect(rlCheck?.results).toHaveLength(0);

    // Verify FLE key rotation rotated `customers` k1 -> k2 + recomputed `primary_email_blind_idx`
    const rotatedCust = await env.DB.prepare(
      "SELECT name, email, primary_email_blind_idx, enc_key_version FROM customers WHERE id = ?",
    )
      .bind(customerId)
      .first<{
        name: string;
        email: string;
        primary_email_blind_idx: string;
        enc_key_version: string;
      }>();
    expect(rotatedCust?.enc_key_version).toBe("k2");
    expect(rotatedCust?.name).toMatch(/^enc:v1:k2:/);
    expect(rotatedCust?.email).toMatch(/^enc:v1:k2:/);
    expect(
      await decryptField(
        k2Ring,
        { organizationId: orgId, tableName: "customers", rowId: customerId, columnName: "email" },
        rotatedCust!.email,
      ),
    ).toBe("alice.rotate@example.com");
    const expectedK2CustBlind = await computeBlindIndex(k2Ring, {
      keyId: "k2",
      organizationId: orgId,
      tableName: "customers",
      columnName: "email",
      value: "alice.rotate@example.com",
    });
    expect(rotatedCust?.primary_email_blind_idx).toBe(expectedK2CustBlind);
    expect(rotatedCust?.primary_email_blind_idx).not.toBe(k1CustBlind);

    // Verify maintenance task was dispatched to MAINTENANCE_QUEUE
    expect(maintCapture.sent).toEqual([
      { taskId: maintTaskId, kind: "uploads", organizationId: orgId, generation: 1 },
    ]);

    // --- 3C. Rotate remaining `customer_identities` + encrypted R2 `attachments` k1 -> k2 ---
    const attId = generateId(ID_PREFIXES.attachment);
    const attObjectKey = `${orgId}/uploads/${attId}`;
    const k1Ssec = await deriveR2SsecKey(k1Ring, "k1", orgId);
    await env.ATTACHMENTS.put(attObjectKey, utf8Encode("secret-attachment-bytes"), {
      ssecKey: k1Ssec.buffer,
      httpMetadata: { contentType: "text/plain" },
    });
    await env.DB.prepare(
      `INSERT INTO attachments (id, organization_id, ticket_id, message_id, object_key, filename, content_type, size, checksum, enc_key_version, created_at)
       VALUES (?, ?, ?, ?, ?, 'note.txt', 'text/plain', 23, 'abc123', 'k1', ?)`,
    )
      .bind(attId, orgId, slaBreachTicketId, messageId, attObjectKey, baseNow)
      .run();

    // Rotate `customer_identities` (<= 3 D1 statements)
    const rotIdentCount = createIndependentCountingDb(env.DB);
    const rotIdentRes = await rotateEncryptedFields(
      rotIdentCount.db,
      env.ATTACHMENTS,
      k2Ring,
      baseNow + 1_000,
    );
    expect(rotIdentRes.table).toBe("customer_identities");
    expect(rotIdentRes.rotatedRows).toBe(1);
    expect(rotIdentCount.getCount()).toBeLessThanOrEqual(3);

    const rotatedIdent = await env.DB.prepare(
      "SELECT address, address_blind_idx, enc_key_version FROM customer_identities WHERE id = ?",
    )
      .bind(identityId)
      .first<{ address: string; address_blind_idx: string; enc_key_version: string }>();
    expect(rotatedIdent?.enc_key_version).toBe("k2");
    expect(rotatedIdent?.address).toMatch(/^enc:v1:k2:/);
    expect(rotatedIdent?.address_blind_idx).toBe(
      await computeBlindIndex(k2Ring, {
        keyId: "k2",
        organizationId: orgId,
        tableName: "customer_identities",
        columnName: "address",
        value: "alice.rotate@example.com",
      }),
    );

    // Rotate `attachments` SSE-C R2 object from k1 -> k2 (<= 3 D1 statements)
    const rotAttCount = createIndependentCountingDb(env.DB);
    const rotAttRes = await rotateEncryptedFields(
      rotAttCount.db,
      env.ATTACHMENTS,
      k2Ring,
      baseNow + 2_000,
    );
    expect(rotAttRes.table).toBe("attachments");
    expect(rotAttRes.rotatedRows).toBe(1);
    expect(rotAttRes.r2RotatedObjects).toBe(1);
    expect(rotAttCount.getCount()).toBeLessThanOrEqual(3);

    const k2Ssec = await deriveR2SsecKey(k2Ring, "k2", orgId);
    const rotatedR2Obj = await env.ATTACHMENTS.get(attObjectKey, { ssecKey: k2Ssec.buffer });
    expect(rotatedR2Obj).not.toBeNull();
    expect(utf8Decode(new Uint8Array(await rotatedR2Obj!.arrayBuffer()))).toBe(
      "secret-attachment-bytes",
    );

    // Clean up test rows before next test
    await env.DB.batch([
      env.DB.prepare("DELETE FROM maintenance_tasks WHERE id = ?").bind(maintTaskId),
      env.DB.prepare("DELETE FROM inbound_mail_events WHERE id = ?").bind(inboundEventId),
      env.DB.prepare("DELETE FROM webhook_endpoints WHERE id = ?").bind(endpointId),
      env.DB.prepare("DELETE FROM tickets WHERE customer_id = ?").bind(customerId),
      env.DB.prepare("DELETE FROM customers WHERE id = ?").bind(customerId),
    ]);
    await env.ATTACHMENTS.delete(attObjectKey);
  });

  // -------------------------------------------------------------------------
  // 4. Inline maintenance fallback (MAINTENANCE_QUEUE unbound) & worker.queue("rezolv-maintenance")
  // -------------------------------------------------------------------------
  it("runs inline GDPR erasure fallback when MAINTENANCE_QUEUE is unbound, handles worker.queue('rezolv-maintenance'), and fails closed on worker.scheduled", async () => {
    const nowMs = 1_780_000_000_000;
    const keyring = createKeyring({
      AUTH_SECRET: TEST_AUTH_SECRET,
      ENCRYPTION_KEYS: SINGLE_KEY_RING_JSON,
    });

    // --- 4A. Inline fallback erasing a customer when MAINTENANCE_QUEUE is unbound ---
    const eraseCustomerId = generateId(ID_PREFIXES.customer);
    const eraseTicketId = generateId(ID_PREFIXES.ticket);
    const eraseTaskId = generateId(ID_PREFIXES.maintenanceTask);

    const cName = await encryptField(
      keyring,
      { organizationId: orgId, tableName: "customers", rowId: eraseCustomerId, columnName: "name" },
      "GDPR Inline Customer",
    );
    const cEmail = await encryptField(
      keyring,
      {
        organizationId: orgId,
        tableName: "customers",
        rowId: eraseCustomerId,
        columnName: "email",
      },
      "gdpr.inline@example.com",
    );
    const cBlind = await computeBlindIndex(keyring, {
      organizationId: orgId,
      tableName: "customers",
      columnName: "email",
      value: "gdpr.inline@example.com",
    });
    const tSubj = await encryptField(
      keyring,
      { organizationId: orgId, tableName: "tickets", rowId: eraseTicketId, columnName: "subject" },
      "Erase me inline",
    );

    await env.DB.batch([
      env.DB.prepare(
        `INSERT INTO customers (id, organization_id, name, email, primary_email_blind_idx, enc_key_version, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, 'k1', ?, ?)`,
      ).bind(eraseCustomerId, orgId, cName, cEmail, cBlind, nowMs, nowMs),
      env.DB.prepare(
        `INSERT INTO tickets (id, organization_id, number, customer_id, inbox_id, subject, status, priority, enc_key_version, created_at, updated_at)
         VALUES (?, ?, 3001, ?, ?, ?, 'open', 'normal', 'k1', ?, ?)`,
      ).bind(eraseTicketId, orgId, eraseCustomerId, defaultInboxId, tSubj, nowMs, nowMs),
      env.DB.prepare(
        `INSERT INTO maintenance_tasks (id, kind, organization_id, customer_id, cursor, generation, status, attempts, lease_until, dispatch_until, next_attempt_at, created_at, updated_at)
         VALUES (?, 'erasure', ?, ?, NULL, 1, 'pending', 0, 0, 0, ?, ?, ?)`,
      ).bind(eraseTaskId, orgId, eraseCustomerId, nowMs - 1_000, nowMs, nowMs),
    ]);

    const unboundCounting = createIndependentCountingDb(env.DB);
    const unboundEnv = buildTestEnv({
      DB: unboundCounting.db,
      MAINTENANCE_QUEUE: undefined,
    });
    const fallbackCtx = createTrackingExecutionContext();
    const fallbackRes = await runScheduledMaintenance(unboundEnv, fallbackCtx.ctx, { nowMs });
    await fallbackCtx.drain();

    expect(unboundCounting.getCount()).toBeLessThanOrEqual(MAX_CRON_D1_STATEMENTS);
    const maintStep = fallbackRes.steps.find((s) => s.name === "maintenanceDispatchOrFallback");
    expect(maintStep?.ok).toBe(true);
    expect(maintStep?.details?.action).toBe("inline");

    const erasedCust = await env.DB.prepare("SELECT id FROM customers WHERE id = ?")
      .bind(eraseCustomerId)
      .first<{ id: string }>();
    expect(erasedCust).toBeNull();
    const completedTask = await env.DB.prepare("SELECT status FROM maintenance_tasks WHERE id = ?")
      .bind(eraseTaskId)
      .first<{ status: string }>();
    expect(completedTask?.status).toBe("completed");

    // --- 4B. worker.queue("rezolv-maintenance") processes queued tasks cleanly ---
    const orphanAttId = generateId(ID_PREFIXES.attachment);
    const orphanObjKey = `${orgId}/uploads/${orphanAttId}`;
    const hostTicketId = generateId(ID_PREFIXES.ticket);
    const hostCustId = generateId(ID_PREFIXES.customer);
    const attMaintTaskId = generateId(ID_PREFIXES.maintenanceTask);
    const searchMaintTaskId = generateId(ID_PREFIXES.maintenanceTask);

    await env.ATTACHMENTS.put(orphanObjKey, utf8Encode("orphaned upload"));

    const hcName = await encryptField(
      keyring,
      { organizationId: orgId, tableName: "customers", rowId: hostCustId, columnName: "name" },
      "Queue Maint Customer",
    );
    const hcEmail = await encryptField(
      keyring,
      { organizationId: orgId, tableName: "customers", rowId: hostCustId, columnName: "email" },
      "queue.maint@example.com",
    );
    const hcBlind = await computeBlindIndex(keyring, {
      organizationId: orgId,
      tableName: "customers",
      columnName: "email",
      value: "queue.maint@example.com",
    });
    const htSubj = await encryptField(
      keyring,
      { organizationId: orgId, tableName: "tickets", rowId: hostTicketId, columnName: "subject" },
      "Searchable Maint Subject Token",
    );

    await env.DB.batch([
      env.DB.prepare(
        `INSERT INTO customers (id, organization_id, name, email, primary_email_blind_idx, enc_key_version, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, 'k1', ?, ?)`,
      ).bind(hostCustId, orgId, hcName, hcEmail, hcBlind, nowMs, nowMs),
      env.DB.prepare(
        `INSERT INTO tickets (id, organization_id, number, customer_id, inbox_id, subject, status, priority, enc_key_version, created_at, updated_at)
         VALUES (?, ?, 3002, ?, ?, ?, 'open', 'normal', 'k1', ?, ?)`,
      ).bind(hostTicketId, orgId, hostCustId, defaultInboxId, htSubj, nowMs, nowMs),
      env.DB.prepare(
        `INSERT INTO attachments (id, organization_id, ticket_id, message_id, object_key, filename, content_type, size, checksum, enc_key_version, created_at)
         VALUES (?, ?, ?, NULL, ?, 'orphan.txt', 'text/plain', 15, 'deadbeef', 'plain', ?)`,
      ).bind(orphanAttId, orgId, hostTicketId, orphanObjKey, nowMs - 48 * 3_600_000),
      env.DB.prepare(
        `INSERT INTO maintenance_tasks (id, kind, organization_id, customer_id, cursor, generation, status, attempts, lease_until, dispatch_until, next_attempt_at, created_at, updated_at)
         VALUES (?, 'attachments', ?, NULL, NULL, 1, 'pending', 0, 0, 0, 0, ?, ?)`,
      ).bind(attMaintTaskId, orgId, nowMs, nowMs),
      env.DB.prepare(
        `INSERT INTO maintenance_tasks (id, kind, organization_id, customer_id, cursor, generation, status, attempts, lease_until, dispatch_until, next_attempt_at, created_at, updated_at)
         VALUES (?, 'search', ?, ?, NULL, 1, 'pending', 0, 0, 0, 0, ?, ?)`,
      ).bind(searchMaintTaskId, orgId, hostCustId, nowMs, nowMs),
    ]);

    const queueEnv = buildTestEnv();
    const attMsg = createMockQueueMessage("q-maint-att", { taskId: attMaintTaskId });
    const searchMsg = createMockQueueMessage("q-maint-search", { taskId: searchMaintTaskId });
    const maintBatch = createMockMessageBatch("rezolv-maintenance", [
      attMsg.message,
      searchMsg.message,
    ]);
    const qCtx = createTrackingExecutionContext();
    await worker.queue!(maintBatch.batch, queueEnv, qCtx.ctx);
    await qCtx.drain();

    expect(attMsg.isAcked()).toBe(true);
    expect(searchMsg.isAcked()).toBe(true);
    expect(await env.ATTACHMENTS.get(orphanObjKey)).toBeNull();
    const attRowAfter = await env.DB.prepare("SELECT id FROM attachments WHERE id = ?")
      .bind(orphanAttId)
      .first();
    expect(attRowAfter).toBeNull();

    // Verify search task indexed the ticket in `ticket_search_rowid_map`
    const ftsMapRow = await env.DB.prepare(
      "SELECT row_id FROM ticket_search_rowid_map WHERE organization_id = ? AND ticket_id = ?",
    )
      .bind(orgId, hostTicketId)
      .first<{ row_id: number }>();
    expect(ftsMapRow?.row_id).toBeGreaterThan(0);

    // Also verify `staging`, `uploads`, and `outbox` task kinds execute cleanly via `processMaintenanceTask`
    for (const kind of ["staging", "uploads", "outbox"] as const) {
      const tid = generateId(ID_PREFIXES.maintenanceTask);
      await env.DB.prepare(
        `INSERT INTO maintenance_tasks (id, kind, organization_id, customer_id, cursor, generation, status, attempts, lease_until, dispatch_until, next_attempt_at, created_at, updated_at)
         VALUES (?, ?, ?, NULL, NULL, 1, 'pending', 0, 0, 0, 0, ?, ?)`,
      )
        .bind(tid, kind, orgId, nowMs, nowMs)
        .run();
      const res = await processMaintenanceTask(
        queueEnv,
        env.DB,
        env.ATTACHMENTS,
        keyring,
        {
          id: tid,
          kind,
          organization_id: orgId,
          customer_id: null,
          cursor: null,
          generation: 1,
          attempts: 0,
        },
        nowMs,
      );
      expect(res.status).toBe("completed");
    }

    // --- 4C. Fail-closed assertMasterSecrets on worker.scheduled ---
    const badEnv = buildTestEnv({ AUTH_SECRET: "short-invalid-secret" });
    const schedCtx = createTrackingExecutionContext();
    const mockController = {
      scheduledTime: nowMs,
      cron: "*/5 * * * *",
      noRetry: () => {},
    } as unknown as ScheduledController;

    await expect(worker.scheduled!(mockController, badEnv, schedCtx.ctx)).rejects.toThrow();

    // Clean up test rows
    await env.DB.batch([
      env.DB.prepare("DELETE FROM ticket_search_rowid_map WHERE ticket_id = ?").bind(hostTicketId),
      env.DB.prepare("DELETE FROM tickets WHERE id = ?").bind(hostTicketId),
      env.DB.prepare("DELETE FROM customers WHERE id = ?").bind(hostCustId),
    ]);
  });

  // -------------------------------------------------------------------------
  // 5. M1: Workerd EXPLAIN QUERY PLAN check on ALL cron-queries.ts + core probe
  // -------------------------------------------------------------------------
  it("verifies EXPLAIN QUERY PLAN on all 37 src/db/cron-queries.ts queries and core EXISTS probe with ZERO SCAN and ZERO USE TEMP B-TREE", async () => {
    expect(ALL_CRON_QUERIES.length).toBeGreaterThanOrEqual(37);

    for (const query of ALL_CRON_QUERIES) {
      const plan = await env.DB.prepare(`EXPLAIN QUERY PLAN ${query.sql}`)
        .bind(...query.sampleParams)
        .all<{ id: number; parent: number; notused: number; detail: string }>();

      const details = plan.results.map((r) => r.detail);
      const planText = details.join(" | ");

      expect(
        details.some((d) => /\bSCAN\b/i.test(d)),
        `Query "${query.name}" performed a table SCAN! Plan: ${planText}`,
      ).toBe(false);
      expect(
        details.some((d) => /USE TEMP B-TREE/i.test(d)),
        `Query "${query.name}" used TEMP B-TREE! Plan: ${planText}`,
      ).toBe(false);
      expect(
        details.some((d) => d.includes(query.expectedIndex)),
        `Query "${query.name}" missed expected index "${query.expectedIndex}". Plan: ${planText}`,
      ).toBe(true);
    }

    // Verify the 16-way core EXISTS probe, 4-way cleanupDiscover probe & 11-way rotation probe have ZERO table SCAN and ZERO TEMP B-TREE!
    const sampleNow = 1_760_000_000_000;
    const probePlan = await env.DB.prepare(`EXPLAIN QUERY PLAN ${CORE_CRON_EXISTS_PROBE_SQL}`)
      .bind(
        sampleNow,
        sampleNow,
        sampleNow,
        sampleNow,
        sampleNow,
        sampleNow,
        sampleNow,
        sampleNow,
        sampleNow,
        sampleNow,
        sampleNow,
        sampleNow,
        sampleNow,
        sampleNow,
      )
      .all<{ id: number; parent: number; notused: number; detail: string }>();
    const probeDetails = probePlan.results.map((r) => r.detail);
    const probePlanText = probeDetails.join(" | ");
    expect(
      probeDetails.some((d) => d !== "SCAN CONSTANT ROW" && /\bSCAN\b/i.test(d)),
      `Core EXISTS probe performed table SCAN! Plan: ${probePlanText}`,
    ).toBe(false);
    expect(
      probeDetails.some((d) => /USE TEMP B-TREE/i.test(d)),
      `Core EXISTS probe used TEMP B-TREE! Plan: ${probePlanText}`,
    ).toBe(false);

    const cleanupPlan = await env.DB.prepare(`EXPLAIN QUERY PLAN ${CLEANUP_DISCOVER_PROBE_SQL}`)
      .bind(sampleNow, sampleNow, sampleNow, sampleNow)
      .all<{ id: number; parent: number; notused: number; detail: string }>();
    const cleanupDetails = cleanupPlan.results.map((r) => r.detail);
    expect(
      cleanupDetails.some((d) => d !== "SCAN CONSTANT ROW" && /\bSCAN\b/i.test(d)),
      `cleanupDiscover probe performed table SCAN! Plan: ${cleanupDetails.join(" | ")}`,
    ).toBe(false);
    expect(
      cleanupDetails.some((d) => /USE TEMP B-TREE/i.test(d)),
      `cleanupDiscover probe used TEMP B-TREE! Plan: ${cleanupDetails.join(" | ")}`,
    ).toBe(false);

    const rotProbePlan = await env.DB.prepare(`EXPLAIN QUERY PLAN ${ROTATION_EXISTS_PROBE_SQL}`)
      .bind("k1", "k1", "k1", "k1", "k1", "k1", "k1", "k1", "k1", "k1", "k1")
      .all<{ id: number; parent: number; notused: number; detail: string }>();
    const rotProbeDetails = rotProbePlan.results.map((r) => r.detail);
    expect(
      rotProbeDetails.some((d) => d !== "SCAN CONSTANT ROW" && /\bSCAN\b/i.test(d)),
      `Rotation EXISTS probe performed table SCAN! Plan: ${rotProbeDetails.join(" | ")}`,
    ).toBe(false);
    expect(
      rotProbeDetails.some((d) => /USE TEMP B-TREE/i.test(d)),
      `Rotation EXISTS probe used TEMP B-TREE! Plan: ${rotProbeDetails.join(" | ")}`,
    ).toBe(false);

    // Verify step fault-isolation: an error in `mailDispatch` queue binding never starves later steps!
    const isoTaskId = generateId(ID_PREFIXES.maintenanceTask);
    const isoMaintCapture = createCaptureQueue();
    await env.DB.prepare(
      `INSERT INTO maintenance_tasks (id, kind, organization_id, customer_id, cursor, generation, status, attempts, lease_until, dispatch_until, next_attempt_at, created_at, updated_at)
       VALUES (?, 'outbox', ?, NULL, NULL, 1, 'pending', 0, 0, 0, 0, ?, ?)`,
    )
      .bind(isoTaskId, orgId, sampleNow, sampleNow)
      .run();

    const brokenOutboundQueue = {
      send: async () => {
        throw new Error("simulated queue outage");
      },
      sendBatch: async () => {
        throw new Error("simulated queue outage");
      },
    } as unknown as Queue<unknown>;
    const isoEnv = buildTestEnv({
      OUTBOUND_MAIL_QUEUE: brokenOutboundQueue,
      MAINTENANCE_QUEUE: isoMaintCapture.queue,
    });
    const isoCtx = createTrackingExecutionContext();
    const isoRes = await runScheduledMaintenance(isoEnv, isoCtx.ctx, { nowMs: sampleNow });
    await isoCtx.drain();
    expect(isoRes.d1StatementsUsed).toBeLessThanOrEqual(MAX_CRON_D1_STATEMENTS);
    const isoMaintStep = isoRes.steps.find((s) => s.name === "maintenanceDispatchOrFallback");
    expect(isoMaintStep?.ok).toBe(true);
    expect(isoMaintStep?.details?.action).toBe("enqueued");
    expect(isoMaintCapture.sent).toHaveLength(1);
    await env.DB.prepare("DELETE FROM maintenance_tasks WHERE id = ?").bind(isoTaskId).run();
  });

  // -------------------------------------------------------------------------
  // 6. B2: cleanupDiscover automatically discovers & cleans attachments, staging, uploads & outbox
  // -------------------------------------------------------------------------
  it("B2: cleanupDiscover automatically discovers and cleans orphan attachments, staging, expired upload intents & old sent outbox rows without hand-seeding maintenance_tasks", async () => {
    const nowMs = 1_790_000_000_000;
    const keyring = createKeyring({
      AUTH_SECRET: TEST_AUTH_SECRET,
      ENCRYPTION_KEYS: SINGLE_KEY_RING_JSON,
    });

    const cId = generateId(ID_PREFIXES.customer);
    const tId = generateId(ID_PREFIXES.ticket);
    const mId = generateId(ID_PREFIXES.message);
    const attId = generateId(ID_PREFIXES.attachment);
    const intentId = generateId(ID_PREFIXES.attachmentUploadIntent);
    const imeId = generateId(ID_PREFIXES.inboundMailEvent);
    const omjId = generateId(ID_PREFIXES.outboundMailJob);

    const attKey = `${orgId}/uploads/${attId}`;
    const intentKey = `${orgId}/uploads/att_expired_intent_obj`;
    const stagingKey = `_mail-staging/${imeId}.eml`;

    await Promise.all([
      env.ATTACHMENTS.put(attKey, utf8Encode("orphan-att-bytes")),
      env.ATTACHMENTS.put(intentKey, utf8Encode("expired-intent-bytes")),
      env.ATTACHMENTS.put(stagingKey, utf8Encode("old-mime-bytes")),
    ]);

    const encName = await encryptField(
      keyring,
      { organizationId: orgId, tableName: "customers", rowId: cId, columnName: "name" },
      "Cleanup Disc Customer",
    );
    const encEmail = await encryptField(
      keyring,
      { organizationId: orgId, tableName: "customers", rowId: cId, columnName: "email" },
      "cleanup.disc@example.com",
    );
    const blindEmail = await computeBlindIndex(keyring, {
      organizationId: orgId,
      tableName: "customers",
      columnName: "email",
      value: "cleanup.disc@example.com",
    });
    const encSubj = await encryptField(
      keyring,
      { organizationId: orgId, tableName: "tickets", rowId: tId, columnName: "subject" },
      "Cleanup Disc Ticket",
    );
    const encBody = await encryptField(
      keyring,
      { organizationId: orgId, tableName: "messages", rowId: mId, columnName: "body_text" },
      "Old sent message",
    );
    const encEnv = await encryptField(
      keyring,
      {
        organizationId: orgId,
        tableName: "outbound_mail_jobs",
        rowId: omjId,
        columnName: "envelope",
      },
      JSON.stringify({ to: "cleanup.disc@example.com", subject: "Old", text: "Old" }),
    );

    await env.DB.batch([
      env.DB.prepare("DELETE FROM maintenance_tasks WHERE status = 'pending'"),
      env.DB.prepare(
        `INSERT INTO customers (id, organization_id, name, email, primary_email_blind_idx, enc_key_version, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, 'k1', ?, ?)`,
      ).bind(cId, orgId, encName, encEmail, blindEmail, nowMs, nowMs),
      env.DB.prepare(
        `INSERT INTO tickets (id, organization_id, number, customer_id, inbox_id, subject, status, priority, enc_key_version, created_at, updated_at)
         VALUES (?, ?, 4001, ?, ?, ?, 'open', 'normal', 'k1', ?, ?)`,
      ).bind(tId, orgId, cId, defaultInboxId, encSubj, nowMs, nowMs),
      env.DB.prepare(
        `INSERT INTO messages (id, organization_id, ticket_id, author_type, kind, body_format, body_text, enc_key_version, created_at)
         VALUES (?, ?, ?, 'agent', 'message', 'plain', ?, 'k1', ?)`,
      ).bind(mId, orgId, tId, encBody, nowMs - 40 * 86_400_000),
      // 1) Orphan attachment > 24h
      env.DB.prepare(
        `INSERT INTO attachments (id, organization_id, ticket_id, message_id, object_key, filename, content_type, size, checksum, enc_key_version, created_at)
         VALUES (?, ?, ?, NULL, ?, 'orphan.bin', 'application/octet-stream', 16, 'abcd', 'plain', ?)`,
      ).bind(attId, orgId, tId, attKey, nowMs - 30 * 3_600_000),
      // 2) Completed inbound staging > 1h
      env.DB.prepare(
        `INSERT INTO inbound_mail_events (id, inbox_id, organization_id, staging_object_key, envelope_to, status, attempts, lease_until, dispatch_until, next_attempt_at, generation, created_at, updated_at)
         VALUES (?, ?, ?, ?, 'support@rezolv.help', 'completed', 1, 0, 0, 0, 1, ?, ?)`,
      ).bind(
        imeId,
        defaultInboxId,
        orgId,
        stagingKey,
        nowMs - 3 * 3_600_000,
        nowMs - 2 * 3_600_000,
      ),
      // 3) Expired unconsumed upload intent
      env.DB.prepare(
        `INSERT INTO attachment_upload_intents (id, object_key, organization_id, user_id, ticket_id, expires_at, consumed_at, created_at)
         VALUES (?, ?, ?, NULL, ?, ?, NULL, ?)`,
      ).bind(intentId, intentKey, orgId, tId, nowMs - 60_000, nowMs - 1_000_000),
      // 4) Old sent outbound_mail_jobs > 30d
      env.DB.prepare(
        `INSERT INTO outbound_mail_jobs (id, organization_id, message_id, idempotency_key, status, attempts, next_attempt_at, lease_until, dispatch_until, generation, envelope, enc_key_version, sent_at, created_at, updated_at)
         VALUES (?, ?, ?, ?, 'sent', 1, 0, 0, 0, 1, ?, 'k1', ?, ?, ?)`,
      ).bind(
        omjId,
        orgId,
        mId,
        `idem_${omjId}`,
        encEnv,
        nowMs - 35 * 86_400_000,
        nowMs - 35 * 86_400_000,
        nowMs - 35 * 86_400_000,
      ),
    ]);

    // Run 4 ticks with MAINTENANCE_QUEUE unbound so cleanupDiscover auto-enqueues all 4 and inline fallback cleans all 4!
    let discoveredAll: string[] = [];
    for (let tick = 0; tick < 4; tick++) {
      const tickCount = createIndependentCountingDb(env.DB);
      const tickEnv = buildTestEnv({ DB: tickCount.db, MAINTENANCE_QUEUE: undefined });
      const ctx = createTrackingExecutionContext();
      const res = await runScheduledMaintenance(tickEnv, ctx.ctx, { nowMs: nowMs + tick * 1_000 });
      await ctx.drain();
      expect(tickCount.getCount()).toBeLessThanOrEqual(MAX_CRON_D1_STATEMENTS);
      const discStep = res.steps.find((s) => s.name === "cleanupDiscover");
      expect(discStep?.ok).toBe(true);
      if (tick === 0) {
        discoveredAll = ((discStep?.details?.discoveredKinds as string[] | undefined) ?? []).sort();
      }
    }

    expect(discoveredAll).toEqual(["attachments", "outbox", "staging", "uploads"]);

    // Verify all 4 targets were cleaned from D1 and R2!
    expect(await env.ATTACHMENTS.get(attKey)).toBeNull();
    expect(await env.ATTACHMENTS.get(intentKey)).toBeNull();
    expect(await env.ATTACHMENTS.get(stagingKey)).toBeNull();
    const [attAfter, imeAfter, intentAfter, omjAfter] = await env.DB.batch([
      env.DB.prepare("SELECT id FROM attachments WHERE id = ?").bind(attId),
      env.DB.prepare("SELECT id FROM inbound_mail_events WHERE id = ?").bind(imeId),
      env.DB.prepare("SELECT id FROM attachment_upload_intents WHERE id = ?").bind(intentId),
      env.DB.prepare("SELECT id FROM outbound_mail_jobs WHERE id = ?").bind(omjId),
    ]);
    expect(attAfter?.results).toHaveLength(0);
    expect(imeAfter?.results).toHaveLength(0);
    expect(intentAfter?.results).toHaveLength(0);
    expect(omjAfter?.results).toHaveLength(0);

    // Clean up host ticket/customer
    await env.DB.batch([
      env.DB.prepare("DELETE FROM tickets WHERE id = ?").bind(tId),
      env.DB.prepare("DELETE FROM customers WHERE id = ?").bind(cId),
    ]);
  });

  // -------------------------------------------------------------------------
  // 7. B4: Retention head-of-line blocking repro (`resolved: 30, closed: null` + 2 older closed + 3 resolved)
  // -------------------------------------------------------------------------
  it("B4: retention erases eligible resolved tickets without head-of-line blocking behind older closed tickets", async () => {
    const nowMs = 1_800_000_000_000;
    const keyring = createKeyring({
      AUTH_SECRET: TEST_AUTH_SECRET,
      ENCRYPTION_KEYS: SINGLE_KEY_RING_JSON,
    });

    const cId = generateId(ID_PREFIXES.customer);
    const closedIds = [generateId(ID_PREFIXES.ticket), generateId(ID_PREFIXES.ticket)];
    const resolvedIds = [
      generateId(ID_PREFIXES.ticket),
      generateId(ID_PREFIXES.ticket),
      generateId(ID_PREFIXES.ticket),
    ];

    const encName = await encryptField(
      keyring,
      { organizationId: orgId, tableName: "customers", rowId: cId, columnName: "name" },
      "Retention Repro Customer",
    );
    const encEmail = await encryptField(
      keyring,
      { organizationId: orgId, tableName: "customers", rowId: cId, columnName: "email" },
      "retention.repro@example.com",
    );
    const blindEmail = await computeBlindIndex(keyring, {
      organizationId: orgId,
      tableName: "customers",
      columnName: "email",
      value: "retention.repro@example.com",
    });

    const seedStmts: D1PreparedStatement[] = [
      env.DB.prepare(
        `INSERT INTO organization_settings (organization_id, key, value, updated_by_user_id, updated_at)
         VALUES (?, 'retention', ?, NULL, ?)
         ON CONFLICT(organization_id, key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
      ).bind(
        orgId,
        JSON.stringify({
          resolvedTicketRetentionDays: 30,
          closedTicketRetentionDays: null,
          auditLogRetentionDays: null,
        }),
        nowMs,
      ),
      env.DB.prepare(
        `INSERT INTO customers (id, organization_id, name, email, primary_email_blind_idx, enc_key_version, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, 'k1', ?, ?)`,
      ).bind(cId, orgId, encName, encEmail, blindEmail, nowMs, nowMs),
    ];

    // 2 older closed tickets (60 days old — ineligible because closedTicketRetentionDays is null!)
    for (let i = 0; i < closedIds.length; i++) {
      const tid = closedIds[i]!;
      const subj = await encryptField(
        keyring,
        { organizationId: orgId, tableName: "tickets", rowId: tid, columnName: "subject" },
        `Old Closed ${i}`,
      );
      seedStmts.push(
        env.DB.prepare(
          `INSERT INTO tickets (id, organization_id, number, customer_id, inbox_id, subject, status, priority, enc_key_version, closed_at, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, 'closed', 'normal', 'k1', ?, ?, ?)`,
        ).bind(
          tid,
          orgId,
          5001 + i,
          cId,
          defaultInboxId,
          subj,
          nowMs - 60 * 86_400_000,
          nowMs - 65 * 86_400_000,
          nowMs - (60 - i) * 86_400_000,
        ),
      );
    }

    // 3 eligible resolved tickets (40 days old — eligible because resolvedTicketRetentionDays is 30!)
    for (let i = 0; i < resolvedIds.length; i++) {
      const tid = resolvedIds[i]!;
      const subj = await encryptField(
        keyring,
        { organizationId: orgId, tableName: "tickets", rowId: tid, columnName: "subject" },
        `Eligible Resolved ${i}`,
      );
      seedStmts.push(
        env.DB.prepare(
          `INSERT INTO tickets (id, organization_id, number, customer_id, inbox_id, subject, status, priority, enc_key_version, resolved_at, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, 'resolved', 'normal', 'k1', ?, ?, ?)`,
        ).bind(
          tid,
          orgId,
          5010 + i,
          cId,
          defaultInboxId,
          subj,
          nowMs - 40 * 86_400_000,
          nowMs - 45 * 86_400_000,
          nowMs - (40 - i) * 86_400_000,
        ),
      );
    }

    await env.DB.batch(seedStmts);

    // Run 2 ticks: tick 1 erases up to 2 resolved tickets, tick 2 erases the 3rd!
    for (let tick = 0; tick < 2; tick++) {
      const tickCount = createIndependentCountingDb(env.DB);
      const tickEnv = buildTestEnv({ DB: tickCount.db });
      const ctx = createTrackingExecutionContext();
      const res = await runScheduledMaintenance(tickEnv, ctx.ctx, { nowMs: nowMs + tick * 1_000 });
      await ctx.drain();
      expect(tickCount.getCount()).toBeLessThanOrEqual(MAX_CRON_D1_STATEMENTS);
      const retStep = res.steps.find((s) => s.name === "retention");
      expect(retStep?.ok).toBe(true);
    }

    // All 3 eligible resolved tickets MUST be erased; both ineligible closed tickets MUST remain!
    const remainingResolved = await env.DB.prepare(
      "SELECT id FROM tickets WHERE id IN (SELECT value FROM json_each(?))",
    )
      .bind(JSON.stringify(resolvedIds))
      .all<{ id: string }>();
    expect(remainingResolved.results).toHaveLength(0);

    const remainingClosed = await env.DB.prepare(
      "SELECT id FROM tickets WHERE id IN (SELECT value FROM json_each(?))",
    )
      .bind(JSON.stringify(closedIds))
      .all<{ id: string }>();
    expect(remainingClosed.results).toHaveLength(2);

    // Clean up retention setting and test rows
    await env.DB.batch([
      env.DB.prepare(
        "DELETE FROM organization_settings WHERE organization_id = ? AND key = 'retention'",
      ).bind(orgId),
      env.DB.prepare("DELETE FROM tickets WHERE customer_id = ?").bind(cId),
      env.DB.prepare("DELETE FROM customers WHERE id = ?").bind(cId),
    ]);
  });

  // -------------------------------------------------------------------------
  // 8. M3: Key rotation preserves updated_at, isolates corrupt rows, recovers SSE-C crash, queues multi-org search
  // -------------------------------------------------------------------------
  it("M3: rotateEncryptedFields preserves tickets.updated_at, isolates corrupt rows, recovers SSE-C crash, and queues search refresh for every distinct org", async () => {
    const nowMs = 1_810_000_000_000;
    const historicUpdatedAt = 1_700_000_000_000;
    const k1Ring = createKeyring({
      AUTH_SECRET: TEST_AUTH_SECRET,
      ENCRYPTION_KEYS: SINGLE_KEY_RING_JSON,
    });
    const k2Ring = createKeyring({
      AUTH_SECRET: TEST_AUTH_SECRET,
      ENCRYPTION_KEYS: ROTATION_KEY_RING_JSON,
    });

    const org2Id = generateId(ID_PREFIXES.organization);
    const cust1Id = generateId(ID_PREFIXES.customer);
    const cust2Id = generateId(ID_PREFIXES.customer);
    const validTkt1 = generateId(ID_PREFIXES.ticket);
    const corruptTkt1 = generateId(ID_PREFIXES.ticket);
    const validTkt2 = generateId(ID_PREFIXES.ticket);
    const crashAttId = generateId(ID_PREFIXES.attachment);
    const crashAttKey = `${orgId}/uploads/${crashAttId}`;

    // Encrypt customers under k2 so `rotateEncryptedFields` targets `tickets` first!
    const [c1Name, c1Email, c1Blind, c2Name, c2Email, c2Blind] = await Promise.all([
      encryptField(
        k2Ring,
        { organizationId: orgId, tableName: "customers", rowId: cust1Id, columnName: "name" },
        "Org1 Cust",
      ),
      encryptField(
        k2Ring,
        { organizationId: orgId, tableName: "customers", rowId: cust1Id, columnName: "email" },
        "org1.m3@example.com",
      ),
      computeBlindIndex(k2Ring, {
        keyId: "k2",
        organizationId: orgId,
        tableName: "customers",
        columnName: "email",
        value: "org1.m3@example.com",
      }),
      encryptField(
        k2Ring,
        { organizationId: org2Id, tableName: "customers", rowId: cust2Id, columnName: "name" },
        "Org2 Cust",
      ),
      encryptField(
        k2Ring,
        { organizationId: org2Id, tableName: "customers", rowId: cust2Id, columnName: "email" },
        "org2.m3@example.com",
      ),
      computeBlindIndex(k2Ring, {
        keyId: "k2",
        organizationId: org2Id,
        tableName: "customers",
        columnName: "email",
        value: "org2.m3@example.com",
      }),
    ]);

    const [t1Subj, t2Subj] = await Promise.all([
      encryptField(
        k1Ring,
        { organizationId: orgId, tableName: "tickets", rowId: validTkt1, columnName: "subject" },
        "Org1 Valid Ticket",
      ),
      encryptField(
        k1Ring,
        { organizationId: org2Id, tableName: "tickets", rowId: validTkt2, columnName: "subject" },
        "Org2 Valid Ticket",
      ),
    ]);

    await env.DB.batch([
      env.DB.prepare("DELETE FROM maintenance_tasks WHERE kind = 'search' AND status = 'pending'"),
      env.DB.prepare(
        `INSERT INTO organizations (id, name, slug, support_email, next_ticket_number, created_at, updated_at)
         VALUES (?, 'Org Two', ?, 'support@org2.rezolv.help', 1001, ?, ?)`,
      ).bind(org2Id, `org2-${org2Id.slice(-6)}`, nowMs, nowMs),
      env.DB.prepare(
        `INSERT INTO customers (id, organization_id, name, email, primary_email_blind_idx, enc_key_version, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, 'k2', ?, ?)`,
      ).bind(cust1Id, orgId, c1Name, c1Email, c1Blind, historicUpdatedAt, historicUpdatedAt),
      env.DB.prepare(
        `INSERT INTO customers (id, organization_id, name, email, primary_email_blind_idx, enc_key_version, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, 'k2', ?, ?)`,
      ).bind(cust2Id, org2Id, c2Name, c2Email, c2Blind, historicUpdatedAt, historicUpdatedAt),
      // Valid k1 ticket in org1
      env.DB.prepare(
        `INSERT INTO tickets (id, organization_id, number, customer_id, inbox_id, subject, status, priority, enc_key_version, created_at, updated_at)
         VALUES (?, ?, 6001, ?, ?, ?, 'resolved', 'normal', 'k1', ?, ?)`,
      ).bind(
        validTkt1,
        orgId,
        cust1Id,
        defaultInboxId,
        t1Subj,
        historicUpdatedAt,
        historicUpdatedAt,
      ),
      // Corrupt k1 ticket in org1 (invalid ciphertext — MUST be isolated without failing valid siblings!)
      env.DB.prepare(
        `INSERT INTO tickets (id, organization_id, number, customer_id, inbox_id, subject, status, priority, enc_key_version, created_at, updated_at)
         VALUES (?, ?, 6002, ?, ?, 'enc:v1:k1:AAAAAAAAAAAAAAAA:BBBBBBBBBBBBBBBBBBBBBB', 'open', 'normal', 'k1', ?, ?)`,
      ).bind(corruptTkt1, orgId, cust1Id, defaultInboxId, historicUpdatedAt, historicUpdatedAt),
      // Valid k1 ticket in org2
      env.DB.prepare(
        `INSERT INTO tickets (id, organization_id, number, customer_id, inbox_id, subject, status, priority, enc_key_version, created_at, updated_at)
         VALUES (?, ?, 6001, ?, NULL, ?, 'resolved', 'normal', 'k1', ?, ?)`,
      ).bind(validTkt2, org2Id, cust2Id, t2Subj, historicUpdatedAt, historicUpdatedAt),
    ]);

    const rotRes = await rotateEncryptedFields(env.DB, env.ATTACHMENTS, k2Ring, nowMs, {
      SEARCH_ENCRYPTION_MODE: "blind_tokens",
    });

    expect(rotRes.table).toBe("tickets");
    expect(rotRes.rotatedRows).toBe(2);
    expect(rotRes.failedRows).toBe(1);
    expect(rotRes.searchRefreshQueuedOrgs).toBe(2);

    // Verify both valid tickets rotated to k2 AND preserved `updated_at` verbatim!
    const [t1After, t2After, corruptAfter] = await env.DB.batch([
      env.DB.prepare("SELECT enc_key_version, updated_at FROM tickets WHERE id = ?").bind(
        validTkt1,
      ),
      env.DB.prepare("SELECT enc_key_version, updated_at FROM tickets WHERE id = ?").bind(
        validTkt2,
      ),
      env.DB.prepare("SELECT enc_key_version FROM tickets WHERE id = ?").bind(corruptTkt1),
    ]);
    expect(t1After?.results?.[0]).toEqual({ enc_key_version: "k2", updated_at: historicUpdatedAt });
    expect(t2After?.results?.[0]).toEqual({ enc_key_version: "k2", updated_at: historicUpdatedAt });
    expect(corruptAfter?.results?.[0]).toEqual({ enc_key_version: "k1" });

    // Verify search maintenance tasks were queued for BOTH org1 AND org2!
    const searchTasks = await env.DB.prepare(
      "SELECT organization_id FROM maintenance_tasks WHERE kind = 'search' AND status = 'pending'",
    ).all<{ organization_id: string }>();
    const queuedOrgs = searchTasks.results.map((r) => r.organization_id).sort();
    expect(queuedOrgs).toEqual([orgId, org2Id].sort());

    // Delete corrupt ticket so next rotation targets `attachments` SSE-C crash-recovery test
    await env.DB.prepare("DELETE FROM tickets WHERE id = ?").bind(corruptTkt1).run();

    // Simulate SSE-C crash recovery: R2 object is ALREADY encrypted under `k2`, while D1 still says `enc_key_version = 'k1'`!
    const k2Ssec = await deriveR2SsecKey(k2Ring, "k2", orgId);
    await env.ATTACHMENTS.put(crashAttKey, utf8Encode("already-rotated-in-r2"), {
      ssecKey: k2Ssec.buffer,
    });
    await env.DB.prepare(
      `INSERT INTO attachments (id, organization_id, ticket_id, message_id, object_key, filename, content_type, size, checksum, enc_key_version, created_at)
       VALUES (?, ?, ?, NULL, ?, 'crash.txt', 'text/plain', 21, '1234', 'k1', ?)`,
    )
      .bind(crashAttId, orgId, validTkt1, crashAttKey, nowMs)
      .run();

    const attRot = await rotateEncryptedFields(env.DB, env.ATTACHMENTS, k2Ring, nowMs + 1_000);
    expect(attRot.table).toBe("attachments");
    expect(attRot.rotatedRows).toBe(1);
    expect(attRot.failedRows).toBe(0);
    const attAfter = await env.DB.prepare("SELECT enc_key_version FROM attachments WHERE id = ?")
      .bind(crashAttId)
      .first<{ enc_key_version: string }>();
    expect(attAfter?.enc_key_version).toBe("k2");
    const recoveredObj = await env.ATTACHMENTS.get(crashAttKey, { ssecKey: k2Ssec.buffer });
    expect(recoveredObj).not.toBeNull();
    expect(utf8Decode(new Uint8Array(await recoveredObj!.arrayBuffer()))).toBe(
      "already-rotated-in-r2",
    );

    // Clean up
    await env.ATTACHMENTS.delete(crashAttKey);
    await env.DB.batch([
      env.DB.prepare("DELETE FROM maintenance_tasks WHERE kind = 'search' AND status = 'pending'"),
      env.DB.prepare("DELETE FROM tickets WHERE id IN (?, ?)").bind(validTkt1, validTkt2),
      env.DB.prepare("DELETE FROM customers WHERE id IN (?, ?)").bind(cust1Id, cust2Id),
      env.DB.prepare("DELETE FROM organizations WHERE id = ?").bind(org2Id),
    ]);
  });

  // -------------------------------------------------------------------------
  // 9. B1 + B3: Hard BudgetedD1 refusal + live SQL interceptor EXPLAIN QUERY PLAN on every cron SELECT
  // -------------------------------------------------------------------------
  it("B1 + B3: enforces hard CronBudgetExhaustedError before statement #N+1 and verifies ZERO SCAN / ZERO USE TEMP B-TREE on every live SELECT executed during a populated cron tick", async () => {
    // Part A: Prove BudgetedD1 hard-refuses BEFORE executing statement #4 on a 3-statement cap!
    const outerCounter = createIndependentCountingDb(env.DB);
    const budgeted3 = createBudgetedD1(outerCounter.db, 3);
    await budgeted3.db.prepare("SELECT 1 AS x").first();
    await budgeted3.db.prepare("SELECT 2 AS x").first();
    await budgeted3.db.prepare("SELECT 3 AS x").first();
    expect(outerCounter.getCount()).toBe(3);
    expect(budgeted3.remaining()).toBe(0);
    expect(() => budgeted3.db.prepare("SELECT 4 AS x").first()).toThrow(CronBudgetExhaustedError);
    // Underlying D1 NEVER saw statement #4!
    expect(outerCounter.getCount()).toBe(3);

    // Part B: Live SQL interceptor capturing EVERY SELECT executed during populated cron tick + inline search
    const capturedSelects: Array<{ readonly sql: string; readonly params: readonly unknown[] }> =
      [];
    const nativeMap = new WeakMap<object, D1PreparedStatement>();
    const metaMap = new WeakMap<object, { sql: string; params: unknown[] }>();

    function wrapSqlStmt(
      raw: D1PreparedStatement,
      sql: string,
      params: unknown[],
    ): D1PreparedStatement {
      const recordIfSelect = () => {
        if (/^\s*SELECT\b/i.test(sql)) {
          capturedSelects.push({ sql, params: [...params] });
        }
      };
      const proxy = new Proxy(raw, {
        get(target, prop) {
          if (prop === "bind") {
            return (...args: unknown[]) => wrapSqlStmt(target.bind(...args), sql, args);
          }
          if (prop === "first") {
            return (col?: string) => {
              recordIfSelect();
              return col !== undefined ? target.first(col) : target.first();
            };
          }
          if (prop === "all") {
            return () => {
              recordIfSelect();
              return target.all();
            };
          }
          if (prop === "run") {
            return () => {
              recordIfSelect();
              return target.run();
            };
          }
          const val = Reflect.get(target, prop, target);
          return typeof val === "function" ? val.bind(target) : val;
        },
      });
      nativeMap.set(proxy, raw);
      metaMap.set(proxy, { sql, params });
      return proxy;
    }

    const interceptDb = new Proxy(env.DB, {
      get(target, prop) {
        if (prop === "prepare") {
          return (sql: string) => wrapSqlStmt(target.prepare(sql), sql, []);
        }
        if (prop === "batch") {
          return <T = unknown>(stmts: D1PreparedStatement[]) => {
            for (const s of stmts) {
              const meta = metaMap.get(s);
              if (meta && /^\s*SELECT\b/i.test(meta.sql)) {
                capturedSelects.push({ sql: meta.sql, params: [...meta.params] });
              }
            }
            return target.batch<T>(stmts.map((s) => nativeMap.get(s) ?? s));
          };
        }
        const val = Reflect.get(target, prop, target);
        return typeof val === "function" ? val.bind(target) : val;
      },
    });

    const nowMs = 1_820_000_000_000;
    const keyring = createKeyring({
      AUTH_SECRET: TEST_AUTH_SECRET,
      ENCRYPTION_KEYS: SINGLE_KEY_RING_JSON,
    });

    // Seed search maintenance + retention setting + backup_schedule + k1 customer so live SQL
    // interceptor captures & EXPLAIN-verifies SELECTs across EVERY cron subsystem!
    const cId = generateId(ID_PREFIXES.customer);
    const tId = generateId(ID_PREFIXES.ticket);
    const searchTaskId = generateId(ID_PREFIXES.maintenanceTask);
    const k1RingForPlan = createKeyring({
      AUTH_SECRET: TEST_AUTH_SECRET,
      ENCRYPTION_KEYS: SINGLE_KEY_RING_JSON,
    });
    const encName = await encryptField(
      k1RingForPlan,
      { organizationId: orgId, tableName: "customers", rowId: cId, columnName: "name" },
      "Plan Check Cust",
    );
    const encEmail = await encryptField(
      k1RingForPlan,
      { organizationId: orgId, tableName: "customers", rowId: cId, columnName: "email" },
      "plan.check@example.com",
    );
    const blindEmail = await computeBlindIndex(k1RingForPlan, {
      keyId: "k1",
      organizationId: orgId,
      tableName: "customers",
      columnName: "email",
      value: "plan.check@example.com",
    });
    const encSubj = await encryptField(
      keyring,
      { organizationId: orgId, tableName: "tickets", rowId: tId, columnName: "subject" },
      "Plan Check Ticket",
    );

    await env.DB.batch([
      env.DB.prepare("DELETE FROM maintenance_tasks WHERE status = 'pending'"),
      env.DB.prepare(
        `INSERT INTO organization_settings (organization_id, key, value, updated_by_user_id, updated_at)
         VALUES (?, 'retention', ?, NULL, ?)
         ON CONFLICT(organization_id, key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
      ).bind(
        orgId,
        JSON.stringify({
          resolvedTicketRetentionDays: 30,
          closedTicketRetentionDays: 60,
          auditLogRetentionDays: null,
        }),
        nowMs,
      ),
      env.DB.prepare(
        `INSERT INTO organization_settings (organization_id, key, value, updated_by_user_id, updated_at)
         VALUES (?, 'backup_schedule', ?, NULL, ?)
         ON CONFLICT(organization_id, key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
      ).bind(
        orgId,
        JSON.stringify({ enabled: false, dayOfWeek: 0, hourUtc: 3, lastScheduledAt: null }),
        nowMs,
      ),
      env.DB.prepare(
        `INSERT INTO customers (id, organization_id, name, email, primary_email_blind_idx, enc_key_version, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, 'k1', ?, ?)`,
      ).bind(cId, orgId, encName, encEmail, blindEmail, nowMs, nowMs),
      env.DB.prepare(
        `INSERT INTO tickets (id, organization_id, number, customer_id, inbox_id, subject, status, priority, enc_key_version, created_at, updated_at)
         VALUES (?, ?, 7001, ?, ?, ?, 'open', 'normal', 'k1', ?, ?)`,
      ).bind(tId, orgId, cId, defaultInboxId, encSubj, nowMs, nowMs),
      env.DB.prepare(
        `INSERT INTO maintenance_tasks (id, kind, organization_id, customer_id, cursor, generation, status, attempts, lease_until, dispatch_until, next_attempt_at, created_at, updated_at)
         VALUES (?, 'search', ?, NULL, NULL, 1, 'pending', 0, 0, 0, 0, ?, ?)`,
      ).bind(searchTaskId, orgId, nowMs, nowMs),
    ]);

    const outerLiveCount = createIndependentCountingDb(interceptDb);
    const liveEnv = buildTestEnv({
      DB: outerLiveCount.db,
      ENCRYPTION_KEYS: ROTATION_KEY_RING_JSON,
      MAINTENANCE_QUEUE: undefined,
    });
    const ctx = createTrackingExecutionContext();
    const res = await runScheduledMaintenance(liveEnv, ctx.ctx, { nowMs });
    await ctx.drain();

    expect(outerLiveCount.getCount()).toBeLessThanOrEqual(MAX_CRON_D1_STATEMENTS);
    expect(res.steps.every((s) => s.ok)).toBe(true);
    expect(capturedSelects.length).toBeGreaterThanOrEqual(12);

    // Run EXPLAIN QUERY PLAN on EVERY SINGLE live SELECT captured during the tick!
    for (const captured of capturedSelects) {
      const planRes = await env.DB.prepare(`EXPLAIN QUERY PLAN ${captured.sql}`)
        .bind(...captured.params)
        .all<{ id: number; parent: number; notused: number; detail: string }>();
      const details = planRes.results.map((r) => r.detail);
      const planText = details.join(" | ");
      expect(
        details.some(
          (d) =>
            d !== "SCAN CONSTANT ROW" &&
            // Derived tables hold what the queries inside them found, which are checked as well.
            !/^SCAN\s+(json_each\b|\(subquery-\d+\)$)/i.test(d) &&
            /\bSCAN\b/i.test(d),
        ),
        `Live cron SELECT performed table SCAN!\nSQL: ${captured.sql}\nPlan: ${planText}`,
      ).toBe(false);
      expect(
        details.some((d) => /USE TEMP B-TREE/i.test(d)),
        `Live cron SELECT used TEMP B-TREE!\nSQL: ${captured.sql}\nPlan: ${planText}`,
      ).toBe(false);
    }

    await env.DB.batch([
      env.DB.prepare(
        "DELETE FROM organization_settings WHERE organization_id = ? AND key IN ('retention', 'backup_schedule')",
      ).bind(orgId),
      env.DB.prepare("DELETE FROM ticket_search_rowid_map WHERE ticket_id = ?").bind(tId),
      env.DB.prepare("DELETE FROM tickets WHERE id = ?").bind(tId),
      env.DB.prepare("DELETE FROM customers WHERE id = ?").bind(cId),
    ]);
  });

  // -------------------------------------------------------------------------
  // 10. B1: 20-ticket populated customer inline erasure strictly <= 35 D1 statements on EVERY tick
  // -------------------------------------------------------------------------
  it("B1: inline GDPR erasure of a 20-ticket customer stays strictly <= 35 D1 statements on every tick until customer deletion completes", async () => {
    const nowMs = 1_830_000_000_000;
    const keyring = createKeyring({
      AUTH_SECRET: TEST_AUTH_SECRET,
      ENCRYPTION_KEYS: SINGLE_KEY_RING_JSON,
    });

    const bulkCustId = generateId(ID_PREFIXES.customer);
    const bulkTaskId = generateId(ID_PREFIXES.maintenanceTask);
    const encName = await encryptField(
      keyring,
      { organizationId: orgId, tableName: "customers", rowId: bulkCustId, columnName: "name" },
      "20-Ticket Erasure Customer",
    );
    const encEmail = await encryptField(
      keyring,
      { organizationId: orgId, tableName: "customers", rowId: bulkCustId, columnName: "email" },
      "bulk20.erasure@example.com",
    );
    const blindEmail = await computeBlindIndex(keyring, {
      organizationId: orgId,
      tableName: "customers",
      columnName: "email",
      value: "bulk20.erasure@example.com",
    });

    const seedStmts: D1PreparedStatement[] = [
      env.DB.prepare("DELETE FROM maintenance_tasks WHERE status = 'pending'"),
      env.DB.prepare(
        `INSERT INTO customers (id, organization_id, name, email, primary_email_blind_idx, enc_key_version, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, 'k1', ?, ?)`,
      ).bind(bulkCustId, orgId, encName, encEmail, blindEmail, nowMs, nowMs),
    ];

    for (let i = 0; i < 20; i++) {
      const tid = generateId(ID_PREFIXES.ticket);
      const subj = await encryptField(
        keyring,
        { organizationId: orgId, tableName: "tickets", rowId: tid, columnName: "subject" },
        `Bulk Erasure Ticket ${i + 1}`,
      );
      seedStmts.push(
        env.DB.prepare(
          `INSERT INTO tickets (id, organization_id, number, customer_id, inbox_id, subject, status, priority, enc_key_version, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, 'open', 'normal', 'k1', ?, ?)`,
        ).bind(tid, orgId, 8001 + i, bulkCustId, defaultInboxId, subj, nowMs, nowMs),
      );
    }

    seedStmts.push(
      env.DB.prepare(
        `INSERT INTO maintenance_tasks (id, kind, organization_id, customer_id, cursor, generation, status, attempts, lease_until, dispatch_until, next_attempt_at, created_at, updated_at)
         VALUES (?, 'erasure', ?, ?, NULL, 1, 'pending', 0, 0, 0, 0, ?, ?)`,
      ).bind(bulkTaskId, orgId, bulkCustId, nowMs, nowMs),
    );
    await env.DB.batch(seedStmts);

    let maxTickStatements = 0;
    let completed = false;

    for (let tick = 0; tick < 22; tick++) {
      const tickCount = createIndependentCountingDb(env.DB);
      const tickEnv = buildTestEnv({
        DB: tickCount.db,
        MAINTENANCE_QUEUE: undefined,
      });
      const ctx = createTrackingExecutionContext();
      const res = await runScheduledMaintenance(tickEnv, ctx.ctx, {
        nowMs: nowMs + tick * 1_000,
      });
      await ctx.drain();

      const used = tickCount.getCount();
      if (used > maxTickStatements) {
        maxTickStatements = used;
      }
      expect(used).toBeLessThanOrEqual(MAX_CRON_D1_STATEMENTS);
      expect(res.d1StatementsUsed).toBe(used);
      expect(res.steps.every((s) => s.ok)).toBe(true);

      const taskRow = await env.DB.prepare("SELECT status FROM maintenance_tasks WHERE id = ?")
        .bind(bulkTaskId)
        .first<{ status: string }>();
      if (taskRow?.status === "completed") {
        completed = true;
        break;
      }
    }

    expect(completed).toBe(true);
    expect(maxTickStatements).toBeLessThanOrEqual(MAX_CRON_D1_STATEMENTS);

    const custAfter = await env.DB.prepare("SELECT id FROM customers WHERE id = ?")
      .bind(bulkCustId)
      .first();
    const ticketsAfter = await env.DB.prepare(
      "SELECT COUNT(*) AS cnt FROM tickets WHERE customer_id = ?",
    )
      .bind(bulkCustId)
      .first<{ cnt: number }>();
    expect(custAfter).toBeNull();
    expect(ticketsAfter?.cnt).toBe(0);
    console.info(
      `[phase4b-b1-erasure] 20-ticket inline erasure completed; maxStatementsPerTick=${maxTickStatements}/${MAX_CRON_D1_STATEMENTS}`,
    );
  });
});
