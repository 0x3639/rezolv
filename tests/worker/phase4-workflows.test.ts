// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { env } from "cloudflare:test";
import { afterEach, beforeAll, describe, expect, it } from "vitest";
import journal from "../../drizzle/migrations/meta/_journal.json";
import {
  clearKeyringCache,
  createKeyring,
  decryptField,
  encryptField,
  generateApiKey,
  generateCsrfToken,
  generateSessionToken,
  hashApiKey,
  hashCsrfToken,
  hashSessionToken,
  isEncryptedEnvelope,
  signCsatToken,
  type Keyring,
} from "../../src/crypto";
import { enableForeignKeys } from "../../src/db/d1-helpers";
import type { Env } from "../../src/env";
import {
  clearNegativeAuthCache,
  CSRF_COOKIE_HOST,
  DEFAULT_HELP_CENTER_CACHE_CONTROL,
  invalidateDeploymentHostsCache,
  requireDualAuth,
  requireSessionAuth,
  SESSION_COOKIE_HOST,
} from "../../src/middleware";
import { createCustomer, createTicket } from "../../src/repos";
import { createAutomationsRoutes } from "../../src/routes/automations";
import { createCsatRoutes } from "../../src/routes/csat";
import { createHelpCenterRoutes } from "../../src/routes/help-center";
import { createKnowledgeBaseRoutes } from "../../src/routes/knowledge-base";
import { createSatisfactionRoutes, createSlaRoutes } from "../../src/routes/sla";
import {
  BUSINESS_HOURS_SETTING_KEY,
  isOrgSatisfactionEnabled,
  MAX_AUTOMATION_RULES,
  SATISFACTION_SETTING_KEY,
} from "../../src/services/primitives";
import { ERROR_CODES } from "../../src/shared/errors";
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

function makePhase4App(options?: {
  readonly csatNowMs?: () => number;
  readonly csatFetchFn?: typeof fetch;
  readonly csatDohFetchFn?: typeof fetch;
}) {
  return createApp({
    includeGlobalRegistrars: false,
    includeDefaultRoutes: false,
    registrars: [
      (app) => {
        app.route("/api/sla", createSlaRoutes(requireSessionAuth));
        app.route("/api/satisfaction", createSatisfactionRoutes(requireSessionAuth));
        app.route("/api/automations", createAutomationsRoutes(requireSessionAuth));
        app.route("/api/v1/automations", createAutomationsRoutes(requireDualAuth));
        app.route(
          "/api/csat",
          createCsatRoutes({
            nowMs: options?.csatNowMs,
            fetchFn: options?.csatFetchFn,
            dohFetchFn: options?.csatDohFetchFn,
            allowTestDomains: true,
          }),
        );
        app.route("/api/knowledge-base", createKnowledgeBaseRoutes(requireSessionAuth));
        app.route("/api/v1/knowledge-base", createKnowledgeBaseRoutes(requireDualAuth));
        app.route("/api/help-center", createHelpCenterRoutes());
      },
    ],
  });
}

async function reqApp(
  app: ReturnType<typeof makePhase4App>,
  testEnv: Env,
  path: string,
  init: RequestInit = {},
): Promise<Response> {
  const { ctx, drain } = createWaitUntilCollector();
  const req = new Request(`${ORIGIN}${path}`, init);
  const res = await app.fetch(req, testEnv, ctx);
  await drain();
  return res;
}

describe("Phase 4a Workflows — SLA, Satisfaction, Automations, CSAT, KB & Public Help Center", () => {
  beforeAll(async () => {
    await applyAllMigrations(env.DB);
  });

  afterEach(() => {
    clearNegativeAuthCache();
    invalidateDeploymentHostsCache();
    clearKeyringCache();
  });

  // =========================================================================
  // 1. SLA Business Hours, Priority/Default Policies & Satisfaction Settings
  // =========================================================================
  describe("SLA & Satisfaction routes", () => {
    it("manages valid IANA business hours, rejects invalid timezones & empty windows, enforces both partial uniques on policies, and updates satisfaction settings", async () => {
      const testEnv = makeTestEnv();
      const keyring = await createKeyring(testEnv);
      const fixture = await seedOrgFixture(env.DB, keyring, "sla");
      const app = makePhase4App();

      // Initial GET /api/sla
      const initRes = await reqApp(app, testEnv, "/api/sla", {
        headers: fixture.agent.headers(),
      });
      expect(initRes.status).toBe(200);
      expect(await initRes.json()).toEqual({ businessHours: null, policies: [] });

      // Agent forbidden on PUT /api/sla/business-hours
      const agentPutRes = await reqApp(app, testEnv, "/api/sla/business-hours", {
        method: "PUT",
        headers: fixture.agent.headers({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          timeZone: "America/New_York",
          days: [{ dayOfWeek: 1, enabled: true, startMinute: 540, endMinute: 1020 }],
        }),
      });
      expect(agentPutRes.status).toBe(403);

      // Invalid IANA timezone rejected
      const badTzRes = await reqApp(app, testEnv, "/api/sla/business-hours", {
        method: "PUT",
        headers: fixture.admin.headers({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          enabled: true,
          timeZone: "Mars/Olympus_Mons",
          days: [{ dayOfWeek: 1, enabled: true, startMinute: 540, endMinute: 1020 }],
        }),
      });
      expect(badTzRes.status).toBe(400);
      const badTzBody = (await badTzRes.json()) as { error: { code: string } };
      expect(badTzBody.error.code).toBe(ERROR_CODES.VALIDATION_ERROR);

      // Empty/closed open window when enabled rejected via addBusinessMinutesZoned
      const emptyWindowRes = await reqApp(app, testEnv, "/api/sla/business-hours", {
        method: "PUT",
        headers: fixture.admin.headers({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          enabled: true,
          timeZone: "America/New_York",
          days: [{ dayOfWeek: 1, enabled: false, startMinute: 540, endMinute: 1020 }],
        }),
      });
      expect(emptyWindowRes.status).toBe(400);

      // Valid business hours persisted & returned via loadOrgBusinessHours
      const validBh = {
        enabled: true,
        timeZone: "America/New_York",
        days: [
          { dayOfWeek: 1, enabled: true, startMinute: 540, endMinute: 1020 },
          { dayOfWeek: 2, enabled: true, startMinute: 540, endMinute: 1020 },
          { dayOfWeek: 3, enabled: true, startMinute: 540, endMinute: 1020 },
          { dayOfWeek: 4, enabled: true, startMinute: 540, endMinute: 1020 },
          { dayOfWeek: 5, enabled: true, startMinute: 540, endMinute: 1020 },
        ],
        holidays: ["2026-12-25"],
      };
      const putBhRes = await reqApp(app, testEnv, "/api/sla/business-hours", {
        method: "PUT",
        headers: fixture.admin.headers({ "Content-Type": "application/json" }),
        body: JSON.stringify(validBh),
      });
      expect(putBhRes.status).toBe(200);

      const settingRow = await env.DB.prepare(
        "SELECT value FROM organization_settings WHERE organization_id = ? AND key = ?",
      )
        .bind(fixture.orgId, BUSINESS_HOURS_SETTING_KEY)
        .first<{ value: string }>();
      expect(settingRow).not.toBeNull();

      // Priority-specific policy + default policy
      const urgentRes = await reqApp(app, testEnv, "/api/sla/policies", {
        method: "POST",
        headers: fixture.admin.headers({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          name: "Urgent SLA",
          priority: "urgent",
          firstResponseMinutes: 15,
          resolutionMinutes: 120,
        }),
      });
      expect(urgentRes.status).toBe(201);
      const urgentPolicy = (
        (await urgentRes.json()) as { policy: { id: string; priority: string | null } }
      ).policy;
      expect(urgentPolicy.id.startsWith("slp_")).toBe(true);
      expect(urgentPolicy.priority).toBe("urgent");

      // Duplicate priority -> 409 conflict
      const dupUrgentRes = await reqApp(app, testEnv, "/api/sla/policies", {
        method: "POST",
        headers: fixture.admin.headers({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          name: "Another Urgent SLA",
          priority: "urgent",
          firstResponseMinutes: 30,
          resolutionMinutes: 240,
        }),
      });
      expect(dupUrgentRes.status).toBe(409);
      const dupUrgentBody = (await dupUrgentRes.json()) as { error: { code: string } };
      expect(dupUrgentBody.error.code).toBe(ERROR_CODES.CONFLICT);

      // Default policy (priority: null)
      const defaultRes = await reqApp(app, testEnv, "/api/sla/policies", {
        method: "POST",
        headers: fixture.admin.headers({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          name: "Default SLA",
          priority: null,
          firstResponseMinutes: 60,
          resolutionMinutes: 480,
        }),
      });
      expect(defaultRes.status).toBe(201);
      const defaultPolicy = (
        (await defaultRes.json()) as { policy: { id: string; priority: string | null } }
      ).policy;
      expect(defaultPolicy.priority).toBeNull();

      // Duplicate default policy (priority: null) -> 409 conflict (partial unique index #2!)
      const dupDefaultRes = await reqApp(app, testEnv, "/api/sla/policies", {
        method: "POST",
        headers: fixture.admin.headers({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          name: "Second Default SLA",
          priority: null,
          firstResponseMinutes: 90,
          resolutionMinutes: 600,
        }),
      });
      expect(dupDefaultRes.status).toBe(409);

      // Exceeding 525,600 minutes rejected
      const tooLargeRes = await reqApp(app, testEnv, "/api/sla/policies", {
        method: "POST",
        headers: fixture.admin.headers({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          name: "Huge SLA",
          priority: "low",
          firstResponseMinutes: 525_601,
        }),
      });
      expect(tooLargeRes.status).toBe(400);

      // PATCH policy conflicting with existing default -> 409
      const conflictPatchRes = await reqApp(app, testEnv, `/api/sla/policies/${urgentPolicy.id}`, {
        method: "PATCH",
        headers: fixture.admin.headers({ "Content-Type": "application/json" }),
        body: JSON.stringify({ priority: null }),
      });
      expect(conflictPatchRes.status).toBe(409);

      // Valid PATCH policy
      const okPatchRes = await reqApp(app, testEnv, `/api/sla/policies/${urgentPolicy.id}`, {
        method: "PATCH",
        headers: fixture.admin.headers({ "Content-Type": "application/json" }),
        body: JSON.stringify({ firstResponseMinutes: 10, enabled: true }),
      });
      expect(okPatchRes.status).toBe(200);
      const patched = ((await okPatchRes.json()) as { policy: { firstResponseMinutes: number } })
        .policy;
      expect(patched.firstResponseMinutes).toBe(10);

      // GET /api/sla returns loaded businessHours + ordered policies (urgent before default)
      const afterRes = await reqApp(app, testEnv, "/api/sla", {
        headers: fixture.admin.headers(),
      });
      expect(afterRes.status).toBe(200);
      const afterBody = (await afterRes.json()) as {
        businessHours: { timeZone: string; days: unknown[]; holidays?: string[] } | null;
        policies: Array<{ id: string; priority: string | null }>;
      };
      expect(afterBody.businessHours?.timeZone).toBe("America/New_York");
      expect(afterBody.businessHours?.holidays).toEqual(["2026-12-25"]);
      expect(afterBody.policies.map((p) => p.id)).toEqual([urgentPolicy.id, defaultPolicy.id]);

      // Disabling business hours persists cleanly and GET /api/sla returns businessHours: null (24/7)
      const disableBhRes = await reqApp(app, testEnv, "/api/sla/business-hours", {
        method: "PUT",
        headers: fixture.admin.headers({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          enabled: false,
          timeZone: "America/New_York",
          days: [],
        }),
      });
      expect(disableBhRes.status).toBe(200);
      const afterDisableRes = await reqApp(app, testEnv, "/api/sla", {
        headers: fixture.admin.headers(),
      });
      expect(afterDisableRes.status).toBe(200);
      expect(
        ((await afterDisableRes.json()) as { businessHours: unknown }).businessHours,
      ).toBeNull();

      // DELETE policy
      const delRes = await reqApp(app, testEnv, `/api/sla/policies/${defaultPolicy.id}`, {
        method: "DELETE",
        headers: fixture.admin.headers(),
      });
      expect(delRes.status).toBe(200);
      const delAgainRes = await reqApp(app, testEnv, `/api/sla/policies/${defaultPolicy.id}`, {
        method: "DELETE",
        headers: fixture.admin.headers(),
      });
      expect(delAgainRes.status).toBe(404);

      // Satisfaction settings: default false -> PATCH true -> GET -> verify primitive sync
      const getSat1 = await reqApp(app, testEnv, "/api/satisfaction/settings", {
        headers: fixture.agent.headers(),
      });
      expect(getSat1.status).toBe(200);
      expect(await getSat1.json()).toEqual({ enabled: false });

      const agentPatchSat = await reqApp(app, testEnv, "/api/satisfaction/settings", {
        method: "PATCH",
        headers: fixture.agent.headers({ "Content-Type": "application/json" }),
        body: JSON.stringify({ enabled: true }),
      });
      expect(agentPatchSat.status).toBe(403);

      const patchSat = await reqApp(app, testEnv, "/api/satisfaction/settings", {
        method: "PATCH",
        headers: fixture.admin.headers({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          enabled: true,
          delayMinutes: 15,
          question: "How did our support team do?",
        }),
      });
      expect(patchSat.status).toBe(200);
      expect(await patchSat.json()).toEqual({
        enabled: true,
        delayMinutes: 15,
        question: "How did our support team do?",
      });

      expect(await isOrgSatisfactionEnabled(env.DB, fixture.orgId)).toBe(true);

      const satSettingRow = await env.DB.prepare(
        "SELECT value FROM organization_settings WHERE organization_id = ? AND key = ?",
      )
        .bind(fixture.orgId, SATISFACTION_SETTING_KEY)
        .first<{ value: string }>();
      expect(satSettingRow).not.toBeNull();

      // Activity logs recorded for SLA and satisfaction mutations
      const actCount = await env.DB.prepare(
        `SELECT COUNT(*) AS cnt
         FROM activity_logs
         WHERE organization_id = ?
           AND event_type IN (
             'sla.business_hours_updated',
             'sla.policy_created',
             'sla.policy_updated',
             'sla.policy_deleted',
             'satisfaction.settings_updated'
           )`,
      )
        .bind(fixture.orgId)
        .first<{ cnt: number }>();
      expect(actCount?.cnt).toBeGreaterThanOrEqual(5);
    });
  });

  // =========================================================================
  // 2. Automations CRUD, 50-rule cap, reference checks & InboxLattice /runs
  // =========================================================================
  describe("Automations routes", () => {
    it("enforces org-scoped reference validation, preserves enabled on PATCH, enforces 50-rule cap, scopes /runs by InboxLattice, and cascades deletes", async () => {
      const testEnv = makeTestEnv();
      const keyring = await createKeyring(testEnv);
      const fixture = await seedOrgFixture(env.DB, keyring, "auto");
      const otherOrg = await seedOrgFixture(env.DB, keyring, "auto-other");
      const app = makePhase4App();

      // Rejects cross-org inbox_id
      const badInboxRes = await reqApp(app, testEnv, "/api/automations", {
        method: "POST",
        headers: fixture.admin.headers({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          name: "Cross-org inbox",
          conditions: [{ type: "inbox_id", value: otherOrg.inboxA }],
          actions: [{ type: "set_priority", value: "high" }],
        }),
      });
      expect(badInboxRes.status).toBe(400);
      expect(((await badInboxRes.json()) as { error: { code: string } }).error.code).toBe(
        ERROR_CODES.INVALID_INBOX_ID,
      );

      // Rejects cross-org assign_user, assign_team, tag_id
      const badUserRes = await reqApp(app, testEnv, "/api/automations", {
        method: "POST",
        headers: fixture.admin.headers({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          name: "Cross-org user",
          conditions: [{ type: "subject_contains", value: "urgent" }],
          actions: [{ type: "assign_user", value: otherOrg.agent.userId }],
        }),
      });
      expect(badUserRes.status).toBe(400);

      const badTeamRes = await reqApp(app, testEnv, "/api/automations", {
        method: "POST",
        headers: fixture.admin.headers({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          name: "Cross-org team",
          conditions: [],
          actions: [{ type: "assign_team", value: otherOrg.teamId }],
        }),
      });
      expect(badTeamRes.status).toBe(400);

      const badTagRes = await reqApp(app, testEnv, "/api/automations", {
        method: "POST",
        headers: fixture.admin.headers({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          name: "Cross-org tag",
          conditions: [{ type: "ticket_tag", value: otherOrg.tagId }],
          actions: [{ type: "set_priority", value: "high" }],
        }),
      });
      expect(badTagRes.status).toBe(400);

      // Rejects empty actions
      const emptyActionsRes = await reqApp(app, testEnv, "/api/automations", {
        method: "POST",
        headers: fixture.admin.headers({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          name: "No actions",
          conditions: [],
          actions: [],
        }),
      });
      expect(emptyActionsRes.status).toBe(400);

      // Create valid rule #1 (enabled: false, position: 10)
      const create1Res = await reqApp(app, testEnv, "/api/automations", {
        method: "POST",
        headers: fixture.admin.headers({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          name: "VIP Escalation",
          enabled: false,
          position: 10,
          conditions: [
            { type: "inbox_id", value: fixture.inboxA },
            { type: "subject_contains", value: "outage" },
          ],
          actions: [
            { type: "set_priority", value: "urgent" },
            { type: "assign_user", value: fixture.agent.userId },
            { type: "assign_team", value: fixture.teamId },
            { type: "add_tag", value: fixture.tagId },
          ],
        }),
      });
      expect(create1Res.status).toBe(201);
      const rule1 = (
        (await create1Res.json()) as {
          rule: { id: string; enabled: boolean; position: number };
        }
      ).rule;
      expect(rule1.enabled).toBe(false);
      expect(rule1.position).toBe(10);

      // PATCH preserving enabled=false and reordering position -> 1
      const patch1Res = await reqApp(app, testEnv, `/api/automations/${rule1.id}`, {
        method: "PATCH",
        headers: fixture.admin.headers({ "Content-Type": "application/json" }),
        body: JSON.stringify({ name: "VIP Outage Escalation", position: 1 }),
      });
      expect(patch1Res.status).toBe(200);
      const patchedRule1 = (
        (await patch1Res.json()) as {
          rule: { name: string; enabled: boolean; position: number };
        }
      ).rule;
      expect(patchedRule1.name).toBe("VIP Outage Escalation");
      expect(patchedRule1.enabled).toBe(false);
      expect(patchedRule1.position).toBe(1);

      // Create valid enabled rule #2 matching all tickets with "escalation" at position 0
      const create2Res = await reqApp(app, testEnv, "/api/automations", {
        method: "POST",
        headers: fixture.admin.headers({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          name: "Auto Priority Rule",
          enabled: true,
          position: 0,
          conditions: [{ type: "subject_contains", value: "escalation" }],
          actions: [{ type: "set_priority", value: "high" }],
        }),
      });
      expect(create2Res.status).toBe(201);
      const rule2 = ((await create2Res.json()) as { rule: { id: string } }).rule;

      // GET /api/automations ordered by position ASC
      const listRes = await reqApp(app, testEnv, "/api/automations", {
        headers: fixture.agent.headers(),
      });
      expect(listRes.status).toBe(200);
      const listed = ((await listRes.json()) as { items: Array<{ id: string }> }).items;
      expect(listed.map((r) => r.id)).toEqual([rule2.id, rule1.id]);

      // Execute applyAutomations on tickets in inboxA and inboxB to generate automation_runs
      const adminPrincipal: Principal = {
        authMethod: "session",
        organizationId: fixture.orgId,
        userId: fixture.admin.userId,
        role: "admin",
        scopes: "session_full",
        inboxes: { kind: "all" },
      };

      const customer = await createCustomer(env.DB, keyring, testEnv, adminPrincipal, {
        name: "Auto Customer",
        email: `cust-auto-${fixture.orgSlug}@example.com`,
      });

      const { ticket: ticketA } = await createTicket(
        env.DB,
        keyring,
        testEnv,
        adminPrincipal,
        {
          customerId: customer.id,
          inboxId: fixture.inboxA,
          subject: "Inbox A escalation request",
          body: "Need help in inbox A",
          sendEmail: false,
        },
        { selfHosts: ["rezolv.help"] },
      );
      const { ticket: ticketB } = await createTicket(
        env.DB,
        keyring,
        testEnv,
        adminPrincipal,
        {
          customerId: customer.id,
          inboxId: fixture.inboxB,
          subject: "Inbox B escalation request",
          body: "Need help in inbox B",
          sendEmail: false,
        },
        { selfHosts: ["rezolv.help"] },
      );

      // createTicket automatically executes enabled org automation rules (rule2),
      // creating 1 run for ticketA (inboxA) and 1 run for ticketB (inboxB)!
      const now = Date.now();
      expect(ticketA.priority).toBe("high");
      expect(ticketB.priority).toBe("high");

      // Full-inbox session sees BOTH runs joined with ruleName & ticketNumber + keyset pagination
      const page1Res = await reqApp(app, testEnv, "/api/automations/runs?limit=1", {
        headers: fixture.admin.headers(),
      });
      expect(page1Res.status).toBe(200);
      const page1 = (await page1Res.json()) as {
        items: Array<{ ruleName: string; ticketId: string; ticketNumber: number }>;
        nextCursor: string | null;
        hasMore: boolean;
      };
      expect(page1.items).toHaveLength(1);
      expect(page1.hasMore).toBe(true);
      expect(page1.nextCursor).not.toBeNull();

      const page2Res = await reqApp(
        app,
        testEnv,
        `/api/automations/runs?limit=1&cursor=${encodeURIComponent(page1.nextCursor!)}`,
        {
          headers: fixture.admin.headers(),
        },
      );
      expect(page2Res.status).toBe(200);
      const page2 = (await page2Res.json()) as {
        items: Array<{ ruleName: string; ticketId: string; ticketNumber: number }>;
        nextCursor: string | null;
        hasMore: boolean;
      };
      expect(page2.items).toHaveLength(1);
      expect(page2.hasMore).toBe(false);

      const allRunsRes = await reqApp(app, testEnv, "/api/automations/runs", {
        headers: fixture.admin.headers(),
      });
      expect(allRunsRes.status).toBe(200);
      const allRuns = (await allRunsRes.json()) as {
        items: Array<{ ruleName: string; ticketId: string; ticketNumber: number }>;
      };
      expect(allRuns.items).toHaveLength(2);
      expect(allRuns.items[0]!.ruleName).toBe("Auto Priority Rule");
      expect(allRuns.items.map((r) => r.ticketId).sort()).toEqual([ticketA.id, ticketB.id].sort());

      // Restricted InboxLattice API key (only inboxA) sees ONLY ticketA's run!
      const restrictedKey = await createScopedApiKey(
        env.DB,
        keyring,
        fixture.orgId,
        fixture.admin.userId,
        ["tickets:read"],
        [fixture.inboxA],
      );
      const scopedRunsRes = await reqApp(app, testEnv, "/api/v1/automations/runs", {
        headers: { Authorization: `Bearer ${restrictedKey}` },
      });
      expect(scopedRunsRes.status).toBe(200);
      const scopedRuns = (await scopedRunsRes.json()) as {
        items: Array<{ ticketId: string; ticketNumber: number }>;
      };
      expect(scopedRuns.items).toHaveLength(1);
      expect(scopedRuns.items[0]!.ticketId).toBe(ticketA.id);
      expect(scopedRuns.items[0]!.ticketNumber).toBe(ticketA.number);

      // DELETE rule2 cascades automation_runs cleanly
      const delRule2Res = await reqApp(app, testEnv, `/api/automations/${rule2.id}`, {
        method: "DELETE",
        headers: fixture.admin.headers(),
      });
      expect(delRule2Res.status).toBe(200);

      const remainingRuns = await env.DB.prepare(
        "SELECT COUNT(*) AS cnt FROM automation_runs WHERE rule_id = ?",
      )
        .bind(rule2.id)
        .first<{ cnt: number }>();
      expect(remainingRuns?.cnt).toBe(0);

      // Enforce hard cap of 50 rules per org: we currently have 1 rule (rule1); insert 48 directly,
      // create 50th via API (201), and verify 51st fails with 400 rule_limit_reached!
      const bulkInsertStmts: D1PreparedStatement[] = [];
      for (let i = 0; i < MAX_AUTOMATION_RULES - 2; i++) {
        bulkInsertStmts.push(
          env.DB.prepare(
            `INSERT INTO automation_rules (
               id, organization_id, name, enabled, position, conditions, actions,
               created_by_user_id, created_at, updated_at
             ) VALUES (?, ?, ?, 1, ?, '[]', '[{"type":"set_priority","value":"normal"}]', ?, ?, ?)`,
          ).bind(
            generateId(ID_PREFIXES.automationRule),
            fixture.orgId,
            `Seed Rule ${i}`,
            100 + i,
            fixture.admin.userId,
            now,
            now,
          ),
        );
      }
      await env.DB.batch(bulkInsertStmts);

      const rule50Res = await reqApp(app, testEnv, "/api/automations", {
        method: "POST",
        headers: fixture.admin.headers({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          name: "Rule 50",
          conditions: [],
          actions: [{ type: "set_priority", value: "low" }],
        }),
      });
      expect(rule50Res.status).toBe(201);

      const rule51Res = await reqApp(app, testEnv, "/api/automations", {
        method: "POST",
        headers: fixture.admin.headers({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          name: "Rule 51 Over Cap",
          conditions: [],
          actions: [{ type: "set_priority", value: "low" }],
        }),
      });
      expect(rule51Res.status).toBe(400);
      expect(((await rule51Res.json()) as { error: { code: string } }).error.code).toBe(
        ERROR_CODES.RULE_LIMIT_REACHED,
      );
    });
  });

  // =========================================================================
  // 3. Public CSAT — link-scanner-safe GET, two-phase atomic POST, FLE comment,
  //    15-minute write-once window, webhook delivery row & expiry
  // =========================================================================
  describe("Public CSAT routes", () => {
    it("is link-scanner-safe on GET, supports two-phase atomic rating + FLE-encrypted write-once comment within 15m, emits csat.submitted webhook, and rejects overwrites/expired/oversized payloads", async () => {
      const testEnv = makeTestEnv();
      const keyring = await createKeyring(testEnv);
      const fixture = await seedOrgFixture(env.DB, keyring, "csat");

      let currentNowMs = Date.UTC(2026, 5, 1, 12, 0, 0);
      const deliveredWebhookBodies: string[] = [];

      const mockFetch: typeof fetch = async (input, init) => {
        const url =
          typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
        if (url.includes("cloudflare-dns.com/dns-query")) {
          return new Response(
            JSON.stringify({ Status: 0, Answer: [{ type: 1, data: "93.184.216.34" }] }),
            { status: 200, headers: { "Content-Type": "application/dns-json" } },
          );
        }
        if (typeof init?.body === "string") {
          deliveredWebhookBodies.push(init.body);
        }
        return new Response("ok", { status: 200 });
      };

      const app = makePhase4App({
        csatNowMs: () => currentNowMs,
        csatFetchFn: mockFetch,
        csatDohFetchFn: mockFetch,
      });

      const adminPrincipal: Principal = {
        authMethod: "session",
        organizationId: fixture.orgId,
        userId: fixture.admin.userId,
        role: "admin",
        scopes: "session_full",
        inboxes: { kind: "all" },
      };

      const customer = await createCustomer(env.DB, keyring, testEnv, adminPrincipal, {
        name: "Secret Customer Name",
        email: `secret-csat-${fixture.orgSlug}@example.com`,
      });

      const { ticket: ticket1 } = await createTicket(
        env.DB,
        keyring,
        testEnv,
        adminPrincipal,
        {
          customerId: customer.id,
          inboxId: fixture.inboxA,
          subject: "Sensitive billing subject",
          body: "Ticket 1 body",
          sendEmail: false,
        },
        { selfHosts: ["rezolv.help"] },
      );
      const { ticket: ticket2 } = await createTicket(
        env.DB,
        keyring,
        testEnv,
        adminPrincipal,
        {
          customerId: customer.id,
          inboxId: fixture.inboxA,
          subject: "Second ticket for post-15m check",
          body: "Ticket 2 body",
          sendEmail: false,
        },
        { selfHosts: ["rezolv.help"] },
      );

      // Seed a csat.submitted webhook endpoint for the org
      const webhookEndpointId = generateId(ID_PREFIXES.webhookEndpoint);
      const encSecret = await encryptField(
        keyring,
        {
          organizationId: fixture.orgId,
          tableName: "webhook_endpoints",
          rowId: webhookEndpointId,
          columnName: "secret",
        },
        "whsec_phase4_csat_test_secret_123456",
      );
      await env.DB.prepare(
        `INSERT INTO webhook_endpoints (
           id, organization_id, kind, url, secret, config, enc_key_version,
           events, enabled, failure_count, created_at, updated_at
         ) VALUES (?, ?, 'generic', 'https://hooks.example.test/csat', ?, NULL, ?, ?, 1, 0, ?, ?)`,
      )
        .bind(
          webhookEndpointId,
          fixture.orgId,
          encSecret,
          keyring.activeKeyId,
          JSON.stringify(["csat.submitted"]),
          currentNowMs,
          currentNowMs,
        )
        .run();

      // Seed two csat_surveys rows
      const survey1Id = generateId(ID_PREFIXES.csatSurvey);
      const survey2Id = generateId(ID_PREFIXES.csatSurvey);
      const expiresAtMs = currentNowMs + 30 * 86_400_000;
      const expiresAtSec = Math.floor(expiresAtMs / 1_000);

      await env.DB.batch([
        env.DB.prepare(
          `INSERT INTO csat_surveys (
             id, organization_id, ticket_id, customer_id, message_id,
             rating, comment, enc_key_version, sent_at, expires_at,
             responded_at, consumed_at, created_at, updated_at
           ) VALUES (?, ?, ?, ?, NULL, NULL, NULL, ?, ?, ?, NULL, NULL, ?, ?)`,
        ).bind(
          survey1Id,
          fixture.orgId,
          ticket1.id,
          customer.id,
          keyring.activeKeyId,
          currentNowMs,
          expiresAtMs,
          currentNowMs,
          currentNowMs,
        ),
        env.DB.prepare(
          `INSERT INTO csat_surveys (
             id, organization_id, ticket_id, customer_id, message_id,
             rating, comment, enc_key_version, sent_at, expires_at,
             responded_at, consumed_at, created_at, updated_at
           ) VALUES (?, ?, ?, ?, NULL, NULL, NULL, ?, ?, ?, NULL, NULL, ?, ?)`,
        ).bind(
          survey2Id,
          fixture.orgId,
          ticket2.id,
          customer.id,
          keyring.activeKeyId,
          currentNowMs,
          expiresAtMs,
          currentNowMs,
          currentNowMs,
        ),
      ]);

      const token1 = await signCsatToken(keyring, {
        ticketId: ticket1.id,
        rating: 5,
        expiresAtSec,
      });
      const token2 = await signCsatToken(keyring, {
        ticketId: ticket2.id,
        rating: 3,
        expiresAtSec,
      });
      const expiredToken = await signCsatToken(keyring, {
        ticketId: ticket1.id,
        rating: 5,
        expiresAtSec: Math.floor((currentNowMs - 60_000) / 1_000),
      });

      // 1. Link-scanner-safe GET (called twice) does NOT mutate DB and exposes zero PII
      const get1 = await reqApp(app, testEnv, `/api/csat/${token1}`);
      expect(get1.status).toBe(200);
      expect(get1.headers.get("cache-control")).toBe("private, no-store");
      const get1Text = await get1.text();
      expect(get1Text).not.toContain("Secret Customer Name");
      expect(get1Text).not.toContain("Sensitive billing subject");
      expect(JSON.parse(get1Text)).toEqual({
        valid: true,
        expired: false,
        alreadyRated: false,
        hasComment: false,
        selectedRating: 5,
        submittedRating: null,
        ticketNumber: ticket1.number,
        organizationName: fixture.orgName,
        canAddComment: false,
      });

      const get2 = await reqApp(app, testEnv, `/api/csat/${token1}`);
      expect(get2.status).toBe(200);

      const beforePostRow = await env.DB.prepare(
        "SELECT rating, comment, responded_at, consumed_at FROM csat_surveys WHERE id = ?",
      )
        .bind(survey1Id)
        .first<{
          rating: number | null;
          comment: string | null;
          responded_at: number | null;
          consumed_at: number | null;
        }>();
      expect(beforePostRow).toEqual({
        rating: null,
        comment: null,
        responded_at: null,
        consumed_at: null,
      });

      // Expired signed token on GET reports valid:false, expired:true
      const getExpired = await reqApp(app, testEnv, `/api/csat/${expiredToken}`);
      expect(getExpired.status).toBe(200);
      expect((await getExpired.json()) as Record<string, unknown>).toMatchObject({
        valid: false,
        expired: true,
        canAddComment: false,
      });

      // Tampered token on GET leaks nothing
      const getTampered = await reqApp(app, testEnv, `/api/csat/${token1}tampered`);
      expect(getTampered.status).toBe(200);
      expect(await getTampered.json()).toEqual({
        valid: false,
        expired: false,
        alreadyRated: false,
        hasComment: false,
        selectedRating: null,
        submittedRating: null,
        ticketNumber: null,
        organizationName: null,
        canAddComment: false,
      });

      // Oversized body (> 16 KiB) rejected with 413
      const hugePayload = JSON.stringify({ comment: "a".repeat(17 * 1024) });
      const oversizedRes = await reqApp(app, testEnv, `/api/csat/${token1}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: hugePayload,
      });
      expect(oversizedRes.status).toBe(413);

      // Expired token rejected on POST (410)
      const postExpiredRes = await reqApp(app, testEnv, `/api/csat/${expiredToken}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ rating: 5 }),
      });
      expect(postExpiredRes.status).toBe(410);

      // 2. Phase 1 POST: rating without comment -> emits csat.submitted webhook row
      const postPhase1 = await reqApp(app, testEnv, `/api/csat/${token1}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ rating: 5 }),
      });
      expect(postPhase1.status).toBe(200);
      expect(await postPhase1.json()).toMatchObject({
        ok: true,
        phase: "rating",
        surveyId: survey1Id,
        rating: 5,
        hasComment: false,
        canAddComment: true,
      });

      // Verify csat.submitted webhook_deliveries row created (and delivered via waitUntil)
      const whDelivery = await env.DB.prepare(
        `SELECT id, event, status, payload
         FROM webhook_deliveries
         WHERE organization_id = ? AND endpoint_id = ? AND event = 'csat.submitted'
         LIMIT 1`,
      )
        .bind(fixture.orgId, webhookEndpointId)
        .first<{ id: string; event: string; status: string; payload: string }>();
      expect(whDelivery).not.toBeNull();
      expect(isEncryptedEnvelope(whDelivery!.payload)).toBe(true);
      expect(whDelivery!.status).toBe("delivered");
      expect(deliveredWebhookBodies.length).toBe(1);

      // Duplicate rating without comment rejected -> 409 already_rated
      const dupRatingRes = await reqApp(app, testEnv, `/api/csat/${token1}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ rating: 1 }),
      });
      expect(dupRatingRes.status).toBe(409);
      const dupRatingJson = (await dupRatingRes.json()) as {
        error: { code: string; details?: { reason?: string } };
      };
      expect(dupRatingJson.error.details?.reason).toBe("already_rated");

      // 3. Phase 2 POST: follow-up write-once comment within 15 minutes (+5m)
      currentNowMs += 5 * 60_000;
      const secretComment = "Agent resolved my invoice issue in 2 minutes!";
      const postPhase2 = await reqApp(app, testEnv, `/api/csat/${token1}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ comment: secretComment }),
      });
      expect(postPhase2.status).toBe(200);
      expect(await postPhase2.json()).toMatchObject({
        ok: true,
        phase: "comment",
        surveyId: survey1Id,
        rating: 5,
        hasComment: true,
        canAddComment: false,
      });

      // Verify comment is FLE ciphertext in D1 and decrypts cleanly with 6-field AAD
      const storedSurvey1 = await env.DB.prepare(
        "SELECT comment, enc_key_version FROM csat_surveys WHERE id = ?",
      )
        .bind(survey1Id)
        .first<{ comment: string | null; enc_key_version: string }>();
      expect(storedSurvey1?.comment).not.toBeNull();
      expect(isEncryptedEnvelope(storedSurvey1!.comment!)).toBe(true);
      expect(storedSurvey1!.comment!).not.toContain(secretComment);

      const decryptedComment = await decryptField(
        keyring,
        {
          organizationId: fixture.orgId,
          tableName: "csat_surveys",
          rowId: survey1Id,
          columnName: "comment",
        },
        storedSurvey1!.comment!,
      );
      expect(decryptedComment).toBe(secretComment);

      // GET after comment shows hasComment:true, canAddComment:false and NEVER exposes comment text
      const getAfterComment = await reqApp(app, testEnv, `/api/csat/${token1}`);
      const getAfterCommentText = await getAfterComment.text();
      expect(getAfterCommentText).not.toContain(secretComment);
      expect(JSON.parse(getAfterCommentText)).toMatchObject({
        valid: true,
        alreadyRated: true,
        hasComment: true,
        submittedRating: 5,
        canAddComment: false,
      });

      // Overwriting an existing comment rejected -> 409 already_rated
      const overwriteRes = await reqApp(app, testEnv, `/api/csat/${token1}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ comment: "Trying to overwrite!" }),
      });
      expect(overwriteRes.status).toBe(409);
      expect(
        ((await overwriteRes.json()) as { error: { details?: { reason?: string } } }).error.details
          ?.reason,
      ).toBe("already_rated");

      // 4. Post-15-minute comment window rejected -> 409 already_rated
      const rate2Res = await reqApp(app, testEnv, `/api/csat/${token2}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({}),
      });
      expect(rate2Res.status).toBe(200);
      expect(((await rate2Res.json()) as { rating: number }).rating).toBe(3);

      // Advance 16 minutes past responded_at
      currentNowMs += 16 * 60_000;
      const lateCommentRes = await reqApp(app, testEnv, `/api/csat/${token2}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ comment: "Too late comment" }),
      });
      expect(lateCommentRes.status).toBe(409);
      expect(
        ((await lateCommentRes.json()) as { error: { details?: { reason?: string } } }).error
          .details?.reason,
      ).toBe("already_rated");

      const storedSurvey2 = await env.DB.prepare("SELECT comment FROM csat_surveys WHERE id = ?")
        .bind(survey2Id)
        .first<{ comment: string | null }>();
      expect(storedSurvey2?.comment).toBeNull();

      // 5. Phase 1 single-step rating + comment encrypts immediately and rejects overwrite
      const { ticket: ticket3 } = await createTicket(
        env.DB,
        keyring,
        testEnv,
        adminPrincipal,
        {
          customerId: customer.id,
          inboxId: fixture.inboxA,
          subject: "Third ticket single-step CSAT",
          body: "Ticket 3 body",
          sendEmail: false,
        },
        { selfHosts: ["rezolv.help"] },
      );
      const survey3Id = generateId(ID_PREFIXES.csatSurvey);
      const expires3Ms = currentNowMs + 30 * 86_400_000;
      await env.DB.prepare(
        `INSERT INTO csat_surveys (
           id, organization_id, ticket_id, customer_id, message_id,
           rating, comment, enc_key_version, sent_at, expires_at,
           responded_at, consumed_at, created_at, updated_at
         ) VALUES (?, ?, ?, ?, NULL, NULL, NULL, ?, ?, ?, NULL, NULL, ?, ?)`,
      )
        .bind(
          survey3Id,
          fixture.orgId,
          ticket3.id,
          customer.id,
          keyring.activeKeyId,
          currentNowMs,
          expires3Ms,
          currentNowMs,
          currentNowMs,
        )
        .run();
      const token3 = await signCsatToken(keyring, {
        ticketId: ticket3.id,
        rating: 1,
        expiresAtSec: Math.floor(expires3Ms / 1_000),
      });
      const singleStepRes = await reqApp(app, testEnv, `/api/csat/${token3}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ rating: 1, comment: "Needed faster escalation" }),
      });
      expect(singleStepRes.status).toBe(200);
      expect(await singleStepRes.json()).toMatchObject({
        ok: true,
        phase: "rating",
        rating: 1,
        hasComment: true,
        canAddComment: false,
      });
      const storedSurvey3 = await env.DB.prepare("SELECT comment FROM csat_surveys WHERE id = ?")
        .bind(survey3Id)
        .first<{ comment: string | null }>();
      expect(isEncryptedEnvelope(storedSurvey3!.comment!)).toBe(true);
      expect(
        await decryptField(
          keyring,
          {
            organizationId: fixture.orgId,
            tableName: "csat_surveys",
            rowId: survey3Id,
            columnName: "comment",
          },
          storedSurvey3!.comment!,
        ),
      ).toBe("Needed faster escalation");

      const retrySurvey3 = await reqApp(app, testEnv, `/api/csat/${token3}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ comment: "Second attempt" }),
      });
      expect(retrySurvey3.status).toBe(409);
    });
  });

  // =========================================================================
  // 4. Knowledge Base & Public Help Center
  // =========================================================================
  describe("Knowledge Base & Public Help Center routes", () => {
    it("enforces KB CRUD, optimistic 409 kb_version_conflict, HTML sanitization, explicit bodyFormat, dual-auth scopes, and public Help Center caching & draft isolation", async () => {
      const testEnv = makeTestEnv();
      const keyring = await createKeyring(testEnv);
      const fixture = await seedOrgFixture(env.DB, keyring, "kb");
      const app = makePhase4App();

      // Agent cannot create KB articles (403)
      const agentCreateRes = await reqApp(app, testEnv, "/api/knowledge-base", {
        method: "POST",
        headers: fixture.agent.headers({ "Content-Type": "application/json" }),
        body: JSON.stringify({ title: "Forbidden", body: "Nope" }),
      });
      expect(agentCreateRes.status).toBe(403);

      // Create published plain article containing raw `<script>` — must be stored VERBATIM with bodyFormat:"plain"
      const rawPlainBody =
        'Use <script>alert("xss")</script> only in plain docs when latency < 30s.';
      const createPlainRes = await reqApp(app, testEnv, "/api/knowledge-base", {
        method: "POST",
        headers: fixture.admin.headers({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          title: "Plain Script Example",
          category: "Developer",
          bodyFormat: "plain",
          body: rawPlainBody,
          status: "published",
        }),
      });
      expect(createPlainRes.status).toBe(201);
      const plainArticle = (
        (await createPlainRes.json()) as {
          article: {
            id: string;
            slug: string;
            bodyFormat: string;
            body: string;
            version: number;
            publishedAt: number | null;
          };
        }
      ).article;
      expect(plainArticle.slug).toBe("plain-script-example");
      expect(plainArticle.bodyFormat).toBe("plain");
      expect(plainArticle.body).toBe(rawPlainBody);
      expect(plainArticle.version).toBe(1);
      expect(plainArticle.publishedAt).not.toBeNull();

      // Duplicate slug rejected with 409 conflict
      const dupSlugRes = await reqApp(app, testEnv, "/api/knowledge-base", {
        method: "POST",
        headers: fixture.admin.headers({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          title: "Another Title",
          slug: "plain-script-example",
          body: "Duplicate slug body",
        }),
      });
      expect(dupSlugRes.status).toBe(409);
      expect(((await dupSlugRes.json()) as { error: { code: string } }).error.code).toBe(
        ERROR_CODES.CONFLICT,
      );

      // Create draft HTML article with dangerous markup — sanitized on write
      const dirtyHtml =
        '<p>Welcome!</p><script>steal()</script><a href="javascript:alert(1)">bad</a> <a href="https://rezolv.help">Rezolv</a>';
      const createHtmlRes = await reqApp(app, testEnv, "/api/knowledge-base", {
        method: "POST",
        headers: fixture.admin.headers({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          title: "Draft HTML Guide",
          slug: "draft-html-guide",
          category: "Guides",
          bodyFormat: "html",
          body: dirtyHtml,
          status: "draft",
        }),
      });
      expect(createHtmlRes.status).toBe(201);
      const htmlDraft = (
        (await createHtmlRes.json()) as {
          article: {
            id: string;
            slug: string;
            bodyFormat: string;
            body: string;
            version: number;
            publishedAt: number | null;
          };
        }
      ).article;
      expect(htmlDraft.bodyFormat).toBe("html");
      expect(htmlDraft.body).not.toContain("<script");
      expect(htmlDraft.body).not.toContain("steal()");
      expect(htmlDraft.body).not.toContain("javascript:");
      expect(htmlDraft.body).toContain(
        '<a href="https://rezolv.help" rel="noopener noreferrer" target="_blank">Rezolv</a>',
      );
      expect(htmlDraft.publishedAt).toBeNull();

      // PATCH without version fails 400 validation_error
      const missingVerRes = await reqApp(app, testEnv, `/api/knowledge-base/${htmlDraft.id}`, {
        method: "PATCH",
        headers: fixture.admin.headers({ "Content-Type": "application/json" }),
        body: JSON.stringify({ title: "Updated without version" }),
      });
      expect(missingVerRes.status).toBe(400);

      // PATCH with matching version 1 succeeds -> version 2
      const patchOkRes = await reqApp(app, testEnv, `/api/knowledge-base/${htmlDraft.id}`, {
        method: "PATCH",
        headers: fixture.admin.headers({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          version: 1,
          title: "Draft HTML Guide v2",
        }),
      });
      expect(patchOkRes.status).toBe(200);
      const patchedDraft = (
        (await patchOkRes.json()) as { article: { version: number; title: string } }
      ).article;
      expect(patchedDraft.version).toBe(2);
      expect(patchedDraft.title).toBe("Draft HTML Guide v2");

      // Stale version 1 fails with 409 kb_version_conflict!
      const stalePatchRes = await reqApp(app, testEnv, `/api/knowledge-base/${htmlDraft.id}`, {
        method: "PATCH",
        headers: fixture.admin.headers({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          version: 1,
          title: "Stale edit",
        }),
      });
      expect(stalePatchRes.status).toBe(409);
      expect(((await stalePatchRes.json()) as { error: { code: string } }).error.code).toBe(
        ERROR_CODES.KB_VERSION_CONFLICT,
      );

      // Dual-auth /api/v1/knowledge-base checks kb:read & kb:write scopes
      const kbReadKey = await createScopedApiKey(
        env.DB,
        keyring,
        fixture.orgId,
        fixture.admin.userId,
        ["kb:read"],
        null,
      );
      const v1ListRes = await reqApp(app, testEnv, "/api/v1/knowledge-base?q=Plain", {
        headers: { Authorization: `Bearer ${kbReadKey}` },
      });
      expect(v1ListRes.status).toBe(200);
      const v1Listed = ((await v1ListRes.json()) as { items: Array<{ id: string }> }).items;
      expect(v1Listed.map((a) => a.id)).toEqual([plainArticle.id]);

      const v1WriteDenied = await reqApp(app, testEnv, "/api/v1/knowledge-base", {
        method: "POST",
        headers: {
          Authorization: `Bearer ${kbReadKey}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ title: "No write scope", body: "Blocked" }),
      });
      expect(v1WriteDenied.status).toBe(403);

      // Public Help Center GET /:workspace -> 200 with public Cache-Control, ONLY published articles (drafts invisible!)
      const hcListRes = await reqApp(app, testEnv, `/api/help-center/${fixture.orgSlug}`);
      expect(hcListRes.status).toBe(200);
      expect(hcListRes.headers.get("cache-control")).toBe(DEFAULT_HELP_CENTER_CACHE_CONTROL);
      const hcListBody = (await hcListRes.json()) as {
        organization: { name: string; slug: string };
        categories: string[];
        items: Array<{ id: string; slug: string; bodyFormat: string; body: string }>;
      };
      expect(hcListBody.organization).toEqual({
        name: fixture.orgName,
        slug: fixture.orgSlug,
      });
      expect(hcListBody.categories).toEqual(["Developer"]);
      expect(hcListBody.items).toHaveLength(1);
      expect(hcListBody.items[0]!.slug).toBe("plain-script-example");

      // Public Help Center GET /:workspace/:slug for published plain article -> 200, public Cache-Control, verbatim <script>
      const hcDetailRes = await reqApp(
        app,
        testEnv,
        `/api/help-center/${fixture.orgSlug}/plain-script-example`,
      );
      expect(hcDetailRes.status).toBe(200);
      expect(hcDetailRes.headers.get("cache-control")).toBe(DEFAULT_HELP_CENTER_CACHE_CONTROL);
      const hcDetailBody = (await hcDetailRes.json()) as {
        article: { bodyFormat: string; body: string };
      };
      expect(hcDetailBody.article.bodyFormat).toBe("plain");
      expect(hcDetailBody.article.body).toBe(rawPlainBody);

      // Draft article on Public Help Center -> 404 AND Cache-Control: private, no-store!
      const hcDraftRes = await reqApp(
        app,
        testEnv,
        `/api/help-center/${fixture.orgSlug}/draft-html-guide`,
      );
      expect(hcDraftRes.status).toBe(404);
      expect(hcDraftRes.headers.get("cache-control")).toBe("private, no-store");

      // Unknown workspace on Public Help Center -> 404 AND Cache-Control: private, no-store!
      const hcUnknownRes = await reqApp(app, testEnv, "/api/help-center/no-such-workspace");
      expect(hcUnknownRes.status).toBe(404);
      expect(hcUnknownRes.headers.get("cache-control")).toBe("private, no-store");

      // Publish the HTML draft via PATCH (version 2 -> 3) and verify it appears sanitized in Help Center
      const publishRes = await reqApp(app, testEnv, `/api/knowledge-base/${htmlDraft.id}`, {
        method: "PATCH",
        headers: fixture.admin.headers({ "Content-Type": "application/json" }),
        body: JSON.stringify({ version: 2, status: "published" }),
      });
      expect(publishRes.status).toBe(200);
      expect(
        ((await publishRes.json()) as { article: { version: number; publishedAt: number | null } })
          .article.publishedAt,
      ).not.toBeNull();

      const hcHtmlRes = await reqApp(
        app,
        testEnv,
        `/api/help-center/${fixture.orgSlug}/draft-html-guide`,
      );
      expect(hcHtmlRes.status).toBe(200);
      expect(hcHtmlRes.headers.get("cache-control")).toBe(DEFAULT_HELP_CENTER_CACHE_CONTROL);
      const hcHtmlBody = (await hcHtmlRes.json()) as {
        article: { bodyFormat: string; body: string };
      };
      expect(hcHtmlBody.article.bodyFormat).toBe("html");
      expect(hcHtmlBody.article.body).not.toContain("<script");

      // DELETE article
      const delKbRes = await reqApp(app, testEnv, `/api/knowledge-base/${htmlDraft.id}`, {
        method: "DELETE",
        headers: fixture.admin.headers(),
      });
      expect(delKbRes.status).toBe(200);

      const getDeletedRes = await reqApp(app, testEnv, `/api/knowledge-base/${htmlDraft.id}`, {
        headers: fixture.admin.headers(),
      });
      expect(getDeletedRes.status).toBe(404);
    });
  });
});
