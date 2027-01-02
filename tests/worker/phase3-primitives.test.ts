// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { env } from "cloudflare:test";
import { eq } from "drizzle-orm";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import journal from "../../drizzle/migrations/meta/_journal.json";
import {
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
  verifyCsatToken,
  verifyWebhookSignature,
} from "../../src/crypto";
import {
  assertSingleRowChanged,
  createDb,
  enableForeignKeys,
  isUniqueConstraintError,
  schema,
} from "../../src/db/client";
import type { Env } from "../../src/env";
import {
  assertSameOrigin,
  checkD1RateLimit,
  checkNativeRateLimit,
  clearNegativeAuthCache,
  clearSessionCookies,
  CSRF_COOKIE_DEV,
  CSRF_COOKIE_HOST,
  invalidateDeploymentHostsCache,
  NegativeAuthCache,
  parseCookies,
  requireDualAuth,
  requireMcpAuth,
  requirePrincipal,
  requireRole,
  requireScope,
  requireSession,
  requireSessionAuth,
  resolveCookieConfig,
  SESSION_COOKIE_DEV,
  SESSION_COOKIE_HOST,
  setPublicCacheControl,
  setSessionCookies,
  verifyTurnstile,
} from "../../src/middleware";
import { assertInboxAllowedOrNotFound } from "../../src/repos";
import {
  applyAutomations,
  attemptWebhookDelivery,
  computeStatusTimestamps,
  computeTicketSlaTargets,
  CSAT_UNSENT_SENTINEL,
  emitWebhookEvent,
  markCsatSurveySent,
  recordActivity,
  refreshTicketTargets,
  reserveCsatSurveyForSend,
  rollbackUnsentCsatSurvey,
  WEBHOOK_FAILURE_DISABLE_THRESHOLD,
} from "../../src/services/primitives";
import { ConflictError, ERROR_CODES, RateLimitedError } from "../../src/shared/errors";
import { generateId, ID_PREFIXES } from "../../src/shared/ids";
import { SECURITY_HEADERS } from "../../src/shared/security-headers";
import { createApp } from "../../src/worker/app";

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

function assertCanonicalSecurityHeaders(
  res: Response,
  expectedCacheControl = "private, no-store",
): void {
  for (const [headerName, expectedValue] of Object.entries(SECURITY_HEADERS)) {
    expect(res.headers.get(headerName), `Header ${headerName}`).toBe(expectedValue);
  }
  expect(res.headers.get("X-Request-Id")).toBeTruthy();
  expect(res.headers.get("Cache-Control")).toBe(expectedCacheControl);
  expect(res.headers.get("Access-Control-Allow-Origin")).toBeNull();
}

function createMockRateLimit(allow = true): RateLimit {
  return {
    limit: async () => ({ success: allow }),
  } as unknown as RateLimit;
}

function makeDoHAndTargetFetch(options: {
  readonly aRecords?: readonly string[];
  readonly targetStatus?: number;
  readonly onTargetCall?: (url: string, init?: RequestInit) => void;
}): typeof fetch {
  return (async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const url =
      typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
    if (url.startsWith("https://cloudflare-dns.com/dns-query")) {
      const parsed = new URL(url);
      const qType = parsed.searchParams.get("type");
      if (qType === "A") {
        const answers = (options.aRecords ?? ["93.184.216.34"]).map((ip) => ({
          type: 1,
          data: ip,
        }));
        return new Response(JSON.stringify({ Status: 0, Answer: answers }), {
          status: 200,
          headers: { "Content-Type": "application/dns-json" },
        });
      }
      return new Response(JSON.stringify({ Status: 0, Answer: [] }), {
        status: 200,
        headers: { "Content-Type": "application/dns-json" },
      });
    }
    options.onTargetCall?.(url, init);
    const status = options.targetStatus ?? 200;
    const headers: Record<string, string> = {};
    if (status >= 300 && status < 400) {
      headers.Location = "http://169.254.169.254/latest/meta-data/";
    }
    return new Response(status >= 200 && status < 300 ? '{"ok":true}' : "err", { status, headers });
  }) as typeof fetch;
}

async function seedBaseTenant(suffix: string): Promise<{
  readonly orgId: string;
  readonly ownerId: string;
  readonly adminId: string;
  readonly agentId: string;
  readonly inboxAId: string;
  readonly inboxBId: string;
  readonly customerId: string;
  readonly now: number;
}> {
  const now = Date.now();
  const orgId = generateId(ID_PREFIXES.organization);
  const ownerId = generateId(ID_PREFIXES.user);
  const adminId = generateId(ID_PREFIXES.user);
  const agentId = generateId(ID_PREFIXES.user);
  const inboxAId = generateId(ID_PREFIXES.inbox);
  const inboxBId = generateId(ID_PREFIXES.inbox);
  const customerId = generateId(ID_PREFIXES.customer);

  const keyring = createKeyring(env);
  const encCustName = await encryptField(
    keyring,
    { organizationId: orgId, tableName: "customers", rowId: customerId, columnName: "name" },
    "Alice Customer",
  );
  const encCustEmail = await encryptField(
    keyring,
    { organizationId: orgId, tableName: "customers", rowId: customerId, columnName: "email" },
    `alice-${suffix}@example.org`,
  );

  await env.DB.batch([
    env.DB.prepare(
      "INSERT INTO organizations (id, name, slug, support_email, next_ticket_number, created_at, updated_at) VALUES (?, ?, ?, ?, 1001, ?, ?)",
    ).bind(orgId, `Org ${suffix}`, `org-${suffix}`, `support-${suffix}@rezolv.help`, now, now),
    env.DB.prepare(
      "INSERT INTO users (id, email, name, password_hash, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)",
    ).bind(
      ownerId,
      `owner-${suffix}@rezolv.help`,
      "Owner User",
      "$pbkdf2-sha256$v=1$i=100000$a$b",
      now,
      now,
    ),
    env.DB.prepare(
      "INSERT INTO users (id, email, name, password_hash, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)",
    ).bind(
      adminId,
      `admin-${suffix}@rezolv.help`,
      "Admin User",
      "$pbkdf2-sha256$v=1$i=100000$a$b",
      now,
      now,
    ),
    env.DB.prepare(
      "INSERT INTO users (id, email, name, password_hash, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)",
    ).bind(
      agentId,
      `agent-${suffix}@rezolv.help`,
      "Agent User",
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
    env.DB.prepare(
      "INSERT INTO customers (id, organization_id, name, email, primary_email_blind_idx, enc_key_version, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
    ).bind(
      customerId,
      orgId,
      encCustName,
      encCustEmail,
      `blind_${suffix}`,
      keyring.activeKeyId,
      now,
      now,
    ),
  ]);

  return { orgId, ownerId, adminId, agentId, inboxAId, inboxBId, customerId, now };
}

describe("Phase 3a — DB Client, Security/Auth/Rate-Limit/Turnstile Middleware & Cross-Cutting Primitives", () => {
  beforeAll(async () => {
    await applyAllMigrations(env.DB);
  });

  afterEach(() => {
    clearNegativeAuthCache();
    invalidateDeploymentHostsCache();
  });

  // =========================================================================
  // 1. DB Client helpers
  // =========================================================================

  describe("src/db/client.ts", () => {
    it("creates a typed Drizzle D1 client and classifies UNIQUE/FK constraint errors & single-row changes", async () => {
      const db = createDb(env.DB);
      const t = await seedBaseTenant("dbclient");

      const orgRow = await db.query.organizations.findFirst({
        where: eq(schema.organizations.id, t.orgId),
      });
      expect(orgRow?.slug).toBe("org-dbclient");

      // UNIQUE constraint error through Drizzle (wrapped inside DrizzleQueryError.cause)
      let uniqueErr: unknown = null;
      try {
        await db.insert(schema.organizations).values({
          id: generateId(ID_PREFIXES.organization),
          name: "Dup",
          slug: "org-dbclient",
          supportEmail: "dup@rezolv.help",
          nextTicketNumber: 1001,
          createdAt: t.now,
          updatedAt: t.now,
        });
      } catch (err) {
        uniqueErr = err;
      }
      expect(isUniqueConstraintError(uniqueErr)).toBe(true);
      expect(isUniqueConstraintError(uniqueErr, "organizations.slug")).toBe(true);
      expect(isUniqueConstraintError(uniqueErr, "other_table.col")).toBe(false);

      // FOREIGN KEY constraint error through raw D1
      let fkErr: unknown = null;
      try {
        await env.DB.prepare(
          "INSERT INTO teams (id, organization_id, name, created_at, updated_at) VALUES (?, ?, 'Ghost', ?, ?)",
        )
          .bind(generateId(ID_PREFIXES.team), "org_nonexistent", t.now, t.now)
          .run();
      } catch (err) {
        fkErr = err;
      }
      expect(String(fkErr)).toContain("FOREIGN KEY constraint failed");
      expect(isUniqueConstraintError(fkErr)).toBe(false);

      // assertSingleRowChanged passes for 1 and throws ConflictError for 0 or 2
      expect(() => assertSingleRowChanged({ meta: { changes: 1 } })).not.toThrow();
      expect(() =>
        assertSingleRowChanged(
          { meta: { changes: 0 } },
          new ConflictError(ERROR_CODES.TICKET_VERSION_CONFLICT, "Stale version"),
        ),
      ).toThrowError(ConflictError);
      expect(() => assertSingleRowChanged({ meta: { changes: 2 } })).toThrowError(ConflictError);
    });
  });

  // =========================================================================
  // 2. Secrets, Security Headers & Origin Verification Middleware
  // =========================================================================

  describe("Secrets, Security Headers, Cache-Control & Origin Verification", () => {
    it("fails closed with 503 service_misconfigured when AUTH_SECRET or ENCRYPTION_KEYS is invalid while still applying security headers", async () => {
      const testApp = createApp({ includeGlobalRegistrars: false });

      const badAuthEnv: Env = { ...env, AUTH_SECRET: "too-short" };
      const res1 = await testApp.request("https://rezolv.help/api/health", {}, badAuthEnv);
      expect(res1.status).toBe(503);
      const body1 = (await res1.json()) as { error: { code: string; requestId: string } };
      expect(body1.error.code).toBe(ERROR_CODES.SERVICE_MISCONFIGURED);
      expect(body1.error.requestId).toBe(res1.headers.get("X-Request-Id"));
      assertCanonicalSecurityHeaders(res1);

      const badEncEnv: Env = { ...env, ENCRYPTION_KEYS: "not-json" };
      const res2 = await testApp.request("https://rezolv.help/api/health", {}, badEncEnv);
      expect(res2.status).toBe(503);
      const body2 = (await res2.json()) as { error: { code: string } };
      expect(body2.error.code).toBe(ERROR_CODES.SERVICE_MISCONFIGURED);
      assertCanonicalSecurityHeaders(res2);
    });

    it("applies canonical headers on raw streaming Responses, 204, 404, 500 and preserves public Cache-Control only on Help Center", async () => {
      const testApp = createApp({
        includeGlobalRegistrars: false,
        registrars: [
          (a) => {
            a.get("/api/raw-export", () => {
              return new Response("id,value\n1,ok\n", {
                status: 200,
                headers: { "Content-Type": "text/csv; charset=utf-8" },
              });
            });
            a.get("/api/empty-204", () => new Response(null, { status: 204 }));
            a.get("/api/help-center/demo", (c) => {
              setPublicCacheControl(c);
              return c.json({ articles: [] }, 200);
            });
            a.get("/api/boom", () => {
              throw new Error("secret_db_password=supersecret alice@example.org");
            });
            a.post("/api/csat/self-hosts-probe", (c) => {
              return c.json({ selfHosts: Array.from(c.get("selfHosts")).sort() }, 200);
            });
          },
        ],
      });

      const rawRes = await testApp.request("https://rezolv.help/api/raw-export", {}, env);
      expect(rawRes.status).toBe(200);
      expect(await rawRes.text()).toBe("id,value\n1,ok\n");
      assertCanonicalSecurityHeaders(rawRes, "private, no-store");

      const emptyRes = await testApp.request("https://rezolv.help/api/empty-204", {}, env);
      expect(emptyRes.status).toBe(204);
      assertCanonicalSecurityHeaders(emptyRes, "private, no-store");

      const hcRes = await testApp.request("https://rezolv.help/api/help-center/demo", {}, env);
      expect(hcRes.status).toBe(200);
      assertCanonicalSecurityHeaders(hcRes, "public, max-age=60, s-maxage=300");

      const notFoundRes = await testApp.request("https://rezolv.help/api/missing", {}, env);
      expect(notFoundRes.status).toBe(404);
      assertCanonicalSecurityHeaders(notFoundRes, "private, no-store");

      const errRes = await testApp.request("https://rezolv.help/api/boom", {}, env);
      expect(errRes.status).toBe(500);
      const errBody = (await errRes.json()) as { error: { code: string; message: string } };
      expect(errBody.error.code).toBe(ERROR_CODES.INTERNAL_ERROR);
      expect(errBody.error.message).not.toContain("supersecret");
      expect(errBody.error.message).not.toContain("alice@example.org");
      assertCanonicalSecurityHeaders(errRes, "private, no-store");

      // Verify selfHosts includes APP_URL + ADDITIONAL_SELF_HOSTS + system_state.deployment_hosts
      const t = await seedBaseTenant("selfhosts");
      await env.DB.prepare(
        "INSERT OR REPLACE INTO system_state (id, bootstrapped_at, primary_org_id, deployment_hosts, updated_at) VALUES (1, ?, ?, ?, ?)",
      )
        .bind(t.now, t.orgId, JSON.stringify(["support.custom.example."]), t.now)
        .run();
      invalidateDeploymentHostsCache();

      const hostsEnv: Env = { ...env, ADDITIONAL_SELF_HOSTS: "alt.rezolv.help." };
      const hostsRes = await testApp.request(
        "https://rezolv.help/api/csat/self-hosts-probe",
        { method: "POST" },
        hostsEnv,
      );
      expect(hostsRes.status).toBe(200);
      const hostsBody = (await hostsRes.json()) as { selfHosts: string[] };
      expect(hostsBody.selfHosts).toContain("rezolv.help");
      expect(hostsBody.selfHosts).toContain("alt.rezolv.help");
      expect(hostsBody.selfHosts).toContain("support.custom.example");
    });

    it("M6: prevents Hono 4.x header merge from reviving handler-set bogus Cache-Control, CSP, or Help Center public cache on 500", async () => {
      const testApp = createApp({
        includeGlobalRegistrars: false,
        registrars: [
          (a) => {
            a.get("/api/bogus-headers", (c) => {
              c.header("Cache-Control", "public, max-age=999");
              c.header("Content-Security-Policy", "default-src * 'unsafe-inline' 'unsafe-eval'");
              c.header("X-Frame-Options", "ALLOWALL");
              return c.json({ ok: true }, 200);
            });
            a.get("/api/help-center/error-after-public", (c) => {
              setPublicCacheControl(c);
              throw new Error("boom_after_public_cache");
            });
          },
        ],
      });

      const bogusRes = await testApp.request("https://rezolv.help/api/bogus-headers", {}, env);
      expect(bogusRes.status).toBe(200);
      assertCanonicalSecurityHeaders(bogusRes, "private, no-store");
      expect(bogusRes.headers.get("Content-Security-Policy")).toBe(
        SECURITY_HEADERS["Content-Security-Policy"],
      );
      expect(bogusRes.headers.get("X-Frame-Options")).toBe("DENY");

      const errAfterPublic = await testApp.request(
        "https://rezolv.help/api/help-center/error-after-public",
        {},
        env,
      );
      expect(errAfterPublic.status).toBe(500);
      assertCanonicalSecurityHeaders(errAfterPublic, "private, no-store");
      expect(errAfterPublic.headers.get("Cache-Control")).not.toContain("public");
    });

    it("enforces exact scheme+host+port Origin verification and restricts loopback proxy matching to development", () => {
      const prodEnv = { APP_URL: "https://rezolv.help", APP_ENV: "production" };

      expect(() =>
        assertSameOrigin(
          new Request("https://rezolv.help/api/tickets", {
            method: "POST",
            headers: { Origin: "https://rezolv.help" },
          }),
          prodEnv,
        ),
      ).not.toThrow();

      // Missing Origin -> 403 invalid_origin
      expect(() =>
        assertSameOrigin(
          new Request("https://rezolv.help/api/tickets", { method: "POST" }),
          prodEnv,
        ),
      ).toThrowError(/Origin/);

      // Scheme downgrade http -> https rejected
      expect(() =>
        assertSameOrigin(
          new Request("https://rezolv.help/api/tickets", {
            method: "POST",
            headers: { Origin: "http://rezolv.help" },
          }),
          prodEnv,
        ),
      ).toThrow();

      // Port mismatch rejected
      expect(() =>
        assertSameOrigin(
          new Request("https://rezolv.help/api/tickets", {
            method: "POST",
            headers: { Origin: "https://rezolv.help:8443" },
          }),
          prodEnv,
        ),
      ).toThrow();

      // Loopback dev proxy allowed in development, blocked in production
      const devReq = new Request("http://localhost:8787/api/tickets", {
        method: "POST",
        headers: { Origin: "http://localhost:5173" },
      });
      expect(() =>
        assertSameOrigin(devReq, { APP_URL: "http://localhost:5173", APP_ENV: "development" }),
      ).not.toThrow();
      expect(() =>
        assertSameOrigin(devReq, { APP_URL: "http://localhost:5173", APP_ENV: "production" }),
      ).toThrow();
    });
  });

  // =========================================================================
  // 3. Session Auth, Dual-Auth, API Keys, Live Role Intersection & MCP Auth
  // =========================================================================

  describe("Session Auth, CSRF, Dual-Auth, API Keys & MCP Guards", () => {
    it("emits __Host- cookies on HTTPS and unprefixed cookies ONLY on localhost HTTP in development", () => {
      const httpsCfg = resolveCookieConfig("https://rezolv.help/api/auth/login", "production");
      expect(httpsCfg).toEqual({
        secure: true,
        sessionCookieName: SESSION_COOKIE_HOST,
        csrfCookieName: CSRF_COOKIE_HOST,
      });

      // Even in development, HTTPS still uses __Host-
      const devHttpsCfg = resolveCookieConfig(
        "https://localhost:8787/api/auth/login",
        "development",
      );
      expect(devHttpsCfg.sessionCookieName).toBe(SESSION_COOKIE_HOST);

      // Localhost HTTP in production STILL requires __Host-
      const prodHttpCfg = resolveCookieConfig("http://localhost:8787/api/auth/login", "production");
      expect(prodHttpCfg.sessionCookieName).toBe(SESSION_COOKIE_HOST);

      // Localhost HTTP in development falls back cleanly
      const devHttpCfg = resolveCookieConfig("http://localhost:8787/api/auth/login", "development");
      expect(devHttpCfg).toEqual({
        secure: false,
        sessionCookieName: SESSION_COOKIE_DEV,
        csrfCookieName: CSRF_COOKIE_DEV,
      });

      const headers = new Headers();
      setSessionCookies(headers, {
        sessionToken: "sess_tok_123",
        csrfToken: "csrf_tok_456",
        maxAgeSeconds: 3600,
        requestUrl: "https://rezolv.help/api/auth/login",
        appEnv: "production",
      });
      const setCookies = headers.getSetCookie();
      expect(setCookies).toHaveLength(2);
      expect(setCookies[0]).toContain(`${SESSION_COOKIE_HOST}=sess_tok_123`);
      expect(setCookies[0]).toContain("HttpOnly");
      expect(setCookies[0]).toContain("Secure");
      expect(setCookies[0]).toContain("SameSite=Lax");
      expect(setCookies[0]).not.toContain("Domain=");
      expect(setCookies[1]).toContain(`${CSRF_COOKIE_HOST}=csrf_tok_456`);
      expect(setCookies[1]).not.toContain("HttpOnly");
      expect(setCookies[1]).toContain("Secure");

      const clearHeaders = new Headers();
      clearSessionCookies(clearHeaders, {
        requestUrl: "https://rezolv.help/api/auth/logout",
        appEnv: "production",
      });
      expect(clearHeaders.getSetCookie().every((c) => c.includes("Max-Age=0"))).toBe(true);

      expect(parseCookies(`${SESSION_COOKIE_HOST}=abc; ${CSRF_COOKIE_HOST}=xyz`)).toEqual({
        [SESSION_COOKIE_HOST]: "abc",
        [CSRF_COOKIE_HOST]: "xyz",
      });
    });

    it("enforces session + server-bound CSRF + Origin + disabled-user fail-closed + throttled last_seen_at", async () => {
      const t = await seedBaseTenant("sess");
      const keyring = createKeyring(env);
      const rawSession = generateSessionToken();
      const rawCsrf = generateCsrfToken();
      const sessionId = generateId(ID_PREFIXES.session);
      const staleLastSeen = t.now - 10 * 60_000;

      await env.DB.prepare(
        `INSERT INTO sessions (id, user_id, organization_id, token_hash, csrf_token_hash, expires_at, last_seen_at, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      )
        .bind(
          sessionId,
          t.adminId,
          t.orgId,
          await hashSessionToken(keyring, rawSession),
          await hashCsrfToken(keyring, rawCsrf),
          t.now + 3_600_000,
          staleLastSeen,
          staleLastSeen,
        )
        .run();

      const testApp = createApp({
        includeGlobalRegistrars: false,
        registrars: [
          (a) => {
            a.get("/api/me", requireSessionAuth, (c) => {
              const s = requireSession(c);
              const p = requirePrincipal(c);
              return c.json({ userId: s.userId, role: p.role });
            });
            a.post("/api/mutate", requireSessionAuth, requireRole("admin"), (c) => {
              return c.json({ mutated: true });
            });
            a.post("/api/owner-only", requireSessionAuth, requireRole("owner"), (c) => {
              return c.json({ owner: true });
            });
          },
        ],
      });

      const validCookie = `${SESSION_COOKIE_HOST}=${rawSession}; ${CSRF_COOKIE_HOST}=${rawCsrf}`;

      // Valid GET succeeds and updates stale last_seen_at via waitUntil
      const getRes = await testApp.request(
        "https://rezolv.help/api/me",
        { headers: { Cookie: validCookie } },
        env,
      );
      expect(getRes.status).toBe(200);
      expect(await getRes.json()).toEqual({ userId: t.adminId, role: "admin" });

      const updatedSession = await env.DB.prepare("SELECT last_seen_at FROM sessions WHERE id = ?")
        .bind(sessionId)
        .first<{ last_seen_at: number }>();
      expect(updatedSession?.last_seen_at).toBeGreaterThan(staleLastSeen);

      // Bearer rejected on /api/*
      const bearerOnApi = await testApp.request(
        "https://rezolv.help/api/me",
        { headers: { Authorization: `Bearer ${generateApiKey()}` } },
        env,
      );
      expect(bearerOnApi.status).toBe(401);

      // Missing CSRF cookie rejected even on GET
      const noCsrfCookie = await testApp.request(
        "https://rezolv.help/api/me",
        { headers: { Cookie: `${SESSION_COOKIE_HOST}=${rawSession}` } },
        env,
      );
      expect(noCsrfCookie.status).toBe(403);
      expect(((await noCsrfCookie.json()) as { error: { code: string } }).error.code).toBe(
        ERROR_CODES.INVALID_CSRF,
      );

      // POST without Origin rejected -> 403 invalid_origin
      const noOrigin = await testApp.request(
        "https://rezolv.help/api/mutate",
        {
          method: "POST",
          headers: { Cookie: validCookie, "X-CSRF-Token": rawCsrf },
        },
        env,
      );
      expect(noOrigin.status).toBe(403);
      expect(((await noOrigin.json()) as { error: { code: string } }).error.code).toBe(
        ERROR_CODES.INVALID_ORIGIN,
      );

      // POST with wrong X-CSRF-Token rejected -> 403 invalid_csrf
      const badHeaderCsrf = await testApp.request(
        "https://rezolv.help/api/mutate",
        {
          method: "POST",
          headers: {
            Cookie: validCookie,
            Origin: "https://rezolv.help",
            "X-CSRF-Token": "wrong_token",
          },
        },
        env,
      );
      expect(badHeaderCsrf.status).toBe(403);
      expect(((await badHeaderCsrf.json()) as { error: { code: string } }).error.code).toBe(
        ERROR_CODES.INVALID_CSRF,
      );

      // POST with valid Origin + X-CSRF-Token succeeds for admin
      const goodPost = await testApp.request(
        "https://rezolv.help/api/mutate",
        {
          method: "POST",
          headers: {
            Cookie: validCookie,
            Origin: "https://rezolv.help",
            "X-CSRF-Token": rawCsrf,
          },
        },
        env,
      );
      expect(goodPost.status).toBe(200);

      // Admin blocked from owner-only route -> 403 forbidden
      const ownerBlocked = await testApp.request(
        "https://rezolv.help/api/owner-only",
        {
          method: "POST",
          headers: {
            Cookie: validCookie,
            Origin: "https://rezolv.help",
            "X-CSRF-Token": rawCsrf,
          },
        },
        env,
      );
      expect(ownerBlocked.status).toBe(403);

      // Disabling user immediately fails closed on active session
      await env.DB.prepare("UPDATE users SET disabled_at = ? WHERE id = ?")
        .bind(t.now, t.adminId)
        .run();
      const disabledRes = await testApp.request(
        "https://rezolv.help/api/me",
        { headers: { Cookie: validCookie } },
        env,
      );
      expect(disabledRes.status).toBe(401);
    });

    it("enforces dual-auth 400 ambiguous_credentials, live role intersection, InboxLattice 404, 15s negative LRU cache & MCP Bearer-only", async () => {
      const t = await seedBaseTenant("dual");
      const keyring = createKeyring(env);

      // Create valid session for admin
      const rawSession = generateSessionToken();
      const rawCsrf = generateCsrfToken();
      await env.DB.prepare(
        `INSERT INTO sessions (id, user_id, organization_id, token_hash, csrf_token_hash, expires_at, last_seen_at, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      )
        .bind(
          generateId(ID_PREFIXES.session),
          t.adminId,
          t.orgId,
          await hashSessionToken(keyring, rawSession),
          await hashCsrfToken(keyring, rawCsrf),
          t.now + 3_600_000,
          t.now,
          t.now,
        )
        .run();

      // Create API key created by admin, restricted to inboxA, carrying tickets:read + reports:read + mcp:read
      const rawApiKey = generateApiKey();
      const apiKeyId = generateId(ID_PREFIXES.apiKey);
      await env.DB.prepare(
        `INSERT INTO api_keys (id, organization_id, name, prefix, key_hash, scopes, inbox_ids, created_by_user_id, created_at, updated_at)
         VALUES (?, ?, 'Scoped Key', ?, ?, ?, ?, ?, ?, ?)`,
      )
        .bind(
          apiKeyId,
          t.orgId,
          rawApiKey.slice(0, 13),
          await hashApiKey(keyring, rawApiKey),
          JSON.stringify(["tickets:read", "reports:read", "mcp:read"]),
          JSON.stringify([t.inboxAId]),
          t.adminId,
          t.now,
          t.now,
        )
        .run();

      const testApp = createApp({
        includeGlobalRegistrars: false,
        registrars: [
          (a) => {
            a.get(
              "/api/v1/inboxes/:inboxId/tickets",
              requireDualAuth,
              requireScope("tickets:read"),
              (c) => {
                const principal = requirePrincipal(c);
                assertInboxAllowedOrNotFound(principal, c.req.param("inboxId"));
                return c.json({ ok: true, method: principal.authMethod });
              },
            );
            a.get("/api/v1/reports", requireDualAuth, requireScope("reports:read"), (c) =>
              c.json({ report: true }),
            );
            a.post("/api/mcp", requireMcpAuth, (c) =>
              c.json({ mcp: true, apiKeyId: requirePrincipal(c).apiKeyId }),
            );
          },
        ],
      });

      const sessionCookie = `${SESSION_COOKIE_HOST}=${rawSession}; ${CSRF_COOKIE_HOST}=${rawCsrf}`;

      // 1. BOTH cookie + Bearer (case-insensitive `bearer`) -> 400 ambiguous_credentials
      const ambigRes = await testApp.request(
        `https://rezolv.help/api/v1/inboxes/${t.inboxAId}/tickets`,
        {
          headers: {
            Cookie: sessionCookie,
            Authorization: `bearer ${rawApiKey}`,
          },
        },
        env,
      );
      expect(ambigRes.status).toBe(400);
      expect(((await ambigRes.json()) as { error: { code: string } }).error.code).toBe(
        ERROR_CODES.AMBIGUOUS_CREDENTIALS,
      );

      // 2. Bearer allowed on inboxA, 404 on out-of-scope inboxB!
      const okInboxA = await testApp.request(
        `https://rezolv.help/api/v1/inboxes/${t.inboxAId}/tickets`,
        { headers: { Authorization: `Bearer ${rawApiKey}` } },
        env,
      );
      expect(okInboxA.status).toBe(200);

      const deniedInboxB = await testApp.request(
        `https://rezolv.help/api/v1/inboxes/${t.inboxBId}/tickets`,
        { headers: { Authorization: `Bearer ${rawApiKey}` } },
        env,
      );
      expect(deniedInboxB.status).toBe(404);

      // 3. Report read allowed while creator is admin
      const reportAsAdmin = await testApp.request(
        "https://rezolv.help/api/v1/reports",
        { headers: { Authorization: `Bearer ${rawApiKey}` } },
        env,
      );
      expect(reportAsAdmin.status).toBe(200);

      // 4. Demote creator from admin -> agent: live role intersection immediately denies reports:read!
      await env.DB.prepare(
        "UPDATE organization_memberships SET role = 'agent' WHERE organization_id = ? AND user_id = ?",
      )
        .bind(t.orgId, t.adminId)
        .run();

      const reportAfterDemote = await testApp.request(
        "https://rezolv.help/api/v1/reports",
        { headers: { Authorization: `Bearer ${rawApiKey}` } },
        env,
      );
      expect(reportAfterDemote.status).toBe(403);

      // 5. MCP rejects session cookies, accepts Bearer with mcp:read, rejects Bearer without mcp:read
      const mcpCookieRes = await testApp.request(
        "https://rezolv.help/api/mcp",
        { method: "POST", headers: { Cookie: sessionCookie } },
        env,
      );
      expect(mcpCookieRes.status).toBe(401);

      const mcpValidRes = await testApp.request(
        "https://rezolv.help/api/mcp",
        { method: "POST", headers: { Authorization: `Bearer ${rawApiKey}` } },
        env,
      );
      expect(mcpValidRes.status).toBe(200);
      expect(await mcpValidRes.json()).toEqual({ mcp: true, apiKeyId });

      const noMcpKey = generateApiKey();
      await env.DB.prepare(
        `INSERT INTO api_keys (id, organization_id, name, prefix, key_hash, scopes, inbox_ids, created_by_user_id, created_at, updated_at)
         VALUES (?, ?, 'No MCP', ?, ?, ?, NULL, ?, ?, ?)`,
      )
        .bind(
          generateId(ID_PREFIXES.apiKey),
          t.orgId,
          noMcpKey.slice(0, 13),
          await hashApiKey(keyring, noMcpKey),
          JSON.stringify(["tickets:read"]),
          t.ownerId,
          t.now,
          t.now,
        )
        .run();
      const mcpNoScopeRes = await testApp.request(
        "https://rezolv.help/api/mcp",
        { method: "POST", headers: { Authorization: `Bearer ${noMcpKey}` } },
        env,
      );
      expect(mcpNoScopeRes.status).toBe(403);

      // 6. Null created_by_user_id fails closed
      const orphanKey = generateApiKey();
      await env.DB.prepare(
        `INSERT INTO api_keys (id, organization_id, name, prefix, key_hash, scopes, inbox_ids, created_by_user_id, created_at, updated_at)
         VALUES (?, ?, 'Orphan', ?, ?, ?, NULL, NULL, ?, ?)`,
      )
        .bind(
          generateId(ID_PREFIXES.apiKey),
          t.orgId,
          orphanKey.slice(0, 13),
          await hashApiKey(keyring, orphanKey),
          JSON.stringify(["tickets:read"]),
          t.now,
          t.now,
        )
        .run();
      const orphanRes = await testApp.request(
        `https://rezolv.help/api/v1/inboxes/${t.inboxAId}/tickets`,
        { headers: { Authorization: `Bearer ${orphanKey}` } },
        env,
      );
      expect(orphanRes.status).toBe(401);

      // 7. 15-second pre-D1 NegativeAuthCache prevents repeat D1 hits on invalid Bearer probes
      const fakeKey = generateApiKey();
      const prepareSpy = vi.spyOn(env.DB, "prepare");
      const firstProbe = await testApp.request(
        `https://rezolv.help/api/v1/inboxes/${t.inboxAId}/tickets`,
        { headers: { Authorization: `Bearer ${fakeKey}`, "CF-Connecting-IP": "198.51.100.42" } },
        env,
      );
      expect(firstProbe.status).toBe(401);
      const apiKeyQueriesFirst = prepareSpy.mock.calls.filter(([sql]) =>
        sql.includes("FROM api_keys"),
      ).length;
      expect(apiKeyQueriesFirst).toBe(1);

      prepareSpy.mockClear();
      const secondProbe = await testApp.request(
        `https://rezolv.help/api/v1/inboxes/${t.inboxAId}/tickets`,
        { headers: { Authorization: `Bearer ${fakeKey}`, "CF-Connecting-IP": "198.51.100.42" } },
        env,
      );
      expect(secondProbe.status).toBe(401);
      const apiKeyQueriesSecond = prepareSpy.mock.calls.filter(([sql]) =>
        sql.includes("FROM api_keys"),
      ).length;
      expect(apiKeyQueriesSecond).toBe(0);
      prepareSpy.mockRestore();
    });
  });

  // =========================================================================
  // 4. Rate Limiting (D1 Window Rollover, Native Bindings & Negative LRU Cache)
  // =========================================================================

  describe("Rate Limiting & NegativeAuthCache", () => {
    it("atomically increments and rolls over D1 rate_limit_counters windows and returns 429 with Retry-After", async () => {
      const key = `test:d1rl:${generateId(ID_PREFIXES.session)}`;
      const t0 = 1_760_000_000_000;
      const windowMs = 15 * 60_000;

      const r1 = await checkD1RateLimit(env.DB, { key, limit: 2, windowMs, nowMs: t0 });
      expect(r1).toMatchObject({ allowed: true, count: 1, remaining: 1, resetAtMs: t0 + windowMs });

      const r2 = await checkD1RateLimit(env.DB, { key, limit: 2, windowMs, nowMs: t0 + 10_000 });
      expect(r2).toMatchObject({ allowed: true, count: 2, remaining: 0, resetAtMs: t0 + windowMs });

      // 3rd call inside same window throws RateLimitedError with accurate Retry-After
      let rateErr: unknown = null;
      try {
        await checkD1RateLimit(env.DB, { key, limit: 2, windowMs, nowMs: t0 + 20_000 });
      } catch (err) {
        rateErr = err;
      }
      expect(rateErr).toBeInstanceOf(RateLimitedError);
      expect((rateErr as RateLimitedError).status).toBe(429);
      expect((rateErr as RateLimitedError).retryAfterSeconds).toBe(880);

      // Window rollover at exact expiresAt resets count cleanly to 1
      const r4 = await checkD1RateLimit(env.DB, {
        key,
        limit: 2,
        windowMs,
        nowMs: t0 + windowMs,
      });
      expect(r4).toMatchObject({
        allowed: true,
        count: 1,
        remaining: 1,
        resetAtMs: t0 + windowMs * 2,
      });
    });

    it("enforces native rate limit bindings and returns HTTP 429 + Retry-After header from app.onError", async () => {
      const testApp = createApp({
        includeGlobalRegistrars: false,
        registrars: [
          (a) => {
            a.post("/api/throttled", async (c) => {
              await checkNativeRateLimit(c.env, "AUTH_STRICT_RATE_LIMIT", "login:ip:test", 45);
              return c.json({ ok: true });
            });
          },
        ],
      });

      const blockedEnv: Env = { ...env, AUTH_STRICT_RATE_LIMIT: createMockRateLimit(false) };
      const res = await testApp.request(
        "https://rezolv.help/api/throttled",
        { method: "POST" },
        blockedEnv,
      );
      expect(res.status).toBe(429);
      expect(res.headers.get("Retry-After")).toBe("45");
      expect(((await res.json()) as { error: { code: string } }).error.code).toBe(
        ERROR_CODES.RATE_LIMITED,
      );
      assertCanonicalSecurityHeaders(res);
    });

    it("enforces LRU maxEntries and 15s TTL on NegativeAuthCache", () => {
      const cache = new NegativeAuthCache({ maxEntries: 2, ttlMs: 15_000 });
      cache.markInvalid("h1", 1_000);
      cache.markInvalid("h2", 1_000);
      expect(cache.has("h1", 2_000)).toBe(true); // refreshes h1 -> h2 is now LRU
      cache.markInvalid("h3", 2_000); // evicts h2
      expect(cache.has("h2", 2_000)).toBe(false);
      expect(cache.has("h1", 2_000)).toBe(true);
      expect(cache.has("h3", 2_000)).toBe(true);
      // Expires after 15s
      expect(cache.has("h1", 16_001)).toBe(false);
    });
  });

  // =========================================================================
  // 5. Turnstile Verification
  // =========================================================================

  describe("Turnstile Verification", () => {
    it("skips when unset in single_tenant, fails closed when half-configured, and verifies success/hostname/action", async () => {
      // Unset in single_tenant -> skips cleanly
      const skipped = await verifyTurnstile(
        { APP_URL: "https://rezolv.help", APP_ENV: "test", DEPLOYMENT_MODE: "single_tenant" },
        { token: undefined, expectedAction: "login" },
      );
      expect(skipped).toEqual({ verified: true, skipped: true });

      // Half-configured (only secret key set) -> 503 auth_misconfigured
      await expect(
        verifyTurnstile(
          {
            APP_URL: "https://rezolv.help",
            APP_ENV: "production",
            DEPLOYMENT_MODE: "single_tenant",
            TURNSTILE_SECRET_KEY: "secret_only",
          },
          { token: "tok", expectedAction: "login" },
        ),
      ).rejects.toMatchObject({ status: 503, code: ERROR_CODES.AUTH_MISCONFIGURED });

      const activeEnv = {
        APP_URL: "https://rezolv.help",
        APP_ENV: "production",
        DEPLOYMENT_MODE: "single_tenant",
        TURNSTILE_SITE_KEY: "0xsite",
        TURNSTILE_SECRET_KEY: "0xsecret",
      };

      const makeVerifyFetch = (payload: Record<string, unknown>): typeof fetch =>
        (async () =>
          new Response(JSON.stringify(payload), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          })) as typeof fetch;

      // Exact match passes
      const ok = await verifyTurnstile(activeEnv, {
        token: "valid-token",
        remoteIp: "203.0.113.10",
        expectedAction: "signup",
        fetchFn: makeVerifyFetch({ success: true, hostname: "rezolv.help", action: "signup" }),
      });
      expect(ok).toEqual({
        verified: true,
        skipped: false,
        hostname: "rezolv.help",
        action: "signup",
      });

      // Hostname mismatch fails closed
      await expect(
        verifyTurnstile(activeEnv, {
          token: "valid-token",
          expectedAction: "signup",
          fetchFn: makeVerifyFetch({ success: true, hostname: "evil.example", action: "signup" }),
        }),
      ).rejects.toMatchObject({ status: 403, code: ERROR_CODES.TURNSTILE_FAILED });

      // Action mismatch fails closed (prevents cross-form token replay)
      await expect(
        verifyTurnstile(activeEnv, {
          token: "valid-token",
          expectedAction: "signup",
          fetchFn: makeVerifyFetch({ success: true, hostname: "rezolv.help", action: "login" }),
        }),
      ).rejects.toMatchObject({ status: 403, code: ERROR_CODES.TURNSTILE_FAILED });

      // success: false fails closed
      await expect(
        verifyTurnstile(activeEnv, {
          token: "bad-token",
          expectedAction: "signup",
          fetchFn: makeVerifyFetch({ success: false, hostname: "rezolv.help", action: "signup" }),
        }),
      ).rejects.toMatchObject({ status: 403, code: ERROR_CODES.TURNSTILE_FAILED });
    });
  });

  // =========================================================================
  // 6. Cross-Cutting Primitives (Activity Log, SLA, Webhooks, Automations, CSAT)
  // =========================================================================

  describe("Transactional Cross-Cutting Primitives", () => {
    it("recordActivity scrubs PII denylist keys and redacts inline emails/API keys/FLE envelopes", async () => {
      const t = await seedBaseTenant("actlog");
      const actId = await recordActivity(env.DB, {
        organizationId: t.orgId,
        actorType: "user",
        actorUserId: t.ownerId,
        actorLabel: "Owner alice@example.org",
        eventType: "ticket.updated",
        entityType: "ticket",
        entityId: "tkt_demo",
        metadata: {
          ticketStatus: "open",
          email: "customer@secret.org",
          subject: "Private subject",
          secret: "top-secret-value",
          noteText: "Contact bob@company.org with rzv_live_12345678901234567890123456789012",
          nested: { password: "pw", safeCount: 3 },
        },
        requestId: "req_123",
      });

      const row = await env.DB.prepare(
        "SELECT actor_label, metadata FROM activity_logs WHERE id = ?",
      )
        .bind(actId)
        .first<{ actor_label: string; metadata: string }>();

      expect(row).not.toBeNull();
      expect(row?.actor_label).not.toContain("alice@example.org");
      const parsed = JSON.parse(row!.metadata) as Record<string, unknown>;
      expect(parsed.ticketStatus).toBe("open");
      expect(parsed.email).toBeUndefined();
      expect(parsed.subject).toBeUndefined();
      expect(parsed.secret).toBeUndefined();
      expect(parsed.noteText).toBeUndefined(); // trailing word "text" stripped!
      expect((parsed.nested as Record<string, unknown>).password).toBeUndefined();
      expect((parsed.nested as Record<string, unknown>).safeCount).toBe(3);
    });

    it("refreshTicketTargets computes zoned business-hours dual SLA targets and resets sla_breach_notified_at", async () => {
      const t = await seedBaseTenant("sla");
      const keyring = createKeyring(env);

      // Configure Mon-Fri 09:00-17:00 UTC business hours with 2026-06-02 as a holiday
      const schedule = {
        enabled: true,
        timeZone: "UTC",
        days: [
          { dayOfWeek: 1 as const, enabled: true, startMinute: 540, endMinute: 1020 },
          { dayOfWeek: 2 as const, enabled: true, startMinute: 540, endMinute: 1020 },
          { dayOfWeek: 3 as const, enabled: true, startMinute: 540, endMinute: 1020 },
          { dayOfWeek: 4 as const, enabled: true, startMinute: 540, endMinute: 1020 },
          { dayOfWeek: 5 as const, enabled: true, startMinute: 540, endMinute: 1020 },
        ],
        holidays: ["2026-06-02"],
      };

      const policyId = generateId(ID_PREFIXES.slaPolicy);
      const ticketId = generateId(ID_PREFIXES.ticket);
      // Monday 2026-06-01T16:30:00Z (30 min before Mon close; Tue 2026-06-02 is holiday!)
      const createdAt = Date.UTC(2026, 5, 1, 16, 30, 0);
      const encSubj = await encryptField(
        keyring,
        { organizationId: t.orgId, tableName: "tickets", rowId: ticketId, columnName: "subject" },
        "Need help",
      );

      await env.DB.batch([
        env.DB.prepare(
          "INSERT INTO organization_settings (organization_id, key, value, updated_at) VALUES (?, 'business_hours', ?, ?)",
        ).bind(t.orgId, JSON.stringify(schedule), t.now),
        env.DB.prepare(
          `INSERT INTO sla_policies (id, organization_id, name, priority, first_response_minutes, resolution_minutes, enabled, created_at, updated_at)
           VALUES (?, ?, 'High SLA', 'high', 60, 180, 1, ?, ?)`,
        ).bind(policyId, t.orgId, t.now, t.now),
        env.DB.prepare(
          `INSERT INTO tickets (id, organization_id, number, customer_id, inbox_id, subject, status, priority, enc_key_version, sla_breach_notified_at, created_at, updated_at)
           VALUES (?, ?, 1001, ?, ?, ?, 'open', 'high', ?, ?, ?, ?)`,
        ).bind(
          ticketId,
          t.orgId,
          t.customerId,
          t.inboxAId,
          encSubj,
          keyring.activeKeyId,
          createdAt + 1000,
          createdAt,
          createdAt,
        ),
      ]);

      // 60 business min from Mon 16:30 skipping Tue holiday -> 30m Mon + 30m Wed = Wed 2026-06-03T09:30:00Z
      const expectedFrtDue = Date.UTC(2026, 5, 3, 9, 30, 0);
      // 180 business min -> 30m Mon + 150m Wed = Wed 2026-06-03T11:30:00Z
      const expectedResDue = Date.UTC(2026, 5, 3, 11, 30, 0);

      const targets = await refreshTicketTargets(
        env.DB,
        t.orgId,
        {
          id: ticketId,
          priority: "high",
          status: "open",
          createdAt,
          snoozedTotalMs: 0,
          snoozedUntil: null,
          firstResponseAt: null,
          resolvedAt: null,
          slaBreachNotifiedAt: createdAt + 1000,
        },
        createdAt + 60_000,
      );

      expect(targets.slaPolicyId).toBe(policyId);
      expect(targets.firstResponseDueAt).toBe(expectedFrtDue);
      expect(targets.resolutionDueAt).toBe(expectedResDue);
      expect(targets.nextSlaDueAt).toBe(expectedFrtDue);
      expect(targets.nextSlaKind).toBe("first_response");
      expect(targets.slaState).toBe("ok");
      expect(targets.slaBreachNotifiedAt).toBeNull();

      // Verify D1 cleared sla_breach_notified_at = NULL
      const persisted = await env.DB.prepare(
        "SELECT next_sla_due_at, next_sla_kind, sla_breach_notified_at FROM tickets WHERE id = ?",
      )
        .bind(ticketId)
        .first<{
          next_sla_due_at: number;
          next_sla_kind: string;
          sla_breach_notified_at: number | null;
        }>();
      expect(persisted).toEqual({
        next_sla_due_at: expectedFrtDue,
        next_sla_kind: "first_response",
        sla_breach_notified_at: null,
      });

      // Once firstResponseAt is stamped, nextSla advances to resolution and detects breach past expectedResDue
      const postReply = computeTicketSlaTargets(
        {
          id: policyId,
          organizationId: t.orgId,
          name: "High SLA",
          priority: "high",
          firstResponseMinutes: 60,
          resolutionMinutes: 180,
          enabled: true,
        },
        {
          timeZone: schedule.timeZone,
          days: schedule.days,
          holidays: schedule.holidays,
        },
        {
          status: "waiting_customer",
          createdAt,
          snoozedTotalMs: 0,
          snoozedUntil: null,
          firstResponseAt: createdAt + 10 * 60_000,
          resolvedAt: null,
          slaBreachNotifiedAt: null,
        },
        expectedResDue + 60_000,
      );
      expect(postReply.nextSlaKind).toBe("resolution");
      expect(postReply.nextSlaDueAt).toBe(expectedResDue);
      expect(postReply.slaState).toBe("breached");

      // Status timestamp rule preserves resolved_at across resolved -> closed
      const closedTs = computeStatusTimestamps(
        { status: "resolved", resolvedAt: 5000, closedAt: null, waitingSince: null },
        "closed",
        9000,
      );
      expect(closedTs).toEqual({ resolvedAt: 5000, closedAt: 9000, waitingSince: null });
    });

    it("emitWebhookEvent encrypts payloads with FLE, defers when waitUntil omitted, signs X-Rezolv-Signature with waitUntil, and enforces SSRF + 10-failure auto-disable", async () => {
      const t = await seedBaseTenant("webhooks");
      const keyring = createKeyring(env);
      const endpointId = generateId(ID_PREFIXES.webhookEndpoint);
      const webhookSecret = "whsec_rezolv_test_secret_32bytes";

      const encSecret = await encryptField(
        keyring,
        {
          organizationId: t.orgId,
          tableName: "webhook_endpoints",
          rowId: endpointId,
          columnName: "secret",
        },
        webhookSecret,
      );

      await env.DB.prepare(
        `INSERT INTO webhook_endpoints (id, organization_id, kind, url, secret, config, enc_key_version, events, enabled, failure_count, created_at, updated_at)
         VALUES (?, ?, 'generic', 'https://hooks.partner.org/rezolv', ?, NULL, ?, ?, 1, 0, ?, ?)`,
      )
        .bind(
          endpointId,
          t.orgId,
          encSecret,
          keyring.activeKeyId,
          JSON.stringify(["ticket.created"]),
          t.now,
          t.now,
        )
        .run();

      // 1. Without waitUntil -> leaves durable FLE-encrypted `pending` row, NEVER calls fetch!
      const neverFetch = vi.fn<typeof fetch>();
      const deferred = await emitWebhookEvent(env.DB, keyring, env, {
        organizationId: t.orgId,
        event: "ticket.created",
        payload: { ticketId: "tkt_1", subject: "Secret customer subject" },
        selfHosts: new Set(["rezolv.help"]),
        fetchFn: neverFetch,
        nowMs: t.now,
      });

      expect(deferred.scheduledImmediate).toBe(false);
      expect(deferred.deliveryIds).toHaveLength(1);
      expect(neverFetch).not.toHaveBeenCalled();

      const pendingRow = await env.DB.prepare(
        "SELECT status, lease_until, payload FROM webhook_deliveries WHERE id = ?",
      )
        .bind(deferred.deliveryIds[0]!)
        .first<{ status: string; lease_until: number; payload: string }>();
      expect(pendingRow?.status).toBe("pending");
      expect(pendingRow?.lease_until).toBe(0);
      expect(isEncryptedEnvelope(pendingRow?.payload)).toBe(true);
      expect(pendingRow?.payload).not.toContain("Secret customer subject");

      // Verify FLE payload decrypts cleanly under exact 6-field AAD
      const decrypted = await decryptField(
        keyring,
        {
          organizationId: t.orgId,
          tableName: "webhook_deliveries",
          rowId: deferred.deliveryIds[0]!,
          columnName: "payload",
        },
        pendingRow!.payload,
      );
      expect(decrypted).toContain("Secret customer subject");

      // 2. With waitUntil -> leases, sends with X-Rezolv-Signature + redirect: manual, marks delivered
      let capturedHeaders: Headers | null = null;
      let capturedBody = "";
      let capturedRedirect: RequestRedirect | undefined;
      const pendingTasks: Promise<unknown>[] = [];

      const okFetch = makeDoHAndTargetFetch({
        aRecords: ["93.184.216.34"],
        targetStatus: 200,
        onTargetCall: (_url, init) => {
          capturedHeaders = new Headers(init?.headers);
          capturedBody = String(init?.body ?? "");
          capturedRedirect = init?.redirect;
        },
      });

      const immediate = await emitWebhookEvent(env.DB, keyring, env, {
        organizationId: t.orgId,
        event: "ticket.created",
        payload: { ticketId: "tkt_2", status: "open" },
        selfHosts: new Set(["rezolv.help"]),
        waitUntil: (p) => {
          pendingTasks.push(p);
        },
        fetchFn: okFetch,
        nowMs: t.now,
      });

      expect(immediate.scheduledImmediate).toBe(true);
      await Promise.all(pendingTasks);

      expect(capturedRedirect).toBe("manual");
      expect(capturedHeaders).not.toBeNull();
      expect(capturedHeaders!.get("X-Rezolv-Event")).toBe("ticket.created");
      const sigHeader = capturedHeaders!.get("X-Rezolv-Signature") ?? "";
      expect(
        await verifyWebhookSignature(
          webhookSecret,
          sigHeader,
          capturedBody,
          Math.floor(t.now / 1_000),
        ),
      ).toBe(true);

      const deliveredRow = await env.DB.prepare(
        "SELECT status, response_code, attempts FROM webhook_deliveries WHERE id = ?",
      )
        .bind(immediate.deliveryIds[0]!)
        .first<{ status: string; response_code: number; attempts: number }>();
      expect(deliveredRow).toEqual({ status: "delivered", response_code: 200, attempts: 1 });

      // 3. SSRF block (metadata IP / private DNS resolution) abandons delivery without outbound fetch & disables endpoint at 10 failures
      const ssrfEndpointId = generateId(ID_PREFIXES.webhookEndpoint);
      await env.DB.prepare(
        `INSERT INTO webhook_endpoints (id, organization_id, kind, url, secret, config, enc_key_version, events, enabled, failure_count, created_at, updated_at)
         VALUES (?, ?, 'generic', 'https://169.254.169.254/latest/meta-data/', NULL, NULL, ?, ?, 1, ?, ?, ?)`,
      )
        .bind(
          ssrfEndpointId,
          t.orgId,
          keyring.activeKeyId,
          JSON.stringify(["ticket.ssrf_test"]),
          WEBHOOK_FAILURE_DISABLE_THRESHOLD - 1, // 9 existing failures -> next failure disables!
          t.now,
          t.now,
        )
        .run();

      const ssrfDeliveryId = generateId(ID_PREFIXES.webhookDelivery);
      const ssrfEncPayload = await encryptField(
        keyring,
        {
          organizationId: t.orgId,
          tableName: "webhook_deliveries",
          rowId: ssrfDeliveryId,
          columnName: "payload",
        },
        JSON.stringify({ id: ssrfDeliveryId, event: "ticket.ssrf_test", data: {} }),
      );
      await env.DB.prepare(
        `INSERT INTO webhook_deliveries (id, organization_id, endpoint_id, event, payload, enc_key_version, status, attempts, lease_until, next_attempt_at, created_at, updated_at)
         VALUES (?, ?, ?, 'ticket.ssrf_test', ?, ?, 'processing', 0, ?, ?, ?, ?)`,
      )
        .bind(
          ssrfDeliveryId,
          t.orgId,
          ssrfEndpointId,
          ssrfEncPayload,
          keyring.activeKeyId,
          t.now + 60_000,
          t.now,
          t.now,
          t.now,
        )
        .run();

      const blockedFetchSpy = vi.fn<typeof fetch>();
      const ssrfOutcome = await attemptWebhookDelivery(env.DB, keyring, env, {
        deliveryId: ssrfDeliveryId,
        organizationId: t.orgId,
        selfHosts: new Set(["rezolv.help"]),
        fetchFn: blockedFetchSpy,
        nowMs: t.now,
      });

      expect(blockedFetchSpy).not.toHaveBeenCalled();
      expect(ssrfOutcome.status).toBe("abandoned");
      expect(ssrfOutcome.errorCode).toContain("ssrf_blocked:");

      const disabledEndpoint = await env.DB.prepare(
        "SELECT enabled, failure_count, disabled_at FROM webhook_endpoints WHERE id = ?",
      )
        .bind(ssrfEndpointId)
        .first<{ enabled: number; failure_count: number; disabled_at: number | null }>();
      expect(disabledEndpoint?.enabled).toBe(0);
      expect(disabledEndpoint?.failure_count).toBe(WEBHOOK_FAILURE_DISABLE_THRESHOLD);
      expect(disabledEndpoint?.disabled_at).toBe(t.now);
    });

    it("applyAutomations matches decrypted FLE subjects, applies mutations + SLA/status parity, and enforces idempotency via automation_runs", async () => {
      const t = await seedBaseTenant("auto");
      const keyring = createKeyring(env);
      const ticketId = generateId(ID_PREFIXES.ticket);
      const teamId = generateId(ID_PREFIXES.team);
      const rule1Id = generateId(ID_PREFIXES.automationRule);
      const rule2Id = generateId(ID_PREFIXES.automationRule);

      const encSubject = await encryptField(
        keyring,
        { organizationId: t.orgId, tableName: "tickets", rowId: ticketId, columnName: "subject" },
        "URGENT production outage on billing API",
      );

      await env.DB.batch([
        env.DB.prepare(
          "INSERT INTO teams (id, organization_id, name, created_at, updated_at) VALUES (?, ?, 'Escalations', ?, ?)",
        ).bind(teamId, t.orgId, t.now, t.now),
        env.DB.prepare(
          `INSERT INTO sla_policies (id, organization_id, name, priority, first_response_minutes, resolution_minutes, enabled, created_at, updated_at)
           VALUES (?, ?, 'Urgent SLA', 'urgent', 15, 60, 1, ?, ?)`,
        ).bind(generateId(ID_PREFIXES.slaPolicy), t.orgId, t.now, t.now),
        env.DB.prepare(
          `INSERT INTO tickets (id, organization_id, number, customer_id, inbox_id, subject, status, priority, enc_key_version, created_at, updated_at)
           VALUES (?, ?, 1002, ?, ?, ?, 'open', 'normal', ?, ?, ?)`,
        ).bind(
          ticketId,
          t.orgId,
          t.customerId,
          t.inboxAId,
          encSubject,
          keyring.activeKeyId,
          t.now,
          t.now,
        ),
        env.DB.prepare(
          `INSERT INTO automation_rules (id, organization_id, name, enabled, position, conditions, actions, created_at, updated_at)
           VALUES (?, ?, 'Escalate Outages', 1, 1, ?, ?, ?, ?)`,
        ).bind(
          rule1Id,
          t.orgId,
          JSON.stringify([
            { type: "inbox_id", value: t.inboxAId },
            { type: "subject_contains", value: "outage" },
          ]),
          JSON.stringify([
            { type: "set_priority", value: "urgent" },
            { type: "assign_user", value: t.agentId },
            { type: "assign_team", value: teamId },
            { type: "add_tag", value: "incident" },
          ]),
          t.now,
          t.now,
        ),
        env.DB.prepare(
          `INSERT INTO automation_rules (id, organization_id, name, enabled, position, conditions, actions, created_at, updated_at)
           VALUES (?, ?, 'Snooze Incident', 1, 2, ?, ?, ?, ?)`,
        ).bind(
          rule2Id,
          t.orgId,
          JSON.stringify([
            { type: "priority", value: "urgent" },
            { type: "ticket_tag", value: "incident" },
          ]),
          JSON.stringify([{ type: "snooze_minutes", value: 30 }]),
          t.now,
          t.now,
        ),
      ]);

      const searchRefreshes: string[] = [];
      const ticketInput = {
        id: ticketId,
        inboxId: t.inboxAId,
        customerId: t.customerId,
        subject: encSubject,
        status: "open" as const,
        priority: "normal" as const,
        assignedUserId: null,
        assignedTeamId: null,
        createdAt: t.now,
        resolvedAt: null,
        closedAt: null,
        waitingSince: null,
        snoozedUntil: null,
        snoozeStartedAt: null,
        snoozedTotalMs: 0,
        firstResponseAt: null,
        firstResponseDueAt: null,
        resolutionDueAt: null,
        nextSlaDueAt: null,
        slaState: "none" as const,
        slaBreachNotifiedAt: null,
        version: 1,
      };

      const firstRun = await applyAutomations(env.DB, keyring, {
        organizationId: t.orgId,
        eventKey: `ticket.created:${ticketId}`,
        ticket: ticketInput,
        nowMs: t.now,
        onSearchRefreshNeeded: (id) => {
          searchRefreshes.push(id);
        },
      });

      expect(firstRun.executedRuleIds).toEqual([rule1Id, rule2Id]);
      expect(firstRun.ticket.priority).toBe("urgent");
      expect(firstRun.ticket.assignedUserId).toBe(t.agentId);
      expect(firstRun.ticket.assignedTeamId).toBe(teamId);
      expect(firstRun.ticket.snoozedUntil).toBe(t.now + 30 * 60_000);
      expect(searchRefreshes).toEqual([ticketId]);

      const dbTicket = await env.DB.prepare(
        "SELECT priority, assigned_user_id, assigned_team_id, first_response_due_at, snoozed_until FROM tickets WHERE id = ?",
      )
        .bind(ticketId)
        .first<{
          priority: string;
          assigned_user_id: string | null;
          assigned_team_id: string | null;
          first_response_due_at: number | null;
          snoozed_until: number | null;
        }>();
      expect(dbTicket?.priority).toBe("urgent");
      expect(dbTicket?.assigned_user_id).toBe(t.agentId);
      expect(dbTicket?.assigned_team_id).toBe(teamId);
      expect(dbTicket?.first_response_due_at).toBe(t.now + 15 * 60_000);
      expect(dbTicket?.snoozed_until).toBe(t.now + 30 * 60_000);

      // Re-running with the EXACT same eventKey MUST be a complete idempotent no-op!
      const secondRun = await applyAutomations(env.DB, keyring, {
        organizationId: t.orgId,
        eventKey: `ticket.created:${ticketId}`,
        ticket: firstRun.ticket,
        nowMs: t.now + 1_000,
      });
      expect(secondRun.executedRuleIds).toEqual([]);
      expect(secondRun.skippedRuleIds).toEqual([rule1Id, rule2Id]);
      expect(secondRun.appliedActions).toEqual([]);
    });

    it("reserveCsatSurveyForSend honors satisfaction setting, enforces idempotency on ticket_id, and mints verified 30-day rating URLs", async () => {
      const t = await seedBaseTenant("csat");
      const keyring = createKeyring(env);
      const ticketId = generateId(ID_PREFIXES.ticket);
      const encSubj = await encryptField(
        keyring,
        { organizationId: t.orgId, tableName: "tickets", rowId: ticketId, columnName: "subject" },
        "CSAT test ticket",
      );

      await env.DB.prepare(
        `INSERT INTO tickets (id, organization_id, number, customer_id, inbox_id, subject, status, priority, enc_key_version, created_at, updated_at)
         VALUES (?, ?, 1003, ?, ?, ?, 'resolved', 'normal', ?, ?, ?)`,
      )
        .bind(
          ticketId,
          t.orgId,
          t.customerId,
          t.inboxAId,
          encSubj,
          keyring.activeKeyId,
          t.now,
          t.now,
        )
        .run();

      // Disabled by default when `satisfaction` setting absent
      const disabled = await reserveCsatSurveyForSend(env.DB, keyring, {
        organizationId: t.orgId,
        ticketId,
        customerId: t.customerId,
        appUrl: "https://rezolv.help/",
        nowMs: t.now,
      });
      expect(disabled).toEqual({
        enabled: false,
        surveyId: null,
        createdNew: false,
        alreadySent: false,
        alreadyConsumed: false,
        expiresAt: null,
        tokens: null,
        urls: null,
      });

      // Enable satisfaction setting
      await env.DB.prepare(
        "INSERT INTO organization_settings (organization_id, key, value, updated_at) VALUES (?, 'satisfaction', ?, ?)",
      )
        .bind(t.orgId, JSON.stringify({ enabled: true }), t.now)
        .run();

      const first = await reserveCsatSurveyForSend(env.DB, keyring, {
        organizationId: t.orgId,
        ticketId,
        customerId: t.customerId,
        appUrl: "https://rezolv.help/",
        nowMs: t.now,
      });
      expect(first.enabled).toBe(true);
      expect(first.createdNew).toBe(true);
      expect(first.surveyId).toMatch(/^csat_/);
      expect(first.urls?.[1]).toBe(`https://rezolv.help/rate/${first.tokens?.[1]}`);
      expect(first.urls?.[3]).toBe(`https://rezolv.help/rate/${first.tokens?.[3]}`);
      expect(first.urls?.[5]).toBe(`https://rezolv.help/rate/${first.tokens?.[5]}`);

      // Verify signed tokens for 1, 3, 5
      for (const rating of [1, 3, 5] as const) {
        const verified = await verifyCsatToken(
          keyring,
          first.tokens![rating],
          Math.floor(t.now / 1_000),
        );
        expect(verified).toEqual({
          ticketId,
          rating,
          expiresAtSec: Math.floor(first.expiresAt! / 1_000),
        });
      }

      // Second call is idempotent (same surveyId, createdNew: false, zero duplicate rows)
      const second = await reserveCsatSurveyForSend(env.DB, keyring, {
        organizationId: t.orgId,
        ticketId,
        customerId: t.customerId,
        appUrl: "https://rezolv.help",
        nowMs: t.now + 5_000,
      });
      expect(second.createdNew).toBe(false);
      expect(second.surveyId).toBe(first.surveyId);
      expect(second.expiresAt).toBe(first.expiresAt);
    });

    it("delivers Slack and Telegram FLE-encrypted webhooks and rejects 302 redirects without following", async () => {
      const t = await seedBaseTenant("whproviders");
      const keyring = createKeyring(env);
      const slackEpId = generateId(ID_PREFIXES.webhookEndpoint);
      const tgEpId = generateId(ID_PREFIXES.webhookEndpoint);
      const redirectEpId = generateId(ID_PREFIXES.webhookEndpoint);

      const slackUrl = [
        "https://hooks.slack.com",
        "services",
        "T00000001",
        "B00000002",
        "AbCdEfGhIjKlMnOpQrStUvWx",
      ].join("/");
      const encSlackUrl = await encryptField(
        keyring,
        {
          organizationId: t.orgId,
          tableName: "webhook_endpoints",
          rowId: slackEpId,
          columnName: "url",
        },
        slackUrl,
      );
      const tgBotToken = "123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef1234";
      const encTgConfig = await encryptField(
        keyring,
        {
          organizationId: t.orgId,
          tableName: "webhook_endpoints",
          rowId: tgEpId,
          columnName: "config",
        },
        JSON.stringify({ botToken: tgBotToken, chatId: "-1001234567890" }),
      );

      await env.DB.batch([
        env.DB.prepare(
          `INSERT INTO webhook_endpoints (id, organization_id, kind, url, secret, config, enc_key_version, events, enabled, failure_count, created_at, updated_at)
           VALUES (?, ?, 'slack', ?, NULL, NULL, ?, ?, 1, 0, ?, ?)`,
        ).bind(
          slackEpId,
          t.orgId,
          encSlackUrl,
          keyring.activeKeyId,
          JSON.stringify(["ticket.resolved"]),
          t.now,
          t.now,
        ),
        env.DB.prepare(
          `INSERT INTO webhook_endpoints (id, organization_id, kind, url, secret, config, enc_key_version, events, enabled, failure_count, created_at, updated_at)
           VALUES (?, ?, 'telegram', 'https://api.telegram.org', NULL, ?, ?, ?, 1, 0, ?, ?)`,
        ).bind(
          tgEpId,
          t.orgId,
          encTgConfig,
          keyring.activeKeyId,
          JSON.stringify(["ticket.resolved"]),
          t.now,
          t.now,
        ),
        env.DB.prepare(
          `INSERT INTO webhook_endpoints (id, organization_id, kind, url, secret, config, enc_key_version, events, enabled, failure_count, created_at, updated_at)
           VALUES (?, ?, 'generic', 'https://redirect.partner.org/hook', NULL, NULL, ?, ?, 1, 0, ?, ?)`,
        ).bind(
          redirectEpId,
          t.orgId,
          keyring.activeKeyId,
          JSON.stringify(["ticket.redirect_test"]),
          t.now,
          t.now,
        ),
      ]);

      const outboundCalls: Array<{ url: string; body: string }> = [];
      const tasks: Promise<unknown>[] = [];
      const mockFetch = makeDoHAndTargetFetch({
        aRecords: ["93.184.216.34"],
        targetStatus: 200,
        onTargetCall: (url, init) => {
          outboundCalls.push({ url, body: String(init?.body ?? "") });
        },
      });

      const res = await emitWebhookEvent(env.DB, keyring, env, {
        organizationId: t.orgId,
        event: "ticket.resolved",
        payload: { ticketNumber: 1042, status: "resolved" },
        selfHosts: new Set(["rezolv.help"]),
        waitUntil: (p) => {
          tasks.push(p);
        },
        fetchFn: mockFetch,
        nowMs: t.now,
      });
      expect(res.deliveryIds).toHaveLength(2);
      await Promise.all(tasks);

      expect(outboundCalls).toHaveLength(2);
      const slackCall = outboundCalls.find((c) => c.url === slackUrl);
      expect(slackCall).toBeDefined();
      expect(JSON.parse(slackCall!.body)).toMatchObject({
        text: expect.stringContaining("Ticket #1042"),
      });

      const tgCall = outboundCalls.find((c) => c.url.includes("api.telegram.org/bot"));
      expect(tgCall).toBeDefined();
      expect(tgCall!.url).toBe(
        `https://api.telegram.org/bot${encodeURIComponent(tgBotToken)}/sendMessage`,
      );
      expect(JSON.parse(tgCall!.body)).toMatchObject({
        chat_id: "-1001234567890",
        text: expect.stringContaining("Ticket #1042"),
      });

      // 302 redirect is NOT followed, schedules retry (`status = 'pending'`, `next_attempt_at > nowMs`)
      const redirectTasks: Promise<unknown>[] = [];
      const redirectFetch = makeDoHAndTargetFetch({
        aRecords: ["93.184.216.34"],
        targetStatus: 302,
      });
      const redirRes = await emitWebhookEvent(env.DB, keyring, env, {
        organizationId: t.orgId,
        event: "ticket.redirect_test",
        payload: { ticketId: "tkt_r1" },
        selfHosts: new Set(["rezolv.help"]),
        waitUntil: (p) => {
          redirectTasks.push(p);
        },
        fetchFn: redirectFetch,
        nowMs: t.now,
      });
      await Promise.all(redirectTasks);

      const redirRow = await env.DB.prepare(
        "SELECT status, response_code, last_error, next_attempt_at FROM webhook_deliveries WHERE id = ?",
      )
        .bind(redirRes.deliveryIds[0]!)
        .first<{
          status: string;
          response_code: number;
          last_error: string;
          next_attempt_at: number;
        }>();
      expect(redirRow?.status).toBe("pending");
      expect(redirRow?.response_code).toBe(302);
      expect(redirRow?.last_error).toBe("redirect_blocked_302");
      expect(redirRow?.next_attempt_at).toBeGreaterThan(t.now);

      // M11: Transient DoH DNS failure (`dns_resolution_failed`) MUST retry (`pending` + backoff), NOT abandon on attempt 1!
      const dohFailEpId = generateId(ID_PREFIXES.webhookEndpoint);
      await env.DB.prepare(
        `INSERT INTO webhook_endpoints (id, organization_id, kind, url, secret, config, enc_key_version, events, enabled, failure_count, created_at, updated_at)
         VALUES (?, ?, 'generic', 'https://transient-dns.partner.org/hook', NULL, NULL, ?, ?, 1, 0, ?, ?)`,
      )
        .bind(
          dohFailEpId,
          t.orgId,
          keyring.activeKeyId,
          JSON.stringify(["ticket.doh_retry"]),
          t.now,
          t.now,
        )
        .run();

      const dohFailTasks: Promise<unknown>[] = [];
      const dohOutageFetch = (async () =>
        new Response("upstream doh 503", { status: 503 })) as typeof fetch;
      const dohRes = await emitWebhookEvent(env.DB, keyring, env, {
        organizationId: t.orgId,
        event: "ticket.doh_retry",
        payload: { ticketId: "tkt_doh1" },
        selfHosts: new Set(["rezolv.help"]),
        waitUntil: (p) => {
          dohFailTasks.push(p);
        },
        fetchFn: dohOutageFetch,
        nowMs: t.now,
      });
      await Promise.all(dohFailTasks);

      const dohRow = await env.DB.prepare(
        "SELECT status, attempts, last_error, next_attempt_at FROM webhook_deliveries WHERE id = ?",
      )
        .bind(dohRes.deliveryIds[0]!)
        .first<{ status: string; attempts: number; last_error: string; next_attempt_at: number }>();
      expect(dohRow?.status).toBe("pending");
      expect(dohRow?.attempts).toBe(1);
      expect(dohRow?.last_error).toBe("ssrf_blocked:dns_resolution_failed");
      expect(dohRow?.next_attempt_at).toBeGreaterThan(t.now);
    });

    it("M10: reserveCsatSurveyForSend defers sent_at (=0) until markCsatSurveySent and supports rollbackUnsentCsatSurvey", async () => {
      const t = await seedBaseTenant("csatdefer");
      const keyring = createKeyring(env);
      const ticketA = generateId(ID_PREFIXES.ticket);
      const ticketB = generateId(ID_PREFIXES.ticket);

      await env.DB.batch([
        env.DB.prepare(
          "INSERT INTO organization_settings (organization_id, key, value, updated_at) VALUES (?, 'satisfaction', ?, ?)",
        ).bind(t.orgId, JSON.stringify({ enabled: true }), t.now),
        env.DB.prepare(
          `INSERT INTO tickets (id, organization_id, number, customer_id, inbox_id, subject, status, priority, enc_key_version, created_at, updated_at)
           VALUES (?, ?, 1010, ?, ?, ?, 'resolved', 'normal', ?, ?, ?)`,
        ).bind(
          ticketA,
          t.orgId,
          t.customerId,
          t.inboxAId,
          await encryptField(
            keyring,
            {
              organizationId: t.orgId,
              tableName: "tickets",
              rowId: ticketA,
              columnName: "subject",
            },
            "Deferred CSAT send",
          ),
          keyring.activeKeyId,
          t.now,
          t.now,
        ),
        env.DB.prepare(
          `INSERT INTO tickets (id, organization_id, number, customer_id, inbox_id, subject, status, priority, enc_key_version, created_at, updated_at)
           VALUES (?, ?, 1011, ?, ?, ?, 'resolved', 'normal', ?, ?, ?)`,
        ).bind(
          ticketB,
          t.orgId,
          t.customerId,
          t.inboxAId,
          await encryptField(
            keyring,
            {
              organizationId: t.orgId,
              tableName: "tickets",
              rowId: ticketB,
              columnName: "subject",
            },
            "Deferred CSAT rollback",
          ),
          keyring.activeKeyId,
          t.now,
          t.now,
        ),
      ]);

      // 1. Reserve -> sent_at stays 0 (unsent sentinel) until markCsatSurveySent
      const resA = await reserveCsatSurveyForSend(env.DB, keyring, {
        organizationId: t.orgId,
        ticketId: ticketA,
        customerId: t.customerId,
        appUrl: "https://rezolv.help",
        nowMs: t.now,
      });
      expect(resA.enabled).toBe(true);
      expect(resA.createdNew).toBe(true);
      expect(resA.alreadySent).toBe(false);
      expect(resA.urls?.[5]).toContain("https://rezolv.help/rate/");

      const beforeSend = await env.DB.prepare(
        "SELECT sent_at FROM csat_surveys WHERE ticket_id = ?",
      )
        .bind(ticketA)
        .first<{ sent_at: number }>();
      expect(beforeSend?.sent_at).toBe(CSAT_UNSENT_SENTINEL);

      // Mark sent after transport.send succeeds
      const marked = await markCsatSurveySent(env.DB, t.orgId, ticketA, t.now + 500);
      expect(marked).toBe(true);
      const afterSend = await env.DB.prepare("SELECT sent_at FROM csat_surveys WHERE ticket_id = ?")
        .bind(ticketA)
        .first<{ sent_at: number }>();
      expect(afterSend?.sent_at).toBe(t.now + 500);

      // Rollback does NOT delete an already-sent survey
      expect(await rollbackUnsentCsatSurvey(env.DB, t.orgId, ticketA)).toBe(false);
      expect(
        await env.DB.prepare("SELECT id FROM csat_surveys WHERE ticket_id = ?")
          .bind(ticketA)
          .first(),
      ).not.toBeNull();

      // 2. Reserve ticketB and roll back after pre-send terminal failure -> row deleted cleanly
      const resB = await reserveCsatSurveyForSend(env.DB, keyring, {
        organizationId: t.orgId,
        ticketId: ticketB,
        customerId: t.customerId,
        appUrl: "https://rezolv.help",
        nowMs: t.now,
      });
      expect(resB.createdNew).toBe(true);
      expect(await rollbackUnsentCsatSurvey(env.DB, t.orgId, ticketB)).toBe(true);
      expect(
        await env.DB.prepare("SELECT id FROM csat_surveys WHERE ticket_id = ?")
          .bind(ticketB)
          .first(),
      ).toBeNull();
    });

    it("applyAutomations preserves resolved_at on set_status=closed, supports customer_tag/remove_tag, and isolates failing actions", async () => {
      const t = await seedBaseTenant("auto2");
      const keyring = createKeyring(env);
      const ticketId = generateId(ID_PREFIXES.ticket);
      const vipTagId = generateId(ID_PREFIXES.tag);
      const tempTagId = generateId(ID_PREFIXES.tag);
      const encSubj = await encryptField(
        keyring,
        { organizationId: t.orgId, tableName: "tickets", rowId: ticketId, columnName: "subject" },
        "Close my resolved ticket",
      );
      const resolvedAt = t.now - 10_000;

      await env.DB.batch([
        env.DB.prepare(
          "INSERT INTO tags (id, organization_id, name, created_at) VALUES (?, ?, 'vip', ?)",
        ).bind(vipTagId, t.orgId, t.now),
        env.DB.prepare(
          "INSERT INTO tags (id, organization_id, name, created_at) VALUES (?, ?, 'temp', ?)",
        ).bind(tempTagId, t.orgId, t.now),
        env.DB.prepare(
          "INSERT INTO customer_tags (organization_id, customer_id, tag_id) VALUES (?, ?, ?)",
        ).bind(t.orgId, t.customerId, vipTagId),
        env.DB.prepare(
          `INSERT INTO tickets (id, organization_id, number, customer_id, inbox_id, subject, status, priority, resolved_at, enc_key_version, created_at, updated_at)
           VALUES (?, ?, 1004, ?, ?, ?, 'resolved', 'normal', ?, ?, ?, ?)`,
        ).bind(
          ticketId,
          t.orgId,
          t.customerId,
          t.inboxAId,
          encSubj,
          resolvedAt,
          keyring.activeKeyId,
          t.now - 20_000,
          t.now,
        ),
        env.DB.prepare(
          "INSERT INTO ticket_tags (organization_id, ticket_id, tag_id) VALUES (?, ?, ?)",
        ).bind(t.orgId, ticketId, tempTagId),
        env.DB.prepare(
          `INSERT INTO automation_rules (id, organization_id, name, enabled, position, conditions, actions, created_at, updated_at)
           VALUES (?, ?, 'Close VIP', 1, 1, ?, ?, ?, ?)`,
        ).bind(
          generateId(ID_PREFIXES.automationRule),
          t.orgId,
          JSON.stringify([{ type: "customer_tag", value: "vip" }]),
          JSON.stringify([
            { type: "assign_user", value: "usr_nonexistent_disabled" }, // fails cleanly without aborting!
            { type: "remove_tag", value: "temp" },
            { type: "set_status", value: "closed" },
          ]),
          t.now,
          t.now,
        ),
      ]);

      const result = await applyAutomations(env.DB, keyring, {
        organizationId: t.orgId,
        eventKey: `ticket.resolved:${ticketId}`,
        ticket: {
          id: ticketId,
          inboxId: t.inboxAId,
          customerId: t.customerId,
          subject: encSubj,
          status: "resolved",
          priority: "normal",
          assignedUserId: null,
          assignedTeamId: null,
          createdAt: t.now - 20_000,
          resolvedAt,
          closedAt: null,
          waitingSince: null,
          snoozedUntil: null,
          snoozeStartedAt: null,
          snoozedTotalMs: 0,
          firstResponseAt: null,
          firstResponseDueAt: null,
          resolutionDueAt: null,
          nextSlaDueAt: null,
          slaState: "none" as const,
          slaBreachNotifiedAt: null,
          version: 1,
        },
        nowMs: t.now,
      });

      expect(result.ticket.status).toBe("closed");
      expect(result.ticket.resolvedAt).toBe(resolvedAt);
      expect(result.ticket.closedAt).toBe(t.now);
      expect(result.appliedActions.map((a) => a.actionType)).toEqual(["remove_tag", "set_status"]);

      const remainingTag = await env.DB.prepare(
        "SELECT tag_id FROM ticket_tags WHERE ticket_id = ? AND tag_id = ?",
      )
        .bind(ticketId, tempTagId)
        .first();
      expect(remainingTag).toBeNull();
    });

    it("N1/N2: exercises real workerd default fetch (NO injected fetchFn) across attemptWebhookDelivery (DoH + POST) and verifyTurnstile", async () => {
      const t = await seedBaseTenant("defaultfetch");
      const keyring = createKeyring(env);
      const endpointId = generateId(ID_PREFIXES.webhookEndpoint);
      const deliveryId = generateId(ID_PREFIXES.webhookDelivery);
      const secret = "whsec_default_fetch_test_secret_32b";

      const encSecret = await encryptField(
        keyring,
        {
          organizationId: t.orgId,
          tableName: "webhook_endpoints",
          rowId: endpointId,
          columnName: "secret",
        },
        secret,
      );
      const encPayload = await encryptField(
        keyring,
        {
          organizationId: t.orgId,
          tableName: "webhook_deliveries",
          rowId: deliveryId,
          columnName: "payload",
        },
        JSON.stringify({ id: deliveryId, event: "ticket.created", data: { ticketId: "tkt_df1" } }),
      );

      await env.DB.batch([
        env.DB.prepare(
          `INSERT INTO webhook_endpoints (id, organization_id, kind, url, secret, config, enc_key_version, events, enabled, failure_count, created_at, updated_at)
           VALUES (?, ?, 'generic', 'https://default-fetch.partner.org/webhook', ?, NULL, ?, ?, 1, 0, ?, ?)`,
        ).bind(
          endpointId,
          t.orgId,
          encSecret,
          keyring.activeKeyId,
          JSON.stringify(["ticket.created"]),
          t.now,
          t.now,
        ),
        env.DB.prepare(
          `INSERT INTO webhook_deliveries (id, organization_id, endpoint_id, event, payload, enc_key_version, status, attempts, lease_until, next_attempt_at, created_at, updated_at)
           VALUES (?, ?, ?, 'ticket.created', ?, ?, 'processing', 0, ?, ?, ?, ?)`,
        ).bind(
          deliveryId,
          t.orgId,
          endpointId,
          encPayload,
          keyring.activeKeyId,
          t.now + 60_000,
          t.now,
          t.now,
          t.now,
        ),
      ]);

      // Run EVERY call through real native workerd `fetch` (pre-aborted so zero network I/O occurs)
      // so workerd itself enforces receiver binding (N1 `Illegal invocation`) and RequestInit rules
      // (N2 `redirect: "error"`), while passing NO `fetchFn` to attemptWebhookDelivery or verifyTurnstile.
      const nativeFetch = globalThis.fetch;
      const seenUrls: string[] = [];
      const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(async function (
        this: unknown,
        input: RequestInfo | URL,
        init?: RequestInit,
      ) {
        try {
          await Reflect.apply(nativeFetch, this, [
            input,
            { ...init, signal: AbortSignal.abort(new DOMException("test-probe", "AbortError")) },
          ]);
        } catch (err) {
          if (!(err instanceof DOMException && err.name === "AbortError")) {
            throw err;
          }
        }
        const req = new Request(input, init);
        const url = new URL(req.url);
        seenUrls.push(`${req.method} ${url.origin}${url.pathname}`);

        if (url.origin === "https://cloudflare-dns.com" && url.pathname === "/dns-query") {
          const qType = url.searchParams.get("type");
          const body =
            qType === "A"
              ? { Status: 0, Answer: [{ type: 1, data: "93.184.216.34" }] }
              : { Status: 0, Answer: [] };
          return new Response(JSON.stringify(body), {
            status: 200,
            headers: { "content-type": "application/dns-json" },
          });
        }

        if (url.origin === "https://default-fetch.partner.org" && url.pathname === "/webhook") {
          return new Response(JSON.stringify({ received: true }), {
            status: 200,
            headers: { "content-type": "application/json" },
          });
        }

        if (
          url.origin === "https://challenges.cloudflare.com" &&
          url.pathname === "/turnstile/v0/siteverify"
        ) {
          return new Response(
            JSON.stringify({ success: true, hostname: "rezolv.help", action: "login" }),
            {
              status: 200,
              headers: { "content-type": "application/json" },
            },
          );
        }

        return new Response("unexpected outbound fetch", { status: 500 });
      });

      try {
        // NO fetchFn injected -> exercises real workerd global `fetch`!
        const deliveryRes = await attemptWebhookDelivery(env.DB, keyring, env, {
          deliveryId,
          organizationId: t.orgId,
          selfHosts: new Set(["rezolv.help"]),
          nowMs: t.now,
        });
        expect(deliveryRes).toEqual({
          deliveryId,
          status: "delivered",
          responseCode: 200,
          errorCode: null,
        });

        const turnstileRes = await verifyTurnstile(
          {
            APP_URL: "https://rezolv.help",
            APP_ENV: "production",
            DEPLOYMENT_MODE: "single_tenant",
            TURNSTILE_SITE_KEY: "0xsite",
            TURNSTILE_SECRET_KEY: "0xsecret",
          },
          {
            token: "default-fetch-turnstile-token",
            remoteIp: "203.0.113.10",
            expectedAction: "login",
          },
        );
        expect(turnstileRes).toEqual({
          verified: true,
          skipped: false,
          hostname: "rezolv.help",
          action: "login",
        });

        expect(seenUrls).toEqual([
          "GET https://cloudflare-dns.com/dns-query",
          "GET https://cloudflare-dns.com/dns-query",
          "POST https://default-fetch.partner.org/webhook",
          "POST https://challenges.cloudflare.com/turnstile/v0/siteverify",
        ]);
      } finally {
        fetchSpy.mockRestore();
      }
    });

    it("applyAutomations folds automation_runs INSERT into the per-rule atomic batch so transient batch failure allows clean retry", async () => {
      const t = await seedBaseTenant("autorollback");
      const keyring = createKeyring(env);
      const ticketId = generateId(ID_PREFIXES.ticket);
      const ruleId = generateId(ID_PREFIXES.automationRule);
      const encSubj = await encryptField(
        keyring,
        { organizationId: t.orgId, tableName: "tickets", rowId: ticketId, columnName: "subject" },
        "Transient retry automation test",
      );

      await env.DB.batch([
        env.DB.prepare(
          `INSERT INTO tickets (id, organization_id, number, customer_id, inbox_id, subject, status, priority, enc_key_version, created_at, updated_at)
           VALUES (?, ?, 1020, ?, ?, ?, 'open', 'normal', ?, ?, ?)`,
        ).bind(
          ticketId,
          t.orgId,
          t.customerId,
          t.inboxAId,
          encSubj,
          keyring.activeKeyId,
          t.now,
          t.now,
        ),
        env.DB.prepare(
          `INSERT INTO automation_rules (id, organization_id, name, enabled, position, conditions, actions, created_at, updated_at)
           VALUES (?, ?, 'Bump High', 1, 1, ?, ?, ?, ?)`,
        ).bind(
          ruleId,
          t.orgId,
          JSON.stringify([{ type: "priority", value: "normal" }]),
          JSON.stringify([{ type: "set_priority", value: "high" }]),
          t.now,
          t.now,
        ),
      ]);

      const ticketInput = {
        id: ticketId,
        inboxId: t.inboxAId,
        customerId: t.customerId,
        subject: encSubj,
        status: "open" as const,
        priority: "normal" as const,
        assignedUserId: null,
        assignedTeamId: null,
        createdAt: t.now,
        resolvedAt: null,
        closedAt: null,
        waitingSince: null,
        snoozedUntil: null,
        snoozeStartedAt: null,
        snoozedTotalMs: 0,
        firstResponseAt: null,
        firstResponseDueAt: null,
        resolutionDueAt: null,
        nextSlaDueAt: null,
        slaState: "none" as const,
        slaBreachNotifiedAt: null,
        version: 1,
      };

      // Fail ONLY the second `batch()` call (the per-rule write batch; first batch reads rules+runs)
      let batchCalls = 0;
      const origBatch = env.DB.batch.bind(env.DB);
      const failingDb = new Proxy(env.DB, {
        get(target, prop, receiver) {
          if (prop === "batch") {
            return async (stmts: D1PreparedStatement[]) => {
              batchCalls += 1;
              if (batchCalls === 2) {
                throw new Error("Simulated transient D1 batch failure");
              }
              return origBatch(stmts);
            };
          }
          const value = Reflect.get(target, prop, receiver);
          return typeof value === "function" ? value.bind(target) : value;
        },
      });

      const eventKey = `ticket.created:${ticketId}`;
      await expect(
        applyAutomations(failingDb, keyring, {
          organizationId: t.orgId,
          eventKey,
          ticket: ticketInput,
          nowMs: t.now,
        }),
      ).rejects.toThrow("Simulated transient D1 batch failure");

      // Because `automation_runs` INSERT was folded into the failed batch, zero claim row exists!
      const runAfterFail = await env.DB.prepare(
        "SELECT id FROM automation_runs WHERE organization_id = ? AND event_key = ? AND rule_id = ?",
      )
        .bind(t.orgId, eventKey, ruleId)
        .first();
      expect(runAfterFail).toBeNull();

      // Clean retry now executes the rule and updates priority to `high`!
      const retryRes = await applyAutomations(env.DB, keyring, {
        organizationId: t.orgId,
        eventKey,
        ticket: ticketInput,
        nowMs: t.now + 500,
      });
      expect(retryRes.executedRuleIds).toEqual([ruleId]);
      expect(retryRes.ticket.priority).toBe("high");
    });
  });
});
