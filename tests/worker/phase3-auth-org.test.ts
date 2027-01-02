// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { env } from "cloudflare:test";
import { afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";
import journal from "../../drizzle/migrations/meta/_journal.json";
import {
  clearKeyringCache,
  createKeyring,
  encryptField,
  generateOneTimeToken,
  hashInviteOrResetToken,
  isApiKeyFormat,
  verifyPasswordOrDecoy,
} from "../../src/crypto";
import { enableForeignKeys } from "../../src/db/client";
import type { Env } from "../../src/env";
import {
  clearNegativeAuthCache,
  CSRF_COOKIE_HOST,
  invalidateDeploymentHostsCache,
  requireDualAuth,
  requirePrincipal,
  SESSION_COOKIE_HOST,
} from "../../src/middleware";
import {
  createAuthRoutes,
  PASSWORD_RESET_TTL_MS,
  type SystemMailMessage,
  type SystemMailSender,
} from "../../src/routes/auth";
import { createOrganizationRoutes } from "../../src/routes/organization";
import { ERROR_CODES } from "../../src/shared/errors";
import { generateId, ID_PREFIXES } from "../../src/shared/ids";
import { createApp } from "../../src/worker/app";

const migrationSqlFiles = import.meta.glob("../../drizzle/migrations/*.sql", {
  query: "?raw",
  import: "default",
  eager: true,
}) as Record<string, string>;

const APP_ORIGIN = "https://rezolv.help";
const BASE_URL = `${APP_ORIGIN}/api`;
const VALID_PASSWORD = "Correct-Horse-Battery-Staple-2026!";
const NEW_PASSWORD = "Updated-Strong-Password-2026!#";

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

async function resetDatabase(db: D1Database): Promise<void> {
  await db.batch([
    db.prepare("DELETE FROM system_state"),
    db.prepare("DELETE FROM csat_surveys"),
    db.prepare("DELETE FROM tickets"),
    db.prepare("DELETE FROM customers"),
    db.prepare("DELETE FROM organizations"),
    db.prepare("DELETE FROM users"),
    db.prepare("DELETE FROM rate_limit_counters"),
  ]);
}

function createMockRateLimit(allow = true): RateLimit {
  return {
    limit: async () => ({ success: allow }),
  } as unknown as RateLimit;
}

function makeTestEnv(overrides: Partial<Env> = {}): Env {
  return {
    ...env,
    AUTH_RATE_LIMIT: createMockRateLimit(true),
    AUTH_STRICT_RATE_LIMIT: createMockRateLimit(true),
    WRITE_RATE_LIMIT: createMockRateLimit(true),
    PUBLIC_RATE_LIMIT: createMockRateLimit(true),
    ...overrides,
  };
}

interface SessionJar {
  sessionCookie: string;
  csrfCookie: string;
  cookieHeader: string;
}

function extractCookies(res: Response): SessionJar {
  const setCookies = res.headers.getSetCookie();
  let sessionCookie = "";
  let csrfCookie = "";
  for (const header of setCookies) {
    const firstPart = header.split(";")[0]?.trim() ?? "";
    const eqIdx = firstPart.indexOf("=");
    if (eqIdx <= 0) continue;
    const name = firstPart.slice(0, eqIdx);
    const val = firstPart.slice(eqIdx + 1);
    if (name === SESSION_COOKIE_HOST) {
      sessionCookie = val;
    } else if (name === CSRF_COOKIE_HOST) {
      csrfCookie = val;
    }
  }
  return {
    sessionCookie,
    csrfCookie,
    cookieHeader: `${SESSION_COOKIE_HOST}=${sessionCookie}; ${CSRF_COOKIE_HOST}=${csrfCookie}`,
  };
}

function authedHeaders(
  jar: SessionJar,
  extra: Record<string, string> = {},
): Record<string, string> {
  return {
    Cookie: jar.cookieHeader,
    Origin: APP_ORIGIN,
    "X-CSRF-Token": jar.csrfCookie,
    "Content-Type": "application/json",
    ...extra,
  };
}

function createTestApp(deps?: {
  readonly sendSystemMail?: SystemMailSender;
  readonly turnstileFetchFn?: typeof fetch;
}) {
  return createApp({
    includeGlobalRegistrars: false,
    registrars: [
      (app) => {
        app.route("/api/auth", createAuthRoutes(deps));
        app.route(
          "/api/organization",
          createOrganizationRoutes({ sendSystemMail: deps?.sendSystemMail }),
        );
        // Probe route for verifying API key authentication & revocation end-to-end
        app.get("/api/v1/whoami", requireDualAuth, (c) => {
          const principal = requirePrincipal(c);
          return c.json(
            {
              authMethod: principal.authMethod,
              organizationId: principal.organizationId,
              role: principal.role,
              apiKeyId: principal.apiKeyId ?? null,
              inboxes: principal.inboxes,
            },
            200,
          );
        });
      },
    ],
  });
}

async function bootstrapOwner(
  testApp: ReturnType<typeof createTestApp>,
  testEnv: Env,
  overrides: Record<string, unknown> = {},
): Promise<{
  readonly jar: SessionJar;
  readonly body: {
    user: { id: string; email: string; name: string };
    organization: { id: string; name: string; slug: string; supportEmail: string };
    role: string;
    inbox: { id: string; emailAddress: string; isDefault: boolean };
  };
}> {
  const res = await testApp.request(
    `${BASE_URL}/auth/signup`,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name: "Owner Alice",
        email: "owner@rezolv.help",
        password: VALID_PASSWORD,
        workspaceName: "Rezolv Support",
        ...overrides,
      }),
    },
    testEnv,
  );
  expect(res.status).toBe(201);
  const body = (await res.json()) as {
    user: { id: string; email: string; name: string };
    organization: { id: string; name: string; slug: string; supportEmail: string };
    role: string;
    inbox: { id: string; emailAddress: string; isDefault: boolean };
  };
  return { jar: extractCookies(res), body };
}

describe("Phase 3b — Auth & Organization Routes (Single Mode Bootstrap, RBAC, Inboxes, API Keys, FLE)", () => {
  beforeAll(async () => {
    await applyAllMigrations(env.DB);
  });

  beforeEach(async () => {
    await resetDatabase(env.DB);
    invalidateDeploymentHostsCache();
    clearNegativeAuthCache();
    clearKeyringCache();
  });

  afterEach(() => {
    invalidateDeploymentHostsCache();
    clearNegativeAuthCache();
  });

  // ===========================================================================
  // 1. Atomic single_tenant bootstrap lock, /config, BOOTSTRAP_TOKEN & Turnstile
  // ===========================================================================
  describe("Single Mode Atomic Bootstrap & Auth Config", () => {
    it("reports unbootstrapped config, atomically locks single_tenant signup on first owner, and rejects concurrent/subsequent signups with 403", async () => {
      const testApp = createTestApp();
      const testEnv = makeTestEnv();

      // Before bootstrap
      const cfgBefore = await testApp.request(`${BASE_URL}/auth/config`, {}, testEnv);
      expect(cfgBefore.status).toBe(200);
      const beforeJson = (await cfgBefore.json()) as Record<string, unknown>;
      expect(beforeJson).toMatchObject({
        deploymentMode: "single_tenant",
        bootstrapped: false,
        allowSignups: true,
        turnstileSiteKey: null,
        allowedInboxDomains: ["rezolv.help"],
        searchEncryptionMode: "blind_tokens",
      });

      // Concurrent signup race: exactly one succeeds (201), the other fails atomically (403 registration_closed)
      const [resA, resB] = await Promise.all([
        testApp.request(
          `${BASE_URL}/auth/signup`,
          {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              name: "Owner One",
              email: "one@rezolv.help",
              password: VALID_PASSWORD,
              workspaceName: "Alpha Helpdesk",
            }),
          },
          testEnv,
        ),
        testApp.request(
          `${BASE_URL}/auth/signup`,
          {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              name: "Owner Two",
              email: "two@rezolv.help",
              password: VALID_PASSWORD,
              workspaceName: "Beta Helpdesk",
            }),
          },
          testEnv,
        ),
      ]);

      const statuses = [resA.status, resB.status].sort((a, b) => a - b);
      expect(statuses).toEqual([201, 403]);

      const winner = resA.status === 201 ? resA : resB;
      const loser = resA.status === 403 ? resA : resB;

      const loserJson = (await loser.json()) as { error: { code: string } };
      expect(loserJson.error.code).toBe(ERROR_CODES.REGISTRATION_CLOSED);

      // Verify zero orphan orgs/users from the rolled-back concurrent loser!
      const orgCount = await env.DB.prepare("SELECT COUNT(*) AS cnt FROM organizations").first<{
        cnt: number;
      }>();
      const userCount = await env.DB.prepare("SELECT COUNT(*) AS cnt FROM users").first<{
        cnt: number;
      }>();
      const stateRow = await env.DB.prepare("SELECT id, primary_org_id FROM system_state").first<{
        id: number;
        primary_org_id: string;
      }>();
      expect(orgCount?.cnt).toBe(1);
      expect(userCount?.cnt).toBe(1);
      expect(stateRow?.id).toBe(1);

      const winnerJson = (await winner.json()) as {
        organization: { id: string; supportEmail: string };
        role: string;
      };
      expect(winnerJson.role).toBe("owner");
      expect(winnerJson.organization.supportEmail).toBe("support@rezolv.help");
      expect(stateRow?.primary_org_id).toBe(winnerJson.organization.id);

      // Config now reports bootstrapped: true and allowSignups: false
      const cfgAfter = await testApp.request(`${BASE_URL}/auth/config`, {}, testEnv);
      expect(cfgAfter.status).toBe(200);
      expect(await cfgAfter.json()).toMatchObject({
        deploymentMode: "single_tenant",
        bootstrapped: true,
        allowSignups: false,
      });

      // Subsequent signup permanently rejected with 403 registration_closed
      const thirdRes = await testApp.request(
        `${BASE_URL}/auth/signup`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            name: "Late Attacker",
            email: "attacker@rezolv.help",
            password: VALID_PASSWORD,
            workspaceName: "Hijack Org",
          }),
        },
        testEnv,
      );
      expect(thirdRes.status).toBe(403);
      expect(((await thirdRes.json()) as { error: { code: string } }).error.code).toBe(
        ERROR_CODES.REGISTRATION_CLOSED,
      );
    });

    it("enforces BOOTSTRAP_TOKEN, ALLOW_SIGNUPS=false, invite_only, and Turnstile verification on signup", async () => {
      const turnstileCalls: unknown[] = [];
      const mockTurnstileFetch = (async (_url: RequestInfo | URL, init?: RequestInit) => {
        const payload = JSON.parse(String(init?.body ?? "{}")) as { response?: string };
        turnstileCalls.push(payload);
        if (payload.response === "valid-token") {
          return new Response(
            JSON.stringify({ success: true, hostname: "rezolv.help", action: "signup" }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          );
        }
        return new Response(JSON.stringify({ success: false }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }) as typeof fetch;

      const testApp = createTestApp({ turnstileFetchFn: mockTurnstileFetch });

      // ALLOW_SIGNUPS="false" blocks signup
      const disabledRes = await testApp.request(
        `${BASE_URL}/auth/signup`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            name: "Owner",
            email: "owner@rezolv.help",
            password: VALID_PASSWORD,
            workspaceName: "My Org",
          }),
        },
        makeTestEnv({ ALLOW_SIGNUPS: "false" }),
      );
      expect(disabledRes.status).toBe(403);

      // invite_only blocks signup
      const inviteOnlyRes = await testApp.request(
        `${BASE_URL}/auth/signup`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            name: "Owner",
            email: "owner@rezolv.help",
            password: VALID_PASSWORD,
            workspaceName: "My Org",
          }),
        },
        makeTestEnv({ DEPLOYMENT_MODE: "invite_only" }),
      );
      expect(inviteOnlyRes.status).toBe(403);

      // Turnstile + BOOTSTRAP_TOKEN configured
      const securedEnv = makeTestEnv({
        BOOTSTRAP_TOKEN: "super-secret-bootstrap-2026",
        TURNSTILE_SITE_KEY: "0x4AAAAAAA_test_site_key",
        TURNSTILE_SECRET_KEY: "0x4AAAAAAA_test_secret_key",
      });

      // Missing Turnstile token rejected with 403 turnstile_failed
      const badTurnstile = await testApp.request(
        `${BASE_URL}/auth/signup`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            name: "Owner",
            email: "owner@rezolv.help",
            password: VALID_PASSWORD,
            workspaceName: "My Org",
            bootstrapToken: "super-secret-bootstrap-2026",
          }),
        },
        securedEnv,
      );
      expect(badTurnstile.status).toBe(403);
      expect(((await badTurnstile.json()) as { error: { code: string } }).error.code).toBe(
        ERROR_CODES.TURNSTILE_FAILED,
      );

      // Wrong BOOTSTRAP_TOKEN rejected
      const wrongBootstrap = await testApp.request(
        `${BASE_URL}/auth/signup`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            name: "Owner",
            email: "owner@rezolv.help",
            password: VALID_PASSWORD,
            workspaceName: "My Org",
            bootstrapToken: "wrong-token",
            turnstileToken: "valid-token",
          }),
        },
        securedEnv,
      );
      expect(wrongBootstrap.status).toBe(403);
      expect(((await wrongBootstrap.json()) as { error: { code: string } }).error.code).toBe(
        ERROR_CODES.REGISTRATION_CLOSED,
      );

      // Valid Turnstile + valid BOOTSTRAP_TOKEN succeeds
      const okRes = await testApp.request(
        `${BASE_URL}/auth/signup`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            name: "Owner",
            email: "owner@rezolv.help",
            password: VALID_PASSWORD,
            workspaceName: "My Org",
            bootstrapToken: "super-secret-bootstrap-2026",
            turnstileToken: "valid-token",
          }),
        },
        securedEnv,
      );
      expect(okRes.status).toBe(201);
      expect(turnstileCalls.length).toBeGreaterThanOrEqual(2);
    });
  });

  // ===========================================================================
  // 2. Login, Disabled User Fail-Closed, /me, Logout & CSRF Enforcement
  // ===========================================================================
  describe("Login, Session Cookies, Disabled Fail-Closed & CSRF", () => {
    it("enforces login credentials, timing-safe failure, disabled-user fail-closed, CSRF on mutations, and logout", async () => {
      const testApp = createTestApp();
      const testEnv = makeTestEnv();
      const { body: signupBody } = await bootstrapOwner(testApp, testEnv);

      // Missing Origin on login fails closed with 403 invalid_origin (M7)
      const missingOriginLogin = await testApp.request(
        `${BASE_URL}/auth/login`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ email: "owner@rezolv.help", password: VALID_PASSWORD }),
        },
        testEnv,
      );
      expect(missingOriginLogin.status).toBe(403);
      expect(((await missingOriginLogin.json()) as { error: { code: string } }).error.code).toBe(
        ERROR_CODES.INVALID_ORIGIN,
      );

      // Unknown email returns 401 invalid_credentials
      const unknownLogin = await testApp.request(
        `${BASE_URL}/auth/login`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json", Origin: APP_ORIGIN },
          body: JSON.stringify({ email: "ghost@rezolv.help", password: VALID_PASSWORD }),
        },
        testEnv,
      );
      expect(unknownLogin.status).toBe(401);
      expect(((await unknownLogin.json()) as { error: { code: string } }).error.code).toBe(
        ERROR_CODES.INVALID_CREDENTIALS,
      );

      // Wrong password returns 401 invalid_credentials
      const wrongPw = await testApp.request(
        `${BASE_URL}/auth/login`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json", Origin: APP_ORIGIN },
          body: JSON.stringify({ email: "owner@rezolv.help", password: "wrong-password-123" }),
        },
        testEnv,
      );
      expect(wrongPw.status).toBe(401);

      // Valid login sets __Host- cookies and updates last_login_at
      const loginRes = await testApp.request(
        `${BASE_URL}/auth/login`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json", Origin: APP_ORIGIN },
          body: JSON.stringify({ email: "OWNER@rezolv.help", password: VALID_PASSWORD }),
        },
        testEnv,
      );
      expect(loginRes.status).toBe(200);
      const jar = extractCookies(loginRes);
      expect(jar.sessionCookie.length).toBeGreaterThan(20);
      expect(jar.csrfCookie.length).toBeGreaterThan(20);

      // GET /auth/me returns full session profile
      const meRes = await testApp.request(
        `${BASE_URL}/auth/me`,
        { headers: { Cookie: jar.cookieHeader } },
        testEnv,
      );
      expect(meRes.status).toBe(200);
      const meJson = (await meRes.json()) as {
        user: { id: string; email: string };
        organization: { id: string };
        role: string;
        deploymentMode: string;
        searchEncryptionMode: string;
      };
      expect(meJson.user.id).toBe(signupBody.user.id);
      expect(meJson.role).toBe("owner");
      expect(meJson.deploymentMode).toBe("single_tenant");
      expect(meJson.searchEncryptionMode).toBe("blind_tokens");

      // Mutation without X-CSRF-Token header fails with 403 invalid_csrf
      const noCsrfLogout = await testApp.request(
        `${BASE_URL}/auth/logout`,
        {
          method: "POST",
          headers: { Cookie: jar.cookieHeader, Origin: APP_ORIGIN },
        },
        testEnv,
      );
      expect(noCsrfLogout.status).toBe(403);
      expect(((await noCsrfLogout.json()) as { error: { code: string } }).error.code).toBe(
        ERROR_CODES.INVALID_CSRF,
      );

      // Mutation with mismatched Origin fails with 403 invalid_origin
      const badOriginLogout = await testApp.request(
        `${BASE_URL}/auth/logout`,
        {
          method: "POST",
          headers: authedHeaders(jar, { Origin: "https://evil.example" }),
        },
        testEnv,
      );
      expect(badOriginLogout.status).toBe(403);
      expect(((await badOriginLogout.json()) as { error: { code: string } }).error.code).toBe(
        ERROR_CODES.INVALID_ORIGIN,
      );

      // Valid logout deletes session and clears cookies
      const logoutRes = await testApp.request(
        `${BASE_URL}/auth/logout`,
        { method: "POST", headers: authedHeaders(jar) },
        testEnv,
      );
      expect(logoutRes.status).toBe(200);

      const meAfterLogout = await testApp.request(
        `${BASE_URL}/auth/me`,
        { headers: { Cookie: jar.cookieHeader } },
        testEnv,
      );
      expect(meAfterLogout.status).toBe(401);

      // Disabled user fails closed on login
      await env.DB.prepare("UPDATE users SET disabled_at = ? WHERE id = ?")
        .bind(Date.now(), signupBody.user.id)
        .run();

      const disabledLogin = await testApp.request(
        `${BASE_URL}/auth/login`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json", Origin: APP_ORIGIN },
          body: JSON.stringify({ email: "owner@rezolv.help", password: VALID_PASSWORD }),
        },
        testEnv,
      );
      expect(disabledLogin.status).toBe(401);
    });
  });

  // ===========================================================================
  // 3. Enumeration-Safe Forgot Password & Atomic Single-Use Reset Password
  // ===========================================================================
  describe("Password Reset Flow", () => {
    it("is enumeration-safe on forgot-password and atomically invalidates sibling tokens & all sessions on reset-password", async () => {
      const sentMails: SystemMailMessage[] = [];
      const mockSendSystemMail: SystemMailSender = async (_env, _d1, msg) => {
        sentMails.push(msg);
      };
      const testApp = createTestApp({ sendSystemMail: mockSendSystemMail });
      const testEnv = makeTestEnv();

      const { jar: session1, body: signupBody } = await bootstrapOwner(testApp, testEnv);

      // Create a second active session for the same user
      const login2 = await testApp.request(
        `${BASE_URL}/auth/login`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json", Origin: APP_ORIGIN },
          body: JSON.stringify({ email: "owner@rezolv.help", password: VALID_PASSWORD }),
        },
        testEnv,
      );
      const session2 = extractCookies(login2);

      // Unknown email returns identical 200 { ok: true } with zero emails sent
      const unknownForgot = await testApp.request(
        `${BASE_URL}/auth/forgot-password`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ email: "nobody@rezolv.help" }),
        },
        testEnv,
      );
      expect(unknownForgot.status).toBe(200);
      expect(await unknownForgot.json()).toEqual({ ok: true });
      expect(sentMails).toHaveLength(0);

      // Issue TWO reset tokens for the existing owner to test sibling invalidation
      const forgot1 = await testApp.request(
        `${BASE_URL}/auth/forgot-password`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ email: "owner@rezolv.help" }),
        },
        testEnv,
      );
      const forgot2 = await testApp.request(
        `${BASE_URL}/auth/forgot-password`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ email: "owner@rezolv.help" }),
        },
        testEnv,
      );
      expect(forgot1.status).toBe(200);
      expect(forgot2.status).toBe(200);
      expect(sentMails).toHaveLength(2);

      const extractToken = (text: string): string => {
        const match = /token=([^\s&]+)/.exec(text);
        if (!match?.[1]) throw new Error("Missing token in reset email");
        return decodeURIComponent(match[1]);
      };
      const token1 = extractToken(sentMails[0]!.text);
      const token2 = extractToken(sentMails[1]!.text);

      // Redeem token1 atomically
      const resetRes = await testApp.request(
        `${BASE_URL}/auth/reset-password`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ token: token1, password: NEW_PASSWORD }),
        },
        testEnv,
      );
      expect(resetRes.status).toBe(200);
      expect(await resetRes.json()).toEqual({ ok: true });

      // Replay of token1 fails
      const replayRes = await testApp.request(
        `${BASE_URL}/auth/reset-password`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ token: token1, password: "Another-Strong-Password-2026!" }),
        },
        testEnv,
      );
      expect(replayRes.status).toBe(400);

      // Sibling token2 was ALSO invalidated
      const siblingRes = await testApp.request(
        `${BASE_URL}/auth/reset-password`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ token: token2, password: "Another-Strong-Password-2026!" }),
        },
        testEnv,
      );
      expect(siblingRes.status).toBe(400);

      // ALL existing sessions for that user were deleted
      const me1 = await testApp.request(
        `${BASE_URL}/auth/me`,
        { headers: { Cookie: session1.cookieHeader } },
        testEnv,
      );
      const me2 = await testApp.request(
        `${BASE_URL}/auth/me`,
        { headers: { Cookie: session2.cookieHeader } },
        testEnv,
      );
      expect(me1.status).toBe(401);
      expect(me2.status).toBe(401);

      // Password hash updated cleanly and new password works
      const userRow = await env.DB.prepare("SELECT password_hash FROM users WHERE id = ?")
        .bind(signupBody.user.id)
        .first<{ password_hash: string }>();
      expect(
        await verifyPasswordOrDecoy(createKeyring(testEnv), NEW_PASSWORD, userRow!.password_hash),
      ).toBe(true);
    });
  });

  // ===========================================================================
  // 4. Invitations: PII-Safe Preview, Atomic Single-Use, Wrong-Account 409
  // ===========================================================================
  describe("Invitations & Accept-Invitation", () => {
    it("masks email in preview, rejects wrong-account 409 without burning token, and enforces atomic single-use accept", async () => {
      const sentMails: SystemMailMessage[] = [];
      const testApp = createTestApp({
        sendSystemMail: async (_env, _d1, msg) => {
          sentMails.push(msg);
        },
      });
      const testEnv = makeTestEnv();

      const { jar: ownerJar } = await bootstrapOwner(testApp, testEnv);

      // Owner invites an admin
      const inviteRes = await testApp.request(
        `${BASE_URL}/organization/invitations`,
        {
          method: "POST",
          headers: authedHeaders(ownerJar),
          body: JSON.stringify({ email: "teammate@rezolv.help", role: "admin" }),
        },
        testEnv,
      );
      expect(inviteRes.status).toBe(201);
      const inviteJson = (await inviteRes.json()) as {
        invitation: { id: string; role: string };
        inviteUrl: string;
      };
      expect(inviteJson.invitation.role).toBe("admin");
      expect(sentMails).toHaveLength(1);
      expect(sentMails[0]!.kind).toBe("invitation");

      const rawToken = decodeURIComponent(
        new URL(inviteJson.inviteUrl).searchParams.get("token") ?? "",
      );
      expect(rawToken.length).toBeGreaterThan(20);

      // Public preview masks email PII cleanly
      const previewRes = await testApp.request(
        `${BASE_URL}/auth/invitations/${encodeURIComponent(rawToken)}`,
        {},
        testEnv,
      );
      expect(previewRes.status).toBe(200);
      const previewJson = (await previewRes.json()) as {
        organizationName: string;
        role: string;
        maskedEmail: string;
        expired: boolean;
        accepted: boolean;
      };
      expect(previewJson.organizationName).toBe("Rezolv Support");
      expect(previewJson.role).toBe("admin");
      expect(previewJson.maskedEmail).not.toContain("teammate");
      expect(previewJson.maskedEmail).toContain("***");
      expect(previewJson.expired).toBe(false);
      expect(previewJson.accepted).toBe(false);

      // Owner (wrong account!) tries to accept teammate's invite -> 409 wrong_account, token NOT burned
      const wrongAccountRes = await testApp.request(
        `${BASE_URL}/auth/accept-invitation`,
        {
          method: "POST",
          headers: authedHeaders(ownerJar),
          body: JSON.stringify({ token: rawToken }),
        },
        testEnv,
      );
      expect(wrongAccountRes.status).toBe(409);
      const wrongJson = (await wrongAccountRes.json()) as {
        error: { code: string; details?: { reason?: string } };
      };
      expect(wrongJson.error.code).toBe(ERROR_CODES.CONFLICT);
      expect(wrongJson.error.details?.reason).toBe("wrong_account");

      // Teammate accepts invite with new account -> 200 + fresh session cookies
      const acceptRes = await testApp.request(
        `${BASE_URL}/auth/accept-invitation`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            token: rawToken,
            name: "Admin Bob",
            password: VALID_PASSWORD,
          }),
        },
        testEnv,
      );
      expect(acceptRes.status).toBe(200);
      const adminJar = extractCookies(acceptRes);
      expect(adminJar.sessionCookie.length).toBeGreaterThan(20);

      // Replaying the same invitation token fails with 409
      const replayInvite = await testApp.request(
        `${BASE_URL}/auth/accept-invitation`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            token: rawToken,
            name: "Admin Bob Replay",
            password: VALID_PASSWORD,
          }),
        },
        testEnv,
      );
      expect(replayInvite.status).toBe(409);

      // Verify Admin Bob can authenticate /me
      const bobMe = await testApp.request(
        `${BASE_URL}/auth/me`,
        { headers: { Cookie: adminJar.cookieHeader } },
        testEnv,
      );
      expect(bobMe.status).toBe(200);
      expect(((await bobMe.json()) as { role: string }).role).toBe("admin");

      // Admin cannot invite another admin (role >= actor), only agent!
      const adminInviteAdmin = await testApp.request(
        `${BASE_URL}/organization/invitations`,
        {
          method: "POST",
          headers: authedHeaders(adminJar),
          body: JSON.stringify({ email: "other-admin@rezolv.help", role: "admin" }),
        },
        testEnv,
      );
      expect(adminInviteAdmin.status).toBe(403);

      // Admin CAN invite an agent and then delete that pending invitation
      const adminInviteAgent = await testApp.request(
        `${BASE_URL}/organization/invitations`,
        {
          method: "POST",
          headers: authedHeaders(adminJar),
          body: JSON.stringify({ email: "agent1@rezolv.help", role: "agent" }),
        },
        testEnv,
      );
      expect(adminInviteAgent.status).toBe(201);
      const agentInviteId = ((await adminInviteAgent.json()) as { invitation: { id: string } })
        .invitation.id;

      const delInvite = await testApp.request(
        `${BASE_URL}/organization/invitations/${agentInviteId}`,
        { method: "DELETE", headers: authedHeaders(adminJar) },
        testEnv,
      );
      expect(delInvite.status).toBe(200);
    });
  });

  // ===========================================================================
  // 5. Switch-Workspace & Change-Password Session Rotation
  // ===========================================================================
  describe("Workspace Switching & Password Change Session Rotation", () => {
    it("rotates session & CSRF tokens on switch-workspace and invalidates other sessions on change-password", async () => {
      const testApp = createTestApp();
      const testEnv = makeTestEnv();

      const { jar: sessionA, body: signupBody } = await bootstrapOwner(testApp, testEnv);

      // Create second workspace and add owner as admin there
      const org2Id = generateId(ID_PREFIXES.organization);
      const now = Date.now();
      await env.DB.batch([
        env.DB.prepare(
          "INSERT INTO organizations (id, name, slug, support_email, next_ticket_number, created_at, updated_at) VALUES (?, 'Second Org', 'second-org', 'help@rezolv.help', 1001, ?, ?)",
        ).bind(org2Id, now, now),
        env.DB.prepare(
          "INSERT INTO organization_memberships (organization_id, user_id, role, disabled_at, created_at) VALUES (?, ?, 'admin', NULL, ?)",
        ).bind(org2Id, signupBody.user.id, now),
      ]);

      // Switch workspace rotates BOTH session and CSRF cookies
      const switchRes = await testApp.request(
        `${BASE_URL}/auth/switch-workspace`,
        {
          method: "POST",
          headers: authedHeaders(sessionA),
          body: JSON.stringify({ organizationId: org2Id }),
        },
        testEnv,
      );
      expect(switchRes.status).toBe(200);
      const rotatedJar = extractCookies(switchRes);
      expect(rotatedJar.sessionCookie).not.toBe(sessionA.sessionCookie);
      expect(rotatedJar.csrfCookie).not.toBe(sessionA.csrfCookie);

      // Old cookie before switch is immediately invalid
      const oldMe = await testApp.request(
        `${BASE_URL}/auth/me`,
        { headers: { Cookie: sessionA.cookieHeader } },
        testEnv,
      );
      expect(oldMe.status).toBe(401);

      // New rotated cookie reflects Second Org and admin role
      const newMe = await testApp.request(
        `${BASE_URL}/auth/me`,
        { headers: { Cookie: rotatedJar.cookieHeader } },
        testEnv,
      );
      expect(newMe.status).toBe(200);
      const newMeJson = (await newMe.json()) as {
        organization: { id: string };
        role: string;
        memberships: unknown[];
      };
      expect(newMeJson.organization.id).toBe(org2Id);
      expect(newMeJson.role).toBe("admin");
      expect(newMeJson.memberships).toHaveLength(2);

      // Open a second device session before changing password
      const device2Login = await testApp.request(
        `${BASE_URL}/auth/login`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json", Origin: APP_ORIGIN },
          body: JSON.stringify({ email: "owner@rezolv.help", password: VALID_PASSWORD }),
        },
        testEnv,
      );
      const device2Jar = extractCookies(device2Login);

      // Wrong current password returns 401 invalid_credentials (NOT unauthenticated)
      const wrongCurrent = await testApp.request(
        `${BASE_URL}/auth/change-password`,
        {
          method: "POST",
          headers: authedHeaders(rotatedJar),
          body: JSON.stringify({
            currentPassword: "Wrong-Current-Password-123!",
            newPassword: NEW_PASSWORD,
          }),
        },
        testEnv,
      );
      expect(wrongCurrent.status).toBe(401);
      expect(((await wrongCurrent.json()) as { error: { code: string } }).error.code).toBe(
        ERROR_CODES.INVALID_CREDENTIALS,
      );

      // Valid change-password deletes device2 session AND rotates current session cookies
      const changeRes = await testApp.request(
        `${BASE_URL}/auth/change-password`,
        {
          method: "POST",
          headers: authedHeaders(rotatedJar),
          body: JSON.stringify({
            currentPassword: VALID_PASSWORD,
            newPassword: NEW_PASSWORD,
          }),
        },
        testEnv,
      );
      expect(changeRes.status).toBe(200);
      const afterChangeJar = extractCookies(changeRes);
      expect(afterChangeJar.sessionCookie).not.toBe(rotatedJar.sessionCookie);
      expect(afterChangeJar.csrfCookie).not.toBe(rotatedJar.csrfCookie);

      // Pre-rotation cookie AND other device's session are both rejected
      expect(
        (
          await testApp.request(
            `${BASE_URL}/auth/me`,
            { headers: { Cookie: rotatedJar.cookieHeader } },
            testEnv,
          )
        ).status,
      ).toBe(401);
      expect(
        (
          await testApp.request(
            `${BASE_URL}/auth/me`,
            { headers: { Cookie: device2Jar.cookieHeader } },
            testEnv,
          )
        ).status,
      ).toBe(401);

      // Fresh rotated cookie still works
      expect(
        (
          await testApp.request(
            `${BASE_URL}/auth/me`,
            { headers: { Cookie: afterChangeJar.cookieHeader } },
            testEnv,
          )
        ).status,
      ).toBe(200);
    });
  });

  // ===========================================================================
  // 6. RBAC Non-Escalation (owner > admin > agent) & Member Disable Session Purge
  // ===========================================================================
  describe("Members RBAC Non-Escalation & Session Purging", () => {
    it("enforces owner > admin > agent hierarchy via Bend 2 canManageMember and purges sessions on disable", async () => {
      const testApp = createTestApp();
      const testEnv = makeTestEnv();

      const { jar: ownerJar, body: ownerSignup } = await bootstrapOwner(testApp, testEnv);

      // Invite and onboard an admin and an agent
      const inviteMember = async (email: string, role: "admin" | "agent", name: string) => {
        const inv = await testApp.request(
          `${BASE_URL}/organization/invitations`,
          {
            method: "POST",
            headers: authedHeaders(ownerJar),
            body: JSON.stringify({ email, role }),
          },
          testEnv,
        );
        const invData = (await inv.json()) as { inviteUrl: string };
        const token = decodeURIComponent(
          new URL(invData.inviteUrl).searchParams.get("token") ?? "",
        );
        const acc = await testApp.request(
          `${BASE_URL}/auth/accept-invitation`,
          {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ token, name, password: VALID_PASSWORD }),
          },
          testEnv,
        );
        expect(acc.status).toBe(200);
        const accJson = (await acc.json()) as { user: { id: string } };
        return { userId: accJson.user.id, jar: extractCookies(acc) };
      };

      const admin1 = await inviteMember("admin1@rezolv.help", "admin", "Admin One");
      const admin2 = await inviteMember("admin2@rezolv.help", "admin", "Admin Two");
      const agent = await inviteMember("agent@rezolv.help", "agent", "Agent Sam");

      // Agent can read GET /members, but cannot PATCH members
      expect(
        (
          await testApp.request(
            `${BASE_URL}/organization/members`,
            { headers: { Cookie: agent.jar.cookieHeader } },
            testEnv,
          )
        ).status,
      ).toBe(200);
      expect(
        (
          await testApp.request(
            `${BASE_URL}/organization/members/${admin1.userId}`,
            {
              method: "PATCH",
              headers: authedHeaders(agent.jar),
              body: JSON.stringify({ disabled: true }),
            },
            testEnv,
          )
        ).status,
      ).toBe(403);

      // Admin CANNOT promote agent to owner or admin
      expect(
        (
          await testApp.request(
            `${BASE_URL}/organization/members/${agent.userId}`,
            {
              method: "PATCH",
              headers: authedHeaders(admin1.jar),
              body: JSON.stringify({ role: "owner" }),
            },
            testEnv,
          )
        ).status,
      ).toBe(403);
      expect(
        (
          await testApp.request(
            `${BASE_URL}/organization/members/${agent.userId}`,
            {
              method: "PATCH",
              headers: authedHeaders(admin1.jar),
              body: JSON.stringify({ role: "admin" }),
            },
            testEnv,
          )
        ).status,
      ).toBe(403);

      // Admin CANNOT disable owner or peer admin
      expect(
        (
          await testApp.request(
            `${BASE_URL}/organization/members/${ownerSignup.user.id}`,
            {
              method: "PATCH",
              headers: authedHeaders(admin1.jar),
              body: JSON.stringify({ disabled: true }),
            },
            testEnv,
          )
        ).status,
      ).toBe(403);
      expect(
        (
          await testApp.request(
            `${BASE_URL}/organization/members/${admin2.userId}`,
            {
              method: "PATCH",
              headers: authedHeaders(admin1.jar),
              body: JSON.stringify({ disabled: true }),
            },
            testEnv,
          )
        ).status,
      ).toBe(403);

      // Owner CANNOT self-disable (last active owner + self-change forbidden)
      expect(
        (
          await testApp.request(
            `${BASE_URL}/organization/members/${ownerSignup.user.id}`,
            {
              method: "PATCH",
              headers: authedHeaders(ownerJar),
              body: JSON.stringify({ disabled: true }),
            },
            testEnv,
          )
        ).status,
      ).toBe(403);

      // Admin CAN disable agent -> purges agent's sessions in this org immediately!
      const disableAgent = await testApp.request(
        `${BASE_URL}/organization/members/${agent.userId}`,
        {
          method: "PATCH",
          headers: authedHeaders(admin1.jar),
          body: JSON.stringify({ disabled: true }),
        },
        testEnv,
      );
      expect(disableAgent.status).toBe(200);

      // Verify sessions row was actually DELETED in D1 (not just checked on disabled_at!)
      const remainingSessions = await env.DB.prepare(
        "SELECT COUNT(*) AS cnt FROM sessions WHERE user_id = ? AND organization_id = ?",
      )
        .bind(agent.userId, ownerSignup.organization.id)
        .first<{ cnt: number }>();
      expect(remainingSessions?.cnt).toBe(0);

      // Even if agent is re-enabled later, old stale cookie stays dead!
      const reenableAgent = await testApp.request(
        `${BASE_URL}/organization/members/${agent.userId}`,
        {
          method: "PATCH",
          headers: authedHeaders(admin1.jar),
          body: JSON.stringify({ disabled: false }),
        },
        testEnv,
      );
      expect(reenableAgent.status).toBe(200);
      expect(
        (
          await testApp.request(
            `${BASE_URL}/auth/me`,
            { headers: { Cookie: agent.jar.cookieHeader } },
            testEnv,
          )
        ).status,
      ).toBe(401);

      // Owner CAN demote admin2 -> agent
      const demoteAdmin = await testApp.request(
        `${BASE_URL}/organization/members/${admin2.userId}`,
        {
          method: "PATCH",
          headers: authedHeaders(ownerJar),
          body: JSON.stringify({ role: "agent" }),
        },
        testEnv,
      );
      expect(demoteAdmin.status).toBe(200);
      expect(((await demoteAdmin.json()) as { member: { role: string } }).member.role).toBe(
        "agent",
      );
    });
  });

  // ===========================================================================
  // 7. Inboxes: ALLOWED_INBOX_DOMAINS, '+' Rejection, Collision & isDefault
  // ===========================================================================
  describe("Inboxes Policy & Lifecycle", () => {
    it("enforces ALLOWED_INBOX_DOMAINS, rejects '+' plus-addressing, prevents base collision, and toggles isDefault cleanly", async () => {
      const testApp = createTestApp();
      const testEnv = makeTestEnv({ ALLOWED_INBOX_DOMAINS: "rezolv.help,support.rezolv.help" });
      const { jar: ownerJar, body: ownerSignup } = await bootstrapOwner(testApp, testEnv);

      // Disallowed domain -> 403 inbox_domain_not_allowed
      const badDomain = await testApp.request(
        `${BASE_URL}/organization/inboxes`,
        {
          method: "POST",
          headers: authedHeaders(ownerJar),
          body: JSON.stringify({ name: "Evil", emailAddress: "help@attacker.example" }),
        },
        testEnv,
      );
      expect(badDomain.status).toBe(403);
      expect(((await badDomain.json()) as { error: { code: string } }).error.code).toBe(
        ERROR_CODES.INBOX_DOMAIN_NOT_ALLOWED,
      );

      // Plus-addressing '+' in local-part -> 400 validation_error
      const plusAddr = await testApp.request(
        `${BASE_URL}/organization/inboxes`,
        {
          method: "POST",
          headers: authedHeaders(ownerJar),
          body: JSON.stringify({ name: "Tagged", emailAddress: "support+vip@rezolv.help" }),
        },
        testEnv,
      );
      expect(plusAddr.status).toBe(400);
      expect(((await plusAddr.json()) as { error: { code: string } }).error.code).toBe(
        ERROR_CODES.VALIDATION_ERROR,
      );

      // Base-mailbox collision with bootstrap support@rezolv.help -> 409 conflict
      const collision = await testApp.request(
        `${BASE_URL}/organization/inboxes`,
        {
          method: "POST",
          headers: authedHeaders(ownerJar),
          body: JSON.stringify({ name: "Dup Support", emailAddress: "SUPPORT@rezolv.help" }),
        },
        testEnv,
      );
      expect(collision.status).toBe(409);

      // Create valid secondary inbox on second allowed domain and promote to default
      const createBilling = await testApp.request(
        `${BASE_URL}/organization/inboxes`,
        {
          method: "POST",
          headers: authedHeaders(ownerJar),
          body: JSON.stringify({
            name: "Billing",
            emailAddress: "billing@support.rezolv.help",
            isDefault: true,
          }),
        },
        testEnv,
      );
      expect(createBilling.status).toBe(201);
      const billingId = ((await createBilling.json()) as { inbox: { id: string } }).inbox.id;

      // Verify exactly ONE default inbox (billing)
      const listRes = await testApp.request(
        `${BASE_URL}/organization/inboxes`,
        { headers: { Cookie: ownerJar.cookieHeader } },
        testEnv,
      );
      const listItems = (
        (await listRes.json()) as { items: Array<{ id: string; isDefault: boolean }> }
      ).items;
      expect(listItems.filter((i) => i.isDefault).map((i) => i.id)).toEqual([billingId]);

      // Soft-disabling default billing inbox atomically promotes original support inbox back to default
      const delRes = await testApp.request(
        `${BASE_URL}/organization/inboxes/${billingId}`,
        { method: "DELETE", headers: authedHeaders(ownerJar) },
        testEnv,
      );
      expect(delRes.status).toBe(200);

      const listAfterDel = await testApp.request(
        `${BASE_URL}/organization/inboxes`,
        { headers: { Cookie: ownerJar.cookieHeader } },
        testEnv,
      );
      const remaining = (
        (await listAfterDel.json()) as { items: Array<{ id: string; isDefault: boolean }> }
      ).items;
      expect(remaining).toHaveLength(1);
      expect(remaining[0]!.id).toBe(ownerSignup.inbox.id);
      expect(remaining[0]!.isDefault).toBe(true);
    });
  });

  // ===========================================================================
  // 8. API Keys: One-Time Reveal, Inbox Validation & Revocation
  // ===========================================================================
  describe("API Keys Lifecycle", () => {
    it("reveals rzv_live_ key once, validates inboxIds ownership, authenticates via requireDualAuth, and revokes cleanly", async () => {
      const testApp = createTestApp();
      const testEnv = makeTestEnv();
      const { jar: ownerJar, body: ownerSignup } = await bootstrapOwner(testApp, testEnv);

      // Invalid / cross-tenant inboxId -> 400 invalid_inbox_id
      const badInboxKey = await testApp.request(
        `${BASE_URL}/organization/api-keys`,
        {
          method: "POST",
          headers: authedHeaders(ownerJar),
          body: JSON.stringify({
            name: "Bad Scope Key",
            scopes: ["tickets:read"],
            inboxIds: ["inb_does_not_exist_1234"],
          }),
        },
        testEnv,
      );
      expect(badInboxKey.status).toBe(400);
      expect(((await badInboxKey.json()) as { error: { code: string } }).error.code).toBe(
        ERROR_CODES.INVALID_INBOX_ID,
      );

      // Create valid scoped API key bound to default inbox
      const createRes = await testApp.request(
        `${BASE_URL}/organization/api-keys`,
        {
          method: "POST",
          headers: authedHeaders(ownerJar),
          body: JSON.stringify({
            name: "Automation Key",
            scopes: ["tickets:read", "reports:read"],
            inboxIds: [ownerSignup.inbox.id],
          }),
        },
        testEnv,
      );
      expect(createRes.status).toBe(201);
      const createJson = (await createRes.json()) as {
        apiKey: { id: string; prefix: string; scopes: string[]; inboxIds: string[] };
        key: string;
      };
      expect(isApiKeyFormat(createJson.key)).toBe(true);
      expect(createJson.key.startsWith(createJson.apiKey.prefix)).toBe(true);
      expect(createJson.apiKey.inboxIds).toEqual([ownerSignup.inbox.id]);

      // GET /api-keys NEVER exposes plaintext key or keyHash
      const listRes = await testApp.request(
        `${BASE_URL}/organization/api-keys`,
        { headers: { Cookie: ownerJar.cookieHeader } },
        testEnv,
      );
      expect(listRes.status).toBe(200);
      const listRaw = await listRes.text();
      expect(listRaw).not.toContain(createJson.key);
      expect(listRaw).not.toContain("keyHash");
      expect(listRaw).not.toContain("key_hash");

      // Bearer key authenticates against /api/v1/whoami
      const whoamiOk = await testApp.request(
        `${BASE_URL}/v1/whoami`,
        { headers: { Authorization: `Bearer ${createJson.key}` } },
        testEnv,
      );
      expect(whoamiOk.status).toBe(200);
      expect(await whoamiOk.json()).toMatchObject({
        authMethod: "api_key",
        organizationId: ownerSignup.organization.id,
        apiKeyId: createJson.apiKey.id,
        inboxes: { kind: "restricted", inboxIds: [ownerSignup.inbox.id] },
      });

      // Revoke API key -> immediately rejected on /api/v1/whoami
      const revokeRes = await testApp.request(
        `${BASE_URL}/organization/api-keys/${createJson.apiKey.id}`,
        { method: "DELETE", headers: authedHeaders(ownerJar) },
        testEnv,
      );
      expect(revokeRes.status).toBe(200);

      const whoamiRevoked = await testApp.request(
        `${BASE_URL}/v1/whoami`,
        { headers: { Authorization: `Bearer ${createJson.key}` } },
        testEnv,
      );
      expect(whoamiRevoked.status).toBe(401);
      expect(((await whoamiRevoked.json()) as { error: { code: string } }).error.code).toBe(
        ERROR_CODES.INVALID_API_KEY,
      );
    });
  });

  // ===========================================================================
  // 9. FLE /organization/encryption Rotation Counts & AI Egress Consent Gate
  // ===========================================================================
  describe("FLE Encryption Status & AI Egress Consent Gate", () => {
    it("reports zero pending when no retired keys exist and accurate org-scoped equality-seek counts during rotation", async () => {
      const testApp = createTestApp();
      const singleKeyEnv = makeTestEnv();
      const { jar: ownerJar, body: ownerSignup } = await bootstrapOwner(testApp, singleKeyEnv);

      // Single active key (k1) -> 0 retired keys, pendingTotal: 0
      const encSingle = await testApp.request(
        `${BASE_URL}/organization/encryption`,
        { headers: { Cookie: ownerJar.cookieHeader } },
        singleKeyEnv,
      );
      expect(encSingle.status).toBe(200);
      const singleJson = (await encSingle.json()) as {
        activeKeyId: string;
        keyIds: string[];
        retiredKeyIds: string[];
        searchEncryptionMode: string;
        r2SsecEnabled: boolean;
        rotation: { pendingTotal: number; byTable: Array<{ table: string; pending: number }> };
      };
      expect(singleJson.activeKeyId).toBe("k1");
      expect(singleJson.keyIds).toEqual(["k1"]);
      expect(singleJson.retiredKeyIds).toEqual([]);
      expect(singleJson.searchEncryptionMode).toBe("blind_tokens");
      expect(singleJson.r2SsecEnabled).toBe(true);
      expect(singleJson.rotation.pendingTotal).toBe(0);
      expect(singleJson.rotation.byTable).toHaveLength(11);

      // Rotate keyring to active: k2, retired: [k1]
      const rotatedEnv = makeTestEnv({
        ENCRYPTION_KEYS: JSON.stringify({
          active: "k2",
          keys: {
            k1: "cmV6b2x2LXRlc3QtZmxlLWtleS12MS0zMmJ5dGVzMDA",
            k2: "cmV6b2x2LXRlc3QtZmxlLWtleS12Mi0zMmJ5dGVzMDA",
          },
        }),
      });
      const k1Keyring = createKeyring(singleKeyEnv);
      const k2Keyring = createKeyring(rotatedEnv);
      const now = Date.now();
      const orgId = ownerSignup.organization.id;
      const otherOrgId = generateId(ID_PREFIXES.organization);

      // Seed 1 customer (k1) + 1 ticket (k1) + 1 ticket (k2) in owner's org,
      // AND 1 customer (k1) in OTHER org to verify tenant isolation of counts!
      const custOld = generateId(ID_PREFIXES.customer);
      const custOther = generateId(ID_PREFIXES.customer);
      const tktOld = generateId(ID_PREFIXES.ticket);
      const tktNew = generateId(ID_PREFIXES.ticket);

      const encOldName = await encryptField(
        k1Keyring,
        { organizationId: orgId, tableName: "customers", rowId: custOld, columnName: "name" },
        "Old Key Customer",
      );
      const encOldEmail = await encryptField(
        k1Keyring,
        { organizationId: orgId, tableName: "customers", rowId: custOld, columnName: "email" },
        "old@example.org",
      );
      const encOtherName = await encryptField(
        k1Keyring,
        {
          organizationId: otherOrgId,
          tableName: "customers",
          rowId: custOther,
          columnName: "name",
        },
        "Other Org Customer",
      );
      const encOtherEmail = await encryptField(
        k1Keyring,
        {
          organizationId: otherOrgId,
          tableName: "customers",
          rowId: custOther,
          columnName: "email",
        },
        "other@example.org",
      );
      const encSubjOld = await encryptField(
        k1Keyring,
        { organizationId: orgId, tableName: "tickets", rowId: tktOld, columnName: "subject" },
        "Old Subject",
      );
      const encSubjNew = await encryptField(
        k2Keyring,
        { organizationId: orgId, tableName: "tickets", rowId: tktNew, columnName: "subject" },
        "New Subject",
      );

      await env.DB.batch([
        env.DB.prepare(
          "INSERT INTO organizations (id, name, slug, support_email, next_ticket_number, created_at, updated_at) VALUES (?, 'Other Org', 'other-org', 'other@rezolv.help', 1001, ?, ?)",
        ).bind(otherOrgId, now, now),
        env.DB.prepare(
          "INSERT INTO customers (id, organization_id, name, email, primary_email_blind_idx, enc_key_version, created_at, updated_at) VALUES (?, ?, ?, ?, 'b_old', 'k1', ?, ?)",
        ).bind(custOld, orgId, encOldName, encOldEmail, now, now),
        env.DB.prepare(
          "INSERT INTO customers (id, organization_id, name, email, primary_email_blind_idx, enc_key_version, created_at, updated_at) VALUES (?, ?, ?, ?, 'b_other', 'k1', ?, ?)",
        ).bind(custOther, otherOrgId, encOtherName, encOtherEmail, now, now),
        env.DB.prepare(
          "INSERT INTO tickets (id, organization_id, number, customer_id, subject, enc_key_version, created_at, updated_at) VALUES (?, ?, 1001, ?, ?, 'k1', ?, ?)",
        ).bind(tktOld, orgId, custOld, encSubjOld, now, now),
        env.DB.prepare(
          "INSERT INTO tickets (id, organization_id, number, customer_id, subject, enc_key_version, created_at, updated_at) VALUES (?, ?, 1002, ?, ?, 'k2', ?, ?)",
        ).bind(tktNew, orgId, custOld, encSubjNew, now, now),
      ]);

      const encRotated = await testApp.request(
        `${BASE_URL}/organization/encryption`,
        { headers: { Cookie: ownerJar.cookieHeader } },
        rotatedEnv,
      );
      expect(encRotated.status).toBe(200);
      const rotJson = (await encRotated.json()) as {
        activeKeyId: string;
        retiredKeyIds: string[];
        rotation: { pendingTotal: number; byTable: Array<{ table: string; pending: number }> };
      };
      expect(rotJson.activeKeyId).toBe("k2");
      expect(rotJson.retiredKeyIds).toEqual(["k1"]);
      expect(rotJson.rotation.pendingTotal).toBe(2); // 1 customer + 1 ticket in owner's org ONLY
      const byTableMap = new Map(rotJson.rotation.byTable.map((r) => [r.table, r.pending]));
      expect(byTableMap.get("customers")).toBe(1);
      expect(byTableMap.get("tickets")).toBe(1);
      expect(byTableMap.get("messages")).toBe(0);
    });

    it("enforces explicit aiEgressConsent: true when enabling AI and records consent metadata", async () => {
      const testApp = createTestApp();
      const testEnv = makeTestEnv();
      const { jar: ownerJar, body: ownerSignup } = await bootstrapOwner(testApp, testEnv);

      // Default settings: aiEnabled = false
      const initialSettings = await testApp.request(
        `${BASE_URL}/organization/settings`,
        { headers: { Cookie: ownerJar.cookieHeader } },
        testEnv,
      );
      expect(initialSettings.status).toBe(200);
      expect(await initialSettings.json()).toMatchObject({
        settings: {
          ai: {
            aiEnabled: false,
            aiEgressConsent: false,
            aiEgressConsentAt: null,
            aiEgressConsentByUserId: null,
          },
          satisfaction: { enabled: false },
        },
      });

      // Turning aiEnabled: true WITHOUT aiEgressConsent: true fails with 400 validation_error
      const missingConsent = await testApp.request(
        `${BASE_URL}/organization/settings`,
        {
          method: "PATCH",
          headers: authedHeaders(ownerJar),
          body: JSON.stringify({ ai: { aiEnabled: true } }),
        },
        testEnv,
      );
      expect(missingConsent.status).toBe(400);

      // Explicit aiEgressConsent: false also fails
      const deniedConsent = await testApp.request(
        `${BASE_URL}/organization/settings`,
        {
          method: "PATCH",
          headers: authedHeaders(ownerJar),
          body: JSON.stringify({ ai: { aiEnabled: true, aiEgressConsent: false } }),
        },
        testEnv,
      );
      expect(deniedConsent.status).toBe(400);

      // Explicit aiEgressConsent: true succeeds and records timestamp & actor userId
      const granted = await testApp.request(
        `${BASE_URL}/organization/settings`,
        {
          method: "PATCH",
          headers: authedHeaders(ownerJar),
          body: JSON.stringify({
            name: "Rezolv Enterprise",
            satisfaction: { enabled: true, promptText: "How did we do?" },
            ai: { aiEnabled: true, aiEgressConsent: true },
            retention: { resolvedTicketRetentionDays: 180 },
            general: { timezone: "America/New_York", brandColor: "#1a2b3c" },
          }),
        },
        testEnv,
      );
      expect(granted.status).toBe(200);
      const grantedJson = (await granted.json()) as {
        organization: { name: string };
        settings: {
          ai: {
            aiEnabled: boolean;
            aiEgressConsent: boolean;
            aiEgressConsentAt: number | null;
            aiEgressConsentByUserId: string | null;
          };
          satisfaction: { enabled: boolean; promptText?: string };
          retention: { resolvedTicketRetentionDays: number | null };
          general: { timezone?: string; brandColor?: string };
        };
      };
      expect(grantedJson.organization.name).toBe("Rezolv Enterprise");
      expect(grantedJson.settings.ai.aiEnabled).toBe(true);
      expect(grantedJson.settings.ai.aiEgressConsent).toBe(true);
      expect(typeof grantedJson.settings.ai.aiEgressConsentAt).toBe("number");
      expect(grantedJson.settings.ai.aiEgressConsentByUserId).toBe(ownerSignup.user.id);
      expect(grantedJson.settings.satisfaction).toEqual({
        enabled: true,
        promptText: "How did we do?",
      });
      expect(grantedJson.settings.retention.resolvedTicketRetentionDays).toBe(180);
      expect(grantedJson.settings.general).toMatchObject({
        timezone: "America/New_York",
        brandColor: "#1a2b3c",
      });

      // Turning AI off clears consent; re-enabling without fresh consent fails closed again
      const disableAi = await testApp.request(
        `${BASE_URL}/organization/settings`,
        {
          method: "PATCH",
          headers: authedHeaders(ownerJar),
          body: JSON.stringify({ ai: { aiEnabled: false } }),
        },
        testEnv,
      );
      expect(disableAi.status).toBe(200);

      const reenableWithoutConsent = await testApp.request(
        `${BASE_URL}/organization/settings`,
        {
          method: "PATCH",
          headers: authedHeaders(ownerJar),
          body: JSON.stringify({ ai: { aiEnabled: true } }),
        },
        testEnv,
      );
      expect(reenableWithoutConsent.status).toBe(400);
    });

    it("handles existing-user invitation acceptance, concurrent invite race, resilient forgot-password mail failure, and role-gated encryption endpoint", async () => {
      const testApp = createTestApp({
        sendSystemMail: async () => {
          throw new Error("Simulated transient mail outage");
        },
      });
      const testEnv = makeTestEnv();
      const { jar: ownerJar, body: ownerSignup } = await bootstrapOwner(testApp, testEnv);

      // forgot-password still returns 200 { ok: true } even when sendSystemMail throws inside waitUntil
      const forgotRes = await testApp.request(
        `${BASE_URL}/auth/forgot-password`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ email: "owner@rezolv.help" }),
        },
        testEnv,
      );
      expect(forgotRes.status).toBe(200);
      expect(await forgotRes.json()).toEqual({ ok: true });

      // Concurrent accept-invitation race: exactly one wins (200), loser gets 409 conflict
      const raceInvRes = await testApp.request(
        `${BASE_URL}/organization/invitations`,
        {
          method: "POST",
          headers: authedHeaders(ownerJar),
          body: JSON.stringify({ email: "racer@rezolv.help", role: "agent" }),
        },
        testEnv,
      );
      expect(raceInvRes.status).toBe(201);
      const raceToken = decodeURIComponent(
        new URL(((await raceInvRes.json()) as { inviteUrl: string }).inviteUrl).searchParams.get(
          "token",
        ) ?? "",
      );

      const [r1, r2] = await Promise.all([
        testApp.request(
          `${BASE_URL}/auth/accept-invitation`,
          {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ token: raceToken, name: "Racer A", password: VALID_PASSWORD }),
          },
          testEnv,
        ),
        testApp.request(
          `${BASE_URL}/auth/accept-invitation`,
          {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ token: raceToken, name: "Racer B", password: VALID_PASSWORD }),
          },
          testEnv,
        ),
      ]);
      expect([r1.status, r2.status].sort((a, b) => a - b)).toEqual([200, 409]);

      // Agent cannot access GET /organization/encryption (403)
      const winnerJar = extractCookies(r1.status === 200 ? r1 : r2);
      const agentEnc = await testApp.request(
        `${BASE_URL}/organization/encryption`,
        { headers: { Cookie: winnerJar.cookieHeader } },
        testEnv,
      );
      expect(agentEnc.status).toBe(403);

      // Existing user invited to a second workspace: without password -> 409 account_exists, with password -> 200
      const org2Id = generateId(ID_PREFIXES.organization);
      const now = Date.now();
      await env.DB.batch([
        env.DB.prepare(
          "INSERT INTO organizations (id, name, slug, support_email, next_ticket_number, created_at, updated_at) VALUES (?, 'Org Two', 'org-two', 'help@rezolv.help', 1001, ?, ?)",
        ).bind(org2Id, now, now),
        env.DB.prepare(
          "INSERT INTO organization_memberships (organization_id, user_id, role, disabled_at, created_at) VALUES (?, ?, 'owner', NULL, ?)",
        ).bind(org2Id, ownerSignup.user.id, now),
      ]);
      const switchToOrg2 = await testApp.request(
        `${BASE_URL}/auth/switch-workspace`,
        {
          method: "POST",
          headers: authedHeaders(ownerJar),
          body: JSON.stringify({ organizationId: org2Id }),
        },
        testEnv,
      );
      const org2OwnerJar = extractCookies(switchToOrg2);

      const invExisting = await testApp.request(
        `${BASE_URL}/organization/invitations`,
        {
          method: "POST",
          headers: authedHeaders(org2OwnerJar),
          body: JSON.stringify({ email: "racer@rezolv.help", role: "admin" }),
        },
        testEnv,
      );
      expect(invExisting.status).toBe(201);
      const existingToken = decodeURIComponent(
        new URL(((await invExisting.json()) as { inviteUrl: string }).inviteUrl).searchParams.get(
          "token",
        ) ?? "",
      );

      // Without session (even WITH password supplied in body!) -> 409 account_exists (B1: no password oracle)
      const unauthedWithPwAccept = await testApp.request(
        `${BASE_URL}/auth/accept-invitation`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ token: existingToken, password: VALID_PASSWORD }),
        },
        testEnv,
      );
      expect(unauthedWithPwAccept.status).toBe(409);
      expect(((await unauthedWithPwAccept.json()) as { error: { code: string } }).error.code).toBe(
        ERROR_CODES.ACCOUNT_EXISTS,
      );

      // After signing in as the existing account, accepting with session + CSRF + Origin succeeds (200)
      const signedInAccept = await testApp.request(
        `${BASE_URL}/auth/accept-invitation`,
        {
          method: "POST",
          headers: authedHeaders(winnerJar),
          body: JSON.stringify({ token: existingToken }),
        },
        testEnv,
      );
      expect(signedInAccept.status).toBe(200);
      expect(await signedInAccept.json()).toMatchObject({
        organization: { id: org2Id },
        role: "admin",
      });
    });

    it("enforces Gate #3 fixes: B1 (no invite self re-enable, disabled member invite 409, single pending invite, stale cookie fallback), M13 (30m reset TTL), and M7 (64 KiB streaming 413 + pre-body IP throttle)", async () => {
      const testApp = createTestApp();
      const testEnv = makeTestEnv();
      const { jar: ownerJar, body: ownerSignup } = await bootstrapOwner(testApp, testEnv);

      // 1. M13: password reset token TTL is strictly 30 minutes (1_800_000 ms)
      expect(PASSWORD_RESET_TTL_MS).toBe(30 * 60 * 1_000);
      const forgotRes = await testApp.request(
        `${BASE_URL}/auth/forgot-password`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ email: "owner@rezolv.help" }),
        },
        testEnv,
      );
      expect(forgotRes.status).toBe(200);
      const resetRow = await env.DB.prepare(
        "SELECT id, created_at, expires_at FROM password_reset_tokens WHERE user_id = ? LIMIT 1",
      )
        .bind(ownerSignup.user.id)
        .first<{ id: string; created_at: number; expires_at: number }>();
      expect(resetRow).not.toBeNull();
      expect(resetRow!.expires_at - resetRow!.created_at).toBe(30 * 60 * 1_000);

      // 2. M7: > 64 KiB pre-auth body rejected via streaming cap with 413 payload_too_large
      const oversizedPayload = JSON.stringify({
        email: "owner@rezolv.help",
        password: "x".repeat(70 * 1024),
      });
      const login413 = await testApp.request(
        `${BASE_URL}/auth/login`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json", Origin: APP_ORIGIN },
          body: oversizedPayload,
        },
        testEnv,
      );
      expect(login413.status).toBe(413);
      expect(((await login413.json()) as { error: { code: string } }).error.code).toBe(
        ERROR_CODES.PAYLOAD_TOO_LARGE,
      );

      // M7: IP native rate limit fires BEFORE body parsing on /login and /forgot-password
      const throttledEnv = makeTestEnv({
        AUTH_RATE_LIMIT: createMockRateLimit(false),
        AUTH_STRICT_RATE_LIMIT: createMockRateLimit(false),
      });
      const login429BeforeBody = await testApp.request(
        `${BASE_URL}/auth/login`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json", Origin: APP_ORIGIN },
          body: "{not-even-valid-json",
        },
        throttledEnv,
      );
      expect(login429BeforeBody.status).toBe(429);

      const forgot429BeforeBody = await testApp.request(
        `${BASE_URL}/auth/forgot-password`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: "{not-even-valid-json",
        },
        throttledEnv,
      );
      expect(forgot429BeforeBody.status).toBe(429);

      // 3. B1: Duplicate pending invite rejected with 409 conflict
      const invAgent = await testApp.request(
        `${BASE_URL}/organization/invitations`,
        {
          method: "POST",
          headers: authedHeaders(ownerJar),
          body: JSON.stringify({ email: "agent-b1@rezolv.help", role: "agent" }),
        },
        testEnv,
      );
      expect(invAgent.status).toBe(201);
      const dupInv = await testApp.request(
        `${BASE_URL}/organization/invitations`,
        {
          method: "POST",
          headers: authedHeaders(ownerJar),
          body: JSON.stringify({ email: "AGENT-B1@rezolv.help", role: "agent" }),
        },
        testEnv,
      );
      expect(dupInv.status).toBe(409);

      const agentToken = decodeURIComponent(
        new URL(((await invAgent.json()) as { inviteUrl: string }).inviteUrl).searchParams.get(
          "token",
        ) ?? "",
      );

      // B1: Stale/revoked HttpOnly session cookie does NOT block new-user accept-invitation
      const acceptWithStaleCookie = await testApp.request(
        `${BASE_URL}/auth/accept-invitation`,
        {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Cookie: `${SESSION_COOKIE_HOST}=stale-revoked-session-token; ${CSRF_COOKIE_HOST}=stale-csrf`,
          },
          body: JSON.stringify({
            token: agentToken,
            name: "Agent B1",
            password: VALID_PASSWORD,
          }),
        },
        testEnv,
      );
      expect(acceptWithStaleCookie.status).toBe(200);
      const agentUserId = ((await acceptWithStaleCookie.json()) as { user: { id: string } }).user
        .id;

      // Also give Agent B1 an active membership in a second org so they can stay signed in elsewhere
      const org2Id = generateId(ID_PREFIXES.organization);
      const now = Date.now();
      await env.DB.batch([
        env.DB.prepare(
          "INSERT INTO organizations (id, name, slug, support_email, next_ticket_number, created_at, updated_at) VALUES (?, 'Second Org B1', 'second-org-b1', 'other@rezolv.help', 1001, ?, ?)",
        ).bind(org2Id, now, now),
        env.DB.prepare(
          "INSERT INTO organization_memberships (organization_id, user_id, role, disabled_at, created_at) VALUES (?, ?, 'agent', NULL, ?)",
        ).bind(org2Id, agentUserId, now),
      ]);

      // Plant a pending unaccepted invitation for agent-b1@rezolv.help in primary org BEFORE disabling
      const keyring = createKeyring(testEnv);
      const preDisableRawToken = generateOneTimeToken();
      const preDisableHash = await hashInviteOrResetToken(keyring, "invite", preDisableRawToken);
      await env.DB.prepare(
        `INSERT INTO organization_invitations (id, organization_id, email, role, token_hash, invited_by_user_id, expires_at, accepted_at, created_at)
         VALUES (?, ?, 'agent-b1@rezolv.help', 'admin', ?, ?, ?, NULL, ?)`,
      )
        .bind(
          generateId(ID_PREFIXES.organizationInvitation),
          ownerSignup.organization.id,
          preDisableHash,
          ownerSignup.user.id,
          now + 60_000,
          now,
        )
        .run();

      // Disable Agent B1 in primary org -> MUST purge pending invitations for agent-b1@rezolv.help!
      const disableRes = await testApp.request(
        `${BASE_URL}/organization/members/${agentUserId}`,
        {
          method: "PATCH",
          headers: authedHeaders(ownerJar),
          body: JSON.stringify({ disabled: true }),
        },
        testEnv,
      );
      expect(disableRes.status).toBe(200);

      const pendingAfterDisable = await env.DB.prepare(
        "SELECT COUNT(*) AS cnt FROM organization_invitations WHERE organization_id = ? AND lower(email) = 'agent-b1@rezolv.help' AND accepted_at IS NULL",
      )
        .bind(ownerSignup.organization.id)
        .first<{ cnt: number }>();
      expect(pendingAfterDisable?.cnt).toBe(0);

      // B1 PoC (a): Inviting an already-disabled member MUST return 409 conflict
      const inviteDisabled = await testApp.request(
        `${BASE_URL}/organization/invitations`,
        {
          method: "POST",
          headers: authedHeaders(ownerJar),
          body: JSON.stringify({ email: "agent-b1@rezolv.help", role: "agent" }),
        },
        testEnv,
      );
      expect(inviteDisabled.status).toBe(409);

      // B1 PoC (b): Even if a valid unaccepted invite token existed in D1 for the disabled member,
      // signing in via org2 and calling POST /accept-invitation MUST fail closed (403) and NEVER clear disabled_at!
      const sneakyRawToken = generateOneTimeToken();
      const sneakyHash = await hashInviteOrResetToken(keyring, "invite", sneakyRawToken);
      await env.DB.prepare(
        `INSERT INTO organization_invitations (id, organization_id, email, role, token_hash, invited_by_user_id, expires_at, accepted_at, created_at)
         VALUES (?, ?, 'agent-b1@rezolv.help', 'admin', ?, ?, ?, NULL, ?)`,
      )
        .bind(
          generateId(ID_PREFIXES.organizationInvitation),
          ownerSignup.organization.id,
          sneakyHash,
          ownerSignup.user.id,
          now + 60_000,
          now,
        )
        .run();

      // Agent B1 logs in (succeeds because org2 membership is active)
      const agentOrg2Login = await testApp.request(
        `${BASE_URL}/auth/login`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json", Origin: APP_ORIGIN },
          body: JSON.stringify({ email: "agent-b1@rezolv.help", password: VALID_PASSWORD }),
        },
        testEnv,
      );
      expect(agentOrg2Login.status).toBe(200);
      const agentOrg2Jar = extractCookies(agentOrg2Login);

      const selfReenableAttempt = await testApp.request(
        `${BASE_URL}/auth/accept-invitation`,
        {
          method: "POST",
          headers: authedHeaders(agentOrg2Jar),
          body: JSON.stringify({ token: sneakyRawToken }),
        },
        testEnv,
      );
      expect(selfReenableAttempt.status).toBe(403);

      // Verify disabled_at is STILL non-null and role is STILL agent in D1
      const membershipAfter = await env.DB.prepare(
        "SELECT role, disabled_at FROM organization_memberships WHERE organization_id = ? AND user_id = ?",
      )
        .bind(ownerSignup.organization.id, agentUserId)
        .first<{ role: string; disabled_at: number | null }>();
      expect(membershipAfter?.role).toBe("agent");
      expect(membershipAfter?.disabled_at).not.toBeNull();
    });
  });
});
