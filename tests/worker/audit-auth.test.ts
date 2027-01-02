// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
// Audit area: auth. Every test asserts the CORRECT behaviour and fails on the audited revision.
import { env } from "cloudflare:test";
import { afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";
import journal from "../../drizzle/migrations/meta/_journal.json";
import { clearKeyringCache } from "../../src/crypto";
import { enableForeignKeys } from "../../src/db/client";
import type { Env } from "../../src/env";
import {
  clearNegativeAuthCache,
  CSRF_COOKIE_HOST,
  invalidateDeploymentHostsCache,
  SESSION_COOKIE_HOST,
} from "../../src/middleware";
import { ERROR_CODES } from "../../src/shared/errors";
import { createApp } from "../../src/worker/app";

const migrationSqlFiles = import.meta.glob("../../drizzle/migrations/*.sql", {
  query: "?raw",
  import: "default",
  eager: true,
}) as Record<string, string>;

const APP_ORIGIN = "https://rezolv.help";
const BASE_URL = `${APP_ORIGIN}/api`;
const PASSWORD = "Correct-Horse-Battery-Staple-2026!";

async function applyAllMigrations(db: D1Database): Promise<void> {
  await enableForeignKeys(db);
  for (const entry of journal.entries) {
    const rawSql = migrationSqlFiles[`../../drizzle/migrations/${entry.tag}.sql`];
    if (!rawSql) throw new Error(`Missing migration ${entry.tag}`);
    for (const stmt of rawSql
      .split("--> statement-breakpoint")
      .map((s) => s.trim())
      .filter((s) => s.length > 0)) {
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

const allowAll = { limit: async () => ({ success: true }) } as unknown as RateLimit;

function makeTestEnv(overrides: Partial<Env> = {}): Env {
  return {
    ...env,
    AUTH_RATE_LIMIT: allowAll,
    AUTH_STRICT_RATE_LIMIT: allowAll,
    WRITE_RATE_LIMIT: allowAll,
    PUBLIC_RATE_LIMIT: allowAll,
    ...overrides,
  };
}

interface Jar {
  readonly csrf: string;
  readonly cookie: string;
}

function readJar(res: Response): Jar {
  let session = "";
  let csrf = "";
  for (const header of res.headers.getSetCookie()) {
    const first = header.split(";")[0] ?? "";
    const eq = first.indexOf("=");
    const name = first.slice(0, eq);
    const value = first.slice(eq + 1);
    if (name === SESSION_COOKIE_HOST) session = value;
    if (name === CSRF_COOKIE_HOST) csrf = value;
  }
  return { csrf, cookie: `${SESSION_COOKIE_HOST}=${session}; ${CSRF_COOKIE_HOST}=${csrf}` };
}

const sentMail: { kind: string; text: string }[] = [];
const app = createApp({
  sendSystemMail: async (_env, _d1, message) => {
    sentMail.push({ kind: message.kind, text: message.text });
  },
});

interface CallOptions {
  readonly jar?: Jar;
  readonly bearer?: string;
  readonly body?: unknown;
  readonly env?: Env;
}

async function call(method: string, path: string, options: CallOptions = {}): Promise<Response> {
  const headers: Record<string, string> = { Origin: APP_ORIGIN };
  if (options.body !== undefined) headers["Content-Type"] = "application/json";
  if (options.jar) {
    headers.Cookie = options.jar.cookie;
    headers["X-CSRF-Token"] = options.jar.csrf;
  }
  if (options.bearer) headers.Authorization = `Bearer ${options.bearer}`;
  return app.request(
    `${BASE_URL}${path}`,
    {
      method,
      headers,
      ...(options.body !== undefined ? { body: JSON.stringify(options.body) } : {}),
    },
    options.env ?? makeTestEnv(),
  );
}

async function bootstrap(): Promise<{
  readonly jar: Jar;
  readonly orgId: string;
  readonly userId: string;
  readonly inboxId: string;
}> {
  const res = await call("POST", "/auth/signup", {
    body: {
      name: "Owner Alice",
      email: "owner@rezolv.help",
      password: PASSWORD,
      workspaceName: "Rezolv Support",
    },
  });
  expect(res.status).toBe(201);
  const body = (await res.json()) as {
    user: { id: string };
    organization: { id: string };
    inbox: { id: string };
  };
  return {
    jar: readJar(res),
    orgId: body.organization.id,
    userId: body.user.id,
    inboxId: body.inbox.id,
  };
}

async function invite(ownerJar: Jar, email: string, role: "admin" | "agent"): Promise<string> {
  const res = await call("POST", "/organization/invitations", {
    jar: ownerJar,
    body: { email, role },
  });
  expect(res.status).toBe(201);
  const { inviteUrl } = (await res.json()) as { inviteUrl: string };
  return new URL(inviteUrl).searchParams.get("token") ?? "";
}

async function onboard(
  ownerJar: Jar,
  email: string,
  role: "admin" | "agent",
): Promise<{ readonly userId: string; readonly jar: Jar }> {
  const token = await invite(ownerJar, email, role);
  const res = await call("POST", "/auth/accept-invitation", {
    body: { token, name: email, password: PASSWORD },
  });
  expect(res.status).toBe(200);
  const body = (await res.json()) as { user: { id: string } };
  return { userId: body.user.id, jar: readJar(res) };
}

async function mintApiKey(jar: Jar, body: Record<string, unknown>): Promise<string> {
  const res = await call("POST", "/organization/api-keys", { jar, body });
  expect(res.status).toBe(201);
  return ((await res.json()) as { key: string }).key;
}

/** Runs `afterRead` once, right after the first `.first()` of a statement matching `match`. */
function interleaveAfterRead(
  db: D1Database,
  match: (sql: string) => boolean,
  afterRead: () => Promise<void>,
): D1Database {
  let fired = false;
  return new Proxy(db, {
    get(target, prop) {
      if (prop !== "prepare") {
        const value = Reflect.get(target, prop) as unknown;
        return typeof value === "function" ? value.bind(target) : value;
      }
      return (sql: string) => {
        const stmt = target.prepare(sql);
        if (fired || !match(sql)) return stmt;
        return {
          bind: (...args: unknown[]) => {
            const bound = stmt.bind(...args);
            return {
              first: async () => {
                const row = await bound.first();
                if (!fired) {
                  fired = true;
                  await afterRead();
                }
                return row;
              },
            };
          },
        };
      };
    },
  });
}

/** Fails exactly one `batch()` call, simulating a transient D1 outage. */
function failFirstBatch(db: D1Database): D1Database {
  let failed = false;
  return new Proxy(db, {
    get(target, prop) {
      if (prop === "batch") {
        return async (statements: D1PreparedStatement[]) => {
          if (!failed) {
            failed = true;
            throw new Error("D1_ERROR: Network connection lost.");
          }
          return target.batch(statements);
        };
      }
      const value = Reflect.get(target, prop) as unknown;
      return typeof value === "function" ? value.bind(target) : value;
    },
  });
}

describe("audit: auth, organization and API keys", () => {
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

  it("rejects SLA policy writes on /api/v1 from an API key holding only read scopes", async () => {
    const { jar } = await bootstrap();
    const readOnlyKey = await mintApiKey(jar, { name: "mcp reader", scopes: ["mcp:read"] });

    // Control: the same key is refused by a scope-checked write route.
    const tagRes = await call("POST", "/v1/tags", { bearer: readOnlyKey, body: { name: "x" } });
    expect(tagRes.status).toBe(403);

    const res = await call("POST", "/v1/sla/policies", {
      bearer: readOnlyKey,
      body: {
        name: "Injected",
        priority: "urgent",
        firstResponseMinutes: 5,
        resolutionMinutes: 10,
      },
    });
    expect(res.status).toBe(403);
  });

  it("rejects CSAT settings writes on /api/v1 from an API key holding only read scopes", async () => {
    const { jar } = await bootstrap();
    const readOnlyKey = await mintApiKey(jar, { name: "mcp reader", scopes: ["mcp:read"] });
    const res = await call("PATCH", "/v1/satisfaction/settings", {
      bearer: readOnlyKey,
      body: { enabled: true, question: "Injected by a read-only key" },
    });
    expect(res.status).toBe(403);
  });

  it("returns 403 registration_closed to the loser of a concurrent bootstrap using the same workspace name", async () => {
    const signup = (email: string) =>
      call("POST", "/auth/signup", {
        body: { name: "Owner", email, password: PASSWORD, workspaceName: "Acme" },
      });
    const results = await Promise.all([signup("one@rezolv.help"), signup("two@rezolv.help")]);
    expect(results.map((r) => r.status).sort((a, b) => a - b)).toEqual([201, 403]);
    const loser = results.find((r) => r.status !== 201)!;
    expect(((await loser.json()) as { error: { code: string } }).error.code).toBe(
      ERROR_CODES.REGISTRATION_CLOSED,
    );
  });

  it("does not re-enable a member when a role change overlaps with a disable", async () => {
    const owner = await bootstrap();
    const agent = await onboard(owner.jar, "agent@rezolv.help", "agent");

    let disableStatus = 0;
    const racingDb = interleaveAfterRead(
      env.DB,
      (sql) => sql.includes("SELECT m.user_id, m.role, m.disabled_at, u.email, u.name"),
      async () => {
        const res = await call("PATCH", `/organization/members/${agent.userId}`, {
          jar: owner.jar,
          body: { disabled: true },
        });
        disableStatus = res.status;
      },
    );
    await call("PATCH", `/organization/members/${agent.userId}`, {
      jar: owner.jar,
      body: { role: "admin" },
      env: makeTestEnv({ DB: racingDb }),
    });

    expect(disableStatus).toBe(200);
    const row = await env.DB.prepare(
      "SELECT disabled_at FROM organization_memberships WHERE organization_id = ? AND user_id = ?",
    )
      .bind(owner.orgId, agent.userId)
      .first<{ disabled_at: number | null }>();
    expect(row?.disabled_at).not.toBeNull();
  });

  it("does not re-enable an inbox when a rename overlaps with a disable", async () => {
    const owner = await bootstrap();
    const created = await call("POST", "/organization/inboxes", {
      jar: owner.jar,
      body: { name: "Billing", emailAddress: "billing@rezolv.help" },
    });
    expect(created.status).toBe(201);
    const inboxId = ((await created.json()) as { inbox: { id: string } }).inbox.id;

    let disableStatus = 0;
    const racingDb = interleaveAfterRead(
      env.DB,
      (sql) =>
        sql.includes("SELECT id, organization_id, name, email_address") && sql.includes("LIMIT 1"),
      async () => {
        const res = await call("DELETE", `/organization/inboxes/${inboxId}`, { jar: owner.jar });
        disableStatus = res.status;
      },
    );
    await call("PATCH", `/organization/inboxes/${inboxId}`, {
      jar: owner.jar,
      body: { name: "Billing renamed" },
      env: makeTestEnv({ DB: racingDb }),
    });

    expect(disableStatus).toBe(200);
    const row = await env.DB.prepare("SELECT disabled_at FROM inboxes WHERE id = ?")
      .bind(inboxId)
      .first<{ disabled_at: number | null }>();
    expect(row?.disabled_at).not.toBeNull();
  });

  it("makes a re-enabled inbox the default when the workspace has no other active inbox", async () => {
    const owner = await bootstrap();
    expect(
      (await call("DELETE", `/organization/inboxes/${owner.inboxId}`, { jar: owner.jar })).status,
    ).toBe(200);
    const res = await call("PATCH", `/organization/inboxes/${owner.inboxId}`, {
      jar: owner.jar,
      body: { disabled: false },
    });
    expect(res.status).toBe(200);

    const list = (await (
      await call("GET", "/organization/inboxes", { jar: owner.jar })
    ).json()) as { items: { id: string; isDefault: boolean }[] };
    expect(list.items).toHaveLength(1);
    expect(list.items[0]!.isDefault).toBe(true);
  });

  it("enforces the 25 active inbox quota when re-enabling a disabled inbox", async () => {
    const owner = await bootstrap();
    const now = Date.now();
    // 24 more active inboxes (25 total) plus one disabled.
    await env.DB.batch(
      Array.from({ length: 25 }, (_, i) =>
        env.DB.prepare(
          `INSERT INTO inboxes (id, organization_id, name, email_address, provider, is_default, disabled_at, created_at, updated_at)
           VALUES (?, ?, ?, ?, 'cloudflare', 0, ?, ?, ?)`,
        ).bind(
          `inb_audit_${i}`,
          owner.orgId,
          `Inbox ${i}`,
          `inbox${i}@rezolv.help`,
          i === 24 ? now : null,
          now,
          now,
        ),
      ),
    );
    // Control: creating a 26th active inbox is refused.
    expect(
      (
        await call("POST", "/organization/inboxes", {
          jar: owner.jar,
          body: { name: "Extra", emailAddress: "extra@rezolv.help" },
        })
      ).status,
    ).toBe(403);

    const res = await call("PATCH", "/organization/inboxes/inb_audit_24", {
      jar: owner.jar,
      body: { disabled: false },
    });
    expect(res.status).toBe(403);
  });

  it("keeps an invitation redeemable when account creation fails transiently", async () => {
    const owner = await bootstrap();
    const token = await invite(owner.jar, "new@rezolv.help", "agent");
    const body = { token, name: "New Agent", password: PASSWORD };

    const first = await call("POST", "/auth/accept-invitation", {
      body,
      env: makeTestEnv({ DB: failFirstBatch(env.DB) }),
    });
    expect(first.status).toBe(500);

    const retry = await call("POST", "/auth/accept-invitation", { body });
    expect(retry.status).toBe(200);
  });

  it("keeps a password reset token redeemable when the password update fails transiently", async () => {
    await bootstrap();
    sentMail.length = 0;
    await call("POST", "/auth/forgot-password", { body: { email: "owner@rezolv.help" } });
    const link = /https:\S+/.exec(sentMail.find((m) => m.kind === "password_reset")!.text)![0];
    const body = {
      token: new URL(link).searchParams.get("token"),
      password: "Another-Strong-Password-2026!",
    };
    const first = await call("POST", "/auth/reset-password", {
      body,
      env: makeTestEnv({ DB: failFirstBatch(env.DB) }),
    });
    expect(first.status).toBe(500);

    const retry = await call("POST", "/auth/reset-password", { body });
    expect(retry.status).toBe(200);
  });

  it("creates at most one pending invitation per email under concurrent requests", async () => {
    const owner = await bootstrap();
    const create = () =>
      call("POST", "/organization/invitations", {
        jar: owner.jar,
        body: { email: "dup@rezolv.help", role: "agent" },
      });
    const results = await Promise.all([create(), create()]);
    expect(results.map((r) => r.status).sort((a, b) => a - b)).toEqual([201, 409]);
  });

  it("lists (or offers a cursor to) every active API key so old keys stay revocable", async () => {
    const owner = await bootstrap();
    const oldKey = await mintApiKey(owner.jar, { name: "oldest", scopes: ["tickets:read"] });
    const oldest = await env.DB.prepare("SELECT id FROM api_keys LIMIT 1").first<{ id: string }>();
    const now = Date.now();
    // 100 newer keys, all already revoked.
    await env.DB.batch(
      Array.from({ length: 100 }, (_, i) =>
        env.DB.prepare(
          `INSERT INTO api_keys (id, organization_id, name, prefix, key_hash, scopes, inbox_ids, created_by_user_id, last_used_at, expires_at, revoked_at, created_at, updated_at)
           VALUES (?, ?, ?, 'rzv_live_xxxx', ?, '["tickets:read"]', NULL, ?, NULL, NULL, ?, ?, ?)`,
        ).bind(
          `apk_audit_${i}`,
          owner.orgId,
          `k${i}`,
          `h${i}`,
          owner.userId,
          now,
          now + 1 + i,
          now,
        ),
      ),
    );
    // The old key is still live.
    expect((await call("GET", "/v1/tickets", { bearer: oldKey })).status).toBe(200);

    const listed: string[] = [];
    let cursor: string | null = null;
    do {
      const query = new URLSearchParams({ limit: "100", ...(cursor ? { cursor } : {}) });
      const res = await call("GET", `/organization/api-keys?${query}`, { jar: owner.jar });
      expect(res.status).toBe(200);
      const page = (await res.json()) as { items: { id: string }[]; nextCursor: string | null };
      listed.push(...page.items.map((k) => k.id));
      cursor = page.nextCursor;
    } while (cursor !== null && listed.length < 500);
    expect(listed).toContain(oldest!.id);
    expect(new Set(listed).size).toBe(listed.length);
  });

  it("keeps the CSAT delay when satisfaction is toggled through organization settings", async () => {
    const owner = await bootstrap();
    expect(
      (
        await call("PATCH", "/satisfaction/settings", {
          jar: owner.jar,
          body: { enabled: true, delayMinutes: 60, question: "How did we do?" },
        })
      ).status,
    ).toBe(200);
    expect(
      (
        await call("PATCH", "/organization/settings", {
          jar: owner.jar,
          body: { satisfaction: { enabled: false } },
        })
      ).status,
    ).toBe(200);

    const after = (await (
      await call("GET", "/satisfaction/settings", { jar: owner.jar })
    ).json()) as Record<string, unknown>;
    expect(after).toMatchObject({ enabled: false, delayMinutes: 60, question: "How did we do?" });
  });

  it("accepts a member's API key immediately after the member is re-enabled", async () => {
    const owner = await bootstrap();
    const admin = await onboard(owner.jar, "admin@rezolv.help", "admin");
    const key = await mintApiKey(admin.jar, { name: "admin key", scopes: ["tickets:read"] });
    const setDisabled = async (disabled: boolean) =>
      (
        await call("PATCH", `/organization/members/${admin.userId}`, {
          jar: owner.jar,
          body: { disabled },
        })
      ).status;

    expect(await setDisabled(true)).toBe(200);
    expect((await call("GET", "/v1/tickets", { bearer: key })).status).toBe(401);
    expect(await setDisabled(false)).toBe(200);
    expect((await call("GET", "/v1/tickets", { bearer: key })).status).toBe(200);
  });

  it("changes neither password nor workspace for a session revoked during the request", async () => {
    const owner = await bootstrap();
    const state = () =>
      env.DB.prepare(
        `SELECT password_hash AS hash,
           (SELECT COUNT(*) FROM sessions) AS sessions,
           (SELECT COUNT(*) FROM activity_logs
            WHERE event_type IN ('auth.password_changed', 'auth.workspace_switched')) AS logged
         FROM users WHERE id = ?`,
      )
        .bind(owner.userId)
        .first<{ hash: string; sessions: number; logged: number }>();
    const before = await state();
    const sessions = await env.DB.prepare("SELECT * FROM sessions").all<Record<string, unknown>>();
    const revoke = async () => void (await env.DB.prepare("DELETE FROM sessions").run());

    const changed = await call("POST", "/auth/change-password", {
      jar: owner.jar,
      body: { currentPassword: PASSWORD, newPassword: "Another-Correct-Horse-2026!" },
      env: makeTestEnv({
        DB: interleaveAfterRead(env.DB, (sql) => sql.startsWith("SELECT password_hash"), revoke),
      }),
    });
    expect(changed.status).toBe(401);
    expect(changed.headers.getSetCookie()).toEqual([]);
    expect(await state()).toEqual({ ...before, sessions: 0 });

    const [row] = sessions.results;
    await env.DB.prepare(
      `INSERT INTO sessions (${Object.keys(row!).join(", ")})
       VALUES (${Object.keys(row!)
         .map(() => "?")
         .join(", ")})`,
    )
      .bind(...Object.values(row!))
      .run();
    const switched = await call("POST", "/auth/switch-workspace", {
      jar: owner.jar,
      body: { organizationId: owner.orgId },
      env: makeTestEnv({
        DB: interleaveAfterRead(
          env.DB,
          (sql) => sql.includes("m.organization_id = ? LIMIT 1"),
          revoke,
        ),
      }),
    });
    expect(switched.status).toBe(401);
    expect(await state()).toEqual({ ...before, sessions: 0 });
  });
});
