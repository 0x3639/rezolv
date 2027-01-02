// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { env } from "cloudflare:test";
import { beforeAll, describe, expect, it } from "vitest";
import journal from "../../drizzle/migrations/meta/_journal.json";
import {
  createKeyring,
  encodeBase64Url,
  encryptColumns,
  generateApiKey,
  generateCsrfToken,
  generateSessionToken,
  hashApiKey,
  hashCsrfToken,
  hashSessionToken,
} from "../../src/crypto";
import { enableForeignKeys } from "../../src/db/d1-helpers";
import type { Env } from "../../src/env";
import {
  CSRF_COOKIE_HOST,
  requireDualAuth,
  requireSessionAuth,
  SESSION_COOKIE_HOST,
} from "../../src/middleware";
import {
  addCustomerIdentity,
  setPrimaryCustomerIdentity,
  updateCustomer,
} from "../../src/repos/customers";
import { createCustomersRoutes } from "../../src/routes/customers";
import { createOperationsRoutes } from "../../src/routes/operations";
import { createSavedRepliesRoutes } from "../../src/routes/saved-replies";
import { createSearchRoutes } from "../../src/routes/search";
import { createTagsRoutes } from "../../src/routes/tags";
import { createTicketsRoutes } from "../../src/routes/tickets";
import { generateId, ID_PREFIXES } from "../../src/shared/ids";
import type { Principal } from "../../src/shared/types";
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
    const rawSql = migrationSqlFiles[`../../drizzle/migrations/${entry.tag}.sql`]!;
    for (const stmt of rawSql.split("--> statement-breakpoint")) {
      if (stmt.trim().length > 0) {
        await db.prepare(stmt.trim()).run();
      }
    }
  }
}

const app = createApp({
  includeGlobalRegistrars: false,
  registrars: [
    (a) => {
      a.route("/api/customers", createCustomersRoutes(requireSessionAuth));
      a.route("/api/tickets", createTicketsRoutes(requireSessionAuth));
      a.route("/api/tags", createTagsRoutes(requireSessionAuth));
      a.route("/api/saved-replies", createSavedRepliesRoutes(requireSessionAuth));
      a.route("/api/search", createSearchRoutes(requireSessionAuth));
      a.route("/api/operations", createOperationsRoutes());
      a.route("/api/v1/customers", createCustomersRoutes(requireDualAuth));
      a.route("/api/v1/tickets", createTicketsRoutes(requireDualAuth));
    },
  ],
});

const allow = { limit: async () => ({ success: true }) } as unknown as RateLimit;
const silentQueue = {
  send: async () => undefined,
  sendBatch: async () => undefined,
} as unknown as Queue<unknown>;

interface Reply<T> {
  readonly status: number;
  readonly json: T;
}

interface Harness {
  readonly testEnv: Env;
  readonly orgId: string;
  readonly adminId: string;
  readonly inboxId: string;
  readonly otherInboxId: string;
  /** Calls the API as the workspace admin. */
  readonly call: <T = Record<string, unknown>>(
    method: string,
    path: string,
    body?: unknown,
    envOverride?: Env,
  ) => Promise<Reply<T>>;
  /** Calls the API with an API key restricted to `inboxId`. */
  readonly callRestricted: <T = Record<string, unknown>>(
    method: string,
    path: string,
    body?: unknown,
  ) => Promise<Reply<T>>;
}

async function makeHarness(suffix: string, overrides: Partial<Env> = {}): Promise<Harness> {
  const testEnv: Env = {
    ...env,
    APP_URL: ORIGIN,
    APP_ENV: "production",
    SEARCH_ENCRYPTION_MODE: "blind_tokens",
    AUTH_RATE_LIMIT: allow,
    AUTH_STRICT_RATE_LIMIT: allow,
    WRITE_RATE_LIMIT: allow,
    PUBLIC_RATE_LIMIT: allow,
    OUTBOUND_MAIL_QUEUE: silentQueue,
    ...overrides,
  };
  const now = Date.now();
  const orgId = generateId(ID_PREFIXES.organization);
  const adminId = generateId(ID_PREFIXES.user);
  const inboxId = generateId(ID_PREFIXES.inbox);
  const otherInboxId = generateId(ID_PREFIXES.inbox);
  const keyring = createKeyring(testEnv);
  const session = generateSessionToken();
  const csrf = generateCsrfToken();
  const apiKey = generateApiKey();
  const addInbox = (id: string, name: string, isDefault: number) =>
    env.DB.prepare(
      "INSERT INTO inboxes (id, organization_id, name, email_address, provider, is_default, created_at, updated_at) VALUES (?, ?, ?, ?, 'cloudflare', ?, ?, ?)",
    ).bind(id, orgId, name, `${name}-${suffix}@rezolv.help`, isDefault, now, now);

  await env.DB.batch([
    env.DB.prepare(
      "INSERT INTO organizations (id, name, slug, support_email, next_ticket_number, created_at, updated_at) VALUES (?, ?, ?, ?, 1001, ?, ?)",
    ).bind(orgId, `Org ${suffix}`, `org-${suffix}`, `support-${suffix}@rezolv.help`, now, now),
    env.DB.prepare(
      "INSERT INTO users (id, email, name, password_hash, created_at, updated_at) VALUES (?, ?, 'Admin One', 'x', ?, ?)",
    ).bind(adminId, `admin-${suffix}@rezolv.help`, now, now),
    env.DB.prepare(
      "INSERT INTO organization_memberships (organization_id, user_id, role, created_at) VALUES (?, ?, 'admin', ?)",
    ).bind(orgId, adminId, now),
    addInbox(inboxId, "support", 1),
    addInbox(otherInboxId, "billing", 0),
    env.DB.prepare(
      "INSERT INTO sessions (id, user_id, organization_id, token_hash, csrf_token_hash, user_agent, ip_hash, expires_at, last_seen_at, created_at) VALUES (?, ?, ?, ?, ?, 'vitest', NULL, ?, ?, ?)",
    ).bind(
      generateId(ID_PREFIXES.session),
      adminId,
      orgId,
      await hashSessionToken(keyring, session),
      await hashCsrfToken(keyring, csrf),
      now + 3_600_000,
      now,
      now,
    ),
    env.DB.prepare(
      "INSERT INTO api_keys (id, organization_id, name, prefix, key_hash, scopes, inbox_ids, created_by_user_id, created_at, updated_at) VALUES (?, ?, 'Restricted', ?, ?, ?, ?, ?, ?, ?)",
    ).bind(
      generateId(ID_PREFIXES.apiKey),
      orgId,
      apiKey.slice(0, 13),
      await hashApiKey(keyring, apiKey),
      JSON.stringify(["tickets:read", "tickets:write", "customers:read", "customers:write"]),
      JSON.stringify([inboxId]),
      adminId,
      now,
      now,
    ),
  ]);

  const send = async <T>(
    headers: Record<string, string>,
    method: string,
    path: string,
    body: unknown,
    callEnv: Env,
  ): Promise<Reply<T>> => {
    const pending: Promise<unknown>[] = [];
    const ctx = {
      waitUntil: (p: Promise<unknown>) => void pending.push(p),
      passThroughOnException: () => undefined,
    } as unknown as ExecutionContext;
    const res = await app.fetch(
      new Request(`${ORIGIN}${path}`, {
        method,
        headers: { ...headers, "Content-Type": "application/json" },
        ...(body === undefined ? {} : { body: JSON.stringify(body) }),
      }),
      callEnv,
      ctx,
    );
    const json = (await res.json()) as T;
    await Promise.allSettled(pending);
    return { status: res.status, json };
  };

  const sessionHeaders = {
    Cookie: `${SESSION_COOKIE_HOST}=${session}; ${CSRF_COOKIE_HOST}=${csrf}`,
    "X-CSRF-Token": csrf,
    Origin: ORIGIN,
  };
  return {
    testEnv,
    orgId,
    adminId,
    inboxId,
    otherInboxId,
    call: (method, path, body, envOverride) =>
      send(sessionHeaders, method, path, body, envOverride ?? testEnv),
    callRestricted: (method, path, body) =>
      send({ Authorization: `Bearer ${apiKey}` }, method, path, body, testEnv),
  };
}

interface Customer {
  readonly id: string;
  readonly email: string;
  readonly company: string | null;
  readonly phone: string | null;
  readonly notes: string | null;
}

interface Page<T> {
  readonly items: readonly T[];
  readonly nextCursor: string | null;
  readonly hasMore: boolean;
}

async function newCustomer(h: Harness, body: Record<string, unknown>): Promise<Customer> {
  const res = await h.call<{ customer: Customer }>("POST", "/api/customers", body);
  expect(res.status).toBe(201);
  return res.json.customer;
}

async function newTicket(h: Harness, body: Record<string, unknown>): Promise<string> {
  const res = await h.call<{ ticket: { id: string } }>("POST", "/api/tickets", {
    inboxId: h.inboxId,
    subject: "Audit ticket",
    sendEmail: false,
    ...body,
  });
  expect(res.status).toBe(201);
  return res.json.ticket.id;
}

async function searchCustomers(h: Harness, q: string): Promise<string[]> {
  const res = await h.call<Page<Customer>>("GET", `/api/customers?search=${encodeURIComponent(q)}`);
  expect({ q, status: res.status }).toEqual({ q, status: 200 });
  return res.json.items.map((c) => c.id);
}

/** Follows `nextCursor` until the server reports the end of the list. */
async function readAllPages<T>(h: Harness, path: string, limit?: number): Promise<T[]> {
  const items: T[] = [];
  let cursor: string | null = null;
  for (let i = 0; i < 20; i++) {
    const query = new URLSearchParams();
    if (limit) query.set("limit", String(limit));
    if (cursor) query.set("cursor", cursor);
    const res: Reply<Page<T>> = await h.call<Page<T>>("GET", `${path}?${query.toString()}`);
    expect(res.status).toBe(200);
    items.push(...res.json.items);
    cursor = res.json.nextCursor;
    expect(res.json.hasMore).toBe(cursor !== null);
    if (cursor === null) {
      return items;
    }
  }
  throw new Error(`${path} never ended`);
}

async function countRows(sql: string, ...params: readonly string[]): Promise<number> {
  const row = await env.DB.prepare(sql)
    .bind(...params)
    .first<{ cnt: number }>();
  return row!.cnt;
}

describe("Audit: customers, tags, operations", () => {
  beforeAll(async () => {
    await applyAllMigrations(env.DB);
  });

  describe("customer search", () => {
    it("T5 plaintext_fts customer search finds names and phones containing punctuation", async () => {
      const h = await makeHarness("aud-cust-punct", { SEARCH_ENCRYPTION_MODE: "plaintext_fts" });
      const { id } = await newCustomer(h, {
        name: "Mary-Jane O'Brien",
        email: "mj@example.org",
        phone: "+15550199",
      });
      await newCustomer(h, { name: "Mary Smith", email: "ms@example.org" });
      for (const q of ["jane", "Mary-Jane", "O'Brien", "+15550199", "mary-jane o'brien", "bri"]) {
        expect({ q, ids: await searchCustomers(h, q) }).toEqual({ q, ids: [id] });
      }
      expect(await searchCustomers(h, "Mary-Bob")).toEqual([]);
      expect(await searchCustomers(h, "%")).toEqual([]);
    });

    it("T6 customer search matches a company typed exactly when it has a non-ASCII capital", async () => {
      const h = await makeHarness("aud-cust-unicode");
      const { id } = await newCustomer(h, {
        name: "Zoe",
        email: "zoe@example.org",
        company: "École ЗАО Ромашка ΟΔΟΣ İş",
      });
      await newCustomer(h, { name: "No company", email: "none@example.org" });
      for (const q of ["École", "Ромашка", "école", "ÉCOLE", "зао ромашка", "ОМАШ", "ΟΔΟΣ", "İş"]) {
        expect({ q, ids: await searchCustomers(h, q) }).toEqual({ q, ids: [id] });
      }
      expect(await searchCustomers(h, "Ecole")).toEqual([]);
    });

    it("C1 long and adversarial customer searches never fail in the database", async () => {
      const company = `${"Very Long Company Name ".repeat(4)}% _ End`;
      // More distinct cased letters than D1's expression depth limit (100) could fold one by one.
      const manyLetters = Array.from({ length: 200 }, (_, i) =>
        String.fromCodePoint(0x0400 + i),
      ).join("");
      for (const mode of ["blind_tokens", "plaintext_fts"] as const) {
        const h = await makeHarness(`aud-long-${mode}`, { SEARCH_ENCRYPTION_MODE: mode });
        const { id } = await newCustomer(h, { name: "L", email: "long@example.org", company });
        expect(await searchCustomers(h, company.toUpperCase())).toEqual([id]);
        expect(await searchCustomers(h, "x".repeat(300))).toEqual([]);
        expect(await searchCustomers(h, manyLetters)).toEqual([]);
      }
    });
  });

  describe("customer records", () => {
    it("T10 merging keeps the source notes when the target notes are an empty string", async () => {
      const h = await makeHarness("aud-merge-notes");
      const target = await newCustomer(h, { name: "Target", email: "target@example.org" });
      const source = await newCustomer(h, {
        name: "Source",
        email: "source@example.org",
        phone: "+15550199",
        notes: "VIP, call before 5pm",
      });
      // Rows written before blank values were normalised still hold an encrypted "".
      const keyring = createKeyring(h.testEnv);
      const blank = await encryptColumns(
        keyring,
        { organizationId: h.orgId, tableName: "customers", rowId: target.id },
        { phone: "", notes: "" },
      );
      await env.DB.prepare("UPDATE customers SET phone = ?, notes = ? WHERE id = ?")
        .bind(blank.phone, blank.notes, target.id)
        .run();

      const merged = await h.call<{ customer: Customer }>(
        "POST",
        `/api/customers/${target.id}/merge`,
        { sourceCustomerId: source.id },
      );
      expect(merged.status).toBe(200);
      const detail = await h.call<{ customer: Customer }>("GET", `/api/customers/${target.id}`);
      for (const { customer } of [merged.json, detail.json]) {
        expect(customer.notes).toBe("VIP, call before 5pm");
        expect(customer.phone).toBe("+15550199");
      }
    });

    it("C2 blank optional fields are stored as null on create and update", async () => {
      const h = await makeHarness("aud-blank");
      const blank = { company: " ", phone: "", notes: "" };
      const created = await newCustomer(h, { name: "B", email: "b@example.org", ...blank });
      expect(created).toMatchObject({ company: null, phone: null, notes: null });
      const path = `/api/customers/${created.id}`;
      const full = { company: "Acme", phone: "+1", notes: " keep\n spacing " };
      const filled = await h.call<{ customer: Customer }>("PATCH", path, full);
      expect(filled.json.customer).toMatchObject(full);
      expect((await h.call("PATCH", path, { ...blank, unknown: 1 })).status).toBe(400);
      expect((await h.call("PATCH", path, blank)).status).toBe(200);
      const raw = await env.DB.prepare("SELECT company, phone, notes FROM customers WHERE id = ?")
        .bind(created.id)
        .first();
      expect(raw).toEqual({ company: null, phone: null, notes: null });
    });

    it("C3 an email held under a retired key is still refused on create and identity add", async () => {
      const h = await makeHarness("aud-rotate");
      const first = await newCustomer(h, { name: "First", email: "dup@example.org" });
      const old = JSON.parse(h.testEnv.ENCRYPTION_KEYS) as { keys: Record<string, string> };
      const rotated: Env = {
        ...h.testEnv,
        ENCRYPTION_KEYS: JSON.stringify({
          active: "k2",
          keys: { ...old.keys, k2: encodeBase64Url(new Uint8Array(32).fill(9)) },
        }),
      };
      const dup = await h.call<{ error: { code: string; details?: unknown } }>(
        "POST",
        "/api/customers",
        { name: "Second", email: "DUP@example.org" },
        rotated,
      );
      expect(dup.status).toBe(409);
      expect(dup.json.error).toMatchObject({
        code: "identity_in_use",
        details: { ownerCustomerId: first.id },
      });
      const byTicket = await h.call<{ ticket: { customerId: string } }>(
        "POST",
        "/api/tickets",
        { customerEmail: "dup@example.org", subject: "Same person", sendEmail: false },
        rotated,
      );
      expect(byTicket.json.ticket.customerId).toBe(first.id);
      expect(
        await countRows("SELECT COUNT(*) AS cnt FROM customers WHERE organization_id = ?", h.orgId),
      ).toBe(1);
    });

    it("C4 changing the primary address keeps exactly one primary identity", async () => {
      const h = await makeHarness("aud-primary");
      const a = await newCustomer(h, { name: "A", email: "a@example.org", phone: "+1" });
      const b = await newCustomer(h, { name: "B", email: "b@example.org" });
      const path = `/api/customers/${a.id}`;
      const identities = async () => {
        const res = await h.call<{
          customer: Customer;
          identities: { id: string; address: string; isPrimary: boolean }[];
        }>("GET", path);
        expect(res.json.customer.phone).toBe("+1");
        expect(res.json.identities.filter((i) => i.isPrimary).map((i) => i.address)).toEqual([
          res.json.customer.email,
        ]);
        return res.json;
      };

      const added = await h.call<{ identity: { id: string } }>("POST", `${path}/identities`, {
        address: "a2@example.org",
        isPrimary: true,
      });
      expect(added.status).toBe(201);
      expect((await identities()).customer.email).toBe("a2@example.org");

      expect((await h.call("PATCH", path, { email: "a@example.org" })).status).toBe(200);
      expect((await h.call("PATCH", path, { email: "a3@example.org" })).status).toBe(200);
      const now = await identities();
      expect(now.customer.email).toBe("a3@example.org");
      expect(now.identities.map((i) => i.address).sort()).toEqual([
        "a2@example.org",
        "a3@example.org",
        "a@example.org",
      ]);

      const taken = await h.call("PATCH", path, { email: b.email });
      expect(taken.status).toBe(409);
      const same = await h.call("POST", `${path}/identities`, { address: "a@example.org" });
      expect(same.status).toBe(409);
      const secondary = now.identities.find((i) => !i.isPrimary)!;
      const removed = await h.call("DELETE", `${path}/identities/${secondary.id}`);
      expect(removed.status).toBe(200);
      const missing = await h.call("PATCH", `${path}/identities/${secondary.id}/primary`);
      expect(missing.status).toBe(404);
      expect((await identities()).customer.email).toBe("a3@example.org");
    });

    it("C5 customers of another workspace stay invisible on every customer route", async () => {
      const mine = await makeHarness("aud-iso-a");
      const other = await makeHarness("aud-iso-b");
      const victim = await newCustomer(other, { name: "Victim", email: "v@example.org" });
      const own = await newCustomer(mine, { name: "Own", email: "own@example.org" });
      const path = `/api/customers/${victim.id}`;
      for (const [method, url, body] of [
        ["GET", path, undefined],
        ["GET", `${path}/tickets`, undefined],
        ["PATCH", path, { name: "Hacked" }],
        ["POST", `${path}/identities`, { address: "x@example.org" }],
        ["POST", `${path}/merge`, { sourceCustomerId: own.id }],
        ["POST", `/api/customers/${own.id}/merge`, { sourceCustomerId: victim.id }],
      ] as const) {
        expect({ url, status: (await mine.call(method, url, body)).status }).toEqual({
          url,
          status: 404,
        });
      }
      const after = await other.call<{ customer: { name: string }; identities: unknown[] }>(
        "GET",
        path,
      );
      expect(after.json.customer.name).toBe("Victim");
      expect(after.json.identities).toHaveLength(1);
    });

    it("C6 an inbox-restricted API key is told up front that it cannot create a bare customer", async () => {
      const h = await makeHarness("aud-restricted");
      const bare = await h.callRestricted<{ customer?: Customer; error?: { code: string } }>(
        "POST",
        "/api/v1/customers",
        { name: "Orphan", email: "orphan@example.org" },
      );
      // A 201 would be a trap: with no ticket yet the customer is in no inbox, so the same key
      // gets 404 both when reading it and when opening a ticket for it (by id or by email).
      expect(bare.status).toBe(403);
      expect(bare.json.error?.code).toBe("forbidden");

      const ticket = await h.callRestricted<{ ticket: { customerId: string } }>(
        "POST",
        "/api/v1/tickets",
        {
          customerEmail: "orphan@example.org",
          customerName: "Orphan",
          inboxId: h.inboxId,
          subject: "Works",
          sendEmail: false,
        },
      );
      expect(ticket.status).toBe(201);
      const path = `/api/v1/customers/${ticket.json.ticket.customerId}`;
      expect((await h.callRestricted("GET", path)).status).toBe(200);
      expect((await h.callRestricted("PATCH", path, { notes: "ok" })).status).toBe(200);

      // Customers outside the key's inboxes keep answering 404, with or without tickets.
      const bareId = (await newCustomer(h, { name: "Bare", email: "bare@example.org" })).id;
      const hidden = await newCustomer(h, { name: "Hidden", email: "hidden@example.org" });
      await newTicket(h, { customerId: hidden.id, inboxId: h.otherInboxId });
      for (const id of [bareId, hidden.id]) {
        expect((await h.callRestricted("GET", `/api/v1/customers/${id}`)).status).toBe(404);
      }
      const probe = await h.callRestricted<{ error: { code: string; details?: unknown } }>(
        "POST",
        `${path}/identities`,
        { address: "hidden@example.org" },
      );
      expect(probe.status).toBe(409);
      expect(probe.json.error.details).toBeUndefined();
    });
  });

  describe("lists", () => {
    it("T14 GET /tags lets a client reach every tag", async () => {
      const h = await makeHarness("aud-many-tags");
      const names = Array.from({ length: 101 }, (_, i) => `tag-${String(i).padStart(3, "0")}`);
      await env.DB.batch(
        names.map((name) =>
          env.DB.prepare(
            "INSERT INTO tags (id, organization_id, name, color, created_at) VALUES (?, ?, ?, '#696569', 1)",
          ).bind(generateId(ID_PREFIXES.tag), h.orgId, name),
        ),
      );
      const first = await h.call<Page<{ name: string }>>("GET", "/api/tags");
      expect(first.json.items).toHaveLength(100);
      expect(first.json.hasMore).toBe(true);
      for (const limit of [undefined, 7]) {
        const tags = await readAllPages<{ name: string }>(h, "/api/tags", limit);
        expect(tags.map((t) => t.name)).toEqual(names);
      }
      expect((await h.call("GET", "/api/tags?cursor=not-a-cursor")).status).toBe(400);
    });

    it("C7 GET /operations/views and /operations/teams page through everything", async () => {
      const h = await makeHarness("aud-many-views");
      const stmts: D1PreparedStatement[] = [];
      for (let i = 0; i < 101; i++) {
        stmts.push(
          // Equal timestamps make the id the tie-breaker.
          env.DB.prepare(
            "INSERT INTO saved_views (id, organization_id, owner_user_id, name, visibility, filters, created_at, updated_at) VALUES (?, ?, ?, ?, 'personal', '{\"a\":1}', 5, 5)",
          ).bind(generateId(ID_PREFIXES.savedView), h.orgId, h.adminId, `view ${i}`),
          env.DB.prepare(
            "INSERT INTO teams (id, organization_id, name, created_at, updated_at) VALUES (?, ?, ?, 1, 1)",
          ).bind(generateId(ID_PREFIXES.team), h.orgId, `${i % 2 ? "É" : "b"} Team ${i}`),
        );
      }
      await env.DB.batch(stmts);
      for (const limit of [undefined, 9]) {
        const views = await readAllPages<{ name: string; filters: unknown }>(
          h,
          "/api/operations/views",
          limit,
        );
        expect(new Set(views.map((v) => v.name)).size).toBe(101);
        expect(views).toHaveLength(101);
        expect(views[0]!.filters).toEqual({ a: 1 });
        const teams = await readAllPages<{ name: string }>(h, "/api/operations/teams", limit);
        expect(new Set(teams.map((t) => t.name)).size).toBe(101);
        expect(teams).toHaveLength(101);
      }
    });

    it("C8 GET /operations/teams returns all members of every team", async () => {
      const h = await makeHarness("aud-team-members");
      const team = await h.call<{ team: { id: string } }>("POST", "/api/operations/teams", {
        name: "Big",
      });
      const teamId = team.json.team.id;
      // The list used to stop after 500 memberships across the whole workspace.
      await env.DB.batch([
        env.DB.prepare(
          "INSERT INTO users (id, email, name, password_hash, created_at, updated_at) SELECT 'usr_bulk_' || value, 'bulk' || value || '@rezolv.help', 'Bulk ' || value, 'x', 1, 1 FROM json_each(?)",
        ).bind(JSON.stringify(Array.from({ length: 501 }, (_, i) => i))),
        env.DB.prepare(
          "INSERT INTO team_members (organization_id, team_id, user_id, created_at) SELECT ?, ?, id, 1 FROM users WHERE id LIKE 'usr_bulk_%'",
        ).bind(h.orgId, teamId),
      ]);
      const add = (userId: string, id = teamId) =>
        h.call("POST", `/api/operations/teams/${id}/members`, { userId });
      expect((await add(h.adminId)).status).toBe(201);
      expect((await add(h.adminId)).status).toBe(201);
      expect((await add("usr_bulk_1")).status).toBe(400);
      expect((await add(h.adminId, "team_missing")).status).toBe(404);

      const res = await h.call<Page<{ name: string; members: Record<string, unknown>[] }>>(
        "GET",
        "/api/operations/teams",
      );
      expect(res.json.items).toHaveLength(1);
      expect(res.json.items[0]!.members).toHaveLength(502);
      expect(res.json.items[0]!.members.at(-1)).toEqual({
        userId: h.adminId,
        name: "Admin One",
        email: "admin-aud-team-members@rezolv.help",
        createdAt: expect.any(Number),
      });
    });
  });

  describe("deletes and search refresh", () => {
    it("C9 deleting a tag or team that is in use reports success", async () => {
      const h = await makeHarness("aud-delete-used");
      const tag = await h.call<{ tag: { id: string } }>("POST", "/api/tags", { name: "used" });
      const tagId = tag.json.tag.id;
      const ticketId = await newTicket(h, { customerEmail: "c@example.org", tagIds: [tagId] });
      const find = async (q: string) =>
        (await h.call<Page<{ id: string }>>("GET", `/api/search?q=${q}`)).json.items.map(
          (t) => t.id,
        );
      expect(await find("used")).toEqual([ticketId]);

      const renamed = await h.call<{ tag: { name: string; color: string } }>(
        "PATCH",
        `/api/tags/${tagId}`,
        { name: "Renamed" },
      );
      expect(renamed.json.tag).toMatchObject({ name: "renamed", color: "#696569" });
      expect(await find("used")).toEqual([]);
      expect(await find("renamed")).toEqual([ticketId]);

      // D1 counts cascaded child rows in `meta.changes`, which used to turn this into a 404.
      expect((await h.call("DELETE", `/api/tags/${tagId}`)).status).toBe(200);
      expect(await find("renamed")).toEqual([]);
      expect((await h.call("DELETE", `/api/tags/${tagId}`)).status).toBe(404);
      expect((await h.call("PATCH", `/api/tags/${tagId}`, { name: "x" })).status).toBe(404);

      const team = await h.call<{ team: { id: string } }>("POST", "/api/operations/teams", {
        name: "Crew",
      });
      const teamPath = `/api/operations/teams/${team.json.team.id}`;
      await h.call("POST", `${teamPath}/members`, { userId: h.adminId });
      expect((await h.call("DELETE", teamPath)).status).toBe(200);
      expect((await h.call("DELETE", teamPath)).status).toBe(404);
    });

    it("C10 renaming or deleting a tag on more than 20 tickets queues one durable sweep", async () => {
      const h = await makeHarness("aud-tag-sweep");
      const tag = await h.call<{ tag: { id: string } }>("POST", "/api/tags", { name: "wide" });
      const path = `/api/tags/${tag.json.tag.id}`;
      const customer = await newCustomer(h, { name: "W", email: "w@example.org" });
      const source = await newTicket(h, { customerId: customer.id });
      const keyring = createKeyring(h.testEnv);
      const tickets = await Promise.all(
        Array.from({ length: 21 }, async () => {
          const id = generateId(ID_PREFIXES.ticket);
          const row = { organizationId: h.orgId, tableName: "tickets", rowId: id };
          return { id, ...(await encryptColumns(keyring, row, { subject: "Wide" })) };
        }),
      );
      await env.DB.batch([
        env.DB.prepare(
          `INSERT INTO tickets (id, organization_id, number, customer_id, inbox_id, subject, status, priority, enc_key_version, created_at, updated_at)
           SELECT j.value ->> 'id', t.organization_id, 5000 + j.key, t.customer_id, t.inbox_id, j.value ->> 'subject', t.status, t.priority, t.enc_key_version, 1, 1
           FROM json_each(?) j, tickets t WHERE t.id = ?`,
        ).bind(JSON.stringify(tickets), source),
        env.DB.prepare(
          "INSERT INTO ticket_tags (organization_id, ticket_id, tag_id) SELECT ?, value ->> 'id', ? FROM json_each(?)",
        ).bind(h.orgId, tag.json.tag.id, JSON.stringify(tickets)),
      ]);
      const sweeps = () =>
        countRows(
          "SELECT COUNT(*) AS cnt FROM maintenance_tasks WHERE organization_id = ? AND kind = 'search' AND customer_id IS NULL",
          h.orgId,
        );
      await h.call("PATCH", path, { color: "#112233" });
      await h.call("PATCH", path, { name: "WIDE" });
      expect(await sweeps()).toBe(0);
      expect((await h.call("PATCH", path, { name: "wider" })).status).toBe(200);
      expect(await sweeps()).toBe(1);
      expect((await h.call("DELETE", path)).status).toBe(200);
      expect(await sweeps()).toBe(2);
    });
  });

  describe("operations writes", () => {
    it("C11 draft, read-state and view writes only touch tickets and views in scope", async () => {
      const h = await makeHarness("aud-drafts");
      const other = await makeHarness("aud-drafts-b");
      const foreign = await newTicket(other, { customerEmail: "f@example.org" });
      const mine = await newTicket(h, { customerEmail: "m@example.org" });
      for (const [method, path, body] of [
        ["GET", "draft", undefined],
        ["PUT", "draft", { body: "x" }],
        ["DELETE", "draft", undefined],
        ["POST", "read", undefined],
      ] as const) {
        const res = await h.call(method, `/api/operations/tickets/${foreign}/${path}`, body);
        expect({ method, path, status: res.status }).toEqual({ method, path, status: 404 });
      }
      for (const table of ["ticket_drafts", "ticket_read_states"]) {
        expect(
          await countRows(`SELECT COUNT(*) AS cnt FROM ${table} WHERE ticket_id = ?`, foreign),
        ).toBe(0);
      }

      const path = `/api/operations/tickets/${mine}/draft`;
      expect((await h.call("GET", path)).json).toEqual({ draft: null });
      const saved = await h.call<{ draft: { revision: number } }>("PUT", path, { body: "hello" });
      expect(saved.json.draft).toMatchObject({ ticketId: mine, body: "hello", revision: 1 });
      expect((await h.call("GET", path)).json).toEqual(saved.json);
      expect((await h.call("PUT", path, { body: "stale", revision: 0 })).status).toBe(409);
      expect((await h.call("DELETE", path)).json).toEqual({ ok: true, deleted: true });
      expect((await h.call("DELETE", path)).json).toEqual({ ok: true, deleted: false });

      const view = await other.call<{ view: { id: string } }>("POST", "/api/operations/views", {
        name: "Theirs",
        filters: {},
      });
      const viewPath = `/api/operations/views/${view.json.view.id}`;
      expect((await h.call("DELETE", viewPath)).status).toBe(404);
      await env.DB.prepare("UPDATE organization_memberships SET role = 'agent' WHERE user_id = ?")
        .bind(other.adminId)
        .run();
      const shared = generateId(ID_PREFIXES.savedView);
      await env.DB.prepare(
        "INSERT INTO saved_views (id, organization_id, owner_user_id, name, visibility, filters, created_at, updated_at) VALUES (?, ?, ?, 'Boss', 'shared', '{}', 1, 1)",
      )
        .bind(shared, other.orgId, h.adminId)
        .run();
      expect((await other.call("DELETE", `/api/operations/views/${shared}`)).status).toBe(403);
      expect((await other.call("DELETE", viewPath)).status).toBe(200);
    });

    it("C12 saved reply updates keep untouched fields and can clear the category", async () => {
      const h = await makeHarness("aud-replies");
      const created = await h.call<{ savedReply: Record<string, unknown> }>(
        "POST",
        "/api/saved-replies",
        { name: "Hi", content: "Hello", category: "General" },
      );
      const path = `/api/saved-replies/${String(created.json.savedReply.id)}`;
      const patched = await h.call<{ savedReply: Record<string, unknown> }>("PATCH", path, {
        content: "Hello!",
      });
      expect(patched.json.savedReply).toEqual({
        ...created.json.savedReply,
        content: "Hello!",
        updatedAt: expect.any(Number),
      });
      const cleared = await h.call<{ savedReply: Record<string, unknown> }>("PATCH", path, {
        category: null,
      });
      expect(cleared.json.savedReply).toMatchObject({ category: null, content: "Hello!" });
    });

    describe("C13 a customer or identity deleted while it is being changed", () => {
      /** Runs `between` after the repo function has read and before it writes. */
      const racing = (between: () => Promise<unknown>): D1Database => {
        let batches = 0;
        return {
          prepare: (sql: string) => env.DB.prepare(sql),
          batch: async (statements: D1PreparedStatement[]) => {
            batches += 1;
            if (batches === 2) await between();
            return env.DB.batch(statements);
          },
        } as unknown as D1Database;
      };
      const setUp = async (suffix: string) => {
        const h = await makeHarness(suffix);
        const customer = await newCustomer(h, { name: "Jane", email: "jane@example.org" });
        const principal: Principal = {
          authMethod: "session",
          organizationId: h.orgId,
          userId: h.adminId,
          role: "admin",
          scopes: "session_full",
          inboxes: { kind: "all" },
        };
        const keyring = createKeyring(h.testEnv);
        const second = await addCustomerIdentity(
          env.DB,
          keyring,
          h.testEnv,
          principal,
          customer.id,
          { address: "jane@work.example" },
        );
        const remove = (table: "customers" | "customer_identities", id: string) => () =>
          env.DB.prepare(`DELETE FROM ${table} WHERE id = ?`).bind(id).run();
        const primaries = () =>
          env.DB.prepare(
            `SELECT COUNT(*) AS cnt, (SELECT updated_at FROM customers WHERE id = ?1) AS touched
             FROM customer_identities WHERE customer_id = ?1 AND is_primary = 1`,
          )
            .bind(customer.id)
            .first();
        return { h, customer, principal, keyring, second, remove, primaries };
      };

      it.each([false, true])(
        "adding an identity (primary: %s) says the customer is gone",
        async (isPrimary) => {
          const t = await setUp(`aud-race-add-${isPrimary}`);
          const db = racing(t.remove("customers", t.customer.id));
          await expect(
            addCustomerIdentity(db, t.keyring, t.h.testEnv, t.principal, t.customer.id, {
              address: "new@example.org",
              isPrimary,
            }),
          ).rejects.toMatchObject({ code: "not_found" });
        },
      );

      it("editing a customer says the customer is gone", async () => {
        const t = await setUp("aud-race-edit");
        const db = racing(t.remove("customers", t.customer.id));
        await expect(
          updateCustomer(db, t.keyring, t.h.testEnv, t.principal, t.customer.id, { name: "J" }),
        ).rejects.toMatchObject({ code: "not_found" });
      });

      it("promoting a deleted identity keeps the current primary", async () => {
        const t = await setUp("aud-race-promote");
        const before = await t.primaries();
        expect(before).toMatchObject({ cnt: 1 });
        const promote = (db: D1Database) =>
          setPrimaryCustomerIdentity(
            db,
            t.keyring,
            t.h.testEnv,
            t.principal,
            t.customer.id,
            t.second.id,
          );
        await expect(
          promote(racing(t.remove("customer_identities", t.second.id))),
        ).rejects.toMatchObject({ code: "conflict" });
        expect(await t.primaries()).toEqual(before);
      });

      it("changing the email to a deleted identity keeps the current primary", async () => {
        const t = await setUp("aud-race-email");
        const before = await t.primaries();
        await expect(
          updateCustomer(
            racing(t.remove("customer_identities", t.second.id)),
            t.keyring,
            t.h.testEnv,
            t.principal,
            t.customer.id,
            { email: "jane@work.example" },
          ),
        ).rejects.toMatchObject({ code: "conflict" });
        expect(await t.primaries()).toEqual(before);
      });
    });
  });
});
