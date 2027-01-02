// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
// D1 bills and waits for every row a statement reads. Without table statistics SQLite often prefers an
// index on `organization_id` alone, which reads the whole workspace; `+organization_id` (a unary plus)
// rules that index out. These tests hold everyday requests to a budget in a workspace of some size.
import { env } from "cloudflare:test";
import { beforeAll, describe, expect, it } from "vitest";
import journal from "../../drizzle/migrations/meta/_journal.json";
import type { Env } from "../../src/env";
import { createApp } from "../../src/worker/app";

const migrations = import.meta.glob("../../drizzle/migrations/*.sql", {
  query: "?raw",
  import: "default",
  eager: true,
}) as Record<string, string>;

const ORIGIN = "https://rezolv.help";
const WORKSPACE_SIZE = 2_000;
const ROW_BUDGET = 500;

let rowsRead = 0;
let largest = { rows: 0, sql: "" };
function record(result: D1Result, sql: string): D1Result {
  const rows = result.meta.rows_read ?? 0;
  rowsRead += rows;
  if (rows > largest.rows) largest = { rows, sql: sql.replace(/\s+/g, " ").slice(0, 160) };
  return result;
}

interface Counted {
  readonly raw: D1PreparedStatement;
  readonly sql: string;
}
const counted = new WeakMap<object, Counted>();

/** Counts `rows_read` of every statement, whichever way it is executed. */
function countStatement(raw: D1PreparedStatement, sql: string): D1PreparedStatement {
  const all = async () => record(await raw.all(), sql);
  const statement = {
    bind: (...args: unknown[]) => countStatement(raw.bind(...args), sql),
    all,
    run: all,
    first: async (column?: string) => {
      const row = ((await all()).results[0] ?? null) as Record<string, unknown> | null;
      return column !== undefined && row ? row[column] : row;
    },
    raw: raw.raw.bind(raw),
  } as unknown as D1PreparedStatement;
  counted.set(statement, { raw, sql });
  return statement;
}

const countingDb = new Proxy(env.DB, {
  get(target, prop) {
    if (prop === "prepare") return (sql: string) => countStatement(target.prepare(sql), sql);
    if (prop === "batch") {
      return async (statements: D1PreparedStatement[]) => {
        const known = statements.map((s) => counted.get(s) ?? { raw: s, sql: "" });
        const results = await target.batch(known.map(({ raw }) => raw));
        return results.map((result, i) => record(result, known[i]!.sql));
      };
    }
    const value = Reflect.get(target, prop) as unknown;
    return typeof value === "function" ? value.bind(target) : value;
  },
});

const allowAll = { limit: async () => ({ success: true }) } as unknown as RateLimit;
const testEnv: Env = {
  ...env,
  DB: countingDb,
  AUTH_RATE_LIMIT: allowAll,
  AUTH_STRICT_RATE_LIMIT: allowAll,
  WRITE_RATE_LIMIT: allowAll,
  PUBLIC_RATE_LIMIT: allowAll,
};
const app = createApp();
const cookies = new Map<string, string>();

async function call(method: string, path: string, body?: unknown) {
  const csrf = [...cookies].find(([name]) => /csrf/i.test(name))?.[1] ?? "";
  const res = await app.request(
    `${ORIGIN}/api${path}`,
    {
      method,
      headers: {
        Origin: ORIGIN,
        "Content-Type": "application/json",
        Cookie: [...cookies].map(([name, value]) => `${name}=${value}`).join("; "),
        "X-CSRF-Token": csrf,
      },
      ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
    },
    testEnv,
  );
  for (const line of res.headers.getSetCookie()) {
    const pair = line.split(";")[0]!;
    cookies.set(pair.slice(0, pair.indexOf("=")), pair.slice(pair.indexOf("=") + 1));
  }
  return { status: res.status, body: (await res.json()) as Record<string, { id: string }> };
}

/** Rows read by one request, including what it leaves to `waitUntil`. */
async function measure(run: () => Promise<{ status: number }>) {
  rowsRead = 0;
  largest = { rows: 0, sql: "" };
  const { status } = await run();
  await new Promise((resolve) => setTimeout(resolve, 100));
  return { status, rowsRead, largest };
}

/** Copies one row `WORKSPACE_SIZE` times; `changes` maps a column to an expression over `n.i`. */
async function multiply(table: string, where: string, changes: Record<string, string>) {
  const { results } = await env.DB.prepare(`SELECT name FROM pragma_table_info('${table}')`).all<{
    name: string;
  }>();
  const columns = results.map(({ name }) => name).filter((name) => changes[name] !== "");
  await env.DB.prepare(
    `WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ${WORKSPACE_SIZE})
     INSERT INTO ${table} (${columns.join(", ")})
     SELECT ${columns.map((name) => changes[name] ?? `t.${name}`).join(", ")}
     FROM n, ${table} t WHERE ${where}`,
  ).run();
}

describe("rows read in a workspace with thousands of tickets and customers", () => {
  // Copies keep the ciphertext of their original, which only that row can decrypt: requests below
  // return the originals, and lists ask for a single item.
  const ids = { ticket: "", customer: "", duplicate: "", tag: "" };

  beforeAll(async () => {
    for (const entry of journal.entries) {
      for (const stmt of migrations[`../../drizzle/migrations/${entry.tag}.sql`]!.split(
        "--> statement-breakpoint",
      )
        .map((s) => s.trim())
        .filter(Boolean)) {
        await env.DB.prepare(stmt).run();
      }
    }
    await call("POST", "/auth/signup", {
      name: "Owner",
      email: "owner@rezolv.help",
      password: "Correct-Horse-Battery-Staple-2026!",
      workspaceName: "Rezolv",
    });
    ids.tag = (await call("POST", "/tags", { name: "vip", color: "#336699" })).body.tag!.id;
    const created = await call("POST", "/tickets", {
      subject: "Hello",
      body: "First message",
      customerEmail: "customer@example.com",
      customerName: "Customer",
      tagIds: [ids.tag],
      sendEmail: false,
    });
    expect(created.status).toBe(201);
    ids.ticket = created.body.ticket!.id;
    const ticket = await env.DB.prepare("SELECT customer_id FROM tickets").first<{
      customer_id: string;
    }>();
    ids.customer = ticket!.customer_id;
    await call("POST", `/customers/${ids.customer}/tags`, { name: "vip" });

    const duplicate = { name: "Duplicate", email: "duplicate@example.com" };
    ids.duplicate = (await call("POST", "/customers", duplicate)).body.customer!.id;

    await env.DB.prepare("UPDATE tickets SET sla_state = 'breached'").run();
    const isOriginal = `t.customer_id = '${ids.customer}'`;
    await multiply("customers", `t.id = '${ids.customer}'`, {
      id: "'cus_' || n.i",
      primary_email_blind_idx: "'c' || n.i",
      updated_at: "t.updated_at - n.i",
    });
    await multiply("customer_identities", isOriginal, {
      id: "'idn_' || n.i",
      customer_id: "'cus_' || n.i",
      address_blind_idx: "'i' || n.i",
    });
    await multiply("tickets", isOriginal, {
      id: "'tkt_' || n.i",
      number: "100000 + n.i",
      // One in eight is still active, and like the original unassigned and overdue.
      status: "CASE WHEN n.i % 8 = 0 THEN t.status ELSE 'closed' END",
      customer_id: "'cus_' || n.i",
      updated_at: "t.updated_at - n.i",
      created_at: "t.created_at - n.i",
    });
    await multiply("messages", "true", {
      id: "'msg_' || n.i",
      ticket_id: "'tkt_' || n.i",
      rfc_message_id: "'<' || n.i || '@example.com>'",
    });
    await multiply("ticket_tags", "true", { ticket_id: "'tkt_' || n.i" });
    await multiply("ticket_search_rowid_map", "true", { row_id: "", ticket_id: "'tkt_' || n.i" });
  });

  const requests: Record<string, () => [method: string, path: string, body?: unknown]> = {
    "ticket details": () => ["GET", `/tickets/${ids.ticket}`],
    "search by word": () => ["GET", "/search?q=nonsense"],
    "search by number": () => ["GET", "/search?q=%231001"],
    "search by email": () => ["GET", "/search?q=customer%40example.com"],
    "ticket list": () => ["GET", "/tickets?queue=all&limit=1"],
    "open tickets": () => ["GET", "/tickets?queue=open&limit=1"],
    "my tickets": () => ["GET", "/tickets?queue=mine&limit=1"],
    "unassigned tickets": () => ["GET", "/tickets?queue=unassigned&limit=1"],
    "overdue tickets": () => ["GET", "/tickets?queue=overdue&limit=1"],
    "tickets of a customer": () => ["GET", `/tickets?customerId=${ids.customer}`],
    "customer list": () => ["GET", "/customers?limit=1"],
    "customer list by email": () => ["GET", "/customers?search=customer%40example.com"],
    "customer details": () => ["GET", `/customers/${ids.customer}`],
    notifications: () => ["GET", "/operations/notifications"],
    "new customer": () => ["POST", "/customers", { name: "N", email: "n@example.com" }],
    "new ticket": () => ["POST", "/tickets", { customerId: ids.customer, subject: "S", body: "B" }],
    reply: () => ["POST", `/tickets/${ids.ticket}/messages`, { kind: "message", body: "Hi" }],
    note: () => ["POST", `/tickets/${ids.ticket}/messages`, { kind: "internal_note", body: "Hi" }],
    "status change": () => ["PATCH", `/tickets/${ids.ticket}`, { status: "pending" }],
    "subject change": () => ["PATCH", `/tickets/${ids.ticket}`, { subject: "Other" }],
    snooze: () => ["POST", `/tickets/${ids.ticket}/snooze`, { until: Date.now() + 3_600_000 }],
    "tag removal": () => ["DELETE", `/tickets/${ids.ticket}/tags/${ids.tag}`],
    "tag attachment": () => ["POST", `/tickets/${ids.ticket}/tags`, { tagId: ids.tag }],
    "bulk tag change": () => [
      "POST",
      "/tickets/bulk",
      { ticketIds: ["tkt_1", "tkt_2", "tkt_3"], removeTagId: ids.tag, priority: "high" },
    ],
    "customer merge": () => [
      "POST",
      `/customers/${ids.customer}/merge`,
      { sourceCustomerId: ids.duplicate },
    ],
    "customer export": () => ["GET", `/privacy/customers/${ids.customer}/export`],
    "ticket erasure": () => ["DELETE", "/privacy/tickets/tkt_8"],
    "customer erasure": () => ["DELETE", "/privacy/customers/cus_9"],
  };

  it.each(Object.keys(requests))("%s", async (name) => {
    const result = await measure(() => call(...requests[name]!()));
    expect(result.status).toBeLessThan(300);
    expect(result.rowsRead, JSON.stringify(result)).toBeLessThan(ROW_BUDGET);
  });
});
