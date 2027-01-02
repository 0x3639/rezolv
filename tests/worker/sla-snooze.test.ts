// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
// Snoozing and the SLA clock: a snooze only pauses the targets a ticket has (Spec 01 §3.2, §3.4).
import { env } from "cloudflare:test";
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import journal from "../../drizzle/migrations/meta/_journal.json";
import { runScheduledMaintenance } from "../../src/cron/scheduler";
import { createKeyring } from "../../src/crypto";
import { enableForeignKeys } from "../../src/db/client";
import { camelRow, type DbRow } from "../../src/db/rows";
import type { Env } from "../../src/env";
import type { TicketRecord } from "../../src/repos";
import { applyAutomations } from "../../src/services/primitives";
import { createApp } from "../../src/worker/app";

const migrationSqlFiles = import.meta.glob("../../drizzle/migrations/*.sql", {
  query: "?raw",
  import: "default",
  eager: true,
}) as Record<string, string>;
const ORIGIN = "https://rezolv.help";
const MIN = 60_000;
const HOUR = 60 * MIN;
const allow = { limit: async () => ({ success: true }) } as unknown as RateLimit;
let now = Date.UTC(2026, 5, 3, 9, 0, 0);
let counter = 0;

beforeAll(async () => {
  await enableForeignKeys(env.DB);
  for (const entry of journal.entries) {
    for (const sql of migrationSqlFiles[`../../drizzle/migrations/${entry.tag}.sql`]!.split(
      "--> statement-breakpoint",
    )
      .map((s) => s.trim())
      .filter(Boolean)) {
      await env.DB.prepare(sql).run();
    }
  }
});

describe("snoozing and the SLA clock", () => {
  const pending: Promise<unknown>[] = [];
  const ctx = {
    waitUntil: (p: Promise<unknown>) => void pending.push(p),
    passThroughOnException: () => undefined,
    props: {},
  } as unknown as ExecutionContext;
  const testEnv = {
    ...env,
    AUTH_RATE_LIMIT: allow,
    AUTH_STRICT_RATE_LIMIT: allow,
    WRITE_RATE_LIMIT: allow,
    PUBLIC_RATE_LIMIT: allow,
    DEPLOYMENT_MODE: "multi_tenant",
    ALLOW_SIGNUPS: "true",
  } as unknown as Env;
  let app: ReturnType<typeof createApp>;
  let headers: Record<string, string> = {};

  const advance = (ms: number) => {
    now += ms;
    vi.setSystemTime(now);
  };
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const call = async (method: string, path: string, body?: unknown): Promise<any> => {
    advance(1_000);
    const res: Response = await app.request(
      `${ORIGIN}/api${path}`,
      {
        method,
        headers: { Origin: ORIGIN, "Content-Type": "application/json", ...headers },
        ...(body === undefined ? {} : { body: JSON.stringify(body) }),
      },
      testEnv,
      ctx,
    );
    while (pending.length > 0) await Promise.allSettled(pending.splice(0));
    const text = await res.text();
    if (!res.ok) throw new Error(`${method} ${path} ${res.status} ${text}`);
    const jar = res.headers.getSetCookie().map((h) => h.split(";")[0]!);
    if (jar.length > 0) {
      headers = {
        Cookie: jar.join("; "),
        "X-CSRF-Token": jar.find((c) => c.includes("csrf"))!.replace(/^[^=]*=/, ""),
      };
    }
    return text ? JSON.parse(text) : null;
  };
  const tick = async () => {
    advance(5 * MIN);
    await runScheduledMaintenance(testEnv, ctx, {
      nowMs: now,
      fetchFn: async () => new Response("ok"),
    });
    while (pending.length > 0) await Promise.allSettled(pending.splice(0));
  };
  const sla = async (id: string) =>
    (await env.DB.prepare(
      `SELECT sla_policy_id IS NOT NULL AS hasPolicy, sla_state AS state,
              (resolution_due_at - created_at) / 60000 AS dueAfterMin,
              (first_response_due_at - created_at) / 60000 AS firstDueAfterMin
       FROM tickets WHERE id = ?`,
    )
      .bind(id)
      .first())!;
  const newTicket = async () =>
    (
      await call("POST", "/tickets", {
        subject: "S",
        bodyText: "x",
        customerEmail: "c@example.com",
      })
    ).ticket.id as string;
  const alertOnBreach = async () => {
    await call("POST", "/organization/webhooks", {
      kind: "generic",
      url: "https://hooks.example-site.com/x",
      events: ["ticket.sla_breached"],
    });
  };
  const alerts = async (id: string) =>
    (await env.DB.prepare(
      `SELECT COUNT(*) AS n FROM webhook_deliveries
       WHERE event = 'ticket.sla_breached'
         AND organization_id = (SELECT organization_id FROM tickets WHERE id = ?)`,
    )
      .bind(id)
      .first<{ n: number }>())!.n;
  const snooze = (id: string, ms: number) =>
    call("POST", `/tickets/${id}/snooze`, { until: now + ms });

  beforeEach(async () => {
    vi.useFakeTimers({ toFake: ["Date"], now });
    vi.stubGlobal("fetch", async (input: RequestInfo | URL) =>
      String(input instanceof Request ? input.url : input).includes("dns-query")
        ? Response.json({
            Status: 0,
            Answer: [{ name: "x", type: 1, TTL: 60, data: "93.184.216.34" }],
          })
        : new Response("ok"),
    );
    headers = {};
    app = createApp({ sendSystemMail: async () => undefined });
    counter += 1;
    await call("POST", "/auth/signup", {
      name: "O",
      email: `o${counter}@rezolv.help`,
      password: "Correct-Horse-Battery-Staple-2026!",
      workspaceName: `W${counter}`,
      supportEmail: `s${counter}@rezolv.help`,
    });
  });
  afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllGlobals();
  });

  it("snoozing keeps the due dates computed under a policy deleted since", async () => {
    const { policy } = await call("POST", "/sla/policies", { name: "P", resolutionMinutes: 480 });
    const id = await newTicket();
    expect(await sla(id)).toMatchObject({ hasPolicy: 1, dueAfterMin: 480 });
    await call("DELETE", `/sla/policies/${policy.id}`);
    await snooze(id, HOUR);
    expect(await sla(id)).toMatchObject({ hasPolicy: 1, dueAfterMin: 480 });
  });

  it("snoozing does not change the target when the policy was edited since", async () => {
    const { policy } = await call("POST", "/sla/policies", { name: "P", resolutionMinutes: 480 });
    const id = await newTicket();
    await call("PATCH", `/sla/policies/${policy.id}`, { resolutionMinutes: 60 });
    await snooze(id, HOUR);
    expect(await sla(id)).toMatchObject({ dueAfterMin: 480 });
  });

  it("snoozing an old ticket does not put it under a policy created since, and breach it", async () => {
    const id = await newTicket();
    advance(5 * 24 * HOUR);
    await call("POST", "/sla/policies", { name: "P", resolutionMinutes: 60 });
    await snooze(id, HOUR);
    advance(HOUR);
    await tick();
    await tick();
    expect(await sla(id)).toMatchObject({ hasPolicy: 0, state: "none" });
  });

  it("a breach already alerted is not alerted again after a snooze runs out", async () => {
    await alertOnBreach();
    await call("POST", "/sla/policies", { name: "P", resolutionMinutes: 60 });
    const id = await newTicket();
    advance(3 * HOUR);
    await tick();
    await tick();
    expect(await alerts(id)).toBe(1);
    await snooze(id, HOUR);
    advance(HOUR);
    await tick();
    await tick();
    await tick();
    expect(await sla(id)).toMatchObject({ state: "breached" });
    expect(await alerts(id)).toBe(1);
  });

  it("a breach already alerted is not alerted again after the ticket is woken by hand", async () => {
    await alertOnBreach();
    await call("POST", "/sla/policies", { name: "P", resolutionMinutes: 60 });
    const id = await newTicket();
    advance(3 * HOUR);
    await tick();
    await snooze(id, 2 * HOUR);
    advance(HOUR);
    await call("DELETE", `/tickets/${id}/snooze`);
    expect(await sla(id)).toMatchObject({ state: "breached" });
    await tick();
    expect(await alerts(id)).toBe(1);
  });

  it("snoozing again banks the pause so far into the due dates", async () => {
    await call("POST", "/sla/policies", {
      name: "P",
      firstResponseMinutes: 240,
      resolutionMinutes: 480,
    });
    const { ticket } = await call("POST", "/tickets", {
      subject: "S",
      bodyText: "x",
      customerEmail: "c@example.com",
      authorType: "customer",
    });
    await snooze(ticket.id, 2 * HOUR);
    advance(HOUR - 1_000);
    await snooze(ticket.id, 2 * HOUR);
    expect(await sla(ticket.id)).toMatchObject({
      state: "ok",
      firstDueAfterMin: 300,
      dueAfterMin: 540,
    });
  });

  it("an automation's snooze only pauses the targets, too, and keeps the breach notice", async () => {
    await alertOnBreach();
    const { policy } = await call("POST", "/sla/policies", { name: "P", resolutionMinutes: 60 });
    const id = await newTicket();
    advance(3 * HOUR);
    await tick();
    await tick();
    expect(await alerts(id)).toBe(1);
    await call("POST", "/automations", {
      name: "Sleep",
      enabled: true,
      conditions: [],
      actions: [{ type: "snooze_minutes", value: 60 }],
    });
    const row = (await env.DB.prepare("SELECT * FROM tickets WHERE id = ?")
      .bind(id)
      .first<DbRow<TicketRecord>>())!;
    await applyAutomations(env.DB, createKeyring(testEnv), {
      organizationId: row.organization_id,
      eventKey: "test",
      ticket: camelRow(row),
      nowMs: now,
    });
    expect(await sla(id)).toMatchObject({ hasPolicy: 1, state: "ok", dueAfterMin: 60 });
    advance(HOUR);
    await tick();
    await tick();
    await tick();
    expect(await sla(id)).toMatchObject({ state: "breached" });
    expect(await alerts(id)).toBe(1);
    expect(policy.id).toBeTruthy();
  });
});
