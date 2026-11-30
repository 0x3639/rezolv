// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { env, SELF } from "cloudflare:test";
import { getTableConfig } from "drizzle-orm/sqlite-core";
import { beforeAll, describe, expect, it } from "vitest";
import journal from "../../drizzle/migrations/meta/_journal.json";
import { ALL_CRON_QUERIES } from "../../src/db/cron-queries";
import { ALL_SCHEMA_TABLES } from "../../src/db/schema";
import { generateId, ID_PREFIXES, isPrefixedId } from "../../src/shared/ids";
import { SECURITY_HEADERS } from "../../src/shared/security-headers";
import { createApp } from "../../src/worker/app";

const migrationSqlFiles = import.meta.glob("../../drizzle/migrations/*.sql", {
  query: "?raw",
  import: "default",
  eager: true,
}) as Record<string, string>;

function normalizeOnDelete(action: string | undefined): string {
  return (action ?? "no action").toUpperCase();
}

async function applyAllMigrations(db: D1Database): Promise<void> {
  await db.exec("PRAGMA foreign_keys = ON;");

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

function assertCanonicalSecurityHeaders(res: Response): void {
  for (const [headerName, expectedValue] of Object.entries(SECURITY_HEADERS)) {
    expect(res.headers.get(headerName), `Missing or mismatched header ${headerName}`).toBe(
      expectedValue,
    );
  }
  expect(res.headers.get("X-Request-Id")).toBeTruthy();
  expect(res.headers.get("Cache-Control")).toBe("private, no-store");
}

describe("Phase 1 Foundation — D1 Schema, Cron Query Plans, Worker Health & WebCrypto", () => {
  beforeAll(async () => {
    await applyAllMigrations(env.DB);
  });

  it("applies all 46 relational tables + ticket_search_fts cleanly with PRAGMA foreign_keys = ON and 0 foreign_key_check rows", async () => {
    const fkEnabled = await env.DB.prepare("PRAGMA foreign_keys;").first<{
      foreign_keys: number;
    }>();
    expect(fkEnabled?.foreign_keys).toBe(1);

    const fkCheck = await env.DB.prepare("PRAGMA foreign_key_check;").all();
    expect(fkCheck.results).toEqual([]);

    const tablesResult = await env.DB.prepare(
      "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE '_cf_%' AND name NOT LIKE 'ticket_search_fts_%' ORDER BY name;",
    ).all<{ name: string }>();

    const tableNames = tablesResult.results.map((r) => r.name);
    const expectedSchemaTables = Object.values(ALL_SCHEMA_TABLES)
      .map((t) => getTableConfig(t).name)
      .sort();

    expect(expectedSchemaTables).toHaveLength(46);
    expect(tableNames).toEqual([...expectedSchemaTables, "ticket_search_fts"].sort());
  });

  it("enforces system_state singleton, csat_surveys rating CHECK, and independent csat_surveys.customer_id RESTRICT during merge", async () => {
    const now = Date.now();
    await env.DB.batch([
      env.DB.prepare(
        "INSERT INTO organizations (id, name, slug, support_email, next_ticket_number, created_at, updated_at) VALUES (?, ?, ?, ?, 1001, ?, ?)",
      ).bind("org_test1", "Rezolv", "rezolv", "support@rezolv.help", now, now),
      env.DB.prepare(
        "INSERT INTO system_state (id, bootstrapped_at, primary_org_id, deployment_hosts, updated_at) VALUES (1, ?, ?, '[]', ?)",
      ).bind(now, "org_test1", now),
    ]);

    // Singleton CHECK (id = 1) rejects id = 2
    await expect(
      env.DB.prepare(
        "INSERT INTO system_state (id, bootstrapped_at, primary_org_id, deployment_hosts, updated_at) VALUES (2, ?, ?, '[]', ?)",
      )
        .bind(now, "org_test1", now)
        .run(),
    ).rejects.toThrow();

    // Model an actual customer merge: cus_test1 (source) -> cus_test2 (target)
    await env.DB.batch([
      env.DB.prepare(
        "INSERT INTO customers (id, organization_id, name, email, primary_email_blind_idx, enc_key_version, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
      ).bind(
        "cus_test1",
        "org_test1",
        "enc:v1:k1:a:b",
        "enc:v1:k1:a:b",
        "blind_src",
        "k1",
        now,
        now,
      ),
      env.DB.prepare(
        "INSERT INTO customers (id, organization_id, name, email, primary_email_blind_idx, enc_key_version, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
      ).bind(
        "cus_test2",
        "org_test1",
        "enc:v1:k1:c:d",
        "enc:v1:k1:c:d",
        "blind_dst",
        "k1",
        now,
        now,
      ),
      env.DB.prepare(
        "INSERT INTO tickets (id, organization_id, number, customer_id, subject, enc_key_version, created_at, updated_at) VALUES (?, ?, 1001, ?, ?, ?, ?, ?)",
      ).bind("tkt_test1", "org_test1", "cus_test1", "enc:v1:k1:a:b", "k1", now, now),
      env.DB.prepare(
        "INSERT INTO csat_surveys (id, organization_id, ticket_id, customer_id, rating, enc_key_version, sent_at, expires_at, created_at, updated_at) VALUES (?, ?, ?, ?, NULL, ?, ?, ?, ?, ?)",
      ).bind(
        "csat_test1",
        "org_test1",
        "tkt_test1",
        "cus_test1",
        "k1",
        now,
        now + 86_400_000,
        now,
        now,
      ),
    ]);

    // CHECK (rating IN (1, 3, 5)) rejects invalid ratings while permitting NULL and 1/3/5
    await expect(
      env.DB.prepare("UPDATE csat_surveys SET rating = 2 WHERE id = ?").bind("csat_test1").run(),
    ).rejects.toThrow();
    await env.DB.prepare("UPDATE csat_surveys SET rating = 5 WHERE id = ?")
      .bind("csat_test1")
      .run();

    // Step 1: Re-parent ticket to cus_test2 FIRST while leaving csat_surveys on cus_test1
    await env.DB.prepare("UPDATE tickets SET customer_id = ? WHERE id = ?")
      .bind("cus_test2", "tkt_test1")
      .run();

    // Step 2: Deleting cus_test1 MUST STILL FAIL solely because of csat_surveys.customer_id RESTRICT
    await expect(
      env.DB.prepare("DELETE FROM customers WHERE id = ?").bind("cus_test1").run(),
    ).rejects.toThrow(/FOREIGN KEY constraint failed/i);

    // Step 3: Re-parent csat_surveys to cus_test2, then deleting cus_test1 succeeds cleanly
    await env.DB.prepare("UPDATE csat_surveys SET customer_id = ? WHERE id = ?")
      .bind("cus_test2", "csat_test1")
      .run();
    const deleteRes = await env.DB.prepare("DELETE FROM customers WHERE id = ?")
      .bind("cus_test1")
      .run();
    expect(deleteRes.meta.changes).toBe(1);

    // Clean up remaining test rows in valid FK order
    await env.DB.batch([
      env.DB.prepare("DELETE FROM system_state WHERE id = 1"),
      env.DB.prepare("DELETE FROM tickets WHERE id = ?").bind("tkt_test1"),
      env.DB.prepare("DELETE FROM customers WHERE id = ?").bind("cus_test2"),
      env.DB.prepare("DELETE FROM organizations WHERE id = ?").bind("org_test1"),
    ]);

    const fkCheckAfter = await env.DB.prepare("PRAGMA foreign_key_check;").all();
    expect(fkCheckAfter.results).toEqual([]);
  });

  it("matches PRAGMA foreign_key_list 1:1 against src/db/schema.ts for all 46 tables and explicitly verifies RESTRICT FKs", async () => {
    const observedRestrictFks: string[] = [];

    for (const table of Object.values(ALL_SCHEMA_TABLES)) {
      const config = getTableConfig(table);

      const expectedFks = config.foreignKeys
        .map((fk) => {
          const ref = fk.reference();
          const fromCols = ref.columns.map((c) => c.name);
          const toCols = ref.foreignColumns.map((c) => c.name);
          const toTable = getTableConfig(ref.foreignTable).name;
          return {
            from: fromCols.join(","),
            toTable,
            to: toCols.join(","),
            onDelete: normalizeOnDelete(fk.onDelete),
          };
        })
        .sort((a, b) =>
          `${a.from}:${a.toTable}:${a.to}`.localeCompare(`${b.from}:${b.toTable}:${b.to}`),
        );

      const pragmaRows = await env.DB.prepare(`PRAGMA foreign_key_list("${config.name}");`).all<{
        id: number;
        seq: number;
        table: string;
        from: string;
        to: string;
        on_update: string;
        on_delete: string;
      }>();

      const grouped = new Map<
        number,
        { from: string[]; toTable: string; to: string[]; onDelete: string }
      >();
      for (const row of pragmaRows.results) {
        const existing = grouped.get(row.id);
        if (existing) {
          existing.from.push(row.from);
          existing.to.push(row.to);
        } else {
          grouped.set(row.id, {
            from: [row.from],
            toTable: row.table,
            to: [row.to],
            onDelete: normalizeOnDelete(row.on_delete),
          });
        }
      }

      const actualFks = [...grouped.values()]
        .map((g) => ({
          from: g.from.join(","),
          toTable: g.toTable,
          to: g.to.join(","),
          onDelete: g.onDelete,
        }))
        .sort((a, b) =>
          `${a.from}:${a.toTable}:${a.to}`.localeCompare(`${b.from}:${b.toTable}:${b.to}`),
        );

      expect(actualFks, `Foreign key mismatch on table "${config.name}"`).toEqual(expectedFks);

      for (const fk of actualFks) {
        if (fk.onDelete === "RESTRICT") {
          observedRestrictFks.push(`${config.name}.${fk.from}`);
        }
      }
    }

    expect(observedRestrictFks.sort()).toEqual([
      "csat_surveys.customer_id",
      "system_state.primary_org_id",
      "tickets.customer_id",
    ]);
  });

  it("executes EXPLAIN QUERY PLAN on every query in src/db/cron-queries.ts with ZERO SCAN and ZERO USE TEMP B-TREE", async () => {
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
        `Query "${query.name}" did not use expected index "${query.expectedIndex}". Plan: ${planText}`,
      ).toBe(true);
    }
  });

  it("executes child-table FK lookups for DELETE tickets / customers / messages with ZERO table SCAN", async () => {
    const fkCascadeLookups: readonly {
      name: string;
      sql: string;
      param: string;
    }[] = [
      // DELETE tickets(id) child lookups
      {
        name: "messages.ticket_id",
        sql: "SELECT id FROM messages WHERE ticket_id = ?",
        param: "tkt_1",
      },
      {
        name: "attachments.ticket_id",
        sql: "SELECT id FROM attachments WHERE ticket_id = ?",
        param: "tkt_1",
      },
      {
        name: "attachment_upload_intents.ticket_id",
        sql: "SELECT id FROM attachment_upload_intents WHERE ticket_id = ?",
        param: "tkt_1",
      },
      {
        name: "ticket_tags.ticket_id",
        sql: "SELECT tag_id FROM ticket_tags WHERE ticket_id = ?",
        param: "tkt_1",
      },
      {
        name: "ticket_assignments.ticket_id",
        sql: "SELECT id FROM ticket_assignments WHERE ticket_id = ?",
        param: "tkt_1",
      },
      {
        name: "ticket_read_states.ticket_id",
        sql: "SELECT user_id FROM ticket_read_states WHERE ticket_id = ?",
        param: "tkt_1",
      },
      {
        name: "ticket_drafts.ticket_id",
        sql: "SELECT user_id FROM ticket_drafts WHERE ticket_id = ?",
        param: "tkt_1",
      },
      {
        name: "notifications.ticket_id",
        sql: "SELECT id FROM notifications WHERE ticket_id = ?",
        param: "tkt_1",
      },
      {
        name: "csat_surveys.ticket_id",
        sql: "SELECT id FROM csat_surveys WHERE ticket_id = ?",
        param: "tkt_1",
      },
      {
        name: "automation_runs.ticket_id",
        sql: "SELECT id FROM automation_runs WHERE ticket_id = ?",
        param: "tkt_1",
      },
      {
        name: "activity_logs.ticket_id",
        sql: "SELECT id FROM activity_logs WHERE ticket_id = ?",
        param: "tkt_1",
      },
      {
        name: "ticket_search_rowid_map.ticket_id",
        sql: "SELECT row_id FROM ticket_search_rowid_map WHERE ticket_id = ?",
        param: "tkt_1",
      },
      // DELETE customers(id) child lookups
      {
        name: "customer_identities.customer_id",
        sql: "SELECT id FROM customer_identities WHERE customer_id = ?",
        param: "cus_1",
      },
      {
        name: "customer_tags.customer_id",
        sql: "SELECT tag_id FROM customer_tags WHERE customer_id = ?",
        param: "cus_1",
      },
      {
        name: "tickets.customer_id",
        sql: "SELECT id FROM tickets WHERE customer_id = ?",
        param: "cus_1",
      },
      {
        name: "messages.author_customer_id",
        sql: "SELECT id FROM messages WHERE author_customer_id = ? AND author_customer_id IS NOT NULL",
        param: "cus_1",
      },
      {
        name: "csat_surveys.customer_id",
        sql: "SELECT id FROM csat_surveys WHERE customer_id = ?",
        param: "cus_1",
      },
      // Cascaded DELETE messages(id) child lookups
      {
        name: "attachments.message_id",
        sql: "SELECT id FROM attachments WHERE message_id = ? AND message_id IS NOT NULL",
        param: "msg_1",
      },
      {
        name: "inbound_mail_events.message_id",
        sql: "SELECT id FROM inbound_mail_events WHERE message_id = ? AND message_id IS NOT NULL",
        param: "msg_1",
      },
      {
        name: "outbound_mail_jobs.message_id",
        sql: "SELECT id FROM outbound_mail_jobs WHERE message_id = ?",
        param: "msg_1",
      },
      {
        name: "csat_surveys.message_id",
        sql: "SELECT id FROM csat_surveys WHERE message_id = ? AND message_id IS NOT NULL",
        param: "msg_1",
      },
      // Admin DELETE tags(id) & automation_rules(id) child lookups
      {
        name: "ticket_tags.tag_id",
        sql: "SELECT ticket_id FROM ticket_tags WHERE tag_id = ?",
        param: "tag_1",
      },
      {
        name: "customer_tags.tag_id",
        sql: "SELECT customer_id FROM customer_tags WHERE tag_id = ?",
        param: "tag_1",
      },
      {
        name: "automation_runs.rule_id",
        sql: "SELECT id FROM automation_runs WHERE rule_id = ?",
        param: "rul_1",
      },
    ];

    for (const lookup of fkCascadeLookups) {
      const plan = await env.DB.prepare(`EXPLAIN QUERY PLAN ${lookup.sql}`)
        .bind(lookup.param)
        .all<{ detail: string }>();

      const details = plan.results.map((r) => r.detail);
      const planText = details.join(" | ");

      expect(
        details.some((d) => /\bSCAN\b/i.test(d)),
        `Child FK lookup "${lookup.name}" performed a table SCAN! Plan: ${planText}`,
      ).toBe(false);
    }
  });

  it("serves 200 /api/health, 404 unknown routes, and 500 internal errors with canonical security headers & X-Request-Id", async () => {
    // 200 health
    const healthRes = await SELF.fetch("https://rezolv.help/api/health");
    expect(healthRes.status).toBe(200);
    expect(await healthRes.json()).toEqual({ ok: true, service: "rezolv" });
    assertCanonicalSecurityHeaders(healthRes);

    // 404 not found
    const notFoundRes = await SELF.fetch("https://rezolv.help/api/does-not-exist");
    expect(notFoundRes.status).toBe(404);
    const notFoundBody = (await notFoundRes.json()) as {
      error: { code: string; requestId: string };
    };
    expect(notFoundBody.error.code).toBe("not_found");
    expect(notFoundBody.error.requestId).toBe(notFoundRes.headers.get("X-Request-Id"));
    assertCanonicalSecurityHeaders(notFoundRes);

    // 500 internal error (via route registrar on createApp, asserting no error detail leak)
    const testApp = createApp([
      (a) => {
        a.get("/api/_test-internal-error", () => {
          throw new Error("sensitive_internal_failure_details");
        });
      },
    ]);
    const errRes = await testApp.request("https://rezolv.help/api/_test-internal-error", {}, env);
    expect(errRes.status).toBe(500);
    const errBody = (await errRes.json()) as {
      error: { code: string; message: string; requestId: string };
    };
    expect(errBody.error.code).toBe("internal_error");
    expect(errBody.error.message).not.toContain("sensitive_internal_failure_details");
    expect(errBody.error.requestId).toBe(errRes.headers.get("X-Request-Id"));
    assertCanonicalSecurityHeaders(errRes);
  });

  it("supports native crypto.subtle.timingSafeEqual on workerd", () => {
    expect(typeof crypto.subtle.timingSafeEqual).toBe("function");

    const a = new TextEncoder().encode("rezolv-constant-time-secret-32b!");
    const b = new TextEncoder().encode("rezolv-constant-time-secret-32b!");
    const c = new TextEncoder().encode("rezolv-constant-time-secret-32b?");

    expect(crypto.subtle.timingSafeEqual(a, b)).toBe(true);
    expect(crypto.subtle.timingSafeEqual(a, c)).toBe(false);
  });

  it("supports FTS5 ticket_search_fts queries and generates all 36 opaque ID prefixes", async () => {
    const prefixes = Object.values(ID_PREFIXES);
    expect(prefixes).toHaveLength(36);
    for (const prefix of prefixes) {
      const id = generateId(prefix);
      expect(isPrefixedId(id, prefix)).toBe(true);
    }

    await env.DB.prepare(
      "INSERT INTO ticket_search_fts (rowid, organization_id, ticket_id, content) VALUES (1, ?, ?, ?)",
    )
      .bind("org_fts1", "tkt_fts1", "ab23cd45ef67gh23ij45kl67mn")
      .run();

    const hits = await env.DB.prepare(
      "SELECT organization_id, ticket_id FROM ticket_search_fts WHERE ticket_search_fts MATCH ?",
    )
      .bind("ab23cd45ef67gh23ij45kl67mn")
      .all<{ organization_id: string; ticket_id: string }>();

    expect(hits.results).toEqual([{ organization_id: "org_fts1", ticket_id: "tkt_fts1" }]);

    await env.DB.prepare("DELETE FROM ticket_search_fts WHERE rowid = 1").run();
  });
});
