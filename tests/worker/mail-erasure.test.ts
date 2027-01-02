// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
// Inbound mail, erasure and key rotation: what must hold when work stops halfway.
import { env } from "cloudflare:test";
import { beforeAll, describe, expect, it } from "vitest";
import journal from "../../drizzle/migrations/meta/_journal.json";
import { rotateEncryptedFields } from "../../src/cron";
import {
  computeBlindIndex,
  createKeyring,
  deriveR2SsecKey,
  encodeBase64Url,
  encryptField,
  type Keyring,
} from "../../src/crypto";
import { enableForeignKeys } from "../../src/db/d1-helpers";
import { handleInboundEmail, processInboundMailEvent } from "../../src/mail";
import {
  eraseCustomer,
  eraseTicket,
  processErasureMaintenanceTask,
  type ErasureMaintenanceTaskRow,
} from "../../src/services/privacy";
import { generateId, ID_PREFIXES } from "../../src/shared/ids";
import type { Principal } from "../../src/shared/types";

const migrationSqlFiles = import.meta.glob("../../drizzle/migrations/*.sql", {
  query: "?raw",
  import: "default",
  eager: true,
}) as Record<string, string>;

const AUTH_SECRET = encodeBase64Url(new Uint8Array(32).fill(0x41));
const K1 = encodeBase64Url(new Uint8Array(32).fill(0x11));
const K2 = encodeBase64Url(new Uint8Array(32).fill(0x22));
const k1 = createKeyring({
  AUTH_SECRET,
  ENCRYPTION_KEYS: JSON.stringify({ active: "k1", keys: { k1: K1 } }),
});
const k1k2 = createKeyring({
  AUTH_SECRET,
  ENCRYPTION_KEYS: JSON.stringify({ active: "k2", keys: { k1: K1, k2: K2 } }),
});
const NO_QUEUE = { MAINTENANCE_QUEUE: undefined };

interface Org {
  readonly orgId: string;
  readonly userId: string;
  readonly inboxId: string;
  readonly inbox: string;
}
let seq = 0;

async function seedOrg(): Promise<Org> {
  seq += 1;
  const s = `rev${seq}`;
  const orgId = generateId(ID_PREFIXES.organization);
  const userId = generateId(ID_PREFIXES.user);
  const inboxId = generateId(ID_PREFIXES.inbox);
  const inbox = `inbox-${s}@rezolv.help`;
  await env.DB.batch([
    env.DB.prepare(
      "INSERT INTO organizations (id, name, slug, support_email, next_ticket_number, created_at, updated_at) VALUES (?, ?, ?, ?, 1001, 1, 1)",
    ).bind(orgId, s, s, `support-${s}@rezolv.help`),
    env.DB.prepare(
      "INSERT INTO users (id, email, name, password_hash, created_at, updated_at) VALUES (?, ?, 'Owner', 'x', 1, 1)",
    ).bind(userId, `owner-${s}@rezolv.help`),
    env.DB.prepare(
      "INSERT INTO organization_memberships (organization_id, user_id, role, created_at) VALUES (?, ?, 'owner', 1)",
    ).bind(orgId, userId),
    env.DB.prepare(
      "INSERT INTO inboxes (id, organization_id, name, email_address, provider, is_default, created_at, updated_at) VALUES (?, ?, 'Support', ?, 'cloudflare', 1, 1, 1)",
    ).bind(inboxId, orgId, inbox),
  ]);
  return { orgId, userId, inboxId, inbox };
}

const principalOf = (org: Org): Principal => ({
  authMethod: "session",
  organizationId: org.orgId,
  userId: org.userId,
  role: "owner",
  scopes: "session_full",
  inboxes: { kind: "all" },
});

async function seedCustomer(k: Keyring, org: Org, email: string): Promise<string> {
  const id = generateId(ID_PREFIXES.customer);
  const aad = { organizationId: org.orgId, tableName: "customers", rowId: id } as const;
  await env.DB.prepare(
    `INSERT INTO customers (id, organization_id, name, email, primary_email_blind_idx, enc_key_version, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, 1, 1)`,
  )
    .bind(
      id,
      org.orgId,
      await encryptField(k, { ...aad, columnName: "name" }, "Name"),
      await encryptField(k, { ...aad, columnName: "email" }, email),
      await computeBlindIndex(k, {
        organizationId: org.orgId,
        tableName: "customers",
        columnName: "email",
        value: email,
      }),
      k.activeKeyId,
    )
    .run();
  return id;
}

async function seedEvent(
  org: Org,
  raw: string,
  envelopeFrom: string,
  opts: {
    readonly status?: string;
    readonly terminal?: string;
    readonly leaseUntil?: number;
    readonly id?: string;
    readonly createdAt?: number;
  } = {},
): Promise<{ readonly id: string; readonly key: string }> {
  const id = opts.id ?? generateId(ID_PREFIXES.inboundMailEvent);
  const key = `_mail-staging/${id}.eml`;
  const createdAt = opts.createdAt ?? Date.now();
  await env.ATTACHMENTS.put(key, raw);
  await env.DB.prepare(
    `INSERT INTO inbound_mail_events (id, inbox_id, organization_id, staging_object_key, envelope_from, envelope_to, status, terminal_reason, lease_until, next_attempt_at, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)`,
  )
    .bind(
      id,
      org.inboxId,
      org.orgId,
      key,
      envelopeFrom,
      org.inbox,
      opts.status ?? "staged",
      opts.terminal ?? null,
      opts.leaseUntil ?? 0,
      createdAt,
      createdAt,
    )
    .run();
  return { id, key };
}

function mime(org: Org, from: string, attachments = 0, extra: readonly string[] = []): string {
  const files = Array.from(
    { length: attachments },
    (_, i) =>
      `--b\r\nContent-Type: text/plain; name="f${i}.txt"\r\nContent-Disposition: attachment; filename="f${i}.txt"\r\n\r\nfile ${i}\r\n`,
  );
  return [
    `From: ${from}`,
    `To: ${org.inbox}`,
    "Subject: Private matter",
    `Message-ID: <${crypto.randomUUID()}@external-mail.org>`,
    ...extra,
    "MIME-Version: 1.0",
    'Content-Type: multipart/mixed; boundary="b"',
    "",
    `--b\r\nContent-Type: text/plain\r\n\r\nprivate text\r\n${files.join("")}--b--\r\n`,
  ].join("\r\n");
}

function workerEnv(bucket: R2Bucket = env.ATTACHMENTS) {
  const queue = { send: async () => undefined, sendBatch: async () => undefined };
  return { ...env, ATTACHMENTS: bucket, INBOUND_MAIL_QUEUE: queue } as never;
}

const process = (k: Keyring, id: string, nowMs = Date.now(), bucket?: R2Bucket) =>
  processInboundMailEvent(workerEnv(bucket), env.DB, k, id, { nowMs, selfHosts: [] });

async function count(sql: string, ...params: unknown[]): Promise<number> {
  const row = await env.DB.prepare(`SELECT COUNT(*) AS n ${sql}`)
    .bind(...params)
    .first<{ n: number }>();
  return row!.n;
}

describe("inbound mail, erasure and key rotation halfway through", () => {
  beforeAll(async () => {
    await enableForeignKeys(env.DB);
    for (const entry of journal.entries) {
      const sql = migrationSqlFiles[`../../drizzle/migrations/${entry.tag}.sql`]!;
      for (const stmt of sql.split("--> statement-breakpoint")) {
        if (stmt.trim()) {
          await env.DB.prepare(stmt.trim()).run();
        }
      }
    }
  });

  it("a ticket erased while its mail still has attachments to store does not come back", async () => {
    const org = await seedOrg();
    const mail = await seedEvent(org, mime(org, "a@example.com", 7), "a@example.com");
    const first = await process(k1, mail.id);
    expect(first.outcome).toBe("chunk_paused");
    await eraseTicket(env.DB, env.ATTACHMENTS, principalOf(org), first.ticketId!);
    expect(await count("FROM tickets WHERE organization_id = ?", org.orgId)).toBe(0);

    await process(k1, mail.id, Date.now() + 1_000);
    expect(await count("FROM tickets WHERE organization_id = ?", org.orgId)).toBe(0);
  });

  it("an erased customer does not come back from mail whose worker crashed", async () => {
    const org = await seedOrg();
    const from = "crashed@example.com";
    const customerId = await seedCustomer(k1, org, from);
    const mail = await seedEvent(org, mime(org, from), from, {
      status: "processing",
      leaseUntil: Date.now() - 60_000,
    });
    const res = await eraseCustomer(
      env.DB,
      env.ATTACHMENTS,
      NO_QUEUE,
      principalOf(org),
      customerId,
      {
        keyring: k1,
      },
    );
    expect(res.status).toBe("completed");
    await process(k1, mail.id, Date.now() + 1_000);
    expect(await count("FROM customers WHERE organization_id = ?", org.orgId)).toBe(0);
  });

  it("erasing a customer waits for their mail that a worker is storing right now", async () => {
    const org = await seedOrg();
    const from = "busy@example.com";
    const customerId = await seedCustomer(k1, org, from);
    const now = Date.now();
    const mail = await seedEvent(org, mime(org, from), from, {
      status: "processing",
      leaseUntil: now + 30_000,
    });
    const ctx = { keyring: k1, nowMs: now };
    const scheduled = await eraseCustomer(
      env.DB,
      env.ATTACHMENTS,
      NO_QUEUE,
      principalOf(org),
      customerId,
      ctx,
    );
    expect(scheduled.status).toBe("scheduled");
    expect((await process(k1, mail.id, now + 60_000)).outcome).toBe("completed");

    const task = await env.DB.prepare(
      "SELECT * FROM maintenance_tasks WHERE organization_id = ? AND kind = 'erasure'",
    )
      .bind(org.orgId)
      .first<ErasureMaintenanceTaskRow>();
    for (let slice = 0; slice < 2; slice++) {
      await processErasureMaintenanceTask(env.DB, env.ATTACHMENTS, task!, now + 90_000, {
        keyring: k1,
      });
    }
    expect(await count("FROM customers WHERE organization_id = ?", org.orgId)).toBe(0);
    expect(await count("FROM tickets WHERE organization_id = ?", org.orgId)).toBe(0);
  });

  describe("raw mail that names an erased customer in other ways than its envelope", () => {
    const erase = (org: Org, customerId: string, nowMs = Date.now(), k = k1) =>
      eraseCustomer(env.DB, env.ATTACHMENTS, NO_QUEUE, principalOf(org), customerId, {
        keyring: k,
        nowMs,
      });
    const loadErasure = (org: Org) =>
      env.DB.prepare(
        "SELECT * FROM maintenance_tasks WHERE organization_id = ? AND kind = 'erasure'",
      )
        .bind(org.orgId)
        .first<ErasureMaintenanceTaskRow & { status: string }>();
    const isStored = async (mail: { id: string; key: string }) => ({
      row: (await count("FROM inbound_mail_events WHERE id = ?", mail.id)) > 0,
      raw: (await env.ATTACHMENTS.head(mail.key)) !== null,
    });
    const GONE = { row: false, raw: false };
    const KEPT = { row: true, raw: true };

    it("suppressed automatic replies and bounces are erased", async () => {
      const org = await seedOrg();
      const customerId = await seedCustomer(k1, org, "away@example.com");
      const reply = await seedEvent(
        org,
        mime(org, "away@example.com", 0, ["Auto-Submitted: auto-replied"]),
        "away@example.com",
      );
      const bounce = await seedEvent(org, mime(org, "mailer-daemon@mx.example.net"), "");
      for (const mail of [reply, bounce]) {
        expect((await process(k1, mail.id)).outcome).toBe("suppressed");
        expect(await isStored(mail)).toEqual(KEPT);
      }
      const other = await seedOrg();
      const elsewhere = await seedEvent(other, mime(other, "x@example.com"), "", {
        status: "suppressed",
      });

      expect((await erase(org, customerId)).status).toBe("completed");
      expect([await isStored(reply), await isStored(bounce)]).toEqual([GONE, GONE]);
      expect(await isStored(elsewhere)).toEqual(KEPT);
    });

    it("failed mail sent through a bounce address is found by its headers", async () => {
      const org = await seedOrg();
      const customerId = await seedCustomer(k1k2, org, "shop@example.com");
      const failed = { status: "failed", terminal: "max_retries_exhausted" };
      const bounceAddress = "bounce-123@lists.example.net";
      const byFrom = await seedEvent(
        org,
        mime(org, "Shop <SHOP@example.com>"),
        bounceAddress,
        failed,
      );
      const byReplyTo = await seedEvent(
        org,
        mime(org, "forms@example.net", 0, ["Reply-To: shop@example.com"]),
        bounceAddress,
        failed,
      );
      // Encrypted in R2 under a key that has been rotated out since.
      const encrypted = await seedEvent(org, "", bounceAddress, failed);
      const ssecKey = (await deriveR2SsecKey(k1, "k1", org.orgId)).buffer as ArrayBuffer;
      await env.ATTACHMENTS.put(encrypted.key, mime(org, "shop@example.com", 3), { ssecKey });
      const somebodyElse = await seedEvent(
        org,
        mime(org, "other@example.com", 0, ["X-Note: shop@example.com"]),
        bounceAddress,
        failed,
      );
      const lost = await seedEvent(org, "", bounceAddress, failed);
      await env.ATTACHMENTS.delete(lost.key);

      expect((await erase(org, customerId, Date.now(), k1k2)).status).toBe("completed");
      expect([await isStored(byFrom), await isStored(byReplyTo)]).toEqual([GONE, GONE]);
      expect(await count("FROM inbound_mail_events WHERE id = ?", encrypted.id)).toBe(0);
      const objects = await env.ATTACHMENTS.list({ prefix: encrypted.key });
      expect(objects.objects).toEqual([]);
      expect(await isStored(somebodyElse)).toEqual(KEPT);
      expect(await isStored(lost)).toEqual({ row: true, raw: false });
    });

    it("the erasure waits for such mail while a worker is storing it", async () => {
      const org = await seedOrg();
      const customerId = await seedCustomer(k1, org, "slow@example.com");
      const now = Date.now();
      const mail = await seedEvent(org, mime(org, "slow@example.com"), "bounce@example.net", {
        status: "processing",
        leaseUntil: now + 30_000,
      });
      expect((await erase(org, customerId, now)).status).toBe("scheduled");
      expect(await isStored(mail)).toEqual(KEPT);

      const task = (await loadErasure(org))!;
      const opts = { keyring: k1 };
      await processErasureMaintenanceTask(env.DB, env.ATTACHMENTS, task, now + 60_000, opts);
      expect(await isStored(mail)).toEqual(GONE);
      expect((await loadErasure(org))!.status).toBe("completed");
    });

    it("the erasure waits for mail that is still on its way to R2", async () => {
      const org = await seedOrg();
      const customerId = await seedCustomer(k1, org, "new@example.com");
      const now = Date.now();
      const arriving = { status: "processing", leaseUntil: now + 30_000 };
      const mail = await seedEvent(org, "", "bounce@example.net", arriving);
      const neverStored = await seedEvent(org, "", "bounce@example.net", arriving);
      await env.ATTACHMENTS.delete([mail.key, neverStored.key]);
      expect((await erase(org, customerId, now)).status).toBe("scheduled");

      await env.ATTACHMENTS.put(mail.key, mime(org, "new@example.com"));
      const task = (await loadErasure(org))!;
      const opts = { keyring: k1 };
      await processErasureMaintenanceTask(env.DB, env.ATTACHMENTS, task, now + 60_000, opts);
      expect(await isStored(mail)).toEqual(GONE);
      expect((await loadErasure(org))!.status).toBe("completed");
    });

    it.each(["late@example.com", "bounce@example.net"])(
      "mail from %s that is stored too late for the erasure is refused and leaves nothing",
      async (envelopeFrom) => {
        const org = await seedOrg();
        const customerId = await seedCustomer(k1, org, "late@example.com");
        const raw = new TextEncoder().encode(mime(org, "late@example.com"));
        const key = { id: "", object: "" };
        const slowBucket = new Proxy(env.ATTACHMENTS, {
          get(target, prop) {
            const value = Reflect.get(target, prop, target) as unknown;
            if (prop === "put") {
              return async (...args: Parameters<R2Bucket["put"]>) => {
                key.object = args[0];
                key.id = args[0].slice("_mail-staging/".length, -".eml".length);
                expect((await erase(org, customerId)).status).toBe("scheduled");
                await env.DB.prepare("UPDATE inbound_mail_events SET lease_until = 1 WHERE id = ?")
                  .bind(key.id)
                  .run();
                const task = (await loadErasure(org))!;
                await processErasureMaintenanceTask(
                  env.DB,
                  env.ATTACHMENTS,
                  task,
                  Date.now() + 1_000,
                  { keyring: k1 },
                );
                expect((await loadErasure(org))!.status).toBe("completed");
                // A consumer that looks for the mail holds the event, if it still exists.
                await env.DB.prepare("UPDATE inbound_mail_events SET lease_until = ? WHERE id = ?")
                  .bind(Date.now() + 60_000, key.id)
                  .run();
                return target.put(...args);
              };
            }
            return typeof value === "function" ? (value.bind(target) as unknown) : value;
          },
        });
        const message = {
          from: envelopeFrom,
          to: org.inbox,
          raw: new Response(raw).body!,
          rawSize: raw.byteLength,
          headers: new Headers(),
          setReject: () => undefined,
        } as unknown as ForwardableEmailMessage;
        await expect(
          handleInboundEmail(message, workerEnv(slowBucket), {} as ExecutionContext, {
            keyring: k1,
          }),
        ).rejects.toThrow("took too long");

        expect(await env.ATTACHMENTS.head(key.object)).toBeNull();
        await process(k1, key.id, Date.now() + 120_000);
        expect(await count("FROM customers WHERE organization_id = ?", org.orgId)).toBe(0);
      },
    );

    it("a long list of undelivered mail is searched to its end while more arrives", async () => {
      const org = await seedOrg();
      const customerId = await seedCustomer(k1, org, "last@example.com");
      const now = Date.now();
      const seedFailed = (from: string, createdAt: number, id?: string) =>
        seedEvent(org, mime(org, from), "bounce@example.net", {
          status: "failed",
          terminal: "max_retries_exhausted",
          createdAt,
          id,
        });
      const mails = await Promise.all(
        Array.from({ length: 205 }, (_, i) =>
          seedFailed("other@example.com", i < 150 ? now - 3_600_000 : now),
        ),
      );
      const last = mails.slice(150).reduce((a, b) => (a.id > b.id ? a : b));
      await env.ATTACHMENTS.put(last.key, mime(org, "last@example.com"));
      const runSlice = async () => {
        const task = (await loadErasure(org))!;
        expect(task.status).toBe("pending");
        await processErasureMaintenanceTask(env.DB, env.ATTACHMENTS, task, now, { keyring: k1 });
      };

      expect((await erase(org, customerId, now)).status).toBe("scheduled");
      await runSlice();
      // Registered late: its id and its time sort before mail that has been searched already.
      const late = await seedFailed("last@example.com", now - 5_000, `ime_0${org.orgId}`);
      await runSlice();
      expect((await loadErasure(org))!.status).toBe("completed");
      expect([await isStored(last), await isStored(late)]).toEqual([GONE, GONE]);
      expect(await count("FROM inbound_mail_events WHERE organization_id = ?", org.orgId)).toBe(
        204,
      );
    });
  });

  it("one attachment that cannot be stored does not hide the others of the mail", async () => {
    const org = await seedOrg();
    const mail = await seedEvent(org, mime(org, "b@example.com", 3), "b@example.com");
    const bucket = new Proxy(env.ATTACHMENTS, {
      get(target, prop) {
        if (prop === "put") {
          return async (key: string, value: ArrayBuffer, opts?: R2PutOptions) => {
            if (key.endsWith("/2")) {
              throw new Error("R2 rejected this object");
            }
            return target.put(key, value, opts);
          };
        }
        const val = Reflect.get(target, prop, target) as unknown;
        return typeof val === "function" ? (val as (...a: unknown[]) => unknown).bind(target) : val;
      },
    });
    let at = Date.now();
    for (let i = 0; i < 20; i++) {
      const res = await process(k1, mail.id, at, bucket);
      at += 24 * 3_600_000;
      if (res.outcome === "failed_terminal") {
        break;
      }
    }
    const row = await env.DB.prepare(
      "SELECT e.terminal_reason AS reason, m.ticket_id AS ticketId FROM inbound_mail_events e JOIN messages m ON m.id = e.message_id WHERE e.id = ?",
    )
      .bind(mail.id)
      .first<{ reason: string; ticketId: string }>();
    expect(row?.reason).toBe("max_retries_exhausted");
    const visible = await count("FROM attachments WHERE organization_id = ?", org.orgId);
    await eraseTicket(env.DB, env.ATTACHMENTS, principalOf(org), row!.ticketId);
    const left = await env.ATTACHMENTS.list({ prefix: `${org.orgId}/mail/` });
    expect({ visible, leftAfterErasure: left.objects.length }).toEqual({
      visible: 2,
      leftAfterErasure: 0,
    });
  });

  it("a rotation page of long messages stays below D1's 2 MB limit per bound string", async () => {
    const org = await seedOrg();
    const customerId = await seedCustomer(k1k2, org, "long@example.com");
    const ticketId = generateId(ID_PREFIXES.ticket);
    await env.DB.prepare(
      `INSERT INTO tickets (id, organization_id, number, customer_id, inbox_id, subject, status, priority, enc_key_version, created_at, updated_at)
       VALUES (?, ?, 1001, ?, ?, ?, 'open', 'normal', 'k2', 1, 1)`,
    )
      .bind(
        ticketId,
        org.orgId,
        customerId,
        org.inboxId,
        await encryptField(
          k1k2,
          {
            organizationId: org.orgId,
            tableName: "tickets",
            rowId: ticketId,
            columnName: "subject",
          },
          "s",
        ),
      )
      .run();
    // 100,000 characters is the longest body inbound mail stores.
    const body = "x".repeat(100_000);
    for (let i = 0; i < 20; i++) {
      const id = generateId(ID_PREFIXES.message);
      await env.DB.prepare(
        `INSERT INTO messages (id, organization_id, ticket_id, author_type, kind, body_format, body_text, enc_key_version, created_at)
         VALUES (?, ?, ?, 'customer', 'message', 'plain', ?, 'k1', 1)`,
      )
        .bind(
          id,
          org.orgId,
          ticketId,
          await encryptField(
            k1,
            {
              organizationId: org.orgId,
              tableName: "messages",
              rowId: id,
              columnName: "body_text",
            },
            body,
          ),
        )
        .run();
    }
    // The local simulator does not enforce the limit, so measure what production would reject.
    let longest = 0;
    const measuring = new Proxy(env.DB, {
      get(target, prop) {
        if (prop === "prepare") {
          return (sql: string) => {
            const stmt = target.prepare(sql);
            const bind = stmt.bind.bind(stmt);
            stmt.bind = (...values: unknown[]) => {
              for (const value of values) {
                longest = Math.max(longest, typeof value === "string" ? value.length : 0);
              }
              return bind(...values);
            };
            return stmt;
          };
        }
        const val = Reflect.get(target, prop, target) as unknown;
        return typeof val === "function" ? (val as (...a: unknown[]) => unknown).bind(target) : val;
      },
    });
    for (let i = 0; i < 40; i++) {
      const res = await rotateEncryptedFields(measuring, env.ATTACHMENTS, k1k2, Date.now() + i);
      if (res.table === null) {
        break;
      }
    }
    expect(await count("FROM messages WHERE enc_key_version = 'k1'")).toBe(0);
    expect(longest).toBeLessThanOrEqual(2_000_000);
  });
});
