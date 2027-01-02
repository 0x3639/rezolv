// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
// Audit area "data": regression tests for the findings of the audit, named by finding id.
import { env } from "cloudflare:test";
import { afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";
import journal from "../../drizzle/migrations/meta/_journal.json";
import {
  createBudgetedD1,
  processMaintenanceTask,
  rotateEncryptedFields,
  runScheduledMaintenance,
} from "../../src/cron";
import {
  clearKeyringCache,
  computeBlindIndex,
  createKeyring,
  decryptField,
  deriveR2SsecKey,
  encodeBase64Url,
  encryptField,
  generateCsrfToken,
  generateSessionToken,
  hashCsrfToken,
  hashSessionToken,
  utf8Encode,
  type Keyring,
} from "../../src/crypto";
import { enableForeignKeys } from "../../src/db/d1-helpers";
import type { Env } from "../../src/env";
import { processOutboundMailJob } from "../../src/mail";
import {
  computeMailSuppressionBlindIndex,
  computeMailSuppressionBlindIndexCandidates,
  sha256Hex,
} from "../../src/mail/utils";
import { CSRF_COOKIE_HOST, SESSION_COOKIE_HOST } from "../../src/middleware";
import { routeQueueBatch } from "../../src/queues/router";
import { refreshTicketSearchDocument, searchTicketIds } from "../../src/repos";
import { createBackupsRoutes } from "../../src/routes/backups";
import {
  advanceRunningBackups,
  createBackup,
  scheduleDueWeeklyBackups,
  updateBackupSchedule,
} from "../../src/services/backups";
import {
  eraseCustomer,
  exportCustomerDsar,
  processErasureMaintenanceTask,
} from "../../src/services/privacy";
import { generateId, ID_PREFIXES } from "../../src/shared/ids";
import type { Principal } from "../../src/shared/types";
import { createApp } from "../../src/worker/app";

const migrationSqlFiles = import.meta.glob("../../drizzle/migrations/*.sql", {
  query: "?raw",
  import: "default",
  eager: true,
}) as Record<string, string>;

const TEST_AUTH_SECRET = encodeBase64Url(new Uint8Array(32).fill(0x41));
const TEST_KEY_K1 = encodeBase64Url(new Uint8Array(32).fill(0x11));
const TEST_KEY_K2 = encodeBase64Url(new Uint8Array(32).fill(0x22));
const RING_K1 = JSON.stringify({ active: "k1", keys: { k1: TEST_KEY_K1 } });
const RING_K1_K2 = JSON.stringify({
  active: "k2",
  keys: { k1: TEST_KEY_K1, k2: TEST_KEY_K2 },
});
const RING_K2 = JSON.stringify({ active: "k2", keys: { k2: TEST_KEY_K2 } });

const DAY_MS = 86_400_000;
const TICK_MS = 5 * 60_000;
const SEARCH_ENV = { SEARCH_ENCRYPTION_MODE: "blind_tokens" } as const;

function ring(json: string): Keyring {
  return createKeyring({ AUTH_SECRET: TEST_AUTH_SECRET, ENCRYPTION_KEYS: json });
}

async function applyAllMigrations(db: D1Database): Promise<void> {
  await enableForeignKeys(db);
  for (const entry of journal.entries) {
    const rawSql = migrationSqlFiles[`../../drizzle/migrations/${entry.tag}.sql`];
    if (!rawSql) {
      throw new Error(`Missing bundled SQL migration for journal tag: ${entry.tag}`);
    }
    for (const stmt of rawSql.split("--> statement-breakpoint")) {
      if (stmt.trim().length > 0) {
        await db.prepare(stmt.trim()).run();
      }
    }
  }
}

function noopQueue(): Queue<unknown> {
  return {
    send: async () => undefined,
    sendBatch: async () => undefined,
  } as unknown as Queue<unknown>;
}

function buildTestEnv(overrides: Partial<Env> = {}): Env {
  const allow = { limit: async () => ({ success: true }) } as unknown as RateLimit;
  return {
    DB: env.DB,
    ATTACHMENTS: env.ATTACHMENTS,
    INBOUND_MAIL_QUEUE: noopQueue(),
    OUTBOUND_MAIL_QUEUE: noopQueue(),
    INBOUND_MAIL_DLQ: noopQueue(),
    OUTBOUND_MAIL_DLQ: noopQueue(),
    MAINTENANCE_QUEUE: noopQueue(),
    MAINTENANCE_DLQ: noopQueue(),
    AUTH_RATE_LIMIT: allow,
    AUTH_STRICT_RATE_LIMIT: allow,
    WRITE_RATE_LIMIT: allow,
    PUBLIC_RATE_LIMIT: allow,
    AUTH_SECRET: TEST_AUTH_SECRET,
    ENCRYPTION_KEYS: RING_K1,
    APP_URL: "https://rezolv.help",
    APP_ENV: "test",
    DEPLOYMENT_MODE: "multi_tenant",
    ALLOWED_INBOX_DOMAINS: "rezolv.help",
    SEARCH_ENCRYPTION_MODE: "blind_tokens",
    R2_SSEC_ENABLED: "true",
    EMAIL_EVENTS_QUEUE_NAME: "rezolv-email-events",
    DEV_MAIL_MODE: "capture",
    MAIL_PROVIDER: "capture",
    ...overrides,
  };
}

function trackingCtx(): { readonly ctx: ExecutionContext; readonly drain: () => Promise<void> } {
  const pending: Promise<unknown>[] = [];
  return {
    ctx: {
      waitUntil: (p: Promise<unknown>) => {
        pending.push(p);
      },
      passThroughOnException: () => {},
      props: {},
    } as unknown as ExecutionContext,
    drain: async () => {
      while (pending.length > 0) {
        await Promise.allSettled(pending.splice(0, pending.length));
      }
    },
  };
}

async function tick(testEnv: Env, nowMs: number) {
  const t = trackingCtx();
  const offline = () => Promise.reject(new Error("Tests must not use the network."));
  const res = await runScheduledMaintenance(testEnv, t.ctx, {
    nowMs,
    fetchFn: offline,
    dohFetchFn: offline,
  });
  await t.drain();
  return res;
}

function queueBatch(queue: string, body: unknown): MessageBatch<unknown> {
  return {
    queue,
    messages: [
      {
        id: crypto.randomUUID(),
        timestamp: new Date(),
        body,
        attempts: 1,
        ack: () => {},
        retry: () => {},
      },
    ],
    ackAll: () => {},
    retryAll: () => {},
  } as unknown as MessageBatch<unknown>;
}

/** R2 bucket whose `delete` fails exactly `failures` times, then behaves normally. */
function flakyDeleteBucket(failures: number): R2Bucket {
  let left = failures;
  return new Proxy(env.ATTACHMENTS, {
    get(target, prop) {
      if (prop === "delete") {
        return async (keys: string | string[]) => {
          if (left > 0) {
            left -= 1;
            throw new Error("R2 internal error (transient)");
          }
          return target.delete(keys);
        };
      }
      const val = Reflect.get(target, prop, target) as unknown;
      return typeof val === "function" ? (val as (...a: unknown[]) => unknown).bind(target) : val;
    },
  });
}

/**
 * The local R2 simulator ignores SSE-C keys completely (a wrong key still returns the bytes), while
 * production R2 rejects a GET whose key differs from the one used at PUT. This wrapper restores that.
 */
function ssecEnforcingBucket(): R2Bucket {
  const keys = new Map<string, string>();
  const fp = (k: unknown): string =>
    k instanceof ArrayBuffer ? encodeBase64Url(new Uint8Array(k)) : k ? String(k) : "";
  return new Proxy(env.ATTACHMENTS, {
    get(target, prop) {
      if (prop === "put") {
        return async (key: string, value: ArrayBuffer, opts?: R2PutOptions) => {
          const res = await target.put(key, value, opts);
          keys.set(key, fp(opts?.ssecKey));
          return res;
        };
      }
      if (prop === "get") {
        return async (key: string, opts?: R2GetOptions) => {
          if (keys.has(key) && keys.get(key) !== fp(opts?.ssecKey)) {
            throw new Error(
              "get: The SSE-C key does not match the key used to encrypt the object.",
            );
          }
          return target.get(key, opts);
        };
      }
      const val = Reflect.get(target, prop, target) as unknown;
      return typeof val === "function" ? (val as (...a: unknown[]) => unknown).bind(target) : val;
    },
  });
}

interface Org {
  readonly orgId: string;
  readonly userId: string;
  readonly inboxId: string;
}

let seq = 0;

async function seedOrg(orgId: string = generateId(ID_PREFIXES.organization)): Promise<Org> {
  seq += 1;
  const s = `aud${seq}`;
  const userId = generateId(ID_PREFIXES.user);
  const inboxId = generateId(ID_PREFIXES.inbox);
  const now = Date.now();
  await env.DB.batch([
    env.DB.prepare(
      "INSERT INTO organizations (id, name, slug, support_email, next_ticket_number, created_at, updated_at) VALUES (?, ?, ?, ?, 1001, ?, ?)",
    ).bind(orgId, `Org ${s}`, `org-${s}`, `support-${s}@rezolv.help`, now, now),
    env.DB.prepare(
      "INSERT INTO users (id, email, name, password_hash, created_at, updated_at) VALUES (?, ?, 'Owner', 'x', ?, ?)",
    ).bind(userId, `owner-${s}@rezolv.help`, now, now),
    env.DB.prepare(
      "INSERT INTO organization_memberships (organization_id, user_id, role, created_at) VALUES (?, ?, 'owner', ?)",
    ).bind(orgId, userId, now),
    env.DB.prepare(
      "INSERT INTO inboxes (id, organization_id, name, email_address, provider, is_default, created_at, updated_at) VALUES (?, ?, 'Support', ?, 'cloudflare', 1, ?, ?)",
    ).bind(inboxId, orgId, `inbox-${s}@rezolv.help`, now, now),
  ]);
  return { orgId, userId, inboxId };
}

function principalOf(org: Org): Principal {
  return {
    authMethod: "session",
    organizationId: org.orgId,
    userId: org.userId,
    role: "owner",
    scopes: "session_full",
    inboxes: { kind: "all" },
  };
}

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
      await encryptField(k, { ...aad, columnName: "name" }, `Name of ${email}`),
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

async function seedTicket(
  k: Keyring,
  org: Org,
  customerId: string,
  number: number,
  opts: { readonly status?: string; readonly updatedAt?: number; readonly subject?: string } = {},
): Promise<string> {
  const id = generateId(ID_PREFIXES.ticket);
  const at = opts.updatedAt ?? Date.now();
  await env.DB.prepare(
    `INSERT INTO tickets (id, organization_id, number, customer_id, inbox_id, subject, status, priority, enc_key_version, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, 'normal', ?, ?, ?)`,
  )
    .bind(
      id,
      org.orgId,
      number,
      customerId,
      org.inboxId,
      await encryptField(
        k,
        { organizationId: org.orgId, tableName: "tickets", rowId: id, columnName: "subject" },
        opts.subject ?? `Subject ${number}`,
      ),
      opts.status ?? "open",
      k.activeKeyId,
      at,
      at,
    )
    .run();
  return id;
}

async function messageStatement(
  k: Keyring,
  org: Org,
  ticketId: string,
  body: string,
  opts: {
    readonly id?: string;
    readonly authorType?: string;
    readonly customerId?: string | null;
    readonly createdAt?: number;
    readonly rawBody?: string;
  } = {},
): Promise<D1PreparedStatement> {
  const id = opts.id ?? generateId(ID_PREFIXES.message);
  return env.DB.prepare(
    `INSERT INTO messages (id, organization_id, ticket_id, author_type, author_customer_id, kind, body_format, body_text, enc_key_version, created_at)
     VALUES (?, ?, ?, ?, ?, 'message', 'plain', ?, ?, ?)`,
  ).bind(
    id,
    org.orgId,
    ticketId,
    opts.authorType ?? "customer",
    opts.customerId ?? null,
    opts.rawBody ??
      (await encryptField(
        k,
        { organizationId: org.orgId, tableName: "messages", rowId: id, columnName: "body_text" },
        body,
      )),
    k.activeKeyId,
    opts.createdAt ?? Date.now(),
  );
}

async function seedAttachment(
  k: Keyring,
  org: Org,
  ticketId: string,
  messageId: string | null,
  opts: {
    readonly createdAt?: number;
    readonly filename?: string;
    readonly bucket?: R2Bucket;
  } = {},
): Promise<{ readonly id: string; readonly key: string; readonly checksum: string }> {
  const id = generateId(ID_PREFIXES.attachment);
  const key = `${org.orgId}/uploads/${id}`;
  const bytes = utf8Encode("attachment-bytes");
  const checksum = await sha256Hex(bytes);
  const ssec = await deriveR2SsecKey(k, k.activeKeyId, org.orgId);
  await (opts.bucket ?? env.ATTACHMENTS).put(key, bytes, { ssecKey: ssec.buffer });
  await env.DB.prepare(
    `INSERT INTO attachments (id, organization_id, ticket_id, message_id, object_key, filename, content_type, size, checksum, enc_key_version, created_at)
     VALUES (?, ?, ?, ?, ?, ?, 'text/plain', ?, ?, ?, ?)`,
  )
    .bind(
      id,
      org.orgId,
      ticketId,
      messageId,
      key,
      opts.filename ?? "a.txt",
      bytes.byteLength,
      checksum,
      k.activeKeyId,
      opts.createdAt ?? Date.now(),
    )
    .run();
  return { id, key, checksum };
}

async function seedTask(
  kind: string,
  org: Org | null,
  customerId: string | null = null,
): Promise<string> {
  const id = generateId(ID_PREFIXES.maintenanceTask);
  await env.DB.prepare(
    `INSERT INTO maintenance_tasks (id, kind, organization_id, customer_id, cursor, generation, status, attempts, lease_until, dispatch_until, next_attempt_at, created_at, updated_at)
     VALUES (?, ?, ?, ?, NULL, 1, 'pending', 0, 0, 0, 0, 1, 1)`,
  )
    .bind(id, kind, org?.orgId ?? null, customerId)
    .run();
  return id;
}

interface TaskRow {
  readonly id: string;
  readonly kind: string;
  readonly organization_id: string | null;
  readonly customer_id: string | null;
  readonly cursor: string | null;
  readonly generation: number;
  readonly status: string;
  readonly attempts: number;
}

async function loadTask(id: string): Promise<TaskRow> {
  const row = await env.DB.prepare(
    "SELECT id, kind, organization_id, customer_id, cursor, generation, status, attempts FROM maintenance_tasks WHERE id = ?",
  )
    .bind(id)
    .first<TaskRow>();
  return row!;
}

async function putSetting(org: Org, key: string, value: unknown): Promise<void> {
  await env.DB.prepare(
    `INSERT INTO organization_settings (organization_id, key, value, updated_at) VALUES (?, ?, ?, 1)
     ON CONFLICT(organization_id, key) DO UPDATE SET value = excluded.value`,
  )
    .bind(org.orgId, key, JSON.stringify(value))
    .run();
}

async function rowExists(table: string, id: string): Promise<boolean> {
  const row = await env.DB.prepare(`SELECT 1 AS x FROM ${table} WHERE id = ?`).bind(id).first();
  return row !== null;
}

async function seedWebhookEndpoint(org: Org, events: readonly string[]): Promise<string> {
  const id = generateId(ID_PREFIXES.webhookEndpoint);
  await env.DB.prepare(
    `INSERT INTO webhook_endpoints (id, organization_id, kind, url, enc_key_version, events, enabled, failure_count, created_at, updated_at)
     VALUES (?, ?, 'generic', 'https://hooks.example.org/x', 'k1', ?, 1, 0, 1, 1)`,
  )
    .bind(id, org.orgId, JSON.stringify(events))
    .run();
  return id;
}

/** Stores a raw inbound mail with its event row and returns both identifiers. */
async function seedInboundMail(
  org: Org,
  from: string,
  status: string,
  opts: { readonly terminal?: boolean; readonly updatedAt?: number } = {},
): Promise<{ readonly id: string; readonly key: string }> {
  const id = generateId(ID_PREFIXES.inboundMailEvent);
  const key = `_mail-staging/${id}.eml`;
  const at = opts.updatedAt ?? Date.now();
  await env.ATTACHMENTS.put(key, `From: ${from}\r\n\r\nprivate text`);
  await env.DB.prepare(
    `INSERT INTO inbound_mail_events (id, inbox_id, organization_id, staging_object_key, envelope_from, envelope_to, status, terminal_reason, next_attempt_at, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, 'support@rezolv.help', ?, ?, ?, ?, ?)`,
  )
    .bind(
      id,
      org.inboxId,
      org.orgId,
      key,
      from,
      status,
      opts.terminal ? "max_retries_exhausted" : null,
      at + DAY_MS,
      at,
      at,
    )
    .run();
  return { id, key };
}

async function sessionHeaders(testEnv: Env, org: Org): Promise<Record<string, string>> {
  const keyring = createKeyring(testEnv);
  const token = generateSessionToken();
  const csrf = generateCsrfToken();
  const now = Date.now();
  await env.DB.prepare(
    `INSERT INTO sessions (id, user_id, organization_id, token_hash, csrf_token_hash, expires_at, last_seen_at, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
  )
    .bind(
      generateId(ID_PREFIXES.session),
      org.userId,
      org.orgId,
      await hashSessionToken(keyring, token),
      await hashCsrfToken(keyring, csrf),
      now + DAY_MS,
      now,
      now,
    )
    .run();
  return {
    Origin: "https://rezolv.help",
    Cookie: `${SESSION_COOKIE_HOST}=${token}; ${CSRF_COOKIE_HOST}=${csrf}`,
    "X-CSRF-Token": csrf,
  };
}

/** Runs rotation ticks until nothing is selected any more (or `max` ticks). */
async function rotateUntilIdle(
  k: Keyring,
  bucket: R2Bucket = env.ATTACHMENTS,
  max = 40,
): Promise<boolean> {
  for (let i = 0; i < max; i++) {
    const res = await rotateEncryptedFields(env.DB, bucket, k, Date.now() + i, SEARCH_ENV);
    if (res.table === null) {
      return true;
    }
  }
  return false;
}

describe("audit: data (cron, backups, privacy, rotation)", () => {
  beforeAll(async () => {
    await applyAllMigrations(env.DB);
  });

  beforeEach(async () => {
    await env.DB.batch([
      env.DB.prepare("DELETE FROM system_state"),
      env.DB.prepare("DELETE FROM maintenance_tasks"),
      env.DB.prepare("DELETE FROM csat_surveys"),
      env.DB.prepare("DELETE FROM tickets"),
      env.DB.prepare("DELETE FROM organizations"),
      env.DB.prepare("DELETE FROM users"),
    ]);
  });

  afterEach(() => {
    clearKeyringCache();
  });

  describe("backups", () => {
    it("B1: a due weekly scheduled backup is carried to completion by the cron", async () => {
      const org = await seedOrg();
      const start = Date.UTC(2026, 11, 6, 3, 0, 0); // Sunday 03:00 UTC
      await putSetting(org, "backup_schedule", {
        enabled: true,
        dayOfWeek: 0,
        hourUtc: 3,
        lastScheduledAt: null,
      });

      // 150 ticks = 12.5 h: three times more than one table per tick would need.
      for (let i = 0; i < 150; i++) {
        await tick(buildTestEnv(), start + i * TICK_MS);
      }

      const rows = await env.DB.prepare(
        "SELECT status FROM organization_backups WHERE organization_id = ?",
      )
        .bind(org.orgId)
        .all<{ status: string }>();
      expect(rows.results).toEqual([{ status: "completed" }]);
    });

    it("B2: a large manual backup progresses even when a (disabled) schedule row exists", async () => {
      const org = await seedOrg();
      const k = ring(RING_K1);
      const started = await createBackup(env.DB, env.ATTACHMENTS, k, principalOf(org), {
        maxInitialBatches: 1,
      });
      expect(started.status).toBe("running");
      const cursorOf = async () =>
        (
          await env.DB.prepare("SELECT cursor FROM organization_backups WHERE id = ?")
            .bind(started.id)
            .first<{ cursor: string }>()
        )?.cursor;
      const before = await cursorOf();

      // Control: without any schedule row, one tick advances the cursor.
      await tick(buildTestEnv(), Date.now() + TICK_MS);
      const control = await cursorOf();
      expect(control).not.toBe(before);

      // Somebody opened the settings page and saved the schedule as disabled.
      await putSetting(org, "backup_schedule", {
        enabled: false,
        dayOfWeek: 0,
        hourUtc: 3,
        lastScheduledAt: null,
      });
      for (let i = 2; i < 8; i++) {
        await tick(buildTestEnv(), Date.now() + i * TICK_MS);
      }
      expect(await cursorOf()).not.toBe(control);
    });

    it("B3: weekly schedules are honoured for the 51st organization too", async () => {
      const orgs: Org[] = [];
      for (let i = 0; i < 51; i++) {
        orgs.push(await seedOrg(`org_${String(i).padStart(26, "0")}`));
      }
      for (const [i, org] of orgs.entries()) {
        await putSetting(org, "backup_schedule", {
          enabled: i === 50,
          dayOfWeek: 0,
          hourUtc: 3,
          lastScheduledAt: null,
        });
      }
      const start = Date.UTC(2026, 11, 6, 3, 0, 0);
      for (let i = 0; i < 6; i++) {
        await tick(buildTestEnv(), start + i * TICK_MS);
      }
      const row = await env.DB.prepare(
        "SELECT COUNT(*) AS n FROM organization_backups WHERE organization_id = ?",
      )
        .bind(orgs[50]!.orgId)
        .first<{ n: number }>();
      expect(row?.n).toBe(1);
    });

    it("B4: a backup that is still making progress is not failed after 24 hours", async () => {
      const org = await seedOrg();
      const k = ring(RING_K1);
      const t0 = Date.now();
      const started = await createBackup(env.DB, env.ATTACHMENTS, k, principalOf(org), {
        maxInitialBatches: 1,
      });
      // Progress was recorded 5 minutes ago; the backup merely started 25 h ago.
      await env.DB.prepare(
        "UPDATE organization_backups SET started_at = ?, updated_at = ? WHERE id = ?",
      )
        .bind(t0 - 25 * 3_600_000, t0 - TICK_MS, started.id)
        .run();
      await advanceRunningBackups(env.DB, env.ATTACHMENTS, k, t0, 1, { maxStatements: 4 });
      const row = await env.DB.prepare(
        "SELECT status, error FROM organization_backups WHERE id = ?",
      )
        .bind(started.id)
        .first<{ status: string; error: string | null }>();
      expect(row).toEqual({ status: "running", error: null });
    });

    it("B5: a cron tick during an in-request passphrase backup does not mark it failed", async () => {
      const org = await seedOrg();
      const k = ring(RING_K1);
      let puts = 0;
      const midCronStatus: string[] = [];
      const bucket = new Proxy(env.ATTACHMENTS, {
        get(target, prop) {
          if (prop === "put") {
            return async (...args: Parameters<R2Bucket["put"]>) => {
              puts += 1;
              if (puts === 5) {
                await advanceRunningBackups(env.DB, env.ATTACHMENTS, k, Date.now() + 1_000, 1, {
                  maxStatements: 4,
                });
                const mid = await env.DB.prepare(
                  "SELECT status FROM organization_backups WHERE organization_id = ?",
                )
                  .bind(org.orgId)
                  .first<{ status: string }>();
                midCronStatus.push(mid?.status ?? "none");
              }
              return target.put(...args);
            };
          }
          const val = Reflect.get(target, prop, target) as unknown;
          return typeof val === "function"
            ? (val as (...a: unknown[]) => unknown).bind(target)
            : val;
        },
      });
      const res = await createBackup(env.DB, bucket, k, principalOf(org), {
        passphrase: "correct horse battery staple",
      });
      const row = await env.DB.prepare(
        "SELECT status, error FROM organization_backups WHERE id = ?",
      )
        .bind(res.id)
        .first<{ status: string; error: string | null }>();
      expect({ midCronStatus, row }).toEqual({
        midCronStatus: ["running"],
        row: { status: "completed", error: null },
      });
    });

    it("B6: a passphrase with a trailing space or non-Latin characters can be used to download the backup again", async () => {
      const org = await seedOrg();
      const testEnv = buildTestEnv();
      const headers = await sessionHeaders(testEnv, org);
      const app = createApp({
        includeGlobalRegistrars: false,
        registrars: [(hono) => void hono.route("/api/organization/backups", createBackupsRoutes())],
      });
      const download = (id: string, extra: Record<string, string>) =>
        app.fetch(
          new Request(`https://rezolv.help/api/organization/backups/${id}/download/organizations`, {
            headers: { ...headers, ...extra },
          }),
          testEnv,
        );

      for (const secret of [
        "correct horse battery staple ",
        "zu\u017Cycie pasztet\u00F3w \u{1F511}",
      ]) {
        const created = await createBackup(
          env.DB,
          env.ATTACHMENTS,
          ring(RING_K1),
          principalOf(org),
          { passphrase: secret },
        );
        expect(created.status).toBe("completed");

        // Same transport as BackupsSection.tsx: percent-encoded in a request header.
        const ok = await download(created.id, {
          "x-backup-passphrase-encoded": encodeURIComponent(secret),
        });
        expect(ok.status).toBe(200);
        expect(await ok.text()).toContain(org.orgId);

        const wrong = await download(created.id, {
          "x-backup-passphrase-encoded": encodeURIComponent(`${secret}!`),
        });
        expect(wrong.status).toBe(403);
        const malformed = await download(created.id, { "x-backup-passphrase-encoded": "%E0%A4%A" });
        expect(malformed.status).toBe(400);
      }
    });

    it("B7: moving the weekly slot from Monday to Friday still produces this Friday's backup", async () => {
      const org = await seedOrg();
      const monday = Date.UTC(2026, 11, 7, 3, 0, 0);
      await updateBackupSchedule(env.DB, principalOf(org), {
        enabled: true,
        dayOfWeek: 1,
        hourUtc: 3,
      });
      expect((await scheduleDueWeeklyBackups(env.DB, monday)).scheduledCount).toBe(1);
      await env.DB.prepare(
        "UPDATE organization_backups SET status = 'completed', completed_at = started_at",
      ).run();
      await updateBackupSchedule(env.DB, principalOf(org), {
        enabled: true,
        dayOfWeek: 5,
        hourUtc: 3,
      });
      const friday = monday + 4 * DAY_MS;
      expect((await scheduleDueWeeklyBackups(env.DB, friday)).scheduledCount).toBe(1);
    });
  });

  describe("maintenance tasks", () => {
    it("M1: one transient R2 error after nine successful slices does not abandon a GDPR erasure", async () => {
      const org = await seedOrg();
      const k = ring(RING_K1);
      const cust = await seedCustomer(k, org, "erase.me@example.com");
      for (let i = 0; i < 12; i++) {
        const t = await seedTicket(k, org, cust, 1001 + i);
        await seedAttachment(k, org, t, null);
      }
      const taskId = await seedTask("erasure", org, cust);

      // Nine successful slices (200 tickets in production, one ticket per slice here).
      for (let i = 0; i < 9; i++) {
        const res = await processMaintenanceTask(
          SEARCH_ENV,
          env.DB,
          env.ATTACHMENTS,
          k,
          await loadTask(taskId),
          Date.now(),
          { maxTickets: 1 },
        );
        expect(res.status).toBe("pending");
      }

      const flakyEnv = buildTestEnv({ ATTACHMENTS: flakyDeleteBucket(1) });
      const ctx = trackingCtx();
      await routeQueueBatch(queueBatch("rezolv-maintenance", { taskId }), flakyEnv, ctx.ctx);
      expect((await loadTask(taskId)).status).toBe("pending");

      await routeQueueBatch(queueBatch("rezolv-maintenance", { taskId }), flakyEnv, ctx.ctx);
      expect((await loadTask(taskId)).status).toBe("completed");
      expect(await rowExists("customers", cust)).toBe(false);
    });

    it("M2: orphan attachments whose first R2 delete failed are cleaned up by a later run", async () => {
      const org = await seedOrg();
      const k = ring(RING_K1);
      const cust = await seedCustomer(k, org, "orphan@example.com");
      const t = await seedTicket(k, org, cust, 1001);
      const att = await seedAttachment(k, org, t, null, { createdAt: Date.now() - 2 * DAY_MS });
      const testEnv = buildTestEnv({ ATTACHMENTS: flakyDeleteBucket(1) });
      const ctx = trackingCtx();
      const taskId = await seedTask("attachments", null);

      await routeQueueBatch(queueBatch("rezolv-maintenance", { taskId }), testEnv, ctx.ctx);
      expect((await loadTask(taskId)).status).toBe("pending");
      // R2 is healthy again: the retry and a fresh task both run.
      await routeQueueBatch(queueBatch("rezolv-maintenance", { taskId }), testEnv, ctx.ctx);
      const again = await seedTask("attachments", null);
      await routeQueueBatch(queueBatch("rezolv-maintenance", { taskId: again }), testEnv, ctx.ctx);

      expect(await rowExists("attachments", att.id)).toBe(false);
      expect(await env.ATTACHMENTS.head(att.key).catch(() => "exists")).toBeNull();
    });

    it("M3: search rebuild keeps the newest messages of every ticket in a slice", async () => {
      const org = await seedOrg();
      const k = ring(RING_K1);
      const cust = await seedCustomer(k, org, "search@example.com");
      const first = await seedTicket(k, org, cust, 1001);
      const second = await seedTicket(k, org, cust, 1002);
      const stmts: D1PreparedStatement[] = [];
      // 300 messages each; only the newest one carries the word that gets searched.
      for (const [ticketId, word] of [
        [first, "zanzibar"],
        [second, "madagascar"],
      ] as const) {
        for (let i = 0; i < 300; i++) {
          stmts.push(
            await messageStatement(k, org, ticketId, i === 299 ? word : "filler", {
              createdAt: i + 1,
            }),
          );
        }
      }
      for (let i = 0; i < stmts.length; i += 50) {
        await env.DB.batch(stmts.slice(i, i + 50));
      }
      const find = async (word: string) =>
        (await searchTicketIds(env.DB, k, SEARCH_ENV, org.orgId, word)).ticketIds;

      // Control: a refresh of both tickets at once indexes both words.
      await refreshTicketSearchDocument(env.DB, k, SEARCH_ENV, org.orgId, first, second);
      expect([await find("zanzibar"), await find("madagascar")]).toEqual([[first], [second]]);

      const taskId = await seedTask("search", org);
      const res = await processMaintenanceTask(
        SEARCH_ENV,
        env.DB,
        env.ATTACHMENTS,
        k,
        await loadTask(taskId),
      );
      expect(res.status).toBe("completed");
      expect([await find("zanzibar"), await find("madagascar")]).toEqual([[first], [second]]);
    });

    it("search finds a resolved ticket behind more than 100 open ones that match better", async () => {
      const org = await seedOrg();
      const k = ring(RING_K1);
      const cust = await seedCustomer(k, org, "crowd@example.com");
      const tickets: string[] = [];
      for (let i = 0; i < 102; i++) {
        tickets.push(await seedTicket(k, org, cust, 1001 + i));
      }
      const resolved = tickets[0]!;
      await env.DB.batch([
        env.DB.prepare("UPDATE tickets SET status = 'resolved' WHERE id = ?").bind(resolved),
        // More words make this the weakest match of all.
        await messageStatement(k, org, resolved, "zanzibar with many other words around it"),
        ...(await Promise.all(
          tickets.slice(1).map((ticketId) => messageStatement(k, org, ticketId, "zanzibar")),
        )),
      ]);
      await refreshTicketSearchDocument(env.DB, k, SEARCH_ENV, org.orgId, ...tickets);

      const find = async (status?: "open" | "resolved") =>
        (
          await searchTicketIds(env.DB, k, SEARCH_ENV, org.orgId, "zanzibar", {
            limit: 100,
            status,
          })
        ).ticketIds;
      expect(await find()).not.toContain(resolved);
      expect(await find("resolved")).toEqual([resolved]);
      expect(await find("open")).toHaveLength(100);
    });

    it("M4: one undecryptable message does not stop the search rebuild of the other tickets", async () => {
      const org = await seedOrg();
      const k = ring(RING_K1);
      const cust = await seedCustomer(k, org, "corrupt@example.com");
      const bad = await seedTicket(k, org, cust, 1001);
      const good = await seedTicket(k, org, cust, 1002);
      await env.DB.batch([
        await messageStatement(k, org, bad, "", {
          rawBody: "enc:v1:k1:AAAAAAAAAAAAAAAA:BBBBBBBBBBBBBBBBBBBBBB",
        }),
        await messageStatement(k, org, good, "zanzibar refund"),
      ]);
      const taskId = await seedTask("search", org);
      const ctx = trackingCtx();
      for (let i = 0; i < 12; i++) {
        await routeQueueBatch(
          queueBatch("rezolv-maintenance", { taskId }),
          buildTestEnv(),
          ctx.ctx,
        );
      }
      const found = await searchTicketIds(env.DB, k, SEARCH_ENV, org.orgId, "zanzibar");
      expect(found.ticketIds).toEqual([good]);
    });

    it("M5: sent mail envelopes older than 30 days are pruned for every organization", async () => {
      const primary = await seedOrg();
      const other = await seedOrg();
      await env.DB.prepare(
        "INSERT INTO system_state (id, bootstrapped_at, primary_org_id, updated_at) VALUES (1, 1, ?, 1)",
      )
        .bind(primary.orgId)
        .run();
      const k = ring(RING_K1);
      const now = Date.now();
      const jobs: string[] = [];
      for (const org of [primary, other]) {
        const cust = await seedCustomer(k, org, "old@example.com");
        const t = await seedTicket(k, org, cust, 1001);
        const msgId = generateId(ID_PREFIXES.message);
        await (await messageStatement(k, org, t, "old", { id: msgId, authorType: "agent" })).run();
        const jobId = generateId(ID_PREFIXES.outboundMailJob);
        jobs.push(jobId);
        await env.DB.prepare(
          `INSERT INTO outbound_mail_jobs (id, organization_id, message_id, idempotency_key, status, envelope, enc_key_version, sent_at, created_at, updated_at)
           VALUES (?, ?, ?, ?, 'sent', 'enc:v1:k1:x:y', 'k1', ?, ?, ?)`,
        )
          .bind(
            jobId,
            org.orgId,
            msgId,
            jobId,
            now - 60 * DAY_MS,
            now - 60 * DAY_MS,
            now - 60 * DAY_MS,
          )
          .run();
      }
      const inlineEnv = buildTestEnv({ MAINTENANCE_QUEUE: undefined } as unknown as Partial<Env>);
      for (let i = 0; i < 20; i++) {
        await tick(inlineEnv, now + i * TICK_MS);
      }
      expect([
        await rowExists("outbound_mail_jobs", jobs[0]!),
        await rowExists("outbound_mail_jobs", jobs[1]!),
      ]).toEqual([false, false]);
    });
  });

  describe("statement budget", () => {
    it("a running backup and a long erasure both advance without MAINTENANCE_QUEUE", async () => {
      const org = await seedOrg();
      const k = ring(RING_K1);
      const cust = await seedCustomer(k, org, "long@example.com");
      for (let i = 0; i < 45; i++) {
        await seedTicket(k, org, cust, 1001 + i);
      }
      const erasure = await seedTask("erasure", org, cust);
      const backup = await createBackup(env.DB, env.ATTACHMENTS, k, principalOf(org), {
        maxInitialBatches: 1,
      });
      const testEnv = buildTestEnv({ MAINTENANCE_QUEUE: undefined } as unknown as Partial<Env>);
      for (let i = 1; i <= 24; i++) {
        const res = await tick(testEnv, Date.now() + i * TICK_MS);
        expect(res.d1StatementsUsed).toBeLessThanOrEqual(35);
        expect(res.steps.filter((step) => !step.ok)).toEqual([]);
      }
      expect((await loadTask(erasure)).status).toBe("completed");
      const row = await env.DB.prepare("SELECT status FROM organization_backups WHERE id = ?")
        .bind(backup.id)
        .first<{ status: string }>();
      expect(row?.status).toBe("completed");
    });

    it("an erasure slice completes over several calls within 9 statements each", async () => {
      const org = await seedOrg();
      const k = ring(RING_K1);
      const cust = await seedCustomer(k, org, "tight@example.com");
      const other = await seedCustomer(k, org, "other@example.com");
      await seedTicket(k, org, cust, 1001);
      const t = await seedTicket(k, org, other, 1002);
      await (await messageStatement(k, org, t, "from tight", { customerId: cust })).run();
      const mail = await seedInboundMail(org, "tight@example.com", "failed");
      const taskId = await seedTask("erasure", org, cust);
      let slices = 0;
      while ((await loadTask(taskId)).status === "pending" && slices < 10) {
        const { db, remaining } = createBudgetedD1(env.DB, 9);
        await processErasureMaintenanceTask(
          db,
          env.ATTACHMENTS,
          await loadTask(taskId),
          Date.now(),
          { keyring: k, remaining },
        );
        slices += 1;
      }
      expect((await loadTask(taskId)).status).toBe("completed");
      expect([
        await rowExists("customers", cust),
        await rowExists("inbound_mail_events", mail.id),
        await rowExists("tickets", t),
      ]).toEqual([false, false, true]);
    });
  });

  describe("snooze", () => {
    it("a ticket woken by cron emits ticket.unsnoozed to subscribed endpoints only", async () => {
      const org = await seedOrg();
      const k = ring(RING_K1);
      const cust = await seedCustomer(k, org, "snooze@example.com");
      const t = await seedTicket(k, org, cust, 1001);
      const now = Date.now();
      await env.DB.prepare(
        "UPDATE tickets SET snoozed_until = ?, snooze_started_at = ? WHERE id = ?",
      )
        .bind(now - 1_000, now - 60_000, t)
        .run();
      const subscribed = await seedWebhookEndpoint(org, ["ticket.unsnoozed"]);
      await seedWebhookEndpoint(org, ["ticket.created"]);
      await tick(buildTestEnv(), now);
      await tick(buildTestEnv(), now + TICK_MS);

      const { results } = await env.DB.prepare(
        "SELECT id, endpoint_id, event, payload FROM webhook_deliveries",
      ).all<{ id: string; endpoint_id: string; event: string; payload: string }>();
      expect(results.map((d) => [d.endpoint_id, d.event])).toEqual([
        [subscribed, "ticket.unsnoozed"],
      ]);
      const payload = await decryptField(
        k,
        {
          organizationId: org.orgId,
          tableName: "webhook_deliveries",
          rowId: results[0]!.id,
          columnName: "payload",
        },
        results[0]!.payload,
      );
      expect(JSON.parse(payload)).toMatchObject({
        event: "ticket.unsnoozed",
        organizationId: org.orgId,
        data: { ticketId: t, ticketNumber: 1001 },
      });
    });
  });

  describe("inbound staging", () => {
    it("S1: suppressed inbound mail is kept for 7 days, not one hour", async () => {
      const org = await seedOrg();
      const eventId = generateId(ID_PREFIXES.inboundMailEvent);
      const key = `_mail-staging/${eventId}.eml`;
      await env.ATTACHMENTS.put(key, "From: a@example.com\r\n\r\nout of office");
      const at = Date.now() - 2 * 3_600_000;
      await env.DB.prepare(
        `INSERT INTO inbound_mail_events (id, inbox_id, organization_id, staging_object_key, envelope_to, status, completed_at, created_at, updated_at)
         VALUES (?, ?, ?, ?, 'support@rezolv.help', 'suppressed', ?, ?, ?)`,
      )
        .bind(eventId, org.inboxId, org.orgId, key, at, at, at)
        .run();
      const taskId = await seedTask("staging", null);
      await routeQueueBatch(
        queueBatch("rezolv-maintenance", { taskId }),
        buildTestEnv(),
        trackingCtx().ctx,
      );
      expect(await rowExists("inbound_mail_events", eventId)).toBe(true);
    });

    it("S2: no raw mail is left without its row when R2 fails in the middle of a sweep", async () => {
      const org = await seedOrg();
      const now = Date.now();
      const keys: string[] = [];
      for (const name of ["a", "b", "c"]) {
        const id = generateId(ID_PREFIXES.inboundMailEvent);
        const key = `_mail-staging/${name}-${id}.eml`;
        keys.push(key);
        await env.ATTACHMENTS.put(key, "From: a@example.com\r\n\r\nhello");
        await env.DB.prepare(
          `INSERT INTO inbound_mail_events (id, inbox_id, organization_id, staging_object_key, envelope_to, status, created_at, updated_at)
           VALUES (?, ?, ?, ?, 'support@rezolv.help', 'processing', ?, ?)`,
        )
          .bind(id, org.inboxId, org.orgId, key, now, now)
          .run();
      }
      let failsNext = false;
      const errors: unknown[] = [];
      const bucket = {
        // One object per page, so that the sweep needs several slices.
        list: (options: R2ListOptions) => env.ATTACHMENTS.list({ ...options, limit: 1 }),
        delete: async (objects: string | string[]) => {
          if (failsNext) {
            failsNext = false;
            throw new Error("delete: internal error (10001)");
          }
          return env.ATTACHMENTS.delete(objects);
        },
      } as unknown as R2Bucket;

      const at = now + 2 * 3_600_000;
      const sweep = async (afterFirstSlice?: () => Promise<unknown>) => {
        const taskId = await seedTask("staging", null);
        for (let slice = 0; slice < 40; slice++) {
          const task = await loadTask(taskId);
          if (task.status !== "pending") return task.status;
          try {
            await processMaintenanceTask(buildTestEnv(), env.DB, bucket, ring(RING_K1), task, at);
          } catch (err: unknown) {
            errors.push(err);
          }
          if (slice === 0) await afterFirstSlice?.();
        }
        return "unfinished";
      };
      const leftovers = async () => {
        const { results } = await env.DB.prepare(
          "SELECT staging_object_key AS key FROM inbound_mail_events WHERE organization_id = ?",
        )
          .bind(org.orgId)
          .all<{ key: string }>();
        const stored = await Promise.all(keys.map((key) => env.ATTACHMENTS.head(key)));
        return {
          raw: stored.filter(Boolean).length,
          withoutRow: keys.filter((key, i) => stored[i] && !results.some((r) => r.key === key)),
        };
      };

      // The mails are finished, and R2 fails, only after the sweep has passed the first object.
      const first = await sweep(async () => {
        await env.DB.prepare(
          "UPDATE inbound_mail_events SET status = 'completed' WHERE organization_id = ?",
        )
          .bind(org.orgId)
          .run();
        failsNext = true;
      });
      expect([first, (await leftovers()).withoutRow]).toEqual(["completed", []]);
      expect([await sweep(), await leftovers()]).toEqual(["completed", { raw: 0, withoutRow: [] }]);
      expect(errors).toEqual([new Error("delete: internal error (10001)")]);
    });
  });

  describe("retention", () => {
    it("R1: retention reaches every organization, not just the first page of ids", async () => {
      const k = ring(RING_K1);
      const now = Date.now();
      const orgs: Org[] = [];
      for (let i = 0; i < 30; i++) {
        const org = await seedOrg(`org_${String(i).padStart(26, "0")}`);
        orgs.push(org);
        await putSetting(org, "retention", {
          resolvedTicketRetentionDays: 30,
          closedTicketRetentionDays: 30,
          auditLogRetentionDays: null,
        });
      }
      const last = orgs[29]!;
      const cust = await seedCustomer(k, last, "retained@example.com");
      const t = await seedTicket(k, last, cust, 1001, {
        status: "resolved",
        updatedAt: now - 90 * DAY_MS,
      });
      for (let i = 0; i < 12; i++) {
        await tick(buildTestEnv(), now + i * TICK_MS);
      }
      expect(await rowExists("tickets", t)).toBe(false);
    });
  });

  describe("key rotation", () => {
    it("K1: a queued reply with an attachment is still sent after the key rotation converges", async () => {
      const org = await seedOrg();
      const k1 = ring(RING_K1);
      const cust = await seedCustomer(k1, org, "reader@example.com");
      const t = await seedTicket(k1, org, cust, 1001);
      const msgId = generateId(ID_PREFIXES.message);
      await (
        await messageStatement(k1, org, t, "see file", { id: msgId, authorType: "agent" })
      ).run();
      const bucket = ssecEnforcingBucket();
      const att = await seedAttachment(k1, org, t, msgId, { bucket });
      const jobId = generateId(ID_PREFIXES.outboundMailJob);
      const envelope = JSON.stringify({
        from: "support@rezolv.help",
        to: "reader@example.com",
        subject: "Re: Subject",
        text: "see file",
        attachments: [
          {
            objectKey: att.key,
            filename: "a.txt",
            contentType: "text/plain",
            size: 16,
            checksum: att.checksum,
            encKeyVersion: "k1",
          },
        ],
      });
      await env.DB.prepare(
        `INSERT INTO outbound_mail_jobs (id, organization_id, message_id, idempotency_key, status, envelope, enc_key_version, created_at, updated_at)
         VALUES (?, ?, ?, ?, 'pending', ?, 'k1', 1, 1)`,
      )
        .bind(
          jobId,
          org.orgId,
          msgId,
          jobId,
          await encryptField(
            k1,
            {
              organizationId: org.orgId,
              tableName: "outbound_mail_jobs",
              rowId: jobId,
              columnName: "envelope",
            },
            envelope,
          ),
        )
        .run();

      const k12 = ring(RING_K1_K2);
      expect(await rotateUntilIdle(k12, bucket)).toBe(true);

      const res = await processOutboundMailJob(
        buildTestEnv({ ENCRYPTION_KEYS: RING_K1_K2, ATTACHMENTS: bucket }),
        env.DB,
        k12,
        jobId,
      );
      expect(res).toMatchObject({ outcome: "sent" });
    });

    it("K2: one undecryptable customer row does not stop the rotation of every later table", async () => {
      const org = await seedOrg();
      const k1 = ring(RING_K1);
      const cust = await seedCustomer(k1, org, "fine@example.com");
      const t = await seedTicket(k1, org, cust, 1001);
      const broken = await seedCustomer(k1, org, "broken@example.com");
      await env.DB.prepare(
        "UPDATE customers SET email = 'enc:v1:k1:AAAAAAAAAAAAAAAA:BBBBBBBBBBBBBBBBBBBBBB' WHERE id = ?",
      )
        .bind(broken)
        .run();

      await rotateUntilIdle(ring(RING_K1_K2));
      const row = await env.DB.prepare("SELECT enc_key_version AS v FROM tickets WHERE id = ?")
        .bind(t)
        .first<{ v: string }>();
      expect(row?.v).toBe("k2");
    });

    it("K3: a complained address stays suppressed once rotation has converged and k1 is removed", async () => {
      const org = await seedOrg();
      const k1 = ring(RING_K1);
      await seedCustomer(k1, org, "complainer@example.com");
      await env.DB.prepare(
        "INSERT INTO mail_suppressions (id, organization_id, address_blind_idx, reason, created_at) VALUES (?, ?, ?, 'complained', 1)",
      )
        .bind(
          generateId(ID_PREFIXES.mailSuppression),
          org.orgId,
          await computeMailSuppressionBlindIndex(k1, org.orgId, "complainer@example.com"),
        )
        .run();
      expect(await rotateUntilIdle(ring(RING_K1_K2))).toBe(true);

      const candidates = await computeMailSuppressionBlindIndexCandidates(
        ring(RING_K2),
        org.orgId,
        "complainer@example.com",
      );
      const hit = await env.DB.prepare(
        "SELECT reason FROM mail_suppressions WHERE organization_id = ? AND address_blind_idx IN (SELECT value FROM json_each(?))",
      )
        .bind(org.orgId, JSON.stringify(candidates))
        .first<{ reason: string }>();
      expect(hit?.reason).toBe("complained");
    });

    it("K3: re-indexing merges an entry recorded under the new key without downgrading a complaint", async () => {
      const org = await seedOrg();
      const k1 = ring(RING_K1);
      const k12 = ring(RING_K1_K2);
      const cases = [
        ["a@example.com", "complained", "hard_bounced"],
        ["b@example.com", "hard_bounced", "complained"],
      ] as const;
      for (const [email, oldReason, newReason] of cases) {
        await seedCustomer(k1, org, email);
        for (const [k, reason] of [
          [k1, oldReason],
          [k12, newReason],
        ] as const) {
          await env.DB.prepare(
            "INSERT INTO mail_suppressions (id, organization_id, address_blind_idx, reason, created_at) VALUES (?, ?, ?, ?, 1)",
          )
            .bind(
              generateId(ID_PREFIXES.mailSuppression),
              org.orgId,
              await computeMailSuppressionBlindIndex(k, org.orgId, email),
              reason,
            )
            .run();
        }
      }
      expect(await rotateUntilIdle(k12)).toBe(true);
      const { results } = await env.DB.prepare(
        "SELECT address_blind_idx AS idx, reason FROM mail_suppressions WHERE organization_id = ?",
      )
        .bind(org.orgId)
        .all<{ idx: string; reason: string }>();
      const expected = await Promise.all(
        cases.map(async ([email]) => ({
          idx: await computeMailSuppressionBlindIndex(ring(RING_K2), org.orgId, email),
          reason: "complained",
        })),
      );
      const byIdx = (a: { idx: string }, b: { idx: string }) => a.idx.localeCompare(b.idx);
      expect(results.sort(byIdx)).toEqual(expected.sort(byIdx));
    });
  });

  describe("privacy", () => {
    it("P1: the DSAR export contains all tickets of a customer with more than 500", async () => {
      const org = await seedOrg();
      const k = ring(RING_K1);
      const cust = await seedCustomer(k, org, "many@example.com");
      for (let i = 0; i < 501; i++) {
        await seedTicket(k, org, cust, 1001 + i, { updatedAt: 1_000 + i });
      }
      const dsar = await exportCustomerDsar(
        env.DB,
        k,
        principalOf(org),
        { liveRole: "owner", isDisabled: false },
        cust,
      );
      expect(dsar.tickets).toHaveLength(501);
    });

    it("P2: messages a customer wrote on another customer's ticket are in their export", async () => {
      const org = await seedOrg();
      const k = ring(RING_K1);
      const requester = await seedCustomer(k, org, "requester@example.com");
      const colleague = await seedCustomer(k, org, "colleague@example.com");
      const t = await seedTicket(k, org, requester, 1001);
      await (
        await messageStatement(k, org, t, "my home address is 1 Elm St", { customerId: colleague })
      ).run();
      const dsar = await exportCustomerDsar(
        env.DB,
        k,
        principalOf(org),
        { liveRole: "owner", isDisabled: false },
        colleague,
      );
      expect(JSON.stringify(dsar)).toContain("1 Elm St");
    });

    it("P3: erasing a customer also removes messages they wrote on another customer's ticket", async () => {
      const org = await seedOrg();
      const k = ring(RING_K1);
      const requester = await seedCustomer(k, org, "requester@example.com");
      const colleague = await seedCustomer(k, org, "colleague@example.com");
      const t = await seedTicket(k, org, requester, 1001);
      const msgId = generateId(ID_PREFIXES.message);
      const original = await messageStatement(k, org, t, "my home address is 1 Elm St", {
        id: msgId,
        customerId: colleague,
      });
      await original.run();
      const before = await env.DB.prepare("SELECT body_text AS b FROM messages WHERE id = ?")
        .bind(msgId)
        .first<{ b: string }>();
      const res = await eraseCustomer(
        env.DB,
        env.ATTACHMENTS,
        { MAINTENANCE_QUEUE: undefined },
        principalOf(org),
        colleague,
      );
      expect(res.status).toBe("completed");
      const after = await env.DB.prepare("SELECT body_text AS b FROM messages WHERE id = ?")
        .bind(msgId)
        .first<{ b: string }>();
      expect(after?.b ?? null).not.toBe(before?.b);
    });

    it("P4: the customer-audience export omits staff uploads that were never sent", async () => {
      const org = await seedOrg();
      const k = ring(RING_K1);
      const cust = await seedCustomer(k, org, "cust@example.com");
      const t = await seedTicket(k, org, cust, 1001);
      await seedAttachment(k, org, t, null, { filename: "internal-fraud-assessment.pdf" });
      const dsar = await exportCustomerDsar(
        env.DB,
        k,
        principalOf(org),
        { liveRole: "owner", isDisabled: false },
        cust,
      );
      expect(JSON.stringify(dsar)).not.toContain("internal-fraud-assessment.pdf");
    });

    it("P5: erasing a customer removes their failed raw inbound mail and sender address", async () => {
      const org = await seedOrg();
      const k = ring(RING_K1);
      const cust = await seedCustomer(k, org, "failed.sender@example.com");
      const eventId = generateId(ID_PREFIXES.inboundMailEvent);
      const key = `_mail-staging/${eventId}.eml`;
      await env.ATTACHMENTS.put(key, "From: failed.sender@example.com\r\n\r\nprivate text");
      await env.DB.prepare(
        `INSERT INTO inbound_mail_events (id, inbox_id, organization_id, staging_object_key, envelope_from, envelope_to, status, terminal_reason, created_at, updated_at)
         VALUES (?, ?, ?, ?, 'failed.sender@example.com', 'support@rezolv.help', 'failed', 'max_retries_exhausted', 1, 1)`,
      )
        .bind(eventId, org.inboxId, org.orgId, key)
        .run();
      const res = await eraseCustomer(
        env.DB,
        env.ATTACHMENTS,
        { MAINTENANCE_QUEUE: undefined },
        principalOf(org),
        cust,
      );
      expect(res.status).toBe("completed");
      // Also allow the later cleanup sweeps to do it (a year of retention has passed).
      const ctx = trackingCtx();
      const taskId = await seedTask("staging", null);
      await routeQueueBatch(queueBatch("rezolv-maintenance", { taskId }), buildTestEnv(), ctx.ctx);
      const row = await env.DB.prepare(
        "SELECT envelope_from AS f FROM inbound_mail_events WHERE id = ?",
      )
        .bind(eventId)
        .first<{ f: string | null }>();
      expect(row?.f ?? null).toBeNull();
      expect(await env.ATTACHMENTS.head(key)).toBeNull();
    });

    it("P3: erasing foreign messages keeps the rest of the ticket and removes every copy of the text", async () => {
      const org = await seedOrg();
      const k = ring(RING_K1);
      const requester = await seedCustomer(k, org, "requester@example.com");
      const colleague = await seedCustomer(k, org, "colleague@example.com");
      const t = await seedTicket(k, org, requester, 1001);
      const kept = generateId(ID_PREFIXES.message);
      const erased = generateId(ID_PREFIXES.message);
      await env.DB.batch([
        await messageStatement(k, org, t, "original question", {
          id: kept,
          customerId: requester,
          createdAt: 1,
        }),
        await messageStatement(k, org, t, "zanzibar address", {
          id: erased,
          customerId: colleague,
          createdAt: 2,
        }),
      ]);
      const file = await seedAttachment(k, org, t, erased);
      await env.DB.prepare(
        "UPDATE tickets SET message_count = 2, last_message_preview = 'enc:copy', updated_at = 5 WHERE id = ?",
      )
        .bind(t)
        .run();
      await refreshTicketSearchDocument(env.DB, k, SEARCH_ENV, org.orgId, t);

      const res = await eraseCustomer(
        env.DB,
        env.ATTACHMENTS,
        { MAINTENANCE_QUEUE: undefined },
        principalOf(org),
        colleague,
        { keyring: k },
      );
      expect(res).toMatchObject({ status: "completed", deletedAttachments: 1 });
      expect([
        await rowExists("messages", kept),
        await rowExists("messages", erased),
        await rowExists("attachments", file.id),
      ]).toEqual([true, false, false]);
      expect(await env.ATTACHMENTS.head(file.key)).toBeNull();
      const ticket = await env.DB.prepare(
        "SELECT message_count AS n, last_message_preview AS preview, updated_at AS at FROM tickets WHERE id = ?",
      )
        .bind(t)
        .first();
      expect(ticket).toEqual({ n: 1, preview: null, at: 5 });

      // The search document is dropped at once and rebuilt by a task for the ticket owner.
      const find = async (word: string) =>
        (await searchTicketIds(env.DB, k, SEARCH_ENV, org.orgId, word)).ticketIds;
      expect(await find("zanzibar")).toEqual([]);
      const task = await env.DB.prepare(
        "SELECT id FROM maintenance_tasks WHERE kind = 'search' AND customer_id = ?",
      )
        .bind(requester)
        .first<{ id: string }>();
      await processMaintenanceTask(
        SEARCH_ENV,
        env.DB,
        env.ATTACHMENTS,
        k,
        await loadTask(task!.id),
      );
      expect([await find("zanzibar"), await find("question")]).toEqual([[], [t]]);
    });

    it("P5: erasure removes recent undelivered mail of this sender and organization only", async () => {
      const org = await seedOrg();
      const otherOrg = await seedOrg();
      const k = ring(RING_K1);
      const cust = await seedCustomer(k, org, "sender@example.com");
      const erased = [
        await seedInboundMail(org, "Sender@Example.com", "failed", { terminal: true }),
        await seedInboundMail(org, "sender@example.com", "staged"),
      ];
      const kept = [
        await seedInboundMail(org, "somebody@example.com", "failed", { terminal: true }),
        await seedInboundMail(otherOrg, "sender@example.com", "failed", { terminal: true }),
      ];
      const res = await eraseCustomer(
        env.DB,
        env.ATTACHMENTS,
        { MAINTENANCE_QUEUE: undefined },
        principalOf(org),
        cust,
        { keyring: k },
      );
      expect(res.status).toBe("completed");
      for (const mail of erased) {
        expect(await rowExists("inbound_mail_events", mail.id)).toBe(false);
        expect(await env.ATTACHMENTS.head(mail.key)).toBeNull();
      }
      for (const mail of kept) {
        expect(await rowExists("inbound_mail_events", mail.id)).toBe(true);
        expect(await env.ATTACHMENTS.head(mail.key)).not.toBeNull();
      }
    });
  });
});
