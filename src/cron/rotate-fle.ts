// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import {
  computeBlindIndex,
  decryptField,
  deriveR2SsecKey,
  encryptField,
  isEncryptedEnvelope,
  reencryptField,
  reencryptNullableField,
  resolveSearchEncryptionMode,
  rewrapBackupDek,
  utf8Decode,
  utf8Encode,
  type Keyring,
} from "../crypto";
import { CRON_QUERIES } from "../db/cron-queries";
import type { Env } from "../env";
import { buildDraftFleRowId, PLAIN_R2_ENC_VERSION } from "../repos";
import { sanitizeLogPayload } from "../security";
import { generateId, ID_PREFIXES } from "../shared/ids";

export const MAX_ROTATION_ROWS_PER_TICK = 20;

export const ROTATION_TABLES = [
  "customers",
  "customer_identities",
  "tickets",
  "messages",
  "attachments",
  "ticket_drafts",
  "outbound_mail_jobs",
  "csat_surveys",
  "webhook_endpoints",
  "webhook_deliveries",
  "organization_backups",
] as const;

export type RotationTableName = (typeof ROTATION_TABLES)[number];

export type RotateFleEnv = Partial<Pick<Env, "SEARCH_ENCRYPTION_MODE" | "R2_SSEC_ENABLED">>;

export interface RotateEncryptedFieldsOptions {
  readonly maxRows?: number;
  readonly remainingBudget?: number;
}

export interface RotateEncryptedFieldsResult {
  readonly skipped: boolean;
  readonly retiredKeyId: string | null;
  readonly table: RotationTableName | null;
  readonly rotatedRows: number;
  readonly failedRows: number;
  readonly r2RotatedObjects: number;
  readonly searchRefreshQueuedOrgs: number;
}

interface TableExistsProbeRow {
  readonly customers: number;
  readonly customer_identities: number;
  readonly tickets: number;
  readonly messages: number;
  readonly attachments: number;
  readonly ticket_drafts: number;
  readonly outbound_mail_jobs: number;
  readonly csat_surveys: number;
  readonly webhook_endpoints: number;
  readonly webhook_deliveries: number;
  readonly organization_backups: number;
}

export const ROTATION_EXISTS_PROBE_SQL = `SELECT
  EXISTS(SELECT 1 FROM customers WHERE enc_key_version = ? LIMIT 1) AS customers,
  EXISTS(SELECT 1 FROM customer_identities WHERE enc_key_version = ? LIMIT 1) AS customer_identities,
  EXISTS(SELECT 1 FROM tickets WHERE enc_key_version = ? LIMIT 1) AS tickets,
  EXISTS(SELECT 1 FROM messages WHERE enc_key_version = ? LIMIT 1) AS messages,
  EXISTS(SELECT 1 FROM attachments WHERE enc_key_version = ? LIMIT 1) AS attachments,
  EXISTS(SELECT 1 FROM ticket_drafts WHERE enc_key_version = ? LIMIT 1) AS ticket_drafts,
  EXISTS(SELECT 1 FROM outbound_mail_jobs WHERE enc_key_version = ? LIMIT 1) AS outbound_mail_jobs,
  EXISTS(SELECT 1 FROM csat_surveys WHERE enc_key_version = ? LIMIT 1) AS csat_surveys,
  EXISTS(SELECT 1 FROM webhook_endpoints WHERE enc_key_version = ? LIMIT 1) AS webhook_endpoints,
  EXISTS(SELECT 1 FROM webhook_deliveries WHERE enc_key_version = ? LIMIT 1) AS webhook_deliveries,
  EXISTS(SELECT 1 FROM organization_backups WHERE enc_key_version = ? LIMIT 1) AS organization_backups`;

/**
 * Enqueues pending `search` refresh tasks for EVERY distinct organization whose `tickets` or
 * `messages` rotated in this batch, using 1 set-based statement and `maintenance_tasks_org_kind_status_idx`.
 */
function buildSearchRefreshStatements(
  d1: D1Database,
  orgIds: ReadonlySet<string>,
  nowMs: number,
  env: RotateFleEnv | undefined,
): { readonly statements: D1PreparedStatement[]; readonly orgCount: number } {
  if (resolveSearchEncryptionMode(env?.SEARCH_ENCRYPTION_MODE) !== "blind_tokens") {
    return { statements: [], orgCount: 0 };
  }
  if (orgIds.size === 0) {
    return { statements: [], orgCount: 0 };
  }
  const entries = [...orgIds].map((orgId) => ({
    id: generateId(ID_PREFIXES.maintenanceTask),
    orgId,
  }));
  return {
    orgCount: entries.length,
    statements: [
      d1
        .prepare(
          `INSERT INTO maintenance_tasks (
             id, kind, organization_id, customer_id, cursor, generation,
             status, attempts, lease_until, dispatch_until, next_attempt_at,
             created_at, updated_at
           )
           SELECT
             json_extract(j.value, '$.id'),
             'search',
             json_extract(j.value, '$.orgId'),
             NULL,
             NULL,
             1,
             'pending',
             0,
             0,
             0,
             ?,
             ?,
             ?
           FROM json_each(?) AS j
           WHERE NOT EXISTS (
             SELECT 1
             FROM maintenance_tasks mt
             WHERE mt.organization_id = json_extract(j.value, '$.orgId')
               AND mt.kind = 'search'
               AND mt.status = 'pending'
           )`,
        )
        .bind(nowMs, nowMs, nowMs, JSON.stringify(entries)),
    ],
  };
}

function logRowRotationFailure(
  table: RotationTableName,
  organizationId: string,
  rowId: string,
  err: unknown,
): void {
  console.error(
    sanitizeLogPayload({
      event: "fle_row_rotation_failed",
      table,
      organizationId,
      rowId,
      error: err,
    }),
  );
}

/**
 * Bounded zero-downtime background FLE & R2 SSE-C key rotation step (Spec 02 §3.6 / §3.8).
 *
 * - Returns immediately with **0 D1 queries** when `keyring.retiredKeyIds().length === 0`.
 * - Probes retired keys in a single batched `d1.batch(...)` covering-index equality seek + exact
 *   `CRON_QUERIES` equality-seek SELECT (NEVER `<>`), rotating 1 table (`<= 20` rows/tick).
 * - Preserves `tickets.updated_at` and `customers.updated_at` so rotation never resets retention clocks.
 * - Isolates per-row decryption/crypto errors so 1 corrupt row never blocks sibling rows.
 * - Recovers idempotently from partial R2 SSE-C copy crashes by falling back to `activeKeyId`.
 * - Enqueues `search` refresh tasks for EVERY distinct org whose `tickets` or `messages` rotated.
 */
export async function rotateEncryptedFields(
  d1: D1Database,
  r2: R2Bucket,
  keyring: Keyring,
  nowMs: number = Date.now(),
  env?: RotateFleEnv,
  options: RotateEncryptedFieldsOptions = {},
): Promise<RotateEncryptedFieldsResult> {
  const retiredKeyIds = keyring.retiredKeyIds();
  if (retiredKeyIds.length === 0) {
    return {
      skipped: true,
      retiredKeyId: null,
      table: null,
      rotatedRows: 0,
      failedRows: 0,
      r2RotatedObjects: 0,
      searchRefreshQueuedOrgs: 0,
    };
  }

  // Combine retired-key probes into a single batched `d1.batch(...)` call (respecting budget).
  const maxProbeKeys =
    options.remainingBudget !== undefined
      ? Math.max(1, Math.min(retiredKeyIds.length, options.remainingBudget - 3))
      : retiredKeyIds.length;
  const keysToProbe = retiredKeyIds.slice(0, maxProbeKeys);

  const probeStatements = keysToProbe.map((retiredKeyId) =>
    d1
      .prepare(ROTATION_EXISTS_PROBE_SQL)
      .bind(
        retiredKeyId,
        retiredKeyId,
        retiredKeyId,
        retiredKeyId,
        retiredKeyId,
        retiredKeyId,
        retiredKeyId,
        retiredKeyId,
        retiredKeyId,
        retiredKeyId,
        retiredKeyId,
      ),
  );
  const probeResults = await d1.batch<TableExistsProbeRow>(probeStatements);

  let selectedKeyId: string | null = null;
  let selectedTable: RotationTableName | null = null;

  for (let i = 0; i < keysToProbe.length; i++) {
    const probe = probeResults[i]?.results?.[0];
    if (!probe) {
      continue;
    }
    for (const table of ROTATION_TABLES) {
      if (probe[table] === 1) {
        selectedKeyId = keysToProbe[i]!;
        selectedTable = table;
        break;
      }
    }
    if (selectedTable !== null) {
      break;
    }
  }

  if (selectedKeyId === null || selectedTable === null) {
    return {
      skipped: false,
      retiredKeyId: keysToProbe[0] ?? null,
      table: null,
      rotatedRows: 0,
      failedRows: 0,
      r2RotatedObjects: 0,
      searchRefreshQueuedOrgs: 0,
    };
  }

  const activeKeyId = keyring.activeKeyId;
  const limit = Math.max(
    1,
    Math.min(Math.floor(options.maxRows ?? MAX_ROTATION_ROWS_PER_TICK), MAX_ROTATION_ROWS_PER_TICK),
  );

  switch (selectedTable) {
    case "customers": {
      const res = await d1
        .prepare(CRON_QUERIES.selectRotationCustomers.sql)
        .bind(selectedKeyId, limit)
        .all<{
          id: string;
          organization_id: string;
          name: string;
          email: string;
          primary_email_blind_idx: string;
          phone: string | null;
          notes: string | null;
          enc_key_version: string;
        }>();

      const rotated: Array<{
        readonly id: string;
        readonly name: string;
        readonly email: string;
        readonly primaryEmailBlindIdx: string;
        readonly phone: string | null;
        readonly notes: string | null;
      }> = [];
      let failedRows = 0;

      for (const row of res.results) {
        try {
          const plaintextEmail = await decryptField(
            keyring,
            {
              organizationId: row.organization_id,
              tableName: "customers",
              rowId: row.id,
              columnName: "email",
            },
            row.email,
          );
          const [nextName, nextEmail, nextEmailBlindIdx, nextPhone, nextNotes] = await Promise.all([
            reencryptField(
              keyring,
              {
                organizationId: row.organization_id,
                tableName: "customers",
                rowId: row.id,
                columnName: "name",
              },
              row.name,
            ),
            encryptField(
              keyring,
              {
                organizationId: row.organization_id,
                tableName: "customers",
                rowId: row.id,
                columnName: "email",
              },
              plaintextEmail,
              activeKeyId,
            ),
            computeBlindIndex(keyring, {
              keyId: activeKeyId,
              organizationId: row.organization_id,
              tableName: "customers",
              columnName: "email",
              value: plaintextEmail,
            }),
            reencryptNullableField(
              keyring,
              {
                organizationId: row.organization_id,
                tableName: "customers",
                rowId: row.id,
                columnName: "phone",
              },
              row.phone,
            ),
            reencryptNullableField(
              keyring,
              {
                organizationId: row.organization_id,
                tableName: "customers",
                rowId: row.id,
                columnName: "notes",
              },
              row.notes,
            ),
          ]);
          rotated.push({
            id: row.id,
            name: nextName,
            email: nextEmail,
            primaryEmailBlindIdx: nextEmailBlindIdx,
            phone: nextPhone,
            notes: nextNotes,
          });
        } catch (err: unknown) {
          failedRows += 1;
          logRowRotationFailure("customers", row.organization_id, row.id, err);
        }
      }

      if (rotated.length > 0) {
        // Preserve `customers.updated_at` so background FLE rotation never resets clocks.
        await d1.batch([
          d1
            .prepare(
              `UPDATE customers
               SET name = json_extract(j.value, '$.name'),
                   email = json_extract(j.value, '$.email'),
                   primary_email_blind_idx = json_extract(j.value, '$.primaryEmailBlindIdx'),
                   phone = json_extract(j.value, '$.phone'),
                   notes = json_extract(j.value, '$.notes'),
                   enc_key_version = ?
               FROM json_each(?) AS j
               WHERE customers.id = json_extract(j.value, '$.id')
                 AND customers.enc_key_version = ?`,
            )
            .bind(activeKeyId, JSON.stringify(rotated), selectedKeyId),
        ]);
      }

      return {
        skipped: false,
        retiredKeyId: selectedKeyId,
        table: selectedTable,
        rotatedRows: rotated.length,
        failedRows,
        r2RotatedObjects: 0,
        searchRefreshQueuedOrgs: 0,
      };
    }

    case "customer_identities": {
      const res = await d1
        .prepare(CRON_QUERIES.selectRotationCustomerIdentities.sql)
        .bind(selectedKeyId, limit)
        .all<{
          id: string;
          organization_id: string;
          customer_id: string;
          address: string;
          address_blind_idx: string;
          enc_key_version: string;
        }>();

      const rotated: Array<{
        readonly id: string;
        readonly address: string;
        readonly addressBlindIdx: string;
      }> = [];
      let failedRows = 0;

      for (const row of res.results) {
        try {
          const plaintextAddress = await decryptField(
            keyring,
            {
              organizationId: row.organization_id,
              tableName: "customer_identities",
              rowId: row.id,
              columnName: "address",
            },
            row.address,
          );
          const [nextAddress, nextAddressBlindIdx] = await Promise.all([
            encryptField(
              keyring,
              {
                organizationId: row.organization_id,
                tableName: "customer_identities",
                rowId: row.id,
                columnName: "address",
              },
              plaintextAddress,
              activeKeyId,
            ),
            computeBlindIndex(keyring, {
              keyId: activeKeyId,
              organizationId: row.organization_id,
              tableName: "customer_identities",
              columnName: "address",
              value: plaintextAddress,
            }),
          ]);
          rotated.push({
            id: row.id,
            address: nextAddress,
            addressBlindIdx: nextAddressBlindIdx,
          });
        } catch (err: unknown) {
          failedRows += 1;
          logRowRotationFailure("customer_identities", row.organization_id, row.id, err);
        }
      }

      if (rotated.length > 0) {
        await d1.batch([
          d1
            .prepare(
              `UPDATE customer_identities
               SET address = json_extract(j.value, '$.address'),
                   address_blind_idx = json_extract(j.value, '$.addressBlindIdx'),
                   enc_key_version = ?
               FROM json_each(?) AS j
               WHERE customer_identities.id = json_extract(j.value, '$.id')
                 AND customer_identities.enc_key_version = ?`,
            )
            .bind(activeKeyId, JSON.stringify(rotated), selectedKeyId),
        ]);
      }

      return {
        skipped: false,
        retiredKeyId: selectedKeyId,
        table: selectedTable,
        rotatedRows: rotated.length,
        failedRows,
        r2RotatedObjects: 0,
        searchRefreshQueuedOrgs: 0,
      };
    }

    case "tickets": {
      const res = await d1
        .prepare(CRON_QUERIES.selectRotationTickets.sql)
        .bind(selectedKeyId, limit)
        .all<{
          id: string;
          organization_id: string;
          subject: string;
          last_message_preview: string | null;
          snooze_reason: string | null;
          enc_key_version: string;
        }>();

      const orgIds = new Set<string>();
      const rotated: Array<{
        readonly id: string;
        readonly subject: string;
        readonly lastMessagePreview: string | null;
        readonly snoozeReason: string | null;
      }> = [];
      let failedRows = 0;

      for (const row of res.results) {
        try {
          const [nextSubject, nextPreview, nextSnoozeReason] = await Promise.all([
            reencryptField(
              keyring,
              {
                organizationId: row.organization_id,
                tableName: "tickets",
                rowId: row.id,
                columnName: "subject",
              },
              row.subject,
            ),
            reencryptNullableField(
              keyring,
              {
                organizationId: row.organization_id,
                tableName: "tickets",
                rowId: row.id,
                columnName: "last_message_preview",
              },
              row.last_message_preview,
            ),
            reencryptNullableField(
              keyring,
              {
                organizationId: row.organization_id,
                tableName: "tickets",
                rowId: row.id,
                columnName: "snooze_reason",
              },
              row.snooze_reason,
            ),
          ]);
          orgIds.add(row.organization_id);
          rotated.push({
            id: row.id,
            subject: nextSubject,
            lastMessagePreview: nextPreview,
            snoozeReason: nextSnoozeReason,
          });
        } catch (err: unknown) {
          failedRows += 1;
          logRowRotationFailure("tickets", row.organization_id, row.id, err);
        }
      }

      let searchRefreshQueuedOrgs = 0;
      if (rotated.length > 0) {
        const searchPlan = buildSearchRefreshStatements(d1, orgIds, nowMs, env);
        searchRefreshQueuedOrgs = searchPlan.orgCount;
        // Preserve `tickets.updated_at` so background FLE rotation NEVER resets retention clocks!
        await d1.batch([
          d1
            .prepare(
              `UPDATE tickets
               SET subject = json_extract(j.value, '$.subject'),
                   last_message_preview = json_extract(j.value, '$.lastMessagePreview'),
                   snooze_reason = json_extract(j.value, '$.snoozeReason'),
                   enc_key_version = ?
               FROM json_each(?) AS j
               WHERE tickets.id = json_extract(j.value, '$.id')
                 AND tickets.enc_key_version = ?`,
            )
            .bind(activeKeyId, JSON.stringify(rotated), selectedKeyId),
          ...searchPlan.statements,
        ]);
      }

      return {
        skipped: false,
        retiredKeyId: selectedKeyId,
        table: selectedTable,
        rotatedRows: rotated.length,
        failedRows,
        r2RotatedObjects: 0,
        searchRefreshQueuedOrgs,
      };
    }

    case "messages": {
      const res = await d1
        .prepare(CRON_QUERIES.selectRotationMessages.sql)
        .bind(selectedKeyId, limit)
        .all<{
          id: string;
          organization_id: string;
          ticket_id: string;
          body_text: string;
          body_html: string | null;
          enc_key_version: string;
        }>();

      const orgIds = new Set<string>();
      const rotated: Array<{
        readonly id: string;
        readonly bodyText: string;
        readonly bodyHtml: string | null;
      }> = [];
      let failedRows = 0;

      for (const row of res.results) {
        try {
          const [nextBodyText, nextBodyHtml] = await Promise.all([
            reencryptField(
              keyring,
              {
                organizationId: row.organization_id,
                tableName: "messages",
                rowId: row.id,
                columnName: "body_text",
              },
              row.body_text,
            ),
            reencryptNullableField(
              keyring,
              {
                organizationId: row.organization_id,
                tableName: "messages",
                rowId: row.id,
                columnName: "body_html",
              },
              row.body_html,
            ),
          ]);
          orgIds.add(row.organization_id);
          rotated.push({
            id: row.id,
            bodyText: nextBodyText,
            bodyHtml: nextBodyHtml,
          });
        } catch (err: unknown) {
          failedRows += 1;
          logRowRotationFailure("messages", row.organization_id, row.id, err);
        }
      }

      let searchRefreshQueuedOrgs = 0;
      if (rotated.length > 0) {
        const searchPlan = buildSearchRefreshStatements(d1, orgIds, nowMs, env);
        searchRefreshQueuedOrgs = searchPlan.orgCount;
        await d1.batch([
          d1
            .prepare(
              `UPDATE messages
               SET body_text = json_extract(j.value, '$.bodyText'),
                   body_html = json_extract(j.value, '$.bodyHtml'),
                   enc_key_version = ?
               FROM json_each(?) AS j
               WHERE messages.id = json_extract(j.value, '$.id')
                 AND messages.enc_key_version = ?`,
            )
            .bind(activeKeyId, JSON.stringify(rotated), selectedKeyId),
          ...searchPlan.statements,
        ]);
      }

      return {
        skipped: false,
        retiredKeyId: selectedKeyId,
        table: selectedTable,
        rotatedRows: rotated.length,
        failedRows,
        r2RotatedObjects: 0,
        searchRefreshQueuedOrgs,
      };
    }

    case "attachments": {
      const res = await d1
        .prepare(CRON_QUERIES.selectRotationAttachments.sql)
        .bind(selectedKeyId, limit)
        .all<{
          id: string;
          organization_id: string;
          object_key: string;
          enc_key_version: string;
        }>();

      const rotatedIds: string[] = [];
      let r2RotatedObjects = 0;
      let failedRows = 0;

      for (const row of res.results) {
        if (row.enc_key_version === PLAIN_R2_ENC_VERSION) {
          continue;
        }
        try {
          const [oldSsecKey, newSsecKey] = await Promise.all([
            deriveR2SsecKey(keyring, row.enc_key_version, row.organization_id),
            deriveR2SsecKey(keyring, activeKeyId, row.organization_id),
          ]);

          let oldObj: R2ObjectBody | null = null;
          let oldReadFailed = false;
          try {
            oldObj = await r2.get(row.object_key, { ssecKey: oldSsecKey.buffer });
          } catch {
            oldReadFailed = true;
          }

          if (oldObj) {
            const bytes = new Uint8Array(await oldObj.arrayBuffer());
            await r2.put(row.object_key, bytes, {
              httpMetadata: oldObj.httpMetadata,
              customMetadata: oldObj.customMetadata,
              ssecKey: newSsecKey.buffer,
            });
            r2RotatedObjects += 1;
            rotatedIds.push(row.id);
          } else {
            // Crash-recovery fallback: if a prior run already rewrote R2 under `activeKeyId`
            // before D1 updated `enc_key_version`, reading under `newSsecKey` succeeds!
            const alreadyActiveObj = await r2.get(row.object_key, { ssecKey: newSsecKey.buffer });
            if (alreadyActiveObj) {
              await alreadyActiveObj.body?.cancel().catch(() => undefined);
              rotatedIds.push(row.id);
            } else if (!oldReadFailed) {
              // Object is absent under both keys (already deleted) -> converge D1 metadata.
              rotatedIds.push(row.id);
            } else {
              throw new Error("R2 SSE-C read failed under both retired and active keys.");
            }
          }
        } catch (err: unknown) {
          failedRows += 1;
          logRowRotationFailure("attachments", row.organization_id, row.id, err);
        }
      }

      if (rotatedIds.length > 0) {
        await d1.batch([
          d1
            .prepare(
              `UPDATE attachments
               SET enc_key_version = ?
               WHERE id IN (SELECT value FROM json_each(?))
                 AND enc_key_version = ?`,
            )
            .bind(activeKeyId, JSON.stringify(rotatedIds), selectedKeyId),
        ]);
      }

      return {
        skipped: false,
        retiredKeyId: selectedKeyId,
        table: selectedTable,
        rotatedRows: rotatedIds.length,
        failedRows,
        r2RotatedObjects,
        searchRefreshQueuedOrgs: 0,
      };
    }

    case "ticket_drafts": {
      const res = await d1
        .prepare(CRON_QUERIES.selectRotationTicketDrafts.sql)
        .bind(selectedKeyId, limit)
        .all<{
          ticket_id: string;
          user_id: string;
          organization_id: string;
          body: string;
          enc_key_version: string;
        }>();

      const rotated: Array<{
        readonly ticketId: string;
        readonly userId: string;
        readonly body: string;
      }> = [];
      let failedRows = 0;

      for (const row of res.results) {
        try {
          const nextBody = await reencryptField(
            keyring,
            {
              organizationId: row.organization_id,
              tableName: "ticket_drafts",
              rowId: buildDraftFleRowId(row.ticket_id, row.user_id),
              columnName: "body",
            },
            row.body,
          );
          rotated.push({
            ticketId: row.ticket_id,
            userId: row.user_id,
            body: nextBody,
          });
        } catch (err: unknown) {
          failedRows += 1;
          logRowRotationFailure(
            "ticket_drafts",
            row.organization_id,
            buildDraftFleRowId(row.ticket_id, row.user_id),
            err,
          );
        }
      }

      if (rotated.length > 0) {
        await d1.batch([
          d1
            .prepare(
              `UPDATE ticket_drafts
               SET body = json_extract(j.value, '$.body'),
                   enc_key_version = ?
               FROM json_each(?) AS j
               WHERE ticket_drafts.ticket_id = json_extract(j.value, '$.ticketId')
                 AND ticket_drafts.user_id = json_extract(j.value, '$.userId')
                 AND ticket_drafts.enc_key_version = ?`,
            )
            .bind(activeKeyId, JSON.stringify(rotated), selectedKeyId),
        ]);
      }

      return {
        skipped: false,
        retiredKeyId: selectedKeyId,
        table: selectedTable,
        rotatedRows: rotated.length,
        failedRows,
        r2RotatedObjects: 0,
        searchRefreshQueuedOrgs: 0,
      };
    }

    case "outbound_mail_jobs": {
      const res = await d1
        .prepare(CRON_QUERIES.selectRotationOutboundMailJobs.sql)
        .bind(selectedKeyId, limit)
        .all<{
          id: string;
          organization_id: string;
          envelope: string;
          enc_key_version: string;
        }>();

      const rotated: Array<{ readonly id: string; readonly envelope: string }> = [];
      let failedRows = 0;

      for (const row of res.results) {
        try {
          const nextEnvelope = await reencryptField(
            keyring,
            {
              organizationId: row.organization_id,
              tableName: "outbound_mail_jobs",
              rowId: row.id,
              columnName: "envelope",
            },
            row.envelope,
          );
          rotated.push({ id: row.id, envelope: nextEnvelope });
        } catch (err: unknown) {
          failedRows += 1;
          logRowRotationFailure("outbound_mail_jobs", row.organization_id, row.id, err);
        }
      }

      if (rotated.length > 0) {
        await d1.batch([
          d1
            .prepare(
              `UPDATE outbound_mail_jobs
               SET envelope = json_extract(j.value, '$.envelope'),
                   enc_key_version = ?
               FROM json_each(?) AS j
               WHERE outbound_mail_jobs.id = json_extract(j.value, '$.id')
                 AND outbound_mail_jobs.enc_key_version = ?`,
            )
            .bind(activeKeyId, JSON.stringify(rotated), selectedKeyId),
        ]);
      }

      return {
        skipped: false,
        retiredKeyId: selectedKeyId,
        table: selectedTable,
        rotatedRows: rotated.length,
        failedRows,
        r2RotatedObjects: 0,
        searchRefreshQueuedOrgs: 0,
      };
    }

    case "csat_surveys": {
      const res = await d1
        .prepare(CRON_QUERIES.selectRotationCsatSurveys.sql)
        .bind(selectedKeyId, limit)
        .all<{
          id: string;
          organization_id: string;
          comment: string | null;
          enc_key_version: string;
        }>();

      const rotated: Array<{ readonly id: string; readonly comment: string | null }> = [];
      let failedRows = 0;

      for (const row of res.results) {
        try {
          const nextComment = await reencryptNullableField(
            keyring,
            {
              organizationId: row.organization_id,
              tableName: "csat_surveys",
              rowId: row.id,
              columnName: "comment",
            },
            row.comment,
          );
          rotated.push({ id: row.id, comment: nextComment });
        } catch (err: unknown) {
          failedRows += 1;
          logRowRotationFailure("csat_surveys", row.organization_id, row.id, err);
        }
      }

      if (rotated.length > 0) {
        await d1.batch([
          d1
            .prepare(
              `UPDATE csat_surveys
               SET comment = json_extract(j.value, '$.comment'),
                   enc_key_version = ?
               FROM json_each(?) AS j
               WHERE csat_surveys.id = json_extract(j.value, '$.id')
                 AND csat_surveys.enc_key_version = ?`,
            )
            .bind(activeKeyId, JSON.stringify(rotated), selectedKeyId),
        ]);
      }

      return {
        skipped: false,
        retiredKeyId: selectedKeyId,
        table: selectedTable,
        rotatedRows: rotated.length,
        failedRows,
        r2RotatedObjects: 0,
        searchRefreshQueuedOrgs: 0,
      };
    }

    case "webhook_endpoints": {
      const res = await d1
        .prepare(CRON_QUERIES.selectRotationWebhookEndpoints.sql)
        .bind(selectedKeyId, limit)
        .all<{
          id: string;
          organization_id: string;
          kind: string;
          url: string;
          secret: string | null;
          config: string | null;
          enc_key_version: string;
        }>();

      const rotated: Array<{
        readonly id: string;
        readonly url: string;
        readonly secret: string | null;
        readonly config: string | null;
      }> = [];
      let failedRows = 0;

      for (const row of res.results) {
        try {
          const [nextUrl, nextSecret, nextConfig] = await Promise.all([
            isEncryptedEnvelope(row.url)
              ? reencryptField(
                  keyring,
                  {
                    organizationId: row.organization_id,
                    tableName: "webhook_endpoints",
                    rowId: row.id,
                    columnName: "url",
                  },
                  row.url,
                )
              : Promise.resolve(row.url),
            reencryptNullableField(
              keyring,
              {
                organizationId: row.organization_id,
                tableName: "webhook_endpoints",
                rowId: row.id,
                columnName: "secret",
              },
              row.secret,
            ),
            reencryptNullableField(
              keyring,
              {
                organizationId: row.organization_id,
                tableName: "webhook_endpoints",
                rowId: row.id,
                columnName: "config",
              },
              row.config,
            ),
          ]);
          rotated.push({
            id: row.id,
            url: nextUrl,
            secret: nextSecret,
            config: nextConfig,
          });
        } catch (err: unknown) {
          failedRows += 1;
          logRowRotationFailure("webhook_endpoints", row.organization_id, row.id, err);
        }
      }

      if (rotated.length > 0) {
        await d1.batch([
          d1
            .prepare(
              `UPDATE webhook_endpoints
               SET url = json_extract(j.value, '$.url'),
                   secret = json_extract(j.value, '$.secret'),
                   config = json_extract(j.value, '$.config'),
                   enc_key_version = ?
               FROM json_each(?) AS j
               WHERE webhook_endpoints.id = json_extract(j.value, '$.id')
                 AND webhook_endpoints.enc_key_version = ?`,
            )
            .bind(activeKeyId, JSON.stringify(rotated), selectedKeyId),
        ]);
      }

      return {
        skipped: false,
        retiredKeyId: selectedKeyId,
        table: selectedTable,
        rotatedRows: rotated.length,
        failedRows,
        r2RotatedObjects: 0,
        searchRefreshQueuedOrgs: 0,
      };
    }

    case "webhook_deliveries": {
      const res = await d1
        .prepare(CRON_QUERIES.selectRotationWebhookDeliveries.sql)
        .bind(selectedKeyId, limit)
        .all<{
          id: string;
          organization_id: string;
          payload: string;
          enc_key_version: string;
        }>();

      const rotated: Array<{ readonly id: string; readonly payload: string }> = [];
      let failedRows = 0;

      for (const row of res.results) {
        try {
          const nextPayload = await reencryptField(
            keyring,
            {
              organizationId: row.organization_id,
              tableName: "webhook_deliveries",
              rowId: row.id,
              columnName: "payload",
            },
            row.payload,
          );
          rotated.push({ id: row.id, payload: nextPayload });
        } catch (err: unknown) {
          failedRows += 1;
          logRowRotationFailure("webhook_deliveries", row.organization_id, row.id, err);
        }
      }

      if (rotated.length > 0) {
        await d1.batch([
          d1
            .prepare(
              `UPDATE webhook_deliveries
               SET payload = json_extract(j.value, '$.payload'),
                   enc_key_version = ?
               FROM json_each(?) AS j
               WHERE webhook_deliveries.id = json_extract(j.value, '$.id')
                 AND webhook_deliveries.enc_key_version = ?`,
            )
            .bind(activeKeyId, JSON.stringify(rotated), selectedKeyId),
        ]);
      }

      return {
        skipped: false,
        retiredKeyId: selectedKeyId,
        table: selectedTable,
        rotatedRows: rotated.length,
        failedRows,
        r2RotatedObjects: 0,
        searchRefreshQueuedOrgs: 0,
      };
    }

    case "organization_backups": {
      const res = await d1
        .prepare(CRON_QUERIES.selectRotationOrganizationBackups.sql)
        .bind(selectedKeyId, limit)
        .all<{
          id: string;
          organization_id: string;
          object_prefix: string;
          enc_key_version: string;
        }>();

      const rotated: Array<{ readonly id: string; readonly wrappedDek: string | null }> = [];
      let r2RotatedObjects = 0;
      let failedRows = 0;

      for (const row of res.results) {
        try {
          const dekKey = `${row.object_prefix}_dek.txt`;
          const dekObj = await r2.get(dekKey);
          let nextWrappedDek: string | null = null;
          if (dekObj) {
            const oldWrappedDek = utf8Decode(new Uint8Array(await dekObj.arrayBuffer())).trim();
            if (oldWrappedDek.startsWith("bkp-org:")) {
              if (oldWrappedDek.startsWith(`bkp-org:v1:${activeKeyId}:`)) {
                // Already rewrapped under activeKeyId before a prior crash.
                nextWrappedDek = oldWrappedDek;
              } else {
                nextWrappedDek = await rewrapBackupDek(
                  keyring,
                  row.organization_id,
                  row.id,
                  oldWrappedDek,
                );
                await r2.put(dekKey, utf8Encode(nextWrappedDek), {
                  httpMetadata: { contentType: "text/plain; charset=utf-8" },
                });
                r2RotatedObjects += 1;
              }
            }
          }
          rotated.push({ id: row.id, wrappedDek: nextWrappedDek });
        } catch (err: unknown) {
          failedRows += 1;
          logRowRotationFailure("organization_backups", row.organization_id, row.id, err);
        }
      }

      if (rotated.length > 0) {
        await d1.batch([
          d1
            .prepare(
              `UPDATE organization_backups
               SET cursor = CASE
                     WHEN cursor IS NOT NULL
                          AND json_valid(cursor)
                          AND json_extract(j.value, '$.wrappedDek') IS NOT NULL
                     THEN json_set(cursor, '$.wrappedDek', json_extract(j.value, '$.wrappedDek'))
                     ELSE cursor
                   END,
                   enc_key_version = ?
               FROM json_each(?) AS j
               WHERE organization_backups.id = json_extract(j.value, '$.id')
                 AND organization_backups.enc_key_version = ?`,
            )
            .bind(activeKeyId, JSON.stringify(rotated), selectedKeyId),
        ]);
      }

      return {
        skipped: false,
        retiredKeyId: selectedKeyId,
        table: selectedTable,
        rotatedRows: rotated.length,
        failedRows,
        r2RotatedObjects,
        searchRefreshQueuedOrgs: 0,
      };
    }
  }
}
