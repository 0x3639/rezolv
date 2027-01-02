// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { FLE_CONDITIONAL_ENCRYPTED_COLUMNS, FLE_ENCRYPTED_COLUMNS } from "../core";
import {
  computeBlindIndex,
  decryptRow,
  deriveR2SsecKey,
  encryptColumns,
  isEncryptedEnvelope,
  resolveSearchEncryptionMode,
  rewrapBackupDek,
  utf8Decode,
  utf8Encode,
  type Keyring,
} from "../crypto";
import { CRON_QUERIES, type CronQueryName } from "../db/cron-queries";
import type { Env } from "../env";
import { computeMailSuppressionBlindIndexCandidates } from "../mail/utils";
import { sanitizeLogPayload } from "../security";
import { buildSearchRebuildStatement } from "./task-statements";

export const MAX_ROTATION_ROWS_PER_TICK = 20;
/** A page is written as one bound string, and D1 rejects strings over 2 MB. */
const MAX_ROTATION_PAGE_CHARS = 1_800_000;

/** Most D1 statements one page can take: its SELECT, the UPDATE, and one follow-up write. */
const STATEMENTS_PER_PAGE = 3;

export type RotationTableName =
  | "customers"
  | "customer_identities"
  | "tickets"
  | "messages"
  | "attachments"
  | "ticket_drafts"
  | "outbound_mail_jobs"
  | "csat_surveys"
  | "webhook_endpoints"
  | "webhook_deliveries"
  | "organization_backups";

export type RotateFleEnv = Partial<Pick<Env, "SEARCH_ENCRYPTION_MODE">>;

export interface RotateEncryptedFieldsOptions {
  /** Statements the caller can still spend; rotation stops before exceeding it. */
  readonly remaining?: () => number;
}

export interface RotateEncryptedFieldsResult {
  readonly skipped: boolean;
  readonly retiredKeyId: string | null;
  /** Table worked on, or `null` once no row of any table is left on a probed retired key. */
  readonly table: RotationTableName | null;
  readonly rotatedRows: number;
  readonly failedRows: number;
  readonly r2RotatedObjects: number;
  readonly searchRefreshQueuedOrgs: number;
}

type ColumnValues = Readonly<Record<string, string | null>>;

/** Columns of a rotation query; `has_suppressions` is the only non-text one. */
interface RotationRow {
  readonly id: string;
  readonly organization_id: string;
  readonly has_suppressions?: number;
  readonly [column: string]: string | number | null | undefined;
}

interface RotatedRow {
  /** New column values, written by the UPDATE of the table. */
  readonly values: ColumnValues;
  /** Plaintext mail address of this row that may have a suppression entry. */
  readonly address?: string;
  readonly rewroteObject?: boolean;
}

interface RotationContext {
  readonly r2: R2Bucket;
  readonly keyring: Keyring;
  readonly retiredKeyId: string;
}

interface RotationSpec {
  readonly query: CronQueryName;
  /** Columns identifying a row in the UPDATE (default `id`). */
  readonly key?: readonly string[];
  readonly blindIndex?: { readonly source: string; readonly target: string };
  /** Finds the mail address in the decrypted row, for re-indexing `mail_suppressions`. */
  readonly address?: (plain: RotationRow) => unknown;
  /** Extra SET assignments reading the row's new values from `j.value`. */
  readonly set?: string;
  /** Replaces the column re-encryption for tables whose secret lives in R2. */
  readonly rotate?: (ctx: RotationContext, row: RotationRow) => Promise<RotatedRow>;
  /** Search tokens are keyed per organization, so rotated text needs a rebuilt index. */
  readonly refreshesSearch?: boolean;
}

function envelopeRecipient(row: RotationRow): unknown {
  return (JSON.parse(String(row.envelope)) as { readonly to?: unknown }).to;
}

/** Rotation order: customers first, because login-free lookups depend on their blind indexes. */
const ROTATION_SPECS: Readonly<Record<RotationTableName, RotationSpec>> = {
  customers: {
    query: "selectRotationCustomers",
    blindIndex: { source: "email", target: "primary_email_blind_idx" },
    address: (row) => row.email,
  },
  customer_identities: {
    query: "selectRotationCustomerIdentities",
    blindIndex: { source: "address", target: "address_blind_idx" },
    address: (row) => row.address,
  },
  tickets: { query: "selectRotationTickets", refreshesSearch: true },
  messages: { query: "selectRotationMessages", refreshesSearch: true },
  attachments: { query: "selectRotationAttachments", rotate: rotateAttachmentObject },
  ticket_drafts: { query: "selectRotationTicketDrafts", key: ["ticket_id", "user_id"] },
  outbound_mail_jobs: { query: "selectRotationOutboundMailJobs", address: envelopeRecipient },
  csat_surveys: { query: "selectRotationCsatSurveys" },
  webhook_endpoints: { query: "selectRotationWebhookEndpoints" },
  webhook_deliveries: { query: "selectRotationWebhookDeliveries" },
  organization_backups: {
    query: "selectRotationOrganizationBackups",
    rotate: rotateBackupDek,
    set: `cursor = CASE
      WHEN json_valid(cursor) AND json_extract(j.value, '$.wrappedDek') IS NOT NULL
      THEN json_set(cursor, '$.wrappedDek', json_extract(j.value, '$.wrappedDek'))
      ELSE cursor
    END`,
  },
};

export const ROTATION_TABLES = Object.keys(ROTATION_SPECS) as readonly RotationTableName[];

export const ROTATION_EXISTS_PROBE_SQL = `SELECT
  ${ROTATION_TABLES.map(
    (table) => `EXISTS(SELECT 1 FROM ${table} WHERE enc_key_version = ? LIMIT 1) AS ${table}`,
  ).join(",\n  ")}`;

/** Re-encrypts the FLE columns of one row under the active key and recomputes its blind index. */
async function rotateColumns(
  { keyring }: RotationContext,
  table: RotationTableName,
  spec: RotationSpec,
  row: RotationRow,
): Promise<RotatedRow> {
  const organizationId = row.organization_id;
  const columns = [
    ...FLE_ENCRYPTED_COLUMNS[table]!,
    // Generic webhook URLs are stored in plaintext and stay that way.
    ...(FLE_CONDITIONAL_ENCRYPTED_COLUMNS[table] ?? []).filter((c) => isEncryptedEnvelope(row[c])),
  ];
  const plain = await decryptRow(keyring, table, row, columns);
  const pick = (source: RotationRow, names: readonly string[]) =>
    Object.fromEntries(names.map((name) => [name, source[name] ?? null])) as ColumnValues;
  const values: Record<string, string | null> = {
    ...pick(row, FLE_CONDITIONAL_ENCRYPTED_COLUMNS[table] ?? []),
    ...(await encryptColumns(
      keyring,
      { organizationId, tableName: table, rowId: row.id },
      pick(plain, columns),
    )),
  };
  if (spec.blindIndex) {
    values[spec.blindIndex.target] = await computeBlindIndex(keyring, {
      keyId: keyring.activeKeyId,
      organizationId,
      tableName: table,
      columnName: spec.blindIndex.source,
      value: String(plain[spec.blindIndex.source]),
    });
  }
  const address = row.has_suppressions === 1 ? spec.address?.(plain) : undefined;
  return { values, ...(typeof address === "string" ? { address } : {}) };
}

/** Rewrites one SSE-C encrypted R2 object under the active key. */
async function rotateAttachmentObject(
  { r2, keyring, retiredKeyId }: RotationContext,
  row: RotationRow,
): Promise<RotatedRow> {
  const objectKey = String(row.object_key);
  const [retiredKey, activeKey] = await Promise.all([
    deriveR2SsecKey(keyring, retiredKeyId, row.organization_id),
    deriveR2SsecKey(keyring, keyring.activeKeyId, row.organization_id),
  ]);

  let object: R2ObjectBody | null = null;
  let readError: unknown;
  try {
    object = await r2.get(objectKey, { ssecKey: retiredKey.buffer });
  } catch (err: unknown) {
    readError = err;
  }
  if (object) {
    await r2.put(objectKey, await object.arrayBuffer(), {
      httpMetadata: object.httpMetadata,
      customMetadata: object.customMetadata,
      ssecKey: activeKey.buffer,
    });
    return { values: {}, rewroteObject: true };
  }

  // A previous run may have rewritten the object and crashed before updating D1. An object that is
  // absent under both keys was deleted, so only its D1 metadata is left to converge.
  const rewritten = await r2.get(objectKey, { ssecKey: activeKey.buffer });
  await rewritten?.body?.cancel().catch(() => undefined);
  if (!rewritten && readError !== undefined) {
    throw readError;
  }
  return { values: {} };
}

/** Re-wraps the data key of an org-key backup; passphrase backups do not depend on the keyring. */
async function rotateBackupDek(
  { r2, keyring }: RotationContext,
  row: RotationRow,
): Promise<RotatedRow> {
  const dekKey = `${String(row.object_prefix)}_dek.txt`;
  const object = await r2.get(dekKey);
  const wrappedDek = object ? utf8Decode(new Uint8Array(await object.arrayBuffer())).trim() : "";
  if (!wrappedDek.startsWith("bkp-org:")) {
    return { values: {} };
  }
  if (wrappedDek.startsWith(`bkp-org:v1:${keyring.activeKeyId}:`)) {
    // Re-wrapped by a previous run that crashed before updating D1.
    return { values: { wrappedDek } };
  }
  const nextWrappedDek = await rewrapBackupDek(keyring, row.organization_id, row.id, wrappedDek);
  await r2.put(dekKey, utf8Encode(nextWrappedDek), {
    httpMetadata: { contentType: "text/plain; charset=utf-8" },
  });
  return { values: { wrappedDek: nextWrappedDek }, rewroteObject: true };
}

/**
 * Writes the new column values of a page. `updated_at` is deliberately left alone, so that rotation
 * never resets a retention clock. `OR IGNORE` confines a blind index collision to its own row.
 */
function buildUpdateStatement(
  d1: D1Database,
  table: RotationTableName,
  rows: readonly { readonly row: RotationRow; readonly rotated: RotatedRow }[],
  activeKeyId: string,
  retiredKeyId: string,
): D1PreparedStatement {
  const spec = ROTATION_SPECS[table];
  const key = spec.key ?? ["id"];
  const columns = spec.rotate ? [] : Object.keys(rows[0]!.rotated.values);
  const entries = rows.map(({ row, rotated }) => ({
    ...Object.fromEntries(key.map((column) => [column, row[column]])),
    ...rotated.values,
  }));
  return d1
    .prepare(
      `UPDATE OR IGNORE ${table}
       SET ${[
         ...columns.map((column) => `${column} = json_extract(j.value, '$.${column}')`),
         ...(spec.set ? [spec.set] : []),
         "enc_key_version = ?",
       ].join(", ")}
       FROM json_each(?) AS j
       WHERE ${key.map((c) => `${table}.${c} = json_extract(j.value, '$.${c}')`).join(" AND ")}
         AND ${table}.enc_key_version = ?`,
    )
    .bind(activeKeyId, JSON.stringify(entries), retiredKeyId);
}

/**
 * Moves the suppression entries of the given addresses to the active key. Suppressions store only a
 * keyed hash, so they can be re-indexed only while a row with the plaintext address is rotated;
 * without this, complained addresses would receive mail again once the retired key is removed.
 */
async function buildSuppressionStatement(
  d1: D1Database,
  keyring: Keyring,
  addresses: readonly { readonly organizationId: string; readonly address: string }[],
): Promise<D1PreparedStatement> {
  const entries = await Promise.all(
    addresses.map(async ({ organizationId, address }) => {
      const [next, ...previous] = await computeMailSuppressionBlindIndexCandidates(
        keyring,
        organizationId,
        address,
      );
      return previous.map((prev) => ({ organizationId, prev, next }));
    }),
  );
  return d1
    .prepare(
      // An entry recorded under the active key meanwhile is replaced, but a complaint always wins.
      `UPDATE OR REPLACE mail_suppressions
       SET address_blind_idx = json_extract(j.value, '$.next'),
           reason = COALESCE((
             SELECT n.reason FROM mail_suppressions n
             WHERE n.organization_id = json_extract(j.value, '$.organizationId')
               AND n.address_blind_idx = json_extract(j.value, '$.next')
               AND n.reason = 'complained'
           ), mail_suppressions.reason)
       FROM json_each(?) AS j
       WHERE mail_suppressions.organization_id = json_extract(j.value, '$.organizationId')
         AND mail_suppressions.address_blind_idx = json_extract(j.value, '$.prev')`,
    )
    .bind(JSON.stringify(entries.flat()));
}

/**
 * Bounded zero-downtime background FLE & R2 SSE-C key rotation step (Spec 02 §3.6 / §3.8).
 *
 * - Costs **0 D1 queries** while the keyring has no retired key.
 * - Rotates one page (`<= 20` rows) per call. Rows that cannot be decrypted are logged and left on
 *   the retired key; a page or table made up of such rows does not stop the ones after it.
 * - `table: null` means converged: no row of any table is left on a retired key.
 */
export async function rotateEncryptedFields(
  d1: D1Database,
  r2: R2Bucket,
  keyring: Keyring,
  nowMs: number = Date.now(),
  env?: RotateFleEnv,
  options: RotateEncryptedFieldsOptions = {},
): Promise<RotateEncryptedFieldsResult> {
  const remaining = options.remaining ?? (() => Number.POSITIVE_INFINITY);
  const retiredKeyIds = keyring.retiredKeyIds();
  const result = {
    skipped: retiredKeyIds.length === 0,
    retiredKeyId: retiredKeyIds[0] ?? null,
    table: null as RotationTableName | null,
    rotatedRows: 0,
    failedRows: 0,
    r2RotatedObjects: 0,
    searchRefreshQueuedOrgs: 0,
  };
  if (result.skipped) {
    return result;
  }

  const keysToProbe = retiredKeyIds.slice(0, Math.max(1, remaining() - STATEMENTS_PER_PAGE));
  const probes = await d1.batch<Record<RotationTableName, number>>(
    keysToProbe.map((keyId) =>
      d1.prepare(ROTATION_EXISTS_PROBE_SQL).bind(...ROTATION_TABLES.map(() => keyId)),
    ),
  );
  const pages = keysToProbe.flatMap((retiredKeyId, i) =>
    ROTATION_TABLES.filter((table) => probes[i]?.results[0]?.[table] === 1).map((table) => ({
      retiredKeyId,
      table,
      after: "",
    })),
  );
  result.retiredKeyId = pages[0]?.retiredKeyId ?? result.retiredKeyId;
  result.table = pages[0]?.table ?? null;

  // First pages of all tables come before second pages, so no table can hold up another one.
  for (let page = pages.shift(); page; page = pages.shift()) {
    if (remaining() < STATEMENTS_PER_PAGE) {
      break;
    }
    const { retiredKeyId, table, after } = page;
    const spec = ROTATION_SPECS[table];
    const { results: rows } = await d1
      .prepare(CRON_QUERIES[spec.query].sql)
      .bind(retiredKeyId, after, MAX_ROTATION_ROWS_PER_TICK)
      .all<RotationRow>();

    const ctx = { r2, keyring, retiredKeyId };
    const done: { row: RotationRow; rotated: RotatedRow }[] = [];
    let attempted = 0;
    let pageChars = 0;
    for (const row of rows) {
      try {
        const rotated = await (spec.rotate?.(ctx, row) ?? rotateColumns(ctx, table, spec, row));
        pageChars += JSON.stringify(rotated.values).length;
        if (pageChars > MAX_ROTATION_PAGE_CHARS && done.length > 0) {
          break; // The next tick continues with this row.
        }
        done.push({ row, rotated });
      } catch (err: unknown) {
        console.error(
          sanitizeLogPayload({
            event: "fle_row_rotation_failed",
            table,
            organizationId: row.organization_id,
            rowId: row.id,
            error: err,
          }),
        );
      }
      attempted += 1;
    }
    result.r2RotatedObjects += done.filter(({ rotated }) => rotated.rewroteObject).length;

    let rotatedRows = 0;
    if (done.length > 0) {
      const statements = [buildUpdateStatement(d1, table, done, keyring.activeKeyId, retiredKeyId)];
      const addresses = done.flatMap(({ row, rotated }) =>
        rotated.address === undefined
          ? []
          : [{ organizationId: row.organization_id, address: rotated.address }],
      );
      if (addresses.length > 0) {
        statements.push(await buildSuppressionStatement(d1, keyring, addresses));
      }
      if (
        spec.refreshesSearch &&
        resolveSearchEncryptionMode(env?.SEARCH_ENCRYPTION_MODE) === "blind_tokens"
      ) {
        const organizationIds = [...new Set(done.map(({ row }) => row.organization_id))];
        statements.push(
          buildSearchRebuildStatement(
            d1,
            organizationIds.map((organizationId) => ({ organizationId })),
            nowMs,
          ),
        );
        result.searchRefreshQueuedOrgs = organizationIds.length;
      }
      rotatedRows = (await d1.batch(statements))[0]?.meta.changes ?? 0;
    }
    result.failedRows += attempted - rotatedRows;

    if (rotatedRows > 0) {
      return { ...result, retiredKeyId, table, rotatedRows };
    }
    if (attempted < rows.length || rows.length === MAX_ROTATION_ROWS_PER_TICK) {
      pages.push({ retiredKeyId, table, after: rows[attempted - 1]!.id });
    }
  }
  return result;
}
