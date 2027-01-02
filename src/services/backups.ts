// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { FLE_ENCRYPTED_COLUMNS, MAX_PRIVACY_ROWS, redactOutboundJobs } from "../core";
import {
  createBackupArchiveCrypto,
  CryptoIntegrityError,
  decryptRow,
  isEncryptedEnvelope,
  utf8Decode,
  utf8Encode,
  type BackupArchiveCrypto,
  type BackupTableManifestEntry,
  type Keyring,
} from "../crypto";
import { BACKUP_COLUMNS, CRON_QUERIES } from "../db/cron-queries";
import { camelRow, type DbRow } from "../db/rows";
import type { SessionRecord } from "../middleware";
import {
  buildKeysetPage,
  clampPaginationLimit,
  decodeKeysetCursor,
  resolveActorLabel,
  resolveActorType,
} from "../repos";
import { sanitizeLogPayload } from "../security";
import {
  AppError,
  ConflictError,
  ERROR_CODES,
  ForbiddenError,
  NotFoundError,
  ValidationError,
} from "../shared/errors";
import { generateId, ID_PREFIXES } from "../shared/ids";
import { parseJsonObject } from "../shared/json";
import type { BackupStatus, PaginatedResponse, Principal } from "../shared/types";
import { buildActivityLogStatement } from "./primitives";

export const BACKUP_SCHEDULE_SETTING_KEY = "backup_schedule";
export const BACKUP_RETENTION_MS = 7 * 86_400_000; // 7 days
export const BACKUP_CHUNK_ROWS = 200;
export const DEFAULT_INITIAL_BACKUP_BATCHES = 30;
export const DEFAULT_PASSPHRASE_BACKUP_BATCHES = 120;
/** A running backup without any progress for this long is given up. */
export const MAX_BACKUP_STALE_MS = 24 * 60 * 60_000; // 24 hours
/** How long a backup is hidden from the cron while the creating request still works on it. */
const REQUEST_LEASE_MS = 15 * 60_000;

/**
 * Compile-time allow-list of tenant tables and columns included in encrypted backup exports.
 * Explicitly EXCLUDES `sessions`, `password_reset_tokens`, `organization_invitations`,
 * `users.password_hash`, `api_keys.key_hash`, `webhook_endpoints.{secret,config}`,
 * `webhook_deliveries`, `inbound_mail_events` (`staging_object_key`), and transient caches.
 */
const BACKUP_TABLE_COLUMNS = {
  organizations: "id, name, slug, support_email, next_ticket_number, created_at, updated_at",
  organization_memberships: `t.organization_id, t.user_id, t.role, t.disabled_at, t.created_at,
    u.name AS user_name, u.email AS user_email`,
  organization_settings: "organization_id, key, value, updated_by_user_id, updated_at",
  inboxes: `id, organization_id, name, email_address, provider, is_default, disabled_at,
    created_at, updated_at`,
  teams: "id, organization_id, name, created_at, updated_at",
  team_members: "organization_id, team_id, user_id, created_at",
  tags: "id, organization_id, name, color, created_at",
  customers: `id, organization_id, name, email, company, phone, notes, last_contacted_at,
    created_at, updated_at`,
  customer_identities: `id, organization_id, customer_id, kind, address, is_primary, source,
    created_at, updated_at`,
  customer_tags: "organization_id, customer_id, tag_id",
  tickets: `id, organization_id, number, customer_id, inbox_id, subject, status, priority,
    assigned_user_id, assigned_team_id, last_message_preview, message_count,
    last_customer_reply_at, last_agent_reply_at, last_reply_at, waiting_since, resolved_at,
    closed_at, version, sla_policy_id, first_response_due_at, resolution_due_at,
    first_response_at, next_sla_due_at, next_sla_kind, sla_state, snoozed_until,
    snooze_started_at, snooze_reason, snoozed_total_ms, created_at, updated_at`,
  messages: `id, organization_id, ticket_id, author_type, author_user_id, author_customer_id, kind,
    body_format, body_text, body_html, provider_message_id, client_message_id, rfc_message_id,
    delivery_status, created_at`,
  attachments: `id, organization_id, ticket_id, message_id, filename, content_type, size, checksum,
    uploaded_by_user_id, created_at`,
  ticket_tags: "organization_id, ticket_id, tag_id",
  ticket_assignments: `id, organization_id, ticket_id, assigned_to_user_id, assigned_by_user_id,
    created_at`,
  saved_views: `id, organization_id, owner_user_id, name, visibility, filters, created_at,
    updated_at`,
  saved_replies: `id, organization_id, name, content, category, created_by_user_id, created_at,
    updated_at`,
  sla_policies: `id, organization_id, name, priority, first_response_minutes, resolution_minutes,
    enabled, created_at, updated_at`,
  csat_surveys: `id, organization_id, ticket_id, customer_id, message_id, rating, comment, sent_at,
    expires_at, responded_at, consumed_at, created_at, updated_at`,
  kb_articles: `id, organization_id, title, slug, category, body_format, body, status, version,
    published_at, created_by_user_id, created_at, updated_at`,
  automation_rules: `id, organization_id, name, enabled, position, conditions, actions,
    created_by_user_id, created_at, updated_at`,
  automation_runs: "id, organization_id, rule_id, ticket_id, event_key, applied, created_at",
  // Strictly OMIT `key_hash`!
  api_keys: `id, organization_id, name, prefix, scopes, inbox_ids, created_by_user_id, last_used_at,
    expires_at, revoked_at, created_at, updated_at`,
  // Strictly OMIT `secret` and `config`; credentialed Slack/Telegram URLs are redacted below.
  webhook_endpoints: `id, organization_id, kind, url, events, enabled, failure_count, disabled_at,
    last_success_at, last_error, created_at, updated_at`,
  outbound_mail_jobs: `id, organization_id, message_id, idempotency_key, status, attempts,
    next_attempt_at, provider_message_id, last_error, terminal_reason, generation,
    first_attempt_at, send_attempted_at, envelope, sent_at, created_at, updated_at`,
  activity_logs: `id, organization_id, ticket_id, actor_user_id, actor_type, actor_label, event_type,
    entity_type, entity_id, metadata, request_id, created_at`,
} as const;

export type BackupExportTable = keyof typeof BACKUP_TABLE_COLUMNS;

/** Export order; a running backup's cursor stores an index into this list. */
export const BACKUP_EXPORT_TABLES = Object.keys(
  BACKUP_TABLE_COLUMNS,
) as readonly BackupExportTable[];

const SIGNED_RATE_URL_RE = /\/rate\/[A-Za-z0-9._~-]+/gi;
// Redacts both `+reply-<base32>` and `+t<digits>.<base32>` signed reply-to tags
const SIGNED_REPLY_TAG_RE = /(?:\+reply-[a-z2-7]+|\+t\d+\.[a-z2-7]+)(?=@)/gi;

export type BackupWrappingMode = "org_key" | "passphrase";

export interface BackupScheduleSetting {
  readonly enabled: boolean;
  readonly dayOfWeek: number;
  readonly hourUtc: number;
  readonly lastScheduledAt: number | null;
}

interface BackupFields {
  readonly id: string;
  readonly organizationId: string;
  readonly status: BackupStatus;
  readonly objectPrefix: string;
  readonly sizeBytes: number;
  readonly encKeyVersion: string;
  readonly requestedByUserId: string | null;
  readonly startedAt: number;
  readonly completedAt: number | null;
  readonly expiresAt: number | null;
  readonly error: string | null;
  readonly createdAt: number;
  readonly updatedAt: number;
}

export interface BackupSummary extends BackupFields {
  readonly rowCounts: Readonly<Record<string, number>>;
  readonly wrappingMode: BackupWrappingMode;
}

type BackupDbRow = DbRow<BackupFields> & {
  readonly row_counts: string;
  readonly cursor: string | null;
};

export interface CreateBackupInput {
  readonly passphrase?: string;
  readonly maxInitialBatches?: number;
  /** Optional rows-per-chunk override (defaults to `BACKUP_CHUNK_ROWS = 200`). */
  readonly chunkRows?: number;
}

export interface BackupMutationContext {
  readonly session?: SessionRecord;
  readonly requestId?: string | null;
  readonly nowMs?: number;
}

export interface BackupCronBudgetOptions {
  /** Hard ceiling on D1 SQL statements executed during this call. */
  readonly maxStatements?: number;
  /** Optional chunk row cap override (defaults to `BACKUP_CHUNK_ROWS = 200`). */
  readonly chunkRows?: number;
}

interface BackupCursorState {
  readonly completed: boolean;
  readonly wrappingMode: BackupWrappingMode;
  readonly wrappedDek: string | null;
  readonly tableIndex: number;
  readonly chunkSeq: number;
  readonly lastRowId: number;
  readonly currentTableRowCount: number;
  readonly tableManifest: Record<string, BackupTableManifestEntry>;
  readonly rowCounts: Record<string, number>;
  readonly totalBytes: number;
}

function createInitialCursor(
  wrappingMode: BackupWrappingMode,
  wrappedDek: string | null,
): BackupCursorState {
  return {
    completed: false,
    wrappingMode,
    wrappedDek,
    tableIndex: 0,
    chunkSeq: 0,
    lastRowId: 0,
    currentTableRowCount: 0,
    tableManifest: {},
    rowCounts: {},
    totalBytes: 0,
  };
}

function parseCursorState(backup: BackupDbRow): BackupCursorState {
  const isPassphrase = backup.enc_key_version === "passphrase";
  const initial = createInitialCursor(isPassphrase ? "passphrase" : "org_key", null);
  const parsed = parseJsonObject(backup.cursor) as Partial<BackupCursorState> | null;
  return parsed === null
    ? initial
    : {
        ...initial,
        ...parsed,
        wrappingMode:
          isPassphrase || parsed.wrappingMode === "passphrase" ? "passphrase" : "org_key",
      };
}

function formatBackupSummary(row: BackupDbRow): BackupSummary {
  const { row_counts: rowCounts, cursor: _cursor, ...fields } = row;
  return {
    ...camelRow(fields),
    rowCounts: (parseJsonObject(rowCounts) ?? {}) as Record<string, number>,
    wrappingMode: parseCursorState(row).wrappingMode,
  };
}

function parseBackupScheduleSetting(raw: string | undefined): BackupScheduleSetting {
  const parsed = parseJsonObject(raw) ?? {};
  const intInRange = (value: unknown, max: number, fallback: number): number =>
    Number.isInteger(value) && (value as number) >= 0 && (value as number) <= max
      ? (value as number)
      : fallback;
  return {
    enabled: parsed.enabled === true,
    dayOfWeek: intInRange(parsed.dayOfWeek, 6, 0),
    hourUtc: intInRange(parsed.hourUtc, 23, 3),
    lastScheduledAt: typeof parsed.lastScheduledAt === "number" ? parsed.lastScheduledAt : null,
  };
}

function redactSignedTokensText(value: unknown): string | null {
  if (typeof value !== "string") {
    return null;
  }
  return value
    .replace(SIGNED_RATE_URL_RE, "/rate/[REDACTED]")
    .replace(SIGNED_REPLY_TAG_RE, "+reply-[REDACTED]");
}

function redactOutboundEnvelopeForBackup(decryptedEnvelopeJson: string): Record<string, unknown> {
  const parsed = parseJsonObject(decryptedEnvelopeJson);
  if (parsed === null) {
    return { redacted: true };
  }
  return {
    from: typeof parsed.from === "string" ? parsed.from : null,
    to: typeof parsed.to === "string" ? parsed.to : null,
    subject: redactSignedTokensText(parsed.subject),
    text: redactSignedTokensText(parsed.text),
    html: redactSignedTokensText(parsed.html),
    // Strictly strip signed `replyTo` plus-address tags and signed headers!
    replyTo: null,
    ticketId: typeof parsed.ticketId === "string" ? parsed.ticketId : null,
    ticketNumber: typeof parsed.ticketNumber === "number" ? parsed.ticketNumber : null,
    includeCsatPrompt: parsed.includeCsatPrompt === true,
  };
}

/**
 * Builds the exact `rowid`-paginated SQL query for a backup export table.
 * Uses SQLite's `INTEGER PRIMARY KEY (rowid > ?)` with unary `+organization_id = ?` so
 * EVERY export table executes with ZERO `SCAN` and ZERO `USE TEMP B-TREE` across pages!
 */
export function buildBackupExportPageSql(table: BackupExportTable): string {
  const join = table === "organization_memberships" ? "INNER JOIN users u ON u.id = t.user_id" : "";
  const organization = table === "organizations" ? "t.id" : "+t.organization_id";
  return `SELECT t.rowid AS _export_rowid, ${BACKUP_TABLE_COLUMNS[table]}
          FROM ${table} t ${join}
          WHERE ${organization} = ? AND t.rowid > ?
          ORDER BY t.rowid ASC
          LIMIT ?`;
}

type ExportRow = Record<string, unknown> & { readonly id: string };

/** Decrypts and redacts one page of raw rows into the shape written to the archive. */
async function prepareExportRows(
  keyring: Keyring,
  organizationId: string,
  table: BackupExportTable,
  rows: readonly ExportRow[],
): Promise<readonly Record<string, unknown>[]> {
  if (table === "webhook_endpoints") {
    return rows.map((row) => ({
      ...row,
      url: row.kind === "generic" && !isEncryptedEnvelope(row.url) ? row.url : "[REDACTED]",
    }));
  }

  const encryptedColumns = FLE_ENCRYPTED_COLUMNS[table];
  if (!encryptedColumns) {
    return rows;
  }
  const decrypted = await Promise.all(
    rows.map((row) => decryptRow(keyring, table, row, encryptedColumns, { organizationId })),
  );
  if (table !== "outbound_mail_jobs") {
    return decrypted;
  }

  // Formal Bend 2 `redactOutboundJobs` verification (bounded <= MAX_PRIVACY_ROWS)
  const redactedById = new Map(
    redactOutboundJobs(
      rows
        .slice(0, MAX_PRIVACY_ROWS)
        .map((row) => ({ id: row.id, signedEnvelope: row.envelope as string })),
    ).map((job) => [job.id, job.signedEnvelope]),
  );
  return decrypted.map((row) => ({
    ...row,
    signed_envelope: redactedById.get(row.id) ?? null,
    envelope: redactOutboundEnvelopeForBackup(row.envelope as string),
  }));
}

async function putBinary(r2: R2Bucket, key: string, bytes: Uint8Array): Promise<number> {
  await r2.put(key, bytes, { httpMetadata: { contentType: "application/octet-stream" } });
  return bytes.byteLength;
}

/** Persists the wrapped DEK next to the archive (NEVER the raw passphrase or unwrapped DEK). */
async function putWrappedDek(r2: R2Bucket, prefix: string, wrappedDek: string): Promise<void> {
  await r2.put(`${prefix}_dek.txt`, utf8Encode(wrappedDek), {
    httpMetadata: { contentType: "text/plain; charset=utf-8" },
  });
}

async function markBackupFailed(
  d1: D1Database,
  backupId: string,
  error: unknown,
  nowMs: number,
): Promise<void> {
  const message = error instanceof Error ? error.message : String(error);
  await d1
    .prepare(
      `UPDATE organization_backups
       SET status = 'failed', error = ?, updated_at = ?
       WHERE id = ? AND status = 'running'`,
    )
    .bind(message.slice(0, 200), nowMs, backupId)
    .run();
}

/**
 * Exports up to `maxBatches` table pages and checkpoints the cursor with one final UPDATE
 * (`batchesRun + 1` D1 statements).
 */
async function advanceBackupWithCrypto(
  d1: D1Database,
  r2: R2Bucket,
  keyring: Keyring,
  backup: BackupDbRow,
  archiveCrypto: BackupArchiveCrypto,
  nowMs: number,
  maxBatches: number,
  chunkRows: number = BACKUP_CHUNK_ROWS,
): Promise<{ readonly batchesRun: number; readonly updatedRow: BackupDbRow }> {
  const pageSize = Math.max(1, Math.min(Math.floor(chunkRows), BACKUP_CHUNK_ROWS));
  let state: BackupCursorState = {
    ...parseCursorState(backup),
    wrappedDek: archiveCrypto.wrappedDek,
  };
  let batchesRun = 0;

  while (batchesRun < maxBatches && state.tableIndex < BACKUP_EXPORT_TABLES.length) {
    const tableName = BACKUP_EXPORT_TABLES[state.tableIndex]!;
    const page = await d1
      .prepare(buildBackupExportPageSql(tableName))
      .bind(backup.organization_id, state.lastRowId, pageSize + 1)
      .all<ExportRow & { readonly _export_rowid: number }>();
    batchesRun += 1;

    const hasMore = page.results.length > pageSize;
    const slice = page.results.slice(0, pageSize);
    const rows = await prepareExportRows(
      keyring,
      backup.organization_id,
      tableName,
      slice.map(({ _export_rowid: _rowId, ...row }) => row as ExportRow),
    );

    // When the tail rows of a table were deleted between slices, its earlier chunks are already
    // encrypted with `isFinalChunk = false`: an empty final chunk keeps the sequence verifiable.
    const writeChunk = rows.length > 0 || state.chunkSeq > 0;
    let totalBytes = state.totalBytes;
    if (writeChunk) {
      const ndjson = rows.map((row) => `${JSON.stringify(row)}\n`).join("");
      const encryptedChunk = await archiveCrypto.encryptChunk(ndjson, {
        tableName,
        chunkSeq: state.chunkSeq,
        isFinalChunk: !hasMore,
      });
      totalBytes += await putBinary(
        r2,
        `${backup.object_prefix}${tableName}.${state.chunkSeq}.ndjson`,
        encryptedChunk,
      );
    }

    const rowCount = state.currentTableRowCount + rows.length;
    state = hasMore
      ? {
          ...state,
          chunkSeq: state.chunkSeq + 1,
          lastRowId: slice[slice.length - 1]!._export_rowid,
          currentTableRowCount: rowCount,
          totalBytes,
        }
      : {
          ...state,
          tableIndex: state.tableIndex + 1,
          chunkSeq: 0,
          lastRowId: 0,
          currentTableRowCount: 0,
          tableManifest: {
            ...state.tableManifest,
            [tableName]: { expectedChunkCount: writeChunk ? state.chunkSeq + 1 : 0, rowCount },
          },
          rowCounts: { ...state.rowCounts, [tableName]: rowCount },
          totalBytes,
        };
  }

  const isCompleted = state.tableIndex >= BACKUP_EXPORT_TABLES.length;
  if (isCompleted) {
    const encryptedManifest = await archiveCrypto.encryptBackupManifest(state.tableManifest, {
      createdAt: backup.started_at,
    });
    const manifestBytes = await putBinary(
      r2,
      `${backup.object_prefix}_manifest.bin`,
      encryptedManifest,
    );
    state = { ...state, completed: true, totalBytes: state.totalBytes + manifestBytes };
  }

  const updatedRow: BackupDbRow = {
    ...backup,
    status: isCompleted ? "completed" : "running",
    size_bytes: state.totalBytes,
    row_counts: JSON.stringify(state.rowCounts),
    cursor: JSON.stringify(state),
    enc_key_version: archiveCrypto.encKeyVersion,
    completed_at: isCompleted ? nowMs : null,
    updated_at: nowMs,
  };
  await d1
    .prepare(
      `UPDATE organization_backups
       SET status = ?, size_bytes = ?, row_counts = ?, cursor = ?, enc_key_version = ?,
           completed_at = ?, updated_at = ?
       WHERE id = ? AND organization_id = ? AND status = 'running'`,
    )
    .bind(
      updatedRow.status,
      updatedRow.size_bytes,
      updatedRow.row_counts,
      updatedRow.cursor,
      updatedRow.enc_key_version,
      updatedRow.completed_at,
      nowMs,
      backup.id,
      backup.organization_id,
    )
    .run();

  return { batchesRun, updatedRow };
}

async function deletePrefixObjectsFromR2(r2: R2Bucket, prefix: string): Promise<number> {
  let deleted = 0;
  let listCursor: string | undefined;
  do {
    const listed = await r2.list({
      prefix,
      limit: 1000,
      ...(listCursor ? { cursor: listCursor } : {}),
    });
    const keys = listed.objects.map((o) => o.key);
    if (keys.length > 0) {
      await r2.delete(keys);
      deleted += keys.length;
    }
    listCursor = listed.truncated ? listed.cursor : undefined;
  } while (listCursor);
  return deleted;
}

/**
 * Lists `organization_backups` for the organization (newest first, keyset paginated).
 */
export async function listBackups(
  d1: D1Database,
  principal: Principal,
  options: { readonly limit?: string | number; readonly cursor?: string } = {},
): Promise<PaginatedResponse<BackupSummary>> {
  const limit = clampPaginationLimit(options.limit, 20, 50);
  const cursor = decodeKeysetCursor(options.cursor);

  const res = await d1
    .prepare(
      `SELECT ${BACKUP_COLUMNS}
       FROM organization_backups
       WHERE organization_id = ?
         ${cursor ? "AND (created_at < ? OR (created_at = ? AND id < ?))" : ""}
       ORDER BY created_at DESC, id DESC
       LIMIT ?`,
    )
    .bind(
      principal.organizationId,
      ...(cursor ? [cursor.sortKey, cursor.sortKey, cursor.id] : []),
      limit + 1,
    )
    .all<BackupDbRow>();

  const { rows, ...page } = buildKeysetPage(res.results, limit, (row) => ({
    sortKey: row.created_at,
    id: row.id,
  }));
  return { items: rows.map(formatBackupSummary), ...page };
}

function newBackupRow(
  organizationId: string,
  nowMs: number,
  fields: Pick<BackupDbRow, "enc_key_version" | "requested_by_user_id"> & {
    readonly id?: string;
    readonly wrappingMode: BackupWrappingMode;
    readonly wrappedDek: string | null;
  },
): BackupDbRow {
  const id = fields.id ?? generateId(ID_PREFIXES.organizationBackup);
  return {
    id,
    organization_id: organizationId,
    status: "running",
    object_prefix: `_backups/${organizationId}/${id}/`,
    size_bytes: 0,
    row_counts: "{}",
    cursor: JSON.stringify(createInitialCursor(fields.wrappingMode, fields.wrappedDek)),
    enc_key_version: fields.enc_key_version,
    requested_by_user_id: fields.requested_by_user_id,
    started_at: nowMs,
    completed_at: null,
    expires_at: nowMs + BACKUP_RETENTION_MS,
    error: null,
    created_at: nowMs,
    updated_at: nowMs,
  };
}

function insertBackupStatement(
  d1: D1Database,
  row: BackupDbRow,
  updatedAt: number = row.updated_at,
): D1PreparedStatement {
  return d1
    .prepare(
      `INSERT INTO organization_backups (
         id, organization_id, status, object_prefix, cursor, enc_key_version,
         requested_by_user_id, started_at, expires_at, created_at, updated_at
       ) VALUES (?, ?, 'running', ?, ?, ?, ?, ?, ?, ?, ?)`,
    )
    .bind(
      row.id,
      row.organization_id,
      row.object_prefix,
      row.cursor,
      row.enc_key_version,
      row.requested_by_user_id,
      row.started_at,
      row.expires_at,
      row.created_at,
      updatedAt,
    );
}

/**
 * Starts an encrypted organization backup (`status = 'running'`, `expires_at = now + 7d`)
 * using either PBKDF2-100k passphrase DEK wrapping or org-key DEK wrapping via
 * `createBackupArchiveCrypto`. Advances an initial bounded slice synchronously so small orgs
 * finish cleanly and large orgs checkpoint `cursor` for `advanceRunningBackups`.
 */
export async function createBackup(
  d1: D1Database,
  r2: R2Bucket,
  keyring: Keyring,
  principal: Principal,
  input: CreateBackupInput = {},
  ctx: BackupMutationContext = {},
): Promise<BackupSummary> {
  const nowMs = ctx.nowMs ?? Date.now();
  const organizationId = principal.organizationId;

  const running = await d1
    .prepare(
      `SELECT 1 AS found
       FROM organization_backups
       WHERE status IN ('running', 'failed')
         AND status = 'running'
         AND organization_id = ?
       LIMIT 1`,
    )
    .bind(organizationId)
    .first();
  if (running) {
    throw new ConflictError(
      ERROR_CODES.CONFLICT,
      "A backup is already running for this organization.",
    );
  }

  const backupId = generateId(ID_PREFIXES.organizationBackup);
  const wrappingMode: BackupWrappingMode = input.passphrase ? "passphrase" : "org_key";
  const archiveCrypto = await createBackupArchiveCrypto({
    ...(input.passphrase ? { passphrase: input.passphrase } : { keyring }),
    organizationId,
    backupId,
  });
  const backup = newBackupRow(organizationId, nowMs, {
    id: backupId,
    wrappingMode,
    wrappedDek: archiveCrypto.wrappedDek,
    enc_key_version: archiveCrypto.encKeyVersion,
    requested_by_user_id: principal.userId,
  });
  await putWrappedDek(r2, backup.object_prefix, archiveCrypto.wrappedDek);

  const maxBatches = Math.max(
    0,
    Math.floor(
      input.maxInitialBatches ??
        (wrappingMode === "passphrase"
          ? DEFAULT_PASSPHRASE_BACKUP_BATCHES
          : DEFAULT_INITIAL_BACKUP_BATCHES),
    ),
  );

  const { statement: auditStmt } = buildActivityLogStatement(d1, {
    organizationId,
    actorUserId: principal.userId,
    actorType: resolveActorType(principal),
    actorLabel: resolveActorLabel(principal, ctx.session),
    eventType: "backup.started",
    entityType: "organization_backup",
    entityId: backupId,
    metadata: { wrappingMode },
    requestId: ctx.requestId,
    createdAt: nowMs,
  });
  // The cron only picks up rows with `updated_at <= now`. Dating the row ahead keeps it away from
  // a backup this request is still writing; the checkpoint below (or the lease running out after a
  // crash) releases it.
  await d1.batch([
    insertBackupStatement(d1, backup, maxBatches > 0 ? nowMs + REQUEST_LEASE_MS : nowMs),
    auditStmt,
  ]);

  if (maxBatches === 0) {
    return formatBackupSummary(backup);
  }

  try {
    const advanced = await advanceBackupWithCrypto(
      d1,
      r2,
      keyring,
      backup,
      archiveCrypto,
      nowMs,
      maxBatches,
      input.chunkRows,
    );
    return formatBackupSummary(advanced.updatedRow);
  } catch (err: unknown) {
    await markBackupFailed(d1, backupId, err, nowMs);
    throw err;
  }
}

/**
 * Reads the weekly backup schedule from `organization_settings` (`key = 'backup_schedule'`).
 */
export async function getBackupSchedule(
  d1: D1Database,
  principal: Principal,
): Promise<BackupScheduleSetting> {
  const row = await d1
    .prepare(
      `SELECT value
       FROM organization_settings
       WHERE organization_id = ? AND key = ?
       LIMIT 1`,
    )
    .bind(principal.organizationId, BACKUP_SCHEDULE_SETTING_KEY)
    .first<{ value: string }>();

  return parseBackupScheduleSetting(row?.value);
}

/**
 * Updates the weekly backup schedule in `organization_settings` (`key = 'backup_schedule'`).
 */
export async function updateBackupSchedule(
  d1: D1Database,
  principal: Principal,
  input: Omit<BackupScheduleSetting, "lastScheduledAt">,
  ctx: BackupMutationContext = {},
): Promise<BackupScheduleSetting> {
  const nowMs = ctx.nowMs ?? Date.now();
  const { lastScheduledAt } = await getBackupSchedule(d1, principal);
  const { enabled, dayOfWeek, hourUtc } = input;
  const next: BackupScheduleSetting = { enabled, dayOfWeek, hourUtc, lastScheduledAt };

  const { statement: auditStmt } = buildActivityLogStatement(d1, {
    organizationId: principal.organizationId,
    actorUserId: principal.userId,
    actorType: resolveActorType(principal),
    actorLabel: resolveActorLabel(principal, ctx.session),
    eventType: "backup.schedule_updated",
    entityType: "organization_settings",
    entityId: BACKUP_SCHEDULE_SETTING_KEY,
    metadata: { enabled, dayOfWeek, hourUtc },
    requestId: ctx.requestId,
    createdAt: nowMs,
  });

  await d1.batch([
    d1
      .prepare(
        `INSERT INTO organization_settings (organization_id, key, value, updated_by_user_id, updated_at)
         VALUES (?, ?, ?, ?, ?)
         ON CONFLICT(organization_id, key) DO UPDATE SET
           value = excluded.value,
           updated_by_user_id = excluded.updated_by_user_id,
           updated_at = excluded.updated_at`,
      )
      .bind(
        principal.organizationId,
        BACKUP_SCHEDULE_SETTING_KEY,
        JSON.stringify(next),
        principal.userId,
        nowMs,
      ),
    auditStmt,
  ]);

  return next;
}

/** Opens an existing archive: org-key backups with the keyring, others with the passphrase. */
async function openBackupArchive(
  r2: R2Bucket,
  keyring: Keyring,
  backup: BackupDbRow,
  passphrase: string | undefined,
): Promise<BackupArchiveCrypto> {
  const cursor = parseCursorState(backup);
  const scope = { organizationId: backup.organization_id, backupId: backup.id };

  let wrappedDek = cursor.wrappedDek;
  if (!wrappedDek) {
    const dekObj = await r2.get(`${backup.object_prefix}_dek.txt`);
    if (!dekObj) {
      throw new CryptoIntegrityError("Backup DEK metadata object is missing from R2.");
    }
    wrappedDek = utf8Decode(new Uint8Array(await dekObj.arrayBuffer())).trim();
  }

  if (cursor.wrappingMode === "org_key") {
    return createBackupArchiveCrypto({ ...scope, keyring, wrappedDek });
  }
  if (!passphrase) {
    throw new ValidationError(
      "X-Backup-Passphrase header is required to download a passphrase-encrypted backup.",
    );
  }
  try {
    return await createBackupArchiveCrypto({ ...scope, passphrase, wrappedDek });
  } catch (err: unknown) {
    if (err instanceof CryptoIntegrityError) {
      throw new ForbiddenError("Invalid backup passphrase.");
    }
    throw err;
  }
}

/**
 * Streams a single table's decrypted NDJSON archive from a completed, non-expired backup
 * with O(1) memory footprint:
 * - Authenticates the backup manifest (`_manifest.bin`) and pre-validates chunk 0 before
 *   sending `200` headers (so tampered/missing chunk 0 fails with `500 crypto_integrity_error`).
 * - Lazily fetches, verifies AAD + chunk sequence, decrypts, and yields remaining chunks
 *   one-by-one inside `ReadableStream.pull()` until the authenticated `expectedChunkCount`.
 */
export async function downloadBackupTableStream(
  d1: D1Database,
  r2: R2Bucket,
  keyring: Keyring,
  principal: Principal,
  backupId: string,
  tableName: string,
  options: { readonly passphrase?: string; readonly nowMs?: number } = {},
): Promise<{
  readonly stream: ReadableStream<Uint8Array>;
  readonly filename: string;
  readonly expectedChunkCount: number;
  readonly rowCount: number;
}> {
  if (!Object.hasOwn(BACKUP_TABLE_COLUMNS, tableName)) {
    throw new ValidationError(`Unknown or non-exportable backup table: ${tableName}`);
  }

  const nowMs = options.nowMs ?? Date.now();
  const backup = await d1
    .prepare(
      `SELECT ${BACKUP_COLUMNS}
       FROM organization_backups
       WHERE id = ? AND organization_id = ?
       LIMIT 1`,
    )
    .bind(backupId, principal.organizationId)
    .first<BackupDbRow>();

  if (!backup) {
    throw new NotFoundError("Backup not found.");
  }
  if (backup.status === "expired" || (backup.expires_at !== null && backup.expires_at <= nowMs)) {
    throw new AppError(ERROR_CODES.NOT_FOUND, "Backup has expired.", 410);
  }
  if (backup.status !== "completed") {
    throw new ConflictError(
      ERROR_CODES.CONFLICT,
      `Backup is not ready for download (status: ${backup.status}).`,
    );
  }

  const archiveCrypto = await openBackupArchive(r2, keyring, backup, options.passphrase);
  const manifestObj = await r2.get(`${backup.object_prefix}_manifest.bin`);
  if (!manifestObj) {
    throw new CryptoIntegrityError("Encrypted backup manifest is missing from R2.");
  }
  const manifest = await archiveCrypto.decryptBackupManifest(
    new Uint8Array(await manifestObj.arrayBuffer()),
  );
  const tableEntry = manifest.tables[tableName];
  if (!tableEntry) {
    throw new CryptoIntegrityError(
      `Backup manifest does not contain entry for table ${tableName}.`,
    );
  }
  const { expectedChunkCount, rowCount = 0 } = tableEntry;
  const chunkPrefix = `${backup.object_prefix}${tableName}`;

  async function readChunk(chunkSeq: number): Promise<Uint8Array> {
    const chunkObj = await r2.get(`${chunkPrefix}.${chunkSeq}.ndjson`);
    if (!chunkObj) {
      throw new CryptoIntegrityError(
        `Backup chunk ${tableName}.${chunkSeq} is missing from R2 (expected ${expectedChunkCount} chunks).`,
      );
    }
    return archiveCrypto.decryptChunk(new Uint8Array(await chunkObj.arrayBuffer()), {
      tableName,
      chunkSeq,
      isFinalChunk: chunkSeq === expectedChunkCount - 1,
    });
  }

  let firstChunk = expectedChunkCount > 0 ? await readChunk(0) : null;
  let nextSeq = 0;

  const stream = new ReadableStream<Uint8Array>({
    async pull(controller) {
      if (nextSeq >= expectedChunkCount) {
        controller.close();
        return;
      }
      // A rejected `pull` errors the stream, so a missing or tampered chunk aborts the download.
      const chunk = firstChunk ?? (await readChunk(nextSeq));
      firstChunk = null;
      nextSeq += 1;
      if (chunk.byteLength > 0) {
        controller.enqueue(chunk);
      }
    },
  });

  return {
    stream,
    filename: `rezolv-backup-${backup.id}-${tableName}.ndjson`,
    expectedChunkCount,
    rowCount,
  };
}

/**
 * Cron helper: advances `running` org-key backups, least recently advanced first, within
 * `maxStatements` (1 SELECT, then pages + 1 checkpoint UPDATE per backup; at least 3 to progress).
 */
export async function advanceRunningBackups(
  d1: D1Database,
  r2: R2Bucket,
  keyring: Keyring,
  nowMs: number = Date.now(),
  maxBatches: number = 4,
  opts: BackupCronBudgetOptions = {},
): Promise<{
  readonly batchesRun: number;
  readonly statementsUsed: number;
  readonly completedIds: readonly string[];
}> {
  const maxStatements = opts.maxStatements ?? 200;
  const running = await d1
    .prepare(CRON_QUERIES.selectRunningBackups.sql)
    .bind(nowMs, 4)
    .all<BackupDbRow>();

  let statementsUsed = 1;
  let batchesRun = 0;
  const completedIds: string[] = [];

  for (const backup of running.results) {
    const sliceBatches = Math.min(maxBatches - batchesRun, maxStatements - statementsUsed - 1);
    if (sliceBatches < 1) {
      break;
    }

    const isStale = nowMs - backup.updated_at > MAX_BACKUP_STALE_MS;
    const cursor = parseCursorState(backup);
    if (isStale || cursor.wrappingMode === "passphrase") {
      // The passphrase is never stored, so only the creating request can continue such a backup.
      const reason = isStale ? "backup_timeout" : "passphrase_backup_interrupted";
      await markBackupFailed(d1, backup.id, reason, nowMs);
      statementsUsed += 1;
      continue;
    }

    try {
      const scope = { keyring, organizationId: backup.organization_id, backupId: backup.id };
      const archiveCrypto = await createBackupArchiveCrypto(
        cursor.wrappedDek ? { ...scope, wrappedDek: cursor.wrappedDek } : scope,
      );
      if (!cursor.wrappedDek) {
        await putWrappedDek(r2, backup.object_prefix, archiveCrypto.wrappedDek);
      }
      const result = await advanceBackupWithCrypto(
        d1,
        r2,
        keyring,
        backup,
        archiveCrypto,
        nowMs,
        sliceBatches,
        opts.chunkRows,
      );
      batchesRun += result.batchesRun;
      statementsUsed += result.batchesRun + 1;
      if (result.updatedRow.status === "completed") {
        completedIds.push(backup.id);
      }
    } catch (err: unknown) {
      console.error(
        sanitizeLogPayload({
          event: "backup_advance_failed",
          organizationId: backup.organization_id,
          backupId: backup.id,
          error: err,
        }),
      );
      await markBackupFailed(d1, backup.id, err, nowMs);
      // The failed slice may have used any part of its allowance.
      statementsUsed += sliceBatches + 1;
    }
  }

  return { batchesRun, statementsUsed, completedIds };
}

/** Deletes the R2 archives of the selected backups and marks them `expired` (2 statements). */
async function purgeBackupArchives(
  d1: D1Database,
  r2: R2Bucket,
  selectSql: string,
  nowMs: number,
  cutoffMs: number,
  maxBackups: number,
): Promise<{
  readonly ids: readonly string[];
  readonly deletedObjectCount: number;
  readonly statementsUsed: number;
}> {
  const due = await d1
    .prepare(selectSql)
    .bind(cutoffMs, maxBackups)
    .all<{ id: string; object_prefix: string }>();
  const ids = due.results.map((row) => row.id);
  if (ids.length === 0) {
    return { ids, deletedObjectCount: 0, statementsUsed: 1 };
  }

  let deletedObjectCount = 0;
  for (const row of due.results) {
    deletedObjectCount += await deletePrefixObjectsFromR2(r2, row.object_prefix);
  }
  await d1
    .prepare(
      `UPDATE organization_backups
       SET status = 'expired', updated_at = ?
       WHERE id IN (SELECT value FROM json_each(?))`,
    )
    .bind(nowMs, JSON.stringify(ids))
    .run();
  return { ids, deletedObjectCount, statementsUsed: 2 };
}

/** Cron helper: reaps the R2 objects left behind by backups that failed before `failedBefore`. */
export async function reapFailedBackups(
  d1: D1Database,
  r2: R2Bucket,
  nowMs: number = Date.now(),
  maxBackups: number = 5,
  failedBefore: number = nowMs,
): Promise<{
  readonly reapedBackupIds: readonly string[];
  readonly deletedObjectCount: number;
  readonly statementsUsed: number;
}> {
  const { ids, ...rest } = await purgeBackupArchives(
    d1,
    r2,
    CRON_QUERIES.selectFailedBackupsToReap.sql,
    nowMs,
    failedBefore,
    maxBackups,
  );
  return { reapedBackupIds: ids, ...rest };
}

/** Cron helper: deletes the R2 archives of completed backups past `expires_at`. */
export async function expireCompletedBackups(
  d1: D1Database,
  r2: R2Bucket,
  nowMs: number = Date.now(),
  maxBackups: number = 5,
): Promise<{
  readonly expiredBackupIds: readonly string[];
  readonly deletedObjectCount: number;
  readonly statementsUsed: number;
}> {
  const { ids, ...rest } = await purgeBackupArchives(
    d1,
    r2,
    CRON_QUERIES.selectExpiringBackups.sql,
    nowMs,
    nowMs,
    maxBackups,
  );
  return { expiredBackupIds: ids, ...rest };
}

/**
 * Cron helper: starts the backup of at most one organization whose weekly slot is due, so that a
 * popular slot never causes a burst. Uses 1 statement when nothing is due, otherwise 3.
 */
export async function scheduleDueWeeklyBackups(
  d1: D1Database,
  nowMs: number = Date.now(),
): Promise<{
  readonly scheduledCount: number;
  readonly statementsUsed: number;
  readonly backupIds: readonly string[];
}> {
  const due = await d1
    .prepare(CRON_QUERIES.selectDueBackupSchedules.sql)
    .bind(nowMs, 1)
    .first<{ organization_id: string }>();
  if (!due) {
    return { scheduledCount: 0, statementsUsed: 1, backupIds: [] };
  }

  // The DEK is created by the first cron slice, which has the keyring.
  const backup = newBackupRow(due.organization_id, nowMs, {
    wrappingMode: "org_key",
    wrappedDek: null,
    enc_key_version: "pending",
    requested_by_user_id: null,
  });
  await d1.batch([
    insertBackupStatement(d1, backup),
    d1
      .prepare(
        `UPDATE organization_settings
         SET value = json_set(value, '$.lastScheduledAt', CAST(? AS INTEGER)), updated_at = ?
         WHERE organization_id = ? AND key = ?`,
      )
      .bind(nowMs, nowMs, due.organization_id, BACKUP_SCHEDULE_SETTING_KEY),
  ]);
  return { scheduledCount: 1, statementsUsed: 3, backupIds: [backup.id] };
}
